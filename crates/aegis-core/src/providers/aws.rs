//! AWS adapters using the official AWS SDK for Rust and the standard credential chain
//! (environment, shared profiles, SSO, process, IMDS). Metadata listing never decrypts.

use super::{ItemMeta, ProviderConfig, infer_env};
use crate::error::{Code, Error, Result};
use crate::secret::SecretValue;
use aws_config::{BehaviorVersion, Region};

async fn sdk_config(
    profile: &Option<String>,
    region: &str,
    endpoint: &Option<String>,
) -> aws_config::SdkConfig {
    let mut l =
        aws_config::defaults(BehaviorVersion::latest()).region(Region::new(region.to_string()));
    if let Some(p) = profile {
        l = l.profile_name(p);
    }
    if let Some(e) = endpoint {
        l = l.endpoint_url(e);
    }
    l.load().await
}

fn sdk_err<E>(what: &'static str) -> impl Fn(aws_sdk_ssm::error::SdkError<E>) -> Error {
    move |e| {
        let kind = match &e {
            aws_sdk_ssm::error::SdkError::ServiceError(s) => {
                format!("HTTP {}", s.raw().status().as_u16())
            }
            aws_sdk_ssm::error::SdkError::TimeoutError(_) => "timeout".into(),
            aws_sdk_ssm::error::SdkError::DispatchFailure(_) => "connection failure".into(),
            _ => "request failed".into(),
        };
        Error::new(Code::Provider, format!("{what}: {kind}"))
    }
}

pub async fn ssm_list(cfg: &ProviderConfig) -> Result<Vec<ItemMeta>> {
    let ProviderConfig::AwsSsm {
        profile,
        region,
        path_prefix,
        endpoint_url,
    } = cfg
    else {
        unreachable!()
    };
    let client = aws_sdk_ssm::Client::new(&sdk_config(profile, region, endpoint_url).await);
    let filter = aws_sdk_ssm::types::ParameterStringFilter::builder()
        .key("Path")
        .option("Recursive")
        .values(path_prefix)
        .build()
        .map_err(|_| Error::invalid("invalid SSM path filter"))?;
    let mut out = vec![];
    let mut next: Option<String> = None;
    for _ in 0..50 {
        let resp = client
            .describe_parameters()
            .parameter_filters(filter.clone())
            .max_results(50)
            .set_next_token(next.clone())
            .send()
            .await
            .map_err(sdk_err("aws-ssm"))?;
        for p in resp.parameters() {
            let name = p.name().unwrap_or_default().to_string();
            let ty = p
                .r#type()
                .map(|t| t.as_str().to_string())
                .unwrap_or_else(|| "String".into());
            out.push(ItemMeta {
                external_id: name.clone(),
                name: name.rsplit('/').next().unwrap_or(&name).to_string(),
                item_kind: format!("parameter:{ty}"),
                environment: infer_env(&name),
                value_readable: true,
                updated_at: p.last_modified_date().map(|d| d.to_string()),
                detail: Some(format!("v{} {}", p.version(), ty)),
            });
        }
        next = resp.next_token().map(str::to_string);
        if next.is_none() {
            break;
        }
    }
    Ok(out)
}

pub async fn ssm_read(cfg: &ProviderConfig, name: &str) -> Result<SecretValue> {
    let ProviderConfig::AwsSsm {
        profile,
        region,
        path_prefix,
        endpoint_url,
    } = cfg
    else {
        unreachable!()
    };
    if !name.starts_with(path_prefix.as_str()) {
        return Err(Error::denied(format!(
            "{name} is outside the authorized path {path_prefix}"
        )));
    }
    let client = aws_sdk_ssm::Client::new(&sdk_config(profile, region, endpoint_url).await);
    let r = client
        .get_parameter()
        .name(name)
        .with_decryption(true)
        .send()
        .await
        .map_err(sdk_err("aws-ssm"))?;
    let v = r
        .parameter()
        .and_then(|p| p.value())
        .ok_or_else(|| Error::not_found("parameter has no value"))?;
    Ok(SecretValue::from_str_value(v))
}

pub async fn sm_list(cfg: &ProviderConfig) -> Result<Vec<ItemMeta>> {
    let ProviderConfig::AwsSecretsManager {
        profile,
        region,
        name_prefix,
        endpoint_url,
    } = cfg
    else {
        unreachable!()
    };
    let client =
        aws_sdk_secretsmanager::Client::new(&sdk_config(profile, region, endpoint_url).await);
    let mut out = vec![];
    let mut next: Option<String> = None;
    for _ in 0..50 {
        let mut req = client
            .list_secrets()
            .max_results(100)
            .set_next_token(next.clone());
        if let Some(p) = name_prefix {
            req = req.filters(
                aws_sdk_secretsmanager::types::Filter::builder()
                    .key(aws_sdk_secretsmanager::types::FilterNameStringType::Name)
                    .values(p)
                    .build(),
            );
        }
        let resp = req.send().await.map_err(sdk_err("aws-secrets-manager"))?;
        for s in resp.secret_list() {
            let name = s.name().unwrap_or_default().to_string();
            out.push(ItemMeta {
                external_id: name.clone(),
                name: name.rsplit('/').next().unwrap_or(&name).to_string(),
                item_kind: "secret".into(),
                environment: infer_env(&name),
                value_readable: true,
                updated_at: s.last_changed_date().map(|d| d.to_string()),
                detail: Some(if s.rotation_enabled().unwrap_or(false) {
                    "rotation enabled".into()
                } else {
                    "no rotation".into()
                }),
            });
        }
        next = resp.next_token().map(str::to_string);
        if next.is_none() {
            break;
        }
    }
    Ok(out)
}

pub async fn sm_read(cfg: &ProviderConfig, id: &str) -> Result<SecretValue> {
    let ProviderConfig::AwsSecretsManager {
        profile,
        region,
        name_prefix,
        endpoint_url,
    } = cfg
    else {
        unreachable!()
    };
    if let Some(p) = name_prefix
        && !id.starts_with(p.as_str())
    {
        return Err(Error::denied(format!(
            "{id} is outside the authorized prefix {p}"
        )));
    }
    let client =
        aws_sdk_secretsmanager::Client::new(&sdk_config(profile, region, endpoint_url).await);
    let r = client
        .get_secret_value()
        .secret_id(id)
        .send()
        .await
        .map_err(sdk_err("aws-secrets-manager"))?;
    if let Some(s) = r.secret_string() {
        return Ok(SecretValue::from_str_value(s));
    }
    if let Some(b) = r.secret_binary() {
        return Ok(SecretValue::new(b.as_ref().to_vec()));
    }
    Err(Error::not_found("secret has no value"))
}

#[cfg(test)]
mod tests {
    use super::super::testkit::{Response, start};
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn aws_contracts_with_mock_endpoint() {
        unsafe {
            std::env::set_var("AWS_ACCESS_KEY_ID", "AKIDTESTTESTTEST");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test-secret-access-key");
            std::env::set_var("AWS_CONFIG_FILE", "/dev/null");
            std::env::set_var("AWS_SHARED_CREDENTIALS_FILE", "/dev/null");
            std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");
        }
        let srv = start(|r| {
            let target = r.header("x-amz-target").unwrap_or("").to_string();
            match target.as_str() {
                "AmazonSSM.DescribeParameters" => {
                    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                    assert_eq!(body["ParameterFilters"][0]["Values"][0], "/proxima/");
                    Response::json(
                        200,
                        json!({"Parameters":[
                        {"Name":"/proxima/prod/api/stripe","Type":"SecureString","Version":3,"LastModifiedDate":1.7e9},
                        {"Name":"/proxima/dev/api/region","Type":"String","Version":1}]}),
                    )
                }
                "AmazonSSM.GetParameter" => {
                    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                    assert_eq!(body["WithDecryption"], true);
                    Response::json(
                        200,
                        json!({"Parameter":{"Name":"/proxima/prod/api/stripe","Type":"SecureString","Value":"AEGIS-CANARY-ssm00001","Version":3}}),
                    )
                }
                "secretsmanager.ListSecrets" => Response::json(
                    200,
                    json!({"SecretList":[{"Name":"proxima/dev/db","ARN":"arn:aws:secretsmanager:us-east-1:1:secret:proxima/dev/db","RotationEnabled":false}]}),
                ),
                "secretsmanager.GetSecretValue" => Response::json(
                    200,
                    json!({"Name":"proxima/dev/db","SecretString":"AEGIS-CANARY-sm000001"}),
                ),
                _ => Response::json(400, json!({"__type":"UnknownOperation"})),
            }
        });
        let ssm = ProviderConfig::AwsSsm {
            profile: None,
            region: "us-east-1".into(),
            path_prefix: "/proxima/".into(),
            endpoint_url: Some(srv.url()),
        };
        let items = ssm_list(&ssm).await.unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].environment.as_deref(), Some("production"));
        assert_eq!(items[0].item_kind, "parameter:SecureString");
        assert_eq!(
            ssm_read(&ssm, "/proxima/prod/api/stripe")
                .await
                .unwrap()
                .expose(),
            b"AEGIS-CANARY-ssm00001"
        );
        assert!(ssm_read(&ssm, "/other/x").await.is_err());
        let sm = ProviderConfig::AwsSecretsManager {
            profile: None,
            region: "us-east-1".into(),
            name_prefix: Some("proxima/".into()),
            endpoint_url: Some(srv.url()),
        };
        let items = sm_list(&sm).await.unwrap();
        assert_eq!(items[0].name, "db");
        assert_eq!(
            sm_read(&sm, "proxima/dev/db").await.unwrap().expose(),
            b"AEGIS-CANARY-sm000001"
        );
        // metadata listing never asked for decryption
        assert!(
            srv.requests()
                .iter()
                .filter(|r| r.header("x-amz-target") == Some("AmazonSSM.DescribeParameters"))
                .all(|r| !String::from_utf8_lossy(&r.body).contains("WithDecryption"))
        );
    }
}
