#!/usr/bin/env bash
# Runs inside the throwaway container (see run.sh). Every endpoint is on 127.0.0.1.
# Each check prints PASS/FAIL; any FAIL makes the script exit non-zero. The evidence file
# never contains a secret value: values are compared by SHA-256 and every canary is
# searched for in the evidence, the registry, the audit log and the vault afterwards.
set -uo pipefail
EV=/out/providers-local.txt
: > "$EV"
log() { echo "$*" | tee -a "$EV"; }
FAILS=0
pass() { log "PASS  $*"; }
fail() { log "FAIL  $*"; FAILS=$((FAILS+1)); }
expect_denied() { local d=$1; shift; if out=$("$@" 2>&1); then fail "$d (unexpectedly succeeded: ${out:0:200})"; else pass "$d -> ${out:0:220}"; fi; }
expect_ok() { local d=$1; shift; if out=$("$@" 2>&1); then pass "$d -> ${out:0:220}"; else fail "$d (${out:0:300})"; fi; }
sha() { printf %s "$1" | sha256sum | cut -c1-16; }
rnd() { head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

C_SOPS="AEGIS-CANARY-sops$(rnd)"
C_BAO="AEGIS-CANARY-baokv$(rnd)"
C_SSM="AEGIS-CANARY-ssm$(rnd)"
C_SM="AEGIS-CANARY-sm$(rnd)"
C_DEST="AEGIS-CANARY-dest$(rnd)"
export AEGIS_HOME=/lab/home
export BAO_TOKEN="$LAB_BAO_TOKEN"                     # provider credential, from the env only
export AWS_ACCESS_KEY_ID=lab-access AWS_SECRET_ACCESS_KEY=lab-secret AWS_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true
export SOPS_AGE_KEY_FILE=/lab/age/key.txt
B=http://127.0.0.1:8200
BH="X-Vault-Token: $LAB_BAO_TOKEN"

log "== tools"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq postgresql-client jq >/dev/null 2>&1 || { log "FAIL apt"; exit 1; }
case "$(uname -m)" in
  aarch64|arm64) ARCH=arm64
    SOPS_SHA=53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77
    AGE_SHA=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436 ;;
  x86_64|amd64) ARCH=amd64
    SOPS_SHA=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
    AGE_SHA=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd ;;
  *) log "FAIL unsupported arch $(uname -m)"; exit 1 ;;
esac
mkdir -p /dl && cd /dl
curl -fsSLo sops "https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.$ARCH"
curl -fsSLo age.tgz "https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-$ARCH.tar.gz"
if echo "$SOPS_SHA  sops" | sha256sum -c --quiet && echo "$AGE_SHA  age.tgz" | sha256sum -c --quiet; then
  pass "sops v3.13.3 and age v1.4.0 match their pinned SHA-256"
else
  fail "checksum mismatch for sops/age"; exit 1
fi
install -m 0755 sops /usr/local/bin/sops
tar xzf age.tgz && install -m 0755 age/age age/age-keygen /usr/local/bin/
log "$(sops --version 2>/dev/null | head -1); age $(age --version)"

log "== build"
cd /src
cargo build --locked -q -p aegis-cli --features aws --target-dir /target 2>&1 | tail -3
install -m 0755 /target/debug/aegis /usr/local/bin/aegis
log "$(aegis version 2>&1 | head -1); $(uname -sr)"

log "== services (OpenBao dev, PostgreSQL, moto)"
for _ in $(seq 60); do curl -sf "$B/v1/sys/health" >/dev/null && pg_isready -qh 127.0.0.1 && curl -sf http://127.0.0.1:5000/moto-api/ >/dev/null && break; sleep 1; done
log "openbao $(curl -sf "$B/v1/sys/health" | jq -r .version); $(pg_isready -h 127.0.0.1); moto up"

bao() { local m=$1 p=$2 body=${3:-}; curl -sf -X "$m" -H "$BH" "$B/v1/$p" ${body:+-d "$body"}; }
bao POST secret/data/app/development/stripe "$(jq -nc --arg v "$C_BAO" '{data:{secret_key:$v}}')" >/dev/null
bao POST sys/mounts/database '{"type":"database"}' >/dev/null
bao POST database/config/lab "$(jq -nc --arg pw "$LAB_PG_PASSWORD" '{plugin_name:"postgresql-database-plugin",
  connection_url:"postgresql://{{username}}:{{password}}@127.0.0.1:5432/postgres?sslmode=disable",
  allowed_roles:"readonly",username:"postgres",password:$pw}')" >/dev/null
bao POST database/roles/readonly "$(jq -nc '{db_name:"lab",default_ttl:"1h",max_ttl:"2h",
  creation_statements:["CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '\''{{password}}'\'' VALID UNTIL '\''{{expiration}}'\'';"]}')" >/dev/null
if bao GET database/roles/readonly >/dev/null; then pass "OpenBao: KV v2 item and database engine (role readonly) configured"; else fail "OpenBao setup"; fi

aws() { curl -sf -X POST http://127.0.0.1:5000/ -H "Content-Type: application/x-amz-json-1.1" -H "X-Amz-Target: $1" \
  -H "Authorization: AWS4-HMAC-SHA256 Credential=lab-access/20261205/us-east-1/$3/aws4_request, SignedHeaders=host, Signature=0" -d "$2"; }
aws AmazonSSM.PutParameter "$(jq -nc --arg v "$C_SSM" '{Name:"/app/development/api-key",Value:$v,Type:"SecureString"}')" ssm >/dev/null \
  && aws secretsmanager.CreateSecret "$(jq -nc --arg v "$C_SM" '{Name:"app/development/token",SecretString:$v}')" secretsmanager >/dev/null \
  && pass "moto: SSM SecureString and Secrets Manager secret created" || fail "moto setup"

log "== SOPS file encrypted with age by the real sops binary"
mkdir -p /lab/age /lab/code/app /lab/code/app-db
age-keygen -o /lab/age/key.txt 2>/dev/null
AGE_PUB=$(age-keygen -y /lab/age/key.txt)
printf 'db_password: %s\nlog_level: info\n' "$C_SOPS" > /lab/plain.yaml
sops --encrypt --age "$AGE_PUB" --input-type yaml --output-type yaml /lab/plain.yaml > /lab/code/app/secrets.development.enc.yaml
shred -u /lab/plain.yaml 2>/dev/null || rm -f /lab/plain.yaml
if grep -q "$C_SOPS" /lab/code/app/secrets.development.enc.yaml; then fail "SOPS file holds plaintext"; else pass "SOPS file holds no plaintext (ENC[...] values + age recipient)"; fi

cat > /lab/code/app/aegis.yaml <<'Y'
version: 1
project: app
environment: development
environments: [development, production]
configuration:
  DB_PASSWORD: { ref: aegis://app/development/db-password }
  STRIPE_KEY: { ref: aegis://app/development/stripe }
  SSM_KEY: { ref: aegis://app/development/ssm-key }
  SM_TOKEN: { ref: aegis://app/development/sm-token }
Y
cat > /lab/code/app-db/aegis.yaml <<'Y'
version: 1
project: app
environment: development
environments: [development]
configuration:
  DB_USER: { ref: aegis://app/development/db-user }
  DB_PASS: { ref: aegis://app/development/db-pass }
Y

log "== providers (credentials only in the environment of aegis)"
aegis init --backend file >/dev/null
cat > /lab/bao.yaml <<'Y'
kind: openbao
address: http://127.0.0.1:8200
mount: secret
path_prefix: app
Y
cat > /lab/ssm.yaml <<'Y'
kind: aws-ssm
region: us-east-1
path_prefix: /app/
endpoint_url: http://127.0.0.1:5000
Y
cat > /lab/sm.yaml <<'Y'
kind: aws-secrets-manager
region: us-east-1
name_prefix: app/
endpoint_url: http://127.0.0.1:5000
Y
cat > /lab/gh.yaml <<'Y'
kind: github
owner: lab
repo: app
api_base: http://127.0.0.1:9
Y
cat > /lab/cf.yaml <<'Y'
kind: cloudflare
account_id: lab
api_base: http://127.0.0.1:9
Y
expect_ok "providers add bao (openbao)" aegis providers add bao --config /lab/bao.yaml
expect_ok "providers add ssm (aws-ssm via moto)" aegis providers add ssm --config /lab/ssm.yaml
expect_ok "providers add sm (aws-secrets-manager via moto)" aegis providers add sm --config /lab/sm.yaml
expect_ok "providers add infra (sops)" aegis providers add infra --kind sops --path /lab/code/app/secrets.development.enc.yaml
expect_ok "providers add gh (github)" aegis providers add gh --config /lab/gh.yaml
expect_ok "providers add cf (cloudflare)" aegis providers add cf --config /lab/cf.yaml
for p in bao ssm sm infra; do expect_ok "providers check $p" aegis providers check "$p"; done
SYNC=$(aegis providers sync bao 2>&1; aegis providers sync ssm 2>&1; aegis providers sync sm 2>&1; aegis providers sync infra 2>&1)
log "$SYNC"
if printf %s "$SYNC" | grep -E "$C_SOPS|$C_BAO|$C_SSM|$C_SM" >/dev/null; then fail "sync printed a value"; else pass "sync lists metadata only (no value in its output)"; fi

log "== links (a human maps refs to provider items; nothing is copied)"
expect_ok "link SOPS key" aegis secret link aegis://app/development/db-password --provider infra --id db_password
expect_ok "link OpenBao KV item" aegis secret link aegis://app/development/stripe --provider bao --id app/development/stripe#secret_key
expect_ok "link SSM parameter" aegis secret link aegis://app/development/ssm-key --provider ssm --id /app/development/api-key
expect_ok "link Secrets Manager secret" aegis secret link aegis://app/development/sm-token --provider sm --id app/development/token
expect_ok "link OpenBao lease (username)" aegis secret link aegis://app/development/db-user --provider bao --id 'lease:database/creds/readonly#username'
expect_ok "link OpenBao lease (password)" aegis secret link aegis://app/development/db-pass --provider bao --id 'lease:database/creds/readonly#password'
expect_denied "write-only: GitHub Actions secret" aegis secret link aegis://app/development/gh --provider gh --id lab/app/actions/secrets/DEPLOY_KEY
expect_denied "write-only: Cloudflare Worker secret" aegis secret link aegis://app/development/cf --provider cf --id worker/API_KEY
expect_denied "environment mismatch (production ref -> development item)" aegis secret link aegis://app/production/stripe --provider bao --id app/development/stripe#secret_key
expect_denied "environment mismatch (production ref -> development SOPS file)" aegis secret link aegis://app/production/db-password --provider infra --id db_password
expect_denied "lease from a non-OpenBao provider" aegis secret link aegis://app/development/x --provider ssm --id 'lease:database/creds/readonly#password'
expect_denied "link to a ref that already has a vault value" sh -c 'printf v | aegis secret put aegis://app/development/held >/dev/null && aegis secret link aegis://app/development/held --provider bao --id app/development/stripe#secret_key'

log "== aegis run resolves each link through its provider (compared by SHA-256)"
OUT=$(aegis run --manifest /lab/code/app/aegis.yaml --env development -- sh -c '
  for v in DB_PASSWORD STRIPE_KEY SSM_KEY SM_TOKEN; do eval "x=\${$v}"; printf "%s %s\n" "$v" "$(printf %s "$x" | sha256sum | cut -c1-16)"; done
  echo "BAO_TOKEN in child: ${BAO_TOKEN:-<unset>}; AWS_SECRET_ACCESS_KEY in child: ${AWS_SECRET_ACCESS_KEY:-<unset>}"' 2>&1)
log "$OUT"
for pair in "DB_PASSWORD $C_SOPS sops" "STRIPE_KEY $C_BAO openbao-kv" "SSM_KEY $C_SSM aws-ssm" "SM_TOKEN $C_SM aws-secrets-manager"; do
  set -- $pair
  if printf %s "$OUT" | grep "^$1 $(sha "$2")$" >/dev/null; then pass "$3 value injected as $1 (sha256 matches)"; else fail "$3 value for $1"; fi
done
printf %s "$OUT" | grep "BAO_TOKEN in child: <unset>; AWS_SECRET_ACCESS_KEY in child: <unset>" >/dev/null \
  && pass "provider credentials of aegis are not inherited by the child" || fail "child inherited provider credentials"

log "== dynamic credentials: one lease per run, revoked when the child exits"
role_exists() { PGPASSWORD="$LAB_PG_PASSWORD" psql -h 127.0.0.1 -U postgres -d postgres -tAc "select count(*) from pg_roles where rolname='$1'"; }
OUT=$(aegis run --manifest /lab/code/app-db/aegis.yaml --env development -- sh -c '
  printf %s "$DB_USER" > /tmp/lease-user; printf %s "$DB_PASS" > /tmp/lease-pass
  PGPASSWORD="$DB_PASS" psql -h 127.0.0.1 -U "$DB_USER" -d postgres -tAc "select '\''connected as dynamic role: '\'' || (current_user like '\''v-%'\'')"' 2>&1)
log "$OUT"
U1=$(cat /tmp/lease-user)
printf %s "$OUT" | grep "connected as dynamic role: true" >/dev/null && pass "child connected to PostgreSQL with the leased credentials" || fail "dynamic credentials did not work"
[ "$(role_exists "$U1")" = 0 ] && pass "after exit the role is gone (lease revoked by aegis)" || fail "role $U1 still exists after the run"
LEASES=$(aegis providers leases --all 2>&1); log "$LEASES"
aegis providers leases 2>&1 | grep "database/creds/readonly" >/dev/null && fail "a lease is still outstanding" || pass "no outstanding lease after a normal exit"

log "== SIGTERM to aegis reaches the child; leases are still revoked"
aegis run --manifest /lab/code/app-db/aegis.yaml --env development -- sh -c 'printf %s "$DB_USER" > /tmp/lease-user2; trap "exit 143" TERM; while :; do sleep 0.2; done' &
RUN=$!
for _ in $(seq 50); do [ -s /tmp/lease-user2 ] && break; sleep 0.2; done
U2=$(cat /tmp/lease-user2)
[ "$(role_exists "$U2")" = 1 ] && pass "role exists while the child runs" || fail "role missing during run"
kill -TERM "$RUN"; wait "$RUN"; RC=$?
log "aegis exit code after SIGTERM: $RC"
[ "$(role_exists "$U2")" = 0 ] && pass "SIGTERM: child stopped and lease revoked" || fail "SIGTERM: role $U2 survives"

log "== SIGKILL of aegis: lease stays recorded; revoke-outstanding cleans it up"
aegis run --manifest /lab/code/app-db/aegis.yaml --env development -- sh -c 'printf %s "$DB_USER" > /tmp/lease-user3; exec sleep 120' &
RUN=$!
for _ in $(seq 50); do [ -s /tmp/lease-user3 ] && break; sleep 0.2; done
U3=$(cat /tmp/lease-user3)
kill -KILL "$RUN"; wait "$RUN" 2>/dev/null; pkill -f "sleep 120" || true
[ "$(role_exists "$U3")" = 1 ] && pass "after SIGKILL the role still exists (expected: nothing can run on SIGKILL)" || fail "role vanished unexpectedly"
OUTST=$(aegis providers leases 2>&1); log "$OUTST"
printf %s "$OUTST" | grep "database/creds/readonly" >/dev/null && pass "the orphaned lease is listed as outstanding" || fail "orphaned lease not listed"
expect_ok "providers leases --revoke" aegis providers leases --revoke
[ "$(role_exists "$U3")" = 0 ] && pass "revoke-outstanding removed the role" || fail "role $U3 survives revoke-outstanding"

log "== dry run never obtains a lease"
BEFORE=$(aegis providers leases --all 2>/dev/null | grep -c "^- lease_id" || true)
aegis run --manifest /lab/code/app-db/aegis.yaml --env development --dry-run >/dev/null 2>&1
AFTER=$(aegis providers leases --all 2>/dev/null | grep -c "^- lease_id" || true)
[ "$BEFORE" = "$AFTER" ] && pass "dry run: no lease ($AFTER leases recorded before and after)" || fail "dry run obtained a lease"

log "== destinations and sync (ADR 0021): vault -> moto SSM and Secrets Manager"
printf %s "$C_DEST" | aegis secret put aegis://app/production/deploy-key --type token >/dev/null
expect_ok "dest add SSM" aegis dest add aegis://app/production/deploy-key --provider ssm --item /app/production/deploy-key
expect_ok "dest add Secrets Manager" aegis dest add aegis://app/production/deploy-key --provider sm --item app/production/deploy-key
if out=$(aegis dest add aegis://app/development/ssm-key --provider ssm --item /app/development/api-key 2>&1); then fail "a ref's source became a destination"; else
  printf %s "$out" | grep "is the source of" >/dev/null && pass "a ref's source cannot be a destination -> ${out:0:160}" || fail "source rule: unexpected error ${out:0:200}"; fi
expect_denied "a production value cannot go to a development item" aegis dest add aegis://app/production/deploy-key --provider ssm --item /app/development/x
states() { aegis --json sync plan --ref aegis://app/production/deploy-key | jq -r '[.[].state] | sort | join(",")'; }
[ "$(states)" = "missing,missing" ] && pass "sync plan: both destinations missing" || fail "sync plan before push: $(states)"
expect_ok "sync apply" aegis sync apply --ref aegis://app/production/deploy-key --yes
remote_ssm() { aws AmazonSSM.GetParameter '{"Name":"/app/production/deploy-key","WithDecryption":true}' ssm | jq -r .Parameter.Value; }
remote_sm() { aws secretsmanager.GetSecretValue '{"SecretId":"app/production/deploy-key"}' secretsmanager | jq -r .SecretString; }
[ "$(sha "$(remote_ssm)")" = "$(sha "$C_DEST")" ] && [ "$(sha "$(remote_sm)")" = "$(sha "$C_DEST")" ] \
  && pass "moto holds the vault value in SSM (SecureString) and Secrets Manager (compared by hash)" || fail "pushed values differ"
[ "$(states)" = "in_sync,in_sync" ] && pass "sync plan after push: in_sync" || fail "sync plan after push: $(states)"
aws AmazonSSM.PutParameter '{"Name":"/app/production/deploy-key","Value":"edited-by-hand","Type":"SecureString","Overwrite":true}' ssm >/dev/null
[ "$(states)" = "conflict,in_sync" ] && pass "a hand edit in SSM is a conflict" || fail "after hand edit: $(states)"
aegis sync apply --ref aegis://app/production/deploy-key --provider ssm --yes >/dev/null 2>&1
[ "$(remote_ssm)" = "edited-by-hand" ] && pass "apply skips the conflict without --overwrite-conflicts" || fail "conflict overwritten silently"
expect_ok "apply --overwrite-conflicts" aegis sync apply --ref aegis://app/production/deploy-key --provider ssm --overwrite-conflicts --yes
[ "$(sha "$(remote_ssm)")" = "$(sha "$C_DEST")" ] && [ "$(states)" = "in_sync,in_sync" ] && pass "conflict replaced on request; both in_sync" || fail "after overwrite: $(states)"
printf %s "$C_DEST-v2" | aegis secret put aegis://app/production/deploy-key >/dev/null
[ "$(states)" = "drift,drift" ] && pass "a new vault version puts both destinations in drift" || fail "after new version: $(states)"
expect_ok "sync apply after a new version" aegis sync apply --ref aegis://app/production/deploy-key --yes
aegis --json audit list --action destination.push | jq -e 'length >= 5' >/dev/null && pass "every push is audited (destination.push)" || fail "destination.push audit missing"

log "== no value in evidence, registry, audit log or vault files"
LEASE_PASS=$(cat /tmp/lease-pass)
LEAKS=0
for c in "$C_SOPS" "$C_BAO" "$C_SSM" "$C_SM" "$C_DEST" "$LEASE_PASS"; do
  if grep -rqaF -- "$c" "$AEGIS_HOME" "$EV"; then LEAKS=$((LEAKS+1)); fi
done
[ "$LEAKS" = 0 ] && pass "0 of 6 values (5 canaries + 1 leased password) found in evidence, registry, audit or vault" || fail "$LEAKS values found at rest"
rm -f /tmp/lease-pass
expect_ok "audit chain verifies" aegis audit verify
log "audit actions: $(aegis audit list --json 2>/dev/null | jq -r '[.[].action] | group_by(.) | map("\(.[0])=\(length)") | join(", ")' 2>/dev/null)"

log ""
log "summary: $(grep -c '^PASS' "$EV") passed, $FAILS failed"
exit $FAILS
