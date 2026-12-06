//! Device transfer (ADR 0018): a package that claims a known sender but is signed with another
//! key is refused, as is one addressed to another device; nothing is written in either case.
use aegis_core::admin::{self, Via};
use aegis_core::devices::{self, Prefer};
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use aegis_core::secret::SecretValue;
use aegis_core::secrets;
use aegis_core::vault::{KeyBackend, Vault};

const CANARY: &str = "AEGIS-CANARY-devices00000001";

struct Dev {
    _home: AegisHome,
    reg: Registry,
    vault: Vault,
}

fn dev(root: &std::path::Path, name: &str) -> Dev {
    let home = AegisHome::at(root.join(name));
    admin::init(&home, Some(KeyBackend::File), true, Via::Cli).unwrap();
    let reg = Registry::open(&home).unwrap();
    let vault = Vault::unlock(&home).unwrap();
    devices::card(&reg, &vault, Some(name), Via::Cli).unwrap();
    Dev {
        _home: home,
        reg,
        vault,
    }
}

#[test]
fn impersonation_and_misaddressed_packages_are_refused() {
    for k in aegis_core::runtime::AGENT_MARKERS {
        // SAFETY: the only test of this binary, before any thread is spawned.
        unsafe { std::env::remove_var(k) };
    }
    let t = tempfile::Builder::new()
        .prefix("adev")
        .tempdir_in("/tmp")
        .unwrap();
    let mac = dev(t.path(), "mac");
    let lenovo = dev(t.path(), "lenovo");
    let thief = dev(t.path(), "thief");
    let card = |d: &Dev| devices::card(&d.reg, &d.vault, None, Via::Cli).unwrap();
    let (mac_card, lenovo_card) = (card(&mac), card(&lenovo));

    devices::add(&lenovo.reg, "mac", &mac_card.card, Via::Cli).unwrap();
    devices::grant(&lenovo.reg, "mac", "aegis://app/development/*", Via::Cli).unwrap();
    for d in [&mac, &thief] {
        devices::add(&d.reg, "lenovo", &lenovo_card.card, Via::Cli).unwrap();
        devices::grant(&d.reg, "lenovo", "aegis://app/development/*", Via::Cli).unwrap();
        secrets::put_value(
            &d.reg,
            &d.vault,
            "aegis://app/development/token",
            &SecretValue::from_str_value(CANARY),
            "test",
            None,
        )
        .unwrap();
    }

    // The thief claims to be the Mac: same device id, its own signing key.
    thief.reg.meta_set("device_id", &mac_card.id).unwrap();
    let forged = t.path().join("forged.age");
    devices::export(&thief.reg, &thief.vault, "lenovo", None, &forged, Via::Cli).unwrap();
    let e = devices::import(
        &lenovo.reg,
        &lenovo.vault,
        &forged,
        Prefer::Incoming,
        false,
        Via::Cli,
    )
    .unwrap_err();
    assert!(
        e.message.contains("signature does not verify"),
        "{}",
        e.message
    );
    assert!(!e.message.contains(CANARY));
    assert!(!secrets::exists(&lenovo.reg, "aegis://app/development/token").unwrap());

    // A genuine package for Lenovo cannot be applied by the Mac itself (not its recipient)...
    let genuine = t.path().join("genuine.age");
    devices::export(&mac.reg, &mac.vault, "lenovo", None, &genuine, Via::Cli).unwrap();
    assert!(
        devices::import(
            &mac.reg,
            &mac.vault,
            &genuine,
            Prefer::Neither,
            true,
            Via::Cli
        )
        .is_err()
    );
    // ...and applies once on Lenovo, never twice.
    let r = devices::import(
        &lenovo.reg,
        &lenovo.vault,
        &genuine,
        Prefer::Neither,
        false,
        Via::Cli,
    )
    .unwrap();
    assert_eq!(r.entries[0].action, "new");
    assert!(
        devices::import(
            &lenovo.reg,
            &lenovo.vault,
            &genuine,
            Prefer::Neither,
            false,
            Via::Cli
        )
        .is_err()
    );
    let v = secrets::read_vault_value(&lenovo.reg, &lenovo.vault, "aegis://app/development/token")
        .unwrap();
    assert_eq!(v.expose(), CANARY.as_bytes());

    // Metadata only in the audit and the registry views.
    let audit =
        serde_json::to_string(&aegis_core::audit::query(&lenovo.reg, &Default::default()).unwrap())
            .unwrap();
    assert!(!audit.contains(CANARY));
    let listed = serde_json::to_string(&devices::list(&lenovo.reg).unwrap()).unwrap();
    assert!(!listed.contains(CANARY));
}
