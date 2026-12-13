//! The daemon's config file and the `gates` it may still carry.

use kxprovd::config::Config;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A config file in `dir` whose `gates` object is `gates`, or that has none.
fn etc_with_gates(dir: &Path, gates: Option<serde_json::Value>) -> std::io::Result<PathBuf> {
    let pass = dir.join("password");
    std::fs::write(&pass, b"0000")?;
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600))?;
    let admin_uid = nix::unistd::getuid().as_raw();
    let gateway_uid = admin_uid.wrapping_add(1);
    let mut file = serde_json::json!({
        "password_path": pass,
        "provision_root": dir.join("root"),
        "gateway_uid": gateway_uid,
        "admin_uid": admin_uid,
        "transport": "sim",
    });
    if let Some(gates) = gates {
        file["gates"] = gates;
    }
    let cfg = dir.join("kxprovd.json");
    std::fs::write(&cfg, file.to_string())?;
    Ok(cfg)
}

/// `gates.live_writes_approved` gates nothing since #197 and is shown nowhere since #224,
/// but a host's config file that still sets it, either way, keeps the daemon starting.
/// So does one with no `gates` at all.
#[test]
fn a_config_file_that_still_sets_live_writes_approved_loads() -> TestResult {
    for gates in [
        Some(serde_json::json!({ "live_writes_approved": true })),
        Some(serde_json::json!({ "live_writes_approved": false })),
        Some(serde_json::json!({})),
        None,
    ] {
        let dir = tempfile::tempdir()?;
        let loaded = Config::load_from_etc(etc_with_gates(dir.path(), gates.clone())?);
        assert!(loaded.is_ok(), "{gates:?}: {:?}", loaded.err());
    }
    Ok(())
}
