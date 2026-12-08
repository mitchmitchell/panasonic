#![allow(clippy::unwrap_used)]

mod common;

use common::{bearer_auth, init_test_daemon, wait_daemon_api_ready, WRITER_SECRET};
use kxprov_api::resolve_profile_data_dir;
use kxprov_api::{ApiClient, PlanChangeParams, RequestBody, Scope};
use kxprov_api::{
    ApiError, OperationalMode, Profile, DAEMON_SOCKET, DATA_DIR, TOKENS_JSON, TOKEN_QUEUE_DEPTH_MAX,
};
use kxprovd::audit::AuditKind;
use kxprovd::mode::{ModeFileBody, ModeStore, ProfileFileBody};
use kxprovd::tokens::TokenStore;
use serial_test::serial;

#[test]
fn rolled_back_mode_json_fails_closed_to_production() {
    let tmp = tempfile::tempdir().unwrap();
    let profile_root = resolve_profile_data_dir(tmp.path(), Profile::Test);
    std::fs::create_dir_all(&profile_root).unwrap();
    let store = ModeStore::new(tmp.path(), Profile::Test);
    store
        .set_operational(OperationalMode::Testing, Profile::Test, true)
        .unwrap();
    std::fs::write(
        profile_root.join("mode.json"),
        serde_json::to_vec_pretty(&ModeFileBody {
            mode: OperationalMode::Testing,
            counter: 0,
        })
        .unwrap(),
    )
    .unwrap();
    let eff = store.effective(Profile::Test);
    assert_eq!(eff.operational, OperationalMode::Production);
    let audit = store.audit().load().unwrap();
    assert!(audit
        .iter()
        .any(|e| e.kind == AuditKind::ModeCounterRollback));
}

#[test]
fn rolled_back_profile_json_fails_closed_to_prod_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let profile_root = resolve_profile_data_dir(tmp.path(), Profile::Sim);
    std::fs::create_dir_all(&profile_root).unwrap();
    let store = ModeStore::new(tmp.path(), Profile::Sim);
    store
        .set_operational(OperationalMode::Production, Profile::Sim, true)
        .unwrap();
    std::fs::write(
        profile_root.join("profile.json"),
        serde_json::to_vec_pretty(&ProfileFileBody {
            profile: Profile::Sim,
            counter: 0,
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(store.load_profile(), Profile::Prod);
    let audit = store.audit().load().unwrap();
    assert!(audit
        .iter()
        .any(|e| e.kind == AuditKind::ModeCounterRollback));
}

#[test]
fn approver_with_plan_scope_rejected_at_load() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("tokens.json");
    let mut file = kxprovd::test_util::default_tokens_file();
    for t in &mut file.tokens {
        if t.id.as_str() == "approver" {
            t.scopes.push(Scope::Plan);
        }
    }
    TokenStore::write_test_file(&path, &file).unwrap();
    let err = match TokenStore::load_insecure(path) {
        Err(e) => e,
        Ok(_) => panic!("expected load to fail"),
    };
    assert!(
        err.to_string().contains("approver") || err.to_string().contains("Plan"),
        "{err}"
    );
}

#[test]
fn approver_with_plan_scope_rejected_at_mint() {
    let mut file = kxprovd::test_util::default_tokens_file();
    for t in &mut file.tokens {
        if t.id.as_str() == "approver" {
            t.scopes.push(Scope::Write);
        }
    }
    assert_eq!(
        kxprov_api::validate_tokens_file(&file),
        Err(kxprov_api::TokenValidationError::ApproverMustNotHoldPlanOrWrite)
    );
}

#[tokio::test]
#[serial]
async fn per_token_queue_depth_rate_limit_integration() {
    use kxprovd::test_util::PlanChangeHoldGuard;

    kxprovd::queue::assert_writer_token_queue_depth_cap().await;

    let tmp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let (_d, sock) = init_test_daemon(&tmp, uid, Profile::Sim);
    wait_daemon_api_ready(&sock).await;

    let _hold = PlanChangeHoldGuard::arm();
    let sock = std::sync::Arc::new(sock);
    let mut in_flight = Vec::with_capacity(usize::try_from(TOKEN_QUEUE_DEPTH_MAX).unwrap());
    for i in 0..TOKEN_QUEUE_DEPTH_MAX {
        let sock = std::sync::Arc::clone(&sock);
        in_flight.push(tokio::spawn(async move {
            let mut client = ApiClient::connect(sock.as_path()).await.unwrap();
            client
                .call_auth(
                    RequestBody::PlanChange {
                        params: PlanChangeParams {
                            kind: kxprov_api::FieldKindWire::CidName,
                            index: 1,
                            value: format!("RL-{i}"),
                        },
                    },
                    Some(bearer_auth(WRITER_SECRET)),
                )
                .await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let mut client = ApiClient::connect(sock.as_path()).await.unwrap();
    match client
        .call_auth(
            RequestBody::PlanChange {
                params: PlanChangeParams {
                    kind: kxprov_api::FieldKindWire::CidName,
                    index: 1,
                    value: "RL-over".into(),
                },
            },
            Some(bearer_auth(WRITER_SECRET)),
        )
        .await
    {
        Err(ApiError::Remote { code, .. }) if code == "rate_limit" => {}
        other => panic!("expected rate_limit at queue depth cap, got {other:?}"),
    }

    drop(_hold);
    for h in in_flight {
        h.await
            .unwrap()
            .expect("held plan_change should complete after guard release");
    }
}

#[test]
fn the_login_hash_is_the_gateways_file_unless_the_config_names_another(
) -> Result<(), Box<dyn std::error::Error>> {
    use kxprovd::config::Config;
    const A_GATEWAY_UID: u32 = 65_000;
    let dir = tempfile::tempdir()?;
    let pass = dir.path().join("password");
    std::fs::write(&pass, "0000")?;
    let cfg_path = dir.path().join("kxprovd.json");
    std::fs::write(
        &cfg_path,
        format!(
            r#"{{"password_path":"{}","gateway_uid":{A_GATEWAY_UID}}}"#,
            pass.display()
        ),
    )?;
    let by_default = Config::load_from_etc(&cfg_path)?;
    assert_eq!(
        by_default.admin_password_hash_file,
        std::path::Path::new(kxprov_api::ADMIN_PASSWORD_HASH),
        "a daemon whose config has no such key reads the file the gateway reads"
    );

    let another = dir.path().join("a-hash-for-a-test");
    std::fs::write(
        &cfg_path,
        format!(
            r#"{{"password_path":"{}","gateway_uid":{A_GATEWAY_UID},"admin_password_hash_file":"{}"}}"#,
            pass.display(),
            another.display()
        ),
    )?;
    let named = Config::load_from_etc(&cfg_path)?;
    assert_eq!(named.admin_password_hash_file, another);
    Ok(())
}

#[test]
fn default_production_paths() {
    use kxprovd::config::{production_path_defaults, profile_data_dir, Config};
    let p = tempfile::tempdir().unwrap();
    let pass = p.path().join("password");
    std::fs::write(&pass, "0000").unwrap();
    let cfg_path = p.path().join("kxprovd.json");
    let gateway_uid = nix::unistd::getuid().as_raw();
    std::fs::write(
        &cfg_path,
        format!(
            r#"{{"password_path":"{}","gateway_uid":{gateway_uid}}}"#,
            pass.display()
        ),
    )
    .unwrap();
    let cfg = Config::load_from_etc(&cfg_path).unwrap();
    let defaults = production_path_defaults();
    assert_eq!(cfg.provision_root, defaults.provision_root);
    assert_eq!(cfg.provision_root, std::path::PathBuf::from(DATA_DIR));
    assert_eq!(cfg.data_dir, defaults.data_dir);
    assert_eq!(
        cfg.data_dir,
        profile_data_dir(&defaults.provision_root, Profile::Sim)
    );
    assert_eq!(cfg.socket_path, std::path::PathBuf::from(DAEMON_SOCKET));
    assert_eq!(cfg.tokens_path, std::path::PathBuf::from(TOKENS_JSON));
    assert_eq!(
        cfg.profile_data_dir(),
        profile_data_dir(&cfg.provision_root, Profile::Sim)
    );
}

#[test]
fn profile_data_dir_honors_configured_provision_root() {
    use kxprovd::config::{profile_data_dir, profile_epoch_counter_path, Config};
    let p = tempfile::tempdir().unwrap();
    let root = p.path().join("custom-root");
    let pass = p.path().join("password");
    std::fs::write(&pass, "0000").unwrap();
    let cfg_path = p.path().join("kxprovd.json");
    let gateway_uid = nix::unistd::getuid().as_raw();
    std::fs::write(
        &cfg_path,
        format!(
            r#"{{"password_path":"{}","provision_root":"{}","gateway_uid":{gateway_uid}}}"#,
            pass.display(),
            root.display()
        ),
    )
    .unwrap();
    let cfg = Config::load_from_etc(&cfg_path).unwrap();
    assert_eq!(cfg.provision_root, root);
    assert_eq!(cfg.data_dir, profile_data_dir(&root, Profile::Sim));
    assert_eq!(profile_data_dir(&root, Profile::Prod), root.join("prod"));
    assert_eq!(
        profile_epoch_counter_path(&root, Profile::Sim),
        root.join(".epoch/sim.counter")
    );
}

#[test]
#[cfg(unix)]
fn fresh_install_set_operational_production_creates_secure_epoch() {
    use kxprovd::epoch_store::{epoch_dir, EpochSecureChecksGuard};
    use std::os::unix::fs::MetadataExt;
    let _secure = EpochSecureChecksGuard::enable();
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("prod");
    std::fs::create_dir_all(&data).unwrap();
    assert!(!epoch_dir(tmp.path()).exists());
    let store = ModeStore::new_with_epoch_root(&data, tmp.path(), Profile::Prod);
    let (eff, profile, counter) = store
        .set_operational(OperationalMode::Production, Profile::Prod, true)
        .unwrap();
    assert_eq!(eff.operational, OperationalMode::Production);
    assert_eq!(profile, Profile::Prod);
    assert_eq!(counter, 1);
    let meta = std::fs::symlink_metadata(epoch_dir(tmp.path())).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o700);
}

#[test]
fn custom_data_dir_is_provision_root_with_profile_subdirs() {
    use kxprovd::config::{profile_data_dir, profile_epoch_counter_path, Config};
    let p = tempfile::tempdir().unwrap();
    let data_root = p.path().join("data-root");
    let pass = p.path().join("password");
    std::fs::write(&pass, "0000").unwrap();
    let cfg_path = p.path().join("kxprovd.json");
    let gateway_uid = nix::unistd::getuid().as_raw();
    std::fs::write(
        &cfg_path,
        format!(
            r#"{{"password_path":"{}","data_dir":"{}","gateway_uid":{gateway_uid}}}"#,
            pass.display(),
            data_root.display()
        ),
    )
    .unwrap();
    let cfg = Config::load_from_etc(&cfg_path).unwrap();
    assert_eq!(cfg.provision_root, data_root);
    assert_eq!(cfg.data_dir, profile_data_dir(&data_root, Profile::Sim));
    assert_eq!(
        profile_epoch_counter_path(&data_root, Profile::Prod),
        data_root.join(".epoch/prod.counter")
    );
}

#[test]
fn mode_counter_is_per_profile_data_directory() {
    use kxprovd::config::profile_epoch_counter_path;
    use kxprovd::mode::ProfileFileBody;
    let root = tempfile::tempdir().unwrap();
    let sim_dir = root.path().join("sim");
    let prod_dir = root.path().join("prod");
    std::fs::create_dir_all(&sim_dir).unwrap();
    std::fs::create_dir_all(&prod_dir).unwrap();
    std::fs::create_dir_all(root.path().join(".epoch")).unwrap();
    std::fs::write(profile_epoch_counter_path(root.path(), Profile::Sim), "1\n").unwrap();
    std::fs::write(root.path().join(".epoch/highest.counter"), "1\n").unwrap();
    std::fs::write(
        sim_dir.join("profile.json"),
        serde_json::to_vec_pretty(&ProfileFileBody {
            profile: Profile::Sim,
            counter: 1,
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ModeStore::new_with_epoch_root(&sim_dir, root.path(), Profile::Sim).load_profile(),
        Profile::Sim
    );
    std::fs::write(
        profile_epoch_counter_path(root.path(), Profile::Prod),
        "9\n",
    )
    .unwrap();
    std::fs::write(root.path().join(".epoch/highest.counter"), "9\n").unwrap();
    std::fs::write(
        prod_dir.join("profile.json"),
        serde_json::to_vec_pretty(&ProfileFileBody {
            profile: Profile::Prod,
            counter: 9,
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ModeStore::new_with_epoch_root(&prod_dir, root.path(), Profile::Prod).load_profile(),
        Profile::Prod
    );
}

#[test]
fn profile_epoch_counter_lives_outside_profile_data_dir() {
    use kxprovd::config::profile_epoch_counter_path;
    let root = tempfile::tempdir().unwrap();
    let sim_dir = root.path().join("sim");
    std::fs::create_dir_all(&sim_dir).unwrap();
    let counter = profile_epoch_counter_path(root.path(), Profile::Sim);
    std::fs::create_dir_all(counter.parent().unwrap()).unwrap();
    std::fs::write(&counter, "4\n").unwrap();
    std::fs::write(root.path().join(".epoch/highest.counter"), "4\n").unwrap();
    std::fs::write(
        sim_dir.join("profile.json"),
        serde_json::to_vec_pretty(&kxprovd::mode::ProfileFileBody {
            profile: Profile::Sim,
            counter: 4,
        })
        .unwrap(),
    )
    .unwrap();
    assert!(!counter.starts_with(&sim_dir));
    assert_eq!(
        ModeStore::new_with_epoch_root(&sim_dir, root.path(), Profile::Sim).load_profile(),
        Profile::Sim
    );
}
