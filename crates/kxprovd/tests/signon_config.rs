#![allow(
    clippy::unwrap_used,
    reason = "a failed test setup step should panic the test"
)]

use kxprov_api::{DiffHash, PlanId, Profile, TokenId};
use kxprovd::apply::{run_apply, ApplyError, ApplyFailure, ApplyJob};
use kxprovd::backup::BackupStore;
use kxprovd::config::{Config, ConfigError, TransportKind};
use kxprovd::plan_store::PlanStore;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const FIXTURE_SIGNON: &str = r#"{"banner":"<FIXTURE_BANNER>","password_prompt":"<FIXTURE_PROMPT>","mode_start":"<FIXTURE_MODE_START>","in_use":"<FIXTURE_IN_USE>"}"#;

fn write_mode(path: &Path, body: &str, mode: u32) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn etc(dir: &Path, transport: &str, signon: Option<&Path>) -> PathBuf {
    let pass = dir.join("password");
    write_mode(&pass, "0000", 0o600);
    let signon = signon
        .map(|p| format!(r#","signon_path":"{}""#, p.display()))
        .unwrap_or_default();
    let gateway_uid = nix::unistd::getuid().as_raw().wrapping_add(1);
    let admin_uid = nix::unistd::getuid().as_raw();
    let cfg = dir.join("kxprovd.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"password_path":"{}","provision_root":"{}","gateway_uid":{gateway_uid},"admin_uid":{admin_uid},"transport":"{transport}","serial_device":"/nonexistent/test-only"{signon}}}"#,
            pass.display(),
            dir.join("root").display()
        ),
    )
    .unwrap();
    cfg
}

#[test]
fn serial_transport_without_signon_file_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let err = Config::load_from_etc(etc(d.path(), "serial", None)).unwrap_err();
    assert!(matches!(err, ConfigError::SignOnRequired), "{err}");
}

#[test]
fn sim_transport_keeps_placeholder_signon() {
    let d = tempfile::tempdir().unwrap();
    let cfg = Config::load_from_etc(etc(d.path(), "sim", None)).unwrap();
    assert_eq!(cfg.signon, kxtd1232::SignOn::default());
}

#[test]
fn private_signon_file_is_loaded() {
    let d = tempfile::tempdir().unwrap();
    let s = d.path().join("signon.json");
    write_mode(&s, FIXTURE_SIGNON, 0o600);
    let cfg = Config::load_from_etc(etc(d.path(), "serial", Some(&s))).unwrap();
    assert_eq!(cfg.transport, TransportKind::Serial);
    assert_eq!(cfg.signon.password_prompt, "<FIXTURE_PROMPT>");
    assert_eq!(cfg.signon.mode_start, "<FIXTURE_MODE_START>");
}

#[test]
fn group_or_world_readable_signon_file_is_refused() {
    for mode in [0o640, 0o604, 0o644] {
        let d = tempfile::tempdir().unwrap();
        let s = d.path().join("signon.json");
        write_mode(&s, FIXTURE_SIGNON, mode);
        let err = Config::load_from_etc(etc(d.path(), "serial", Some(&s))).unwrap_err();
        assert!(
            matches!(err, ConfigError::SignOnPermissions(_)),
            "{mode:o}: {err}"
        );
    }
}

#[test]
fn empty_or_unknown_signon_fields_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let s = d.path().join("signon.json");
    write_mode(
        &s,
        r#"{"banner":"","password_prompt":" ","mode_start":"m","in_use":"u"}"#,
        0o600,
    );
    let err = Config::load_from_etc(etc(d.path(), "serial", Some(&s))).unwrap_err();
    assert!(
        matches!(err, ConfigError::SignOnEmpty("password_prompt")),
        "{err}"
    );
    write_mode(
        &s,
        r#"{"banner":"b","password_prompt":"p","mode_start":"m","in_use":"u","extra":"x"}"#,
        0o600,
    );
    let err = Config::load_from_etc(etc(d.path(), "serial", Some(&s))).unwrap_err();
    assert!(matches!(err, ConfigError::Json(_)), "{err}");
}

/// An apply on the serial line is no longer refused for being off the simulator: it
/// goes on to the plan's own checks, and a plan that is not there is refused there,
/// before any port is opened and before any write is meant.
#[test]
fn apply_on_the_serial_transport_meets_the_plan_check_before_any_io(
) -> Result<(), Box<dyn std::error::Error>> {
    let d = tempfile::tempdir()?;
    let s = d.path().join("signon.json");
    write_mode(&s, FIXTURE_SIGNON, 0o600);
    let cfg = Config::load_from_etc(etc(d.path(), "serial", Some(&s)))?;
    let plans = PlanStore::new(d.path().join("plans"))?;
    let backups = BackupStore::new(d.path().join("backups"), cfg.profile)?;
    let write_log = kxprovd::write_log::WriteLog::new(d.path());
    for profile in [Profile::Test, Profile::Sim] {
        let no_backup_asked_for = backups.require_backup_for_write(profile, cfg.transport)?;
        let log = write_log.start_apply("job-test", profile, cfg.transport.into())?;
        let refused = run_apply(
            &cfg,
            &kxprovd::transport::device_arbiter(&cfg),
            profile,
            &plans,
            ApplyJob {
                job_id: "job-test",
                plan_id: &PlanId::from_bytes([0; 16]),
                diff_hash: &DiffHash("0".repeat(64)),
                token: &TokenId("t".into()),
                backup: &no_backup_asked_for,
                log: &log,
            },
        );
        assert!(
            matches!(
                refused,
                Err(ApplyFailure::NothingSent(ApplyError::Plan(
                    kxprovd::plan_store::PlanError::NotFound
                )))
            ),
            "{profile:?}: {refused:?}"
        );
        assert!(
            write_log.load()?.is_empty(),
            "{profile:?}: no write was meant"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn serial_open_leases_the_port_under_the_callers_job_id() {
    use kxprovd::port::journal::{LeaseEvent, LeaseJournal};
    let d = tempfile::tempdir().unwrap();
    let s = d.path().join("signon.toml");
    write_mode(&s, FIXTURE_SIGNON, 0o600);
    let mut cfg = Config::load_from_etc(etc(d.path(), "serial", Some(&s))).unwrap();
    let p = nix::pty::openpty(None, None).unwrap();
    let _master = std::fs::File::from(p.master);
    cfg.serial_device = nix::unistd::ttyname(&p.slave).unwrap();
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    let journal = cfg.data_dir.join("port-lease.jsonl");

    let transport = kxprovd::transport::open(
        &cfg,
        &kxprovd::transport::device_arbiter(&cfg),
        "job-worker-42",
    )
    .unwrap();
    drop(transport);

    let records = LeaseJournal::new(&journal).read_all().unwrap();
    let granted: Vec<_> = records
        .iter()
        .filter(|r| r.event == LeaseEvent::Granted)
        .map(|r| r.job_id.as_str())
        .collect();
    assert_eq!(granted, ["job-worker-42"]);
    assert!(
        records.iter().any(|r| r.event == LeaseEvent::Released),
        "{records:?}"
    );
    assert!(
        records.iter().all(|r| r.job_id == "job-worker-42"),
        "{records:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn serial_open_refuses_a_link_baud_other_than_9600_before_leasing() {
    let d = tempfile::tempdir().unwrap();
    let s = d.path().join("signon.toml");
    write_mode(&s, FIXTURE_SIGNON, 0o600);
    let mut cfg = Config::load_from_etc(etc(d.path(), "serial", Some(&s))).unwrap();
    let p = nix::pty::openpty(None, None).unwrap();
    let _master = std::fs::File::from(p.master);
    cfg.serial_device = nix::unistd::ttyname(&p.slave).unwrap();
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    cfg.timing.link_baud = 19_200;

    let Err(err) =
        kxprovd::transport::open(&cfg, &kxprovd::transport::device_arbiter(&cfg), "job-baud")
    else {
        panic!("a 19200 link_baud opened the shared port");
    };
    assert!(err.contains("link_baud 19200"), "{err}");
    assert!(!cfg.data_dir.join("port-lease.jsonl").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn each_injected_arbiter_owns_its_own_lease_state() {
    let d = tempfile::tempdir().unwrap();
    let s = d.path().join("signon.toml");
    write_mode(&s, FIXTURE_SIGNON, 0o600);
    let mut cfg = Config::load_from_etc(etc(d.path(), "serial", Some(&s))).unwrap();
    let p = nix::pty::openpty(None, None).unwrap();
    let _master = std::fs::File::from(p.master);
    cfg.serial_device = nix::unistd::ttyname(&p.slave).unwrap();
    std::fs::create_dir_all(&cfg.data_dir).unwrap();

    let first = kxprovd::transport::device_arbiter(&cfg);
    let second = kxprovd::transport::device_arbiter(&cfg);
    let lease = first
        .request_lease("job-first", std::time::Duration::from_millis(50))
        .unwrap();
    assert_eq!(first.holder().as_deref(), Some("job-first"));
    assert_eq!(second.holder(), None);
    assert_eq!(second.mode(), kxprovd::port::PortMode::Smdr);
    drop(lease);
    assert_eq!(first.holder(), None);
}
