//! CLI tests (ported from #1 tests/sim/test_cli.py). Exit codes: 0 ok, 1 runtime/refused,
//! 2 usage.

#![allow(clippy::unwrap_used)] // tests: a panic is the failure report

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kxprov"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn test_version() {
    let o = run(&["version"]);
    assert_eq!(o.status.code(), Some(0));
    let s = stdout(&o);
    assert!(s.starts_with(&format!("kxprov {}\n", env!("CARGO_PKG_VERSION"))));
    assert!(s.contains("pbx -----PXXXXXXXXXX"));
    assert_eq!(run(&["--version"]).status.code(), Some(0));
}

#[test]
fn test_read() {
    let o = run(&["read", "cid_name", "--count", "2"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "0\tTEST ONE\n1\t\n");
    let o = run(&["read", "cid_number", "--count", "1"]);
    assert_eq!(stdout(&o), "0\t123\n");
}

/// A password or code is read as set or not set, at its own slots, never as digits.
#[test]
fn test_read_secret_kinds_says_only_set() {
    for (argv, want) in [
        (&["read", "password_user", "--count", "1"][..], "0\tset\n"),
        (&["read", "password_system", "--count", "1"], "0\tnot set\n"),
        (&["read", "password_cos", "--count", "1"], "0\tset\n"),
        (&["read", "disa_code", "--count", "8"], "0\tset\n1\tnot set\n2\tnot set\n3\tnot set\n4\tnot set\n5\tnot set\n6\tnot set\n7\tnot set\n"),
        (&["read", "account_code", "--count", "2"], "0\tset\n1\tnot set\n"),
    ] {
        let o = run(argv);
        assert_eq!(o.status.code(), Some(0), "{argv:?}: {}", stderr(&o));
        assert_eq!(stdout(&o), want, "{argv:?}");
        for (_, _, digits) in kxtd1232_sim::SYNTHETIC_SECRETS {
            assert!(!stdout(&o).contains(&digits[..5]), "{argv:?}");
            assert!(!stderr(&o).contains(&digits[..5]), "{argv:?}");
        }
    }
    let o = run(&["read", "disa_code", "--first", "7", "--count", "2"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
}

#[test]
fn test_plan_dry_run() {
    let o = run(&["plan", "cid_name", "3", "HI"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(
        stdout(&o).trim(),
        r#"{"table": 37, "writes": 1, "diff": ["T25 +0x0030: 00 -> 48", "T25 +0x0031: 00 -> 49"]}"#
    );
}

#[test]
fn test_plan_rejects_bad_value() {
    let o = run(&["plan", "cid_number", "1", "12a"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn test_plan_refuses_ext_name_until_g6() {
    let o = run(&["plan", "ext_name", "1", "X"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("not on the editable list"));
}

#[test]
fn test_bad_ranges_are_usage_errors() {
    for argv in [
        &["read", "cid_name", "--first", "499", "--count", "2"][..],
        &["read", "cid_name", "--count", "0"],
        &["read", "ext_name", "--first", "128"],
        &["read", "cid_name", "--first", "-1"],
        &["plan", "cid_name", "500", "X"],
        &["plan", "nope", "1", "X"],
        &["read"],
        &["--transport", "serial", "version"],
    ] {
        let o = run(argv);
        assert_eq!(o.status.code(), Some(2), "{argv:?}: {}", stderr(&o));
        assert!(!stderr(&o).contains("panicked"));
    }
}

#[test]
fn test_last_cid_name_record_matches_sim() {
    let o = run(&["read", "cid_name", "--first", "499", "--count", "1"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "499\t\n");
}

#[test]
fn test_invalid_value_uses_error_prefix() {
    for argv in [
        &["plan", "cid_name", "1", "ÄÖ"][..],
        &["plan", "ext_name", "1", "X"],
    ] {
        let e = stderr(&run(argv));
        assert!(e.starts_with("kxprov: error: "), "{e}");
        assert_eq!(e.lines().count(), 1, "one line: {e}");
    }
}

#[test]
fn sim_mark_write_requires_root() {
    #[cfg(unix)]
    {
        use nix::unistd::geteuid;
        if geteuid().is_root() {
            return;
        }
    }
    #[cfg(not(unix))]
    {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_kxprov"))
        .args([
            "sim-mark",
            "write",
            "--data-dir",
            data.to_str().expect("path"),
        ])
        .output()
        .expect("run");
    assert!(!o.status.success(), "non-root write should fail");
    let err = String::from_utf8_lossy(&o.stderr);
    let combined = format!("{}{}", err, String::from_utf8_lossy(&o.stdout));
    assert!(
        combined.contains("root"),
        "expected root requirement message: {combined}"
    );
}

#[test]
fn sim_mark_resolves_workspace_from_env_outside_checkout() {
    let workspace = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("workspace");
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_kxprov"))
        .current_dir("/tmp")
        .env("KXPROV_WORKSPACE", &workspace)
        .args([
            "sim-mark",
            "status",
            "--data-dir",
            data.to_str().expect("path"),
        ])
        .output()
        .expect("run");
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("marked="), "{out}");
}

#[test]
fn test_clap_usage_errors_are_one_line() {
    for argv in [
        &["read"][..],
        &["--bogus"],
        &["read", "cid_name", "--first", "x"],
        &[],
    ] {
        let o = run(argv);
        assert_eq!(o.status.code(), Some(2), "{argv:?}");
        let e = stderr(&o);
        assert!(e.starts_with("kxprov: error: "), "{e}");
        assert_eq!(e.lines().count(), 1, "one line: {e}");
    }
}

#[test]
fn step_up_reset_is_a_command_of_its_own() -> Result<(), clap::Error> {
    use clap::Parser;
    let cli = kxprov::cli::Cli::try_parse_from(["kxprov", "step-up", "reset"])?;
    assert!(matches!(
        cli.cmd,
        kxprov::cli::Command::StepUp {
            cmd: kxprov::cli::StepUpCommand::Reset
        }
    ));
    assert!(kxprov::cli::Cli::try_parse_from(["kxprov", "step-up"]).is_err());
    Ok(())
}
