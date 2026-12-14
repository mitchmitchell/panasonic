//! The daemon never lets a password or code out, in any form, anywhere but its backups.
//!
//! The simulator holds synthetic secrets (`kxtd1232_sim::SYNTHETIC_SECRETS`). This test
//! reads every secret kind, plans a change of each with another synthetic value, and
//! sends a value of the wrong type, then looks for every secret, in every form it could
//! take, in: every log line at TRACE, every reply, and every file of the data directory
//! but the backups. A canary logged on purpose proves the capture sees what is logged.
//!
//! One test binary: the log capture is the process's global subscriber.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test setup failures should abort the test"
)]

mod common;

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use kxprov_api::{ApiClient, FieldKindWire, PlanChangeParams, ReadFieldsParams, RequestBody};
use kxprov_api::{Profile, ResponseResult};
use kxtd1232::FieldKind;
use kxtd1232_sim::SYNTHETIC_SECRETS;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Synthetic values a plan asks for: never stored, so never in a backup either.
const PLANNED: [(FieldKindWire, &str); 5] = [
    (FieldKindWire::AccountCode, "2846193057"),
    (FieldKindWire::DisaCode, "9172635048"),
    (FieldKindWire::PasswordSystem, "4718263"),
    (FieldKindWire::PasswordUser, "3602859"),
    (FieldKindWire::PasswordCos, "7259316"),
];

/// A value sent with the wrong type, as a number.
const WRONG_TYPED: u64 = 6203817459;

/// The daemon's sign-on password in this test.
const SIGN_ON: &str = "4719305";

const CANARY: &str = "canary-1f3b-secret-leaks";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn kind_of(wire: &FieldKindWire) -> FieldKind {
    kxprovd::queue::field_kind_wire(wire.clone())
}

/// Every form a secret could take in text: its digits; its encoded bytes as hex in
/// either case, run together and spaced; as a decimal array, as JSON writes one and
/// with spaces; and the digits as a JSON string.
fn forms(kind: FieldKind, digits: &str) -> Vec<String> {
    let raw = kind.encode(digits).expect("a synthetic secret encodes");
    // The leading byte is mostly the count: look for the bytes that carry digits.
    let body = &raw[1..raw.len().min(4)];
    let lower = hex::encode(body);
    let upper = lower.to_uppercase();
    let spaced: Vec<String> = body.iter().map(|b| format!("{b:02x}")).collect();
    let decimal: Vec<String> = body.iter().map(u8::to_string).collect();
    vec![
        digits.to_owned(),
        digits[..6].to_owned(),
        lower,
        upper,
        spaced.join(" "),
        spaced.join(" ").to_uppercase(),
        decimal.join(","),
        decimal.join(", "),
        format!("\"{digits}\""),
    ]
}

fn all_forms() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (kind, _, digits) in SYNTHETIC_SECRETS {
        for form in forms(kind, digits) {
            out.push((format!("{kind} stored"), form));
        }
    }
    for (wire, digits) in PLANNED {
        for form in forms(kind_of(&wire), digits) {
            out.push((format!("{wire:?} planned"), form));
        }
    }
    out.push(("wrong-typed".into(), WRONG_TYPED.to_string()));
    out.push(("sign-on".into(), SIGN_ON.to_owned()));
    out
}

fn assert_holds_none(place: &str, text: &str) {
    for (what, form) in all_forms() {
        assert!(
            !text.contains(&form),
            "{place} holds the {what} secret as {form:?}"
        );
    }
}

/// Every file under `dir` but the backups, which hold the phone system's bytes by
/// design.
fn files_but_backups(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.file_name().and_then(|n| n.to_str()) == Some("backups") {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            files_but_backups(&path, out);
        } else if kind.is_file() {
            out.push(path);
        }
    }
}

/// Sends `line` as it is and gives the reply line.
async fn raw_call(sock: &Path, line: &str) -> String {
    let stream = tokio::net::UnixStream::connect(sock).await.unwrap();
    let (read, mut write) = stream.into_split();
    write.write_all(line.as_bytes()).await.unwrap();
    write.write_all(b"\n").await.unwrap();
    let mut reply = String::new();
    BufReader::new(read).read_line(&mut reply).await.unwrap();
    reply
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_leaves_the_daemon_but_into_its_backups() {
    let captured = Captured::default();
    let sink = captured.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish(),
    )
    .unwrap();
    tracing::trace!(canary = CANARY, "the capture sees TRACE");
    assert!(captured.text().contains(CANARY), "the capture is blind");

    // The daemon starts under a permissive umask: what it keeps must be private anyway.
    let was = nix::sys::stat::umask(nix::sys::stat::Mode::empty());
    let tmp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let (mut config, sock) =
        kxprovd::Daemon::sim_test_config(tmp.path(), uid, Profile::Sim, uid.wrapping_add(1), uid);
    // The sign-on password (the system password the daemon keeps in `password_path`):
    // a synthetic one, so that it too can be looked for.
    config.password = SIGN_ON.to_owned();
    let pbx = config.sim_pbx.clone().expect("a simulator");
    {
        let mut db = kxtd1232_sim::synthetic_db();
        kxtd1232_sim::seed_synthetic_secrets(&mut db);
        *pbx.lock().unwrap() = kxtd1232_sim::SimPbx::new(db, SIGN_ON);
    }
    let _daemon = kxprovd::Daemon::try_for_tests_on(config).unwrap();
    common::wait_daemon_api_ready(&sock).await;
    let writer = || Some(common::bearer_auth(common::WRITER_SECRET));
    let mut replies = String::new();

    // Reads: every secret kind comes back redacted, saying only that it is set.
    let mut api = ApiClient::connect(&sock).await.unwrap();
    for (wire, _) in PLANNED {
        let read = api
            .call_auth(
                RequestBody::ReadFields {
                    params: ReadFieldsParams {
                        kind: wire.clone(),
                        first: 0,
                        count: 1,
                    },
                },
                writer(),
            )
            .await
            .unwrap();
        replies.push_str(&serde_json::to_string(&read).unwrap());
        let ResponseResult::ReadFields(rows) = read else {
            panic!("{wire:?}: not a read");
        };
        let [row] = rows.rows.as_slice() else {
            panic!("{wire:?}: not one row");
        };
        assert!(row.redacted && row.value.is_none(), "{wire:?}: {row:?}");
        let stored = SYNTHETIC_SECRETS
            .iter()
            .any(|(k, slot, _)| *k == kind_of(&wire) && *slot == 0);
        assert_eq!(row.set, Some(stored), "{wire:?}");
    }

    // Plans: each is refused, for no secret table is writable yet, and the refusal
    // carries nothing of the value.
    for (wire, digits) in PLANNED {
        let planned = api
            .call_auth(
                RequestBody::PlanChange {
                    params: PlanChangeParams {
                        kind: wire.clone(),
                        index: 0,
                        value: digits.into(),
                    },
                },
                writer(),
            )
            .await;
        let said = match planned {
            Ok(answer) => serde_json::to_string(&answer).unwrap(),
            Err(refused) => refused.to_string(),
        };
        replies.push_str(&said);
    }

    // A value that breaks the rule is refused with the rule alone.
    let refused = api
        .call_auth(
            RequestBody::PlanChange {
                params: PlanChangeParams {
                    kind: FieldKindWire::PasswordUser,
                    index: 0,
                    value: "36028591".into(),
                },
            },
            writer(),
        )
        .await
        .expect_err("eight digits are refused");
    let said = refused.to_string();
    assert!(said.contains("1 to 7 digits"), "{said}");
    assert!(!said.contains("36028591"), "{said}");

    // A value of the wrong type: the line is refused with fixed words.
    let line = serde_json::json!({
        "id": "wrong-typed",
        "auth": { "bearer": common::WRITER_SECRET },
        "method": "plan_change",
        "params": { "kind": "password_user", "index": 0, "value": WRONG_TYPED },
    })
    .to_string();
    let reply = raw_call(&sock, &line).await;
    assert!(reply.contains("error"), "{reply}");
    replies.push_str(&reply);

    assert_holds_none("a reply", &replies);
    assert_holds_none("the log", &captured.text());

    nix::sys::stat::umask(was);
    let data_dir = kxprovd::config::profile_data_dir(tmp.path(), Profile::Sim);
    let plans = std::fs::metadata(data_dir.join("plans")).unwrap();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&plans.permissions()) & 0o777,
        kxprovd::plan_store::PLANS_DIR_MODE
    );
    let mut files = Vec::new();
    files_but_backups(tmp.path(), &mut files);
    assert!(
        !files.is_empty(),
        "nothing was looked at in {}",
        data_dir.display()
    );
    for file in files {
        let bytes = std::fs::read(&file).unwrap();
        assert_holds_none(
            &file.display().to_string(),
            &String::from_utf8_lossy(&bytes),
        );
        // And as raw bytes, in case a file holds the encoding itself.
        for (kind, _, digits) in SYNTHETIC_SECRETS {
            let raw = kind.encode(digits).unwrap();
            assert!(
                !bytes.windows(raw.len()).any(|w| w == raw.as_slice()),
                "{} holds the {kind} secret's bytes",
                file.display()
            );
        }
    }
}
