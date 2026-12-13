//! The daemon's refusal codes as they go on the wire, and the one way a refusal body
//! is made.

use kxprov_api::{ApiErrorBody, ApiErrorCode};

/// The body of a refusal of every code, as JSON: the code's spelling, the message, and
/// no wait unless one is told. A rename of a code, or a change of the body's shape,
/// fails here.
#[test]
fn the_body_of_every_code_is_as_it_was_on_the_wire() -> Result<(), serde_json::Error> {
    for code in ApiErrorCode::ALL {
        assert_eq!(
            serde_json::to_string(&ApiErrorBody::new(*code, "m"))?,
            format!(r#"{{"code":"{}","message":"m"}}"#, code.as_str()),
            "{code:?}"
        );
    }
    let limited = ApiErrorBody::with_retry_after(ApiErrorCode::RateLimited, "m", Some(60));
    assert_eq!(
        serde_json::to_string(&limited)?,
        r#"{"code":"rate_limited","message":"m","retry_after_secs":60}"#
    );
    let call_log = ApiErrorBody::new(
        ApiErrorCode::CallLog(kxprov_api::SmdrApiError::Disabled),
        "m",
    );
    assert_eq!(
        serde_json::to_string(&call_log)?,
        r#"{"code":"smdr_disabled","message":"m"}"#
    );
    Ok(())
}

/// A body read back gives its code, and a code this build does not know gives none,
/// while its spelling is kept as it came.
#[test]
fn a_body_s_code_reads_back_and_an_unknown_one_is_kept_as_it_came() -> Result<(), serde_json::Error>
{
    for code in ApiErrorCode::ALL {
        let body: ApiErrorBody =
            serde_json::from_str(&format!(r#"{{"code":"{}","message":"m"}}"#, code.as_str()))?;
        assert_eq!(body.code_kind(), Some(*code));
    }
    let newer: ApiErrorBody =
        serde_json::from_str(r#"{"code":"from_a_newer_daemon","message":"m"}"#)?;
    assert_eq!(newer.code_kind(), None);
    assert_eq!(newer.code, "from_a_newer_daemon");
    Ok(())
}

/// A refusal body is made by [`ApiErrorBody::new`] or [`ApiErrorBody::with_retry_after`]
/// and nowhere else, so that its code is one of [`ApiErrorCode`]'s. The sources of every
/// crate are read, and a struct literal of the body outside its own `impl` fails. Test
/// files may build one, to stand for what a peer sends.
#[test]
fn no_source_builds_a_refusal_body_but_by_its_constructor() -> std::io::Result<()> {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| std::io::Error::other("no crates directory"))?;
    let mut sources = Vec::new();
    for krate in std::fs::read_dir(crates)? {
        let src = krate?.path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut sources)?;
        }
    }
    assert!(sources.len() > 20, "read {} files", sources.len());
    let mut built = Vec::new();
    for path in &sources {
        let text = std::fs::read_to_string(path)?;
        for (n, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if builds_a_body(code) {
                built.push(format!("{}:{}: {code}", path.display(), n + 1));
            }
        }
    }
    assert!(built.is_empty(), "{built:#?}");
    for (line, builds) in [
        ("let e = ApiErrorBody {", true),
        ("Err(ApiErrorBody { code, message })", true),
        ("fn refusal(code: ApiErrorCode) -> ApiErrorBody {", false),
        ("pub struct ApiErrorBody {", false),
        ("impl ApiErrorBody {", false),
    ] {
        assert_eq!(builds_a_body(line), builds, "{line}");
    }
    Ok(())
}

/// Whether the line holds `ApiErrorBody {` as a struct literal: not where the type is
/// declared or given its `impl`, and not where a function returns it.
fn builds_a_body(code: &str) -> bool {
    if code.starts_with("pub struct ApiErrorBody {") || code.starts_with("impl ApiErrorBody {") {
        return false;
    }
    code.match_indices("ApiErrorBody {")
        .any(|(at, _)| !code[..at].ends_with("-> "))
}

fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            rust_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// A reply that says it failed and carries no body is the client's own `unknown`, and
/// one that says it did not fail and carries no result is `internal`: the two codes a
/// client makes, each of the enum.
#[test]
fn a_reply_with_no_body_or_no_result_is_given_the_client_s_own_code() {
    let failed = kxprov_api::Response {
        id: "1".into(),
        ok: false,
        result: None,
        error: None,
    };
    let refused = failed.into_result().err();
    assert_eq!(
        refused.as_ref().and_then(ApiErrorBody::code_kind),
        Some(ApiErrorCode::Unknown)
    );
    assert_eq!(
        ApiErrorCode::Unknown.audience(),
        kxprov_api::Audience::Client
    );
    let empty = kxprov_api::Response {
        id: "1".into(),
        ok: true,
        result: None,
        error: None,
    };
    assert_eq!(
        empty
            .into_result()
            .err()
            .as_ref()
            .and_then(ApiErrorBody::code_kind),
        Some(ApiErrorCode::Internal)
    );
}

/// An apply's status reads its code by [`kxprov_api::ApplyJobStatus::code_kind`]: none,
/// a code this build knows, or the spelling as it came.
#[test]
fn an_apply_s_code_reads_back_and_an_unknown_one_is_kept_as_it_came() {
    use kxprov_api::{ApplyJobState, ApplyJobStatus, JobErrorCode};
    let status = |code: Option<&str>| ApplyJobStatus {
        apply_id: None,
        job_id: "j1".into(),
        state: ApplyJobState::Ended,
        end: None,
        code: code.map(str::to_owned),
        b0_recorded: None,
    };
    assert_eq!(status(None).code_kind(), None);
    for code in JobErrorCode::every() {
        assert_eq!(status(Some(code.as_str())).code_kind(), Some(Ok(code)));
    }
    let newer = status(Some("from_a_newer_daemon"));
    assert_eq!(newer.code_kind(), Some(Err("from_a_newer_daemon")));
}
