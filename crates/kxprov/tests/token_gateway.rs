//! `kxprov token set-gateway`, and that `kxprov token rotate` keeps the gateway's name.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use kxprov_api::{hash_bearer_secret, Scope, TokenEntry, TokenId, TokensFile};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn kxprov(args: &[&str], tokens: &Path) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_kxprov"))
        .args(args)
        .arg("--tokens-path")
        .arg(tokens)
        .output()
}

fn entry(id: &str, scopes: &[Scope]) -> TokenEntry {
    TokenEntry {
        id: TokenId(id.into()),
        secret_hash: hash_bearer_secret(id),
        scopes: scopes.to_vec(),
        expires_at_ms: u64::MAX / 2,
        revoked: false,
    }
}

fn a_tokens_file() -> TokensFile {
    let mut revoked = entry("retired", &[Scope::Read, Scope::Plan]);
    revoked.revoked = true;
    TokensFile {
        approver_token_id: TokenId("approver".into()),
        gateway_token_id: None,
        tokens: vec![
            entry("approver", &[Scope::Approve]),
            entry("gateway", &[Scope::Read, Scope::Plan, Scope::CallLog]),
            entry("writer", &[Scope::Read, Scope::Plan, Scope::Write]),
            revoked,
        ],
    }
}

fn written(
    dir: &tempfile::TempDir,
    file: &TokensFile,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.path().join("tokens.json");
    std::fs::write(&path, serde_json::to_vec_pretty(file)?)?;
    Ok(path)
}

fn read(path: &Path) -> Result<TokensFile, Box<dyn std::error::Error>> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

#[test]
fn set_gateway_names_the_token_and_changes_nothing_else() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = written(&dir, &a_tokens_file())?;

    let ran = kxprov(&["token", "set-gateway", "gateway"], &path)?;

    assert_eq!(ran.status.code(), Some(0), "{ran:?}");
    let mut named = a_tokens_file();
    named.gateway_token_id = Some(TokenId("gateway".into()));
    assert_eq!(read(&path)?, named);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    Ok(())
}

#[test]
fn set_gateway_refuses_a_token_the_gateway_must_not_be_and_leaves_the_file_as_it_was() -> TestResult
{
    for (id, why) in [
        ("writer", "must not hold write or approve"),
        ("approver", "must not be the approver"),
        ("retired", "is revoked"),
        ("nobody", "not found"),
        ("root", "not found"),
    ] {
        let dir = tempfile::tempdir()?;
        let path = written(&dir, &a_tokens_file())?;
        let before = std::fs::read(&path)?;

        let ran = kxprov(&["token", "set-gateway", id], &path)?;

        assert_eq!(ran.status.code(), Some(2), "{id}: {ran:?}");
        let said = String::from_utf8_lossy(&ran.stderr);
        assert!(said.contains(why), "{id}: {said}");
        assert_eq!(std::fs::read(&path)?, before, "{id}");
    }
    Ok(())
}

#[test]
fn set_gateway_refuses_a_reserved_id_that_is_in_the_file() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut file = a_tokens_file();
    file.tokens.push(entry("local:1000", &[Scope::Read]));
    let path = written(&dir, &file)?;
    let before = std::fs::read(&path)?;

    let ran = kxprov(&["token", "set-gateway", "local:1000"], &path)?;

    assert_eq!(ran.status.code(), Some(2), "{ran:?}");
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(said.contains("reserved"), "{said}");
    assert_eq!(std::fs::read(&path)?, before);
    Ok(())
}

#[test]
fn rotate_keeps_the_name_of_the_gateway_token() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut named = a_tokens_file();
    named.gateway_token_id = Some(TokenId("gateway".into()));
    let path = written(&dir, &named)?;

    let ran = kxprov(&["token", "rotate", "--id", "gateway"], &path)?;

    assert_eq!(ran.status.code(), Some(0), "{ran:?}");
    let rotated = read(&path)?;
    assert_eq!(rotated.gateway_token_id, Some(TokenId("gateway".into())));
    let the_gateway = |file: &TokensFile| {
        file.tokens
            .iter()
            .find(|entry| entry.id.as_str() == "gateway")
            .map(|entry| entry.secret_hash.clone())
    };
    assert_ne!(
        the_gateway(&rotated),
        the_gateway(&named),
        "the secret is new"
    );
    assert_eq!(rotated.approver_token_id, named.approver_token_id);
    assert_eq!(rotated.tokens.len(), named.tokens.len());
    for (now, before) in rotated.tokens.iter().zip(&named.tokens) {
        if now.id.as_str() != "gateway" {
            assert_eq!(now, before);
        }
    }
    Ok(())
}
