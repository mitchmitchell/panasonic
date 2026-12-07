//! The hash a web session is known by outside the web layer: it is made from the
//! session id, it is not the id, and nothing else parses as one.

use kxprov_api::{
    NotASessionHash, SessionHash, SESSION_HASH_HEX_DIGITS, SESSION_HASH_SHOWN_HEX_DIGITS,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const A_SESSION_ID: &str = "pB3nY0c7mK1xQe9tZr5uWg";

#[test]
fn a_session_is_named_by_the_sha256_of_a_fixed_domain_string_and_its_id() {
    let hash = SessionHash::of_session_id("abc");
    assert_eq!(
        hash.as_str(),
        "d57cd0ab3a85648b792f4f36cdfd3251740fa8dba7874a479c0c5d6406d4ee12",
        "sha256 of \"kx-provision web session id v1\", a zero byte and \"abc\""
    );
    assert_ne!(
        hash.as_str(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "it is not the plain sha256 of the id"
    );
    assert_eq!(hash.as_str().len(), SESSION_HASH_HEX_DIGITS);
}

#[test]
fn what_a_log_shows_of_it_is_its_first_sixteen_digits() {
    let hash = SessionHash::of_session_id("abc");
    assert_eq!(hash.shown(), "d57cd0ab3a85648b");
    assert_eq!(hash.shown().len(), SESSION_HASH_SHOWN_HEX_DIGITS);
    assert!(hash.as_str().starts_with(hash.shown()));
}

#[test]
fn the_hash_is_the_same_for_one_session_differs_between_two_and_holds_none_of_the_id() {
    let hash = SessionHash::of_session_id(A_SESSION_ID);
    assert_eq!(hash, SessionHash::of_session_id(A_SESSION_ID));
    assert_ne!(
        hash,
        SessionHash::of_session_id(&A_SESSION_ID.to_lowercase())
    );
    assert_ne!(hash, SessionHash::of_session_id(""));
    for part in A_SESSION_ID.as_bytes().windows(6) {
        let part = std::str::from_utf8(part).unwrap_or_default();
        assert!(
            !hash.as_str().contains(part),
            "{part:?} of the id is in {}",
            hash.as_str()
        );
    }
}

#[test]
fn only_a_whole_sha256_in_lower_case_hex_parses_as_a_session_hash() -> TestResult {
    let hash = SessionHash::of_session_id(A_SESSION_ID);
    let whole = hash.as_str().to_owned();
    assert_eq!(SessionHash::try_from(whole.clone())?, hash);
    for not_one in [
        String::new(),
        hash.shown().to_owned(),
        whole[1..].to_owned(),
        format!("{whole}0"),
        whole.to_ascii_uppercase(),
        format!("g{}", &whole[1..]),
        A_SESSION_ID.to_owned(),
    ] {
        assert_eq!(
            SessionHash::try_from(not_one.clone()),
            Err(NotASessionHash),
            "{not_one:?}"
        );
    }
    Ok(())
}

#[test]
fn on_the_wire_it_is_the_whole_hash_and_a_string_that_is_no_hash_is_refused() -> TestResult {
    let hash = SessionHash::of_session_id(A_SESSION_ID);
    let sent = serde_json::to_string(&hash)?;
    assert_eq!(sent, format!("\"{}\"", hash.as_str()));
    assert_eq!(serde_json::from_str::<SessionHash>(&sent)?, hash);
    for not_one in [
        format!("\"{A_SESSION_ID}\""),
        format!("\"{}\"", hash.shown()),
        "\"\"".to_owned(),
        "7".to_owned(),
    ] {
        let parsed = serde_json::from_str::<SessionHash>(&not_one);
        assert!(parsed.is_err(), "{not_one}: {parsed:?}");
    }
    Ok(())
}
