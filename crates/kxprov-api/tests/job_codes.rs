//! The words an apply job's record holds, which the status page names and the daemon
//! writes. They are wire values: a rename here must be a rename in the records.

#[test]
fn the_job_codes_are_the_words_the_daemon_has_always_written() {
    for (code, word) in [
        (kxprov_api::JOB_GATE, "gate"),
        (kxprov_api::JOB_BACKUP, "backup"),
        (kxprov_api::ApiErrorCode::Locked.as_str(), "locked"),
        (
            kxprov_api::ApiErrorCode::TransitionBlocked.as_str(),
            "transition_blocked",
        ),
        (kxprov_api::ApiErrorCode::Transport.as_str(), "transport"),
        (kxprov_api::ApiErrorCode::Protocol.as_str(), "protocol"),
    ] {
        assert_eq!(code, word);
    }
    assert_eq!(kxprov_api::TYPED_PREFIX_HEX_DIGITS, 8);
}
