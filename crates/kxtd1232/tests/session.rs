//! Login state machine tests (ported from #1 tests/unit/test_session.py, plus the
//! line-length cap from Claude's review on #1).

#![allow(clippy::unwrap_used)] // tests: a panic is the failure report

use kxtd1232::error::LoginFailure;
use kxtd1232::session::{Login, LoginState, MAX_LINE, XON};

#[test]
fn test_happy_path() {
    let mut l = Login::new("1234").unwrap();
    assert_eq!(l.feed(&[0x13, XON]), b"\r\n");
    assert_eq!(l.feed(b"<SIGNON_BANNER>\r\nPassword:\r\n"), b"1234\r\n");
    assert_eq!(l.feed(b"<MODE_START>\r\n"), b"ECS OF\r\n");
    assert_eq!(l.feed(b"ECS OF\r\nOK\r\n"), b"PRG\r\n");
    assert_eq!(l.feed(b"OK\r\n"), b"");
    assert_eq!(l.state(), &LoginState::Binary);
}

#[test]
fn test_crlf_only_after_xon() {
    let mut l = Login::new("1234").unwrap();
    assert_eq!(l.feed(&[0x13]), b"");
    assert_eq!(l.state(), &LoginState::WaitXon);
    assert_eq!(l.feed(&[XON]), b"\r\n");
    assert_eq!(l.feed(&[XON]), b"");
}

#[test]
fn a_password_holding_anything_but_printable_ascii_is_refused() {
    let refused = Some(LoginFailure::InvalidPassword);
    for control in (0x00u8..=0x1F).chain([0x7F]) {
        for password in [
            format!("ab{}cd", char::from(control)),
            format!("{}abcd", char::from(control)),
            format!("abcd{}", char::from(control)),
        ] {
            assert_eq!(Login::new(&password).err(), refused, "{control:#04x}");
            assert_eq!(
                Login::with_signon(&password, kxtd1232::signon::SignOn::default()).err(),
                refused,
                "{control:#04x}"
            );
        }
    }
    assert_eq!(Login::new("p\u{e4}ssword").err(), refused);
    assert_eq!(Login::new("").err(), refused);
    for printable in ["0123456789", "a b", " ~!@#$%^&*()", "~"] {
        assert!(Login::new(printable).is_ok(), "{printable:?}");
    }
    for printable in 0x20u8..=0x7E {
        let alone = char::from(printable).to_string();
        assert!(Login::new(&alone).is_ok(), "{printable:#04x}");
    }
}

#[test]
fn the_rule_is_one_function_and_its_error_states_it_without_the_password() {
    use kxtd1232::session::check_password;
    for byte in 0x00u8..=0x7F {
        let password = format!("a{}b", char::from(byte));
        let sendable = (0x20..=0x7E).contains(&byte);
        assert_eq!(check_password(&password).is_ok(), sendable, "{byte:#04x}");
        assert_eq!(Login::new(&password).is_ok(), sendable, "{byte:#04x}");
    }
    let refused = Some(LoginFailure::InvalidPassword);
    assert_eq!(check_password("").err(), refused);
    assert_eq!(check_password("p\u{e4}ss").err(), refused);
    assert!(
        check_password(" a ").is_ok(),
        "a space at either edge is part of the password"
    );
    assert_eq!(
        LoginFailure::InvalidPassword.to_string(),
        "invalid password: it must be non-empty printable ASCII (0x20-0x7E)"
    );
}

#[test]
fn test_failures() {
    let cases: [(&[u8], LoginFailure); 3] = [
        (b"NG\r\n", LoginFailure::Ng),
        (b"<TERMINAL_IN_USE>\r\n", LoginFailure::AnotherTerminal),
        (b"Password:\r\n", LoginFailure::PasswordRejected),
    ];
    for (reply, why) in cases {
        let mut l = Login::new("1234").unwrap();
        l.feed(&[XON]);
        l.feed(b"Password:\r\n");
        l.feed(reply);
        assert_eq!(l.state(), &LoginState::Failed(why));
    }
    assert_eq!(Login::new("").unwrap_err(), LoginFailure::InvalidPassword);
    assert_eq!(
        Login::new("a\rb").unwrap_err(),
        LoginFailure::InvalidPassword
    );
}

#[test]
fn test_repr_hides_password() {
    let l = Login::new("s3cr3t").unwrap();
    assert!(!format!("{l:?}").contains("s3cr3t"));
}

#[test]
fn test_login_line_length_capped() {
    let mut l = Login::new("1234").unwrap();
    l.feed(&[XON]);
    l.feed(&vec![b'A'; MAX_LINE + 1]);
    assert_eq!(
        l.state(),
        &LoginState::Failed(LoginFailure::LineTooLong { max: MAX_LINE })
    );
    // A long line delivered with its newline in one chunk is also refused.
    let mut l = Login::new("1234").unwrap();
    l.feed(&[XON]);
    let mut long = vec![b'B'; MAX_LINE + 5];
    long.extend_from_slice(b"\r\n");
    l.feed(&long);
    assert!(matches!(
        l.state(),
        LoginState::Failed(LoginFailure::LineTooLong { .. })
    ));
}

#[test]
fn test_total_line_cap_after_and_before_xon() {
    use kxtd1232::session::MAX_LINES;
    let mut l = Login::new("1234").unwrap();
    let mut v = vec![0x11];
    for _ in 0..=MAX_LINES {
        v.extend(b"x\r\n");
    }
    l.feed(&v);
    assert_eq!(
        l.state(),
        &LoginState::Failed(LoginFailure::TooManyLines { max: MAX_LINES })
    );
    let mut l = Login::new("1234").unwrap();
    for _ in 0..=MAX_LINES {
        l.feed(b"noise\r\n");
    }
    assert_eq!(
        l.state(),
        &LoginState::Failed(LoginFailure::TooManyLines { max: MAX_LINES })
    );
}

#[test]
fn test_signon_text_is_configurable() {
    use kxtd1232::SignOn;
    let s = SignOn {
        banner: "<B>".into(),
        password_prompt: "<P>".into(),
        mode_start: "<M>".into(),
        in_use: "<U>".into(),
    };
    let mut l = Login::with_signon("1234", s.clone()).unwrap();
    l.feed(&[0x11]);
    // The default placeholder prompt is not this deployment's prompt.
    assert_eq!(l.feed(b"Password:\r\n"), b"");
    assert_eq!(l.feed(b"<B>\r\n<P>\r\n"), b"1234\r\n");
    assert_eq!(l.feed(b"<M>\r\n"), b"ECS OF\r\n");
    let mut l = Login::with_signon("1234", s).unwrap();
    l.feed(&[0x11]);
    l.feed(b"xx <U> xx\r\n");
    assert_eq!(
        l.state(),
        &LoginState::Failed(LoginFailure::AnotherTerminal)
    );
}

#[test]
fn test_default_signon_matches_prototype_placeholders() {
    let s = kxtd1232::SignOn::default();
    assert_eq!(
        (
            s.banner.as_str(),
            s.password_prompt.as_str(),
            s.mode_start.as_str(),
            s.in_use.as_str()
        ),
        (
            "<SIGNON_BANNER>",
            "Password:",
            "<MODE_START>",
            "<TERMINAL_IN_USE>"
        )
    );
}

#[test]
fn test_plan_error_is_an_error_source() {
    use kxtd1232::error::PlanError;
    use std::error::Error as _;
    let e = kxtd1232::Error::Plan(PlanError::PatchOutsideImage);
    assert_eq!(
        e.source().unwrap().to_string(),
        PlanError::PatchOutsideImage.to_string()
    );
    let p = kxtd1232::Error::PreSend(Box::new(kxtd1232::Error::LineNotQuiet));
    assert!(p.source().is_some());
    assert!(kxtd1232::Error::Timeout.source().is_none());
}

/// Claude review (PRRT_kwDOVUJjDM6vemQF): an empty sign-on pattern matches every line, so
/// each one is refused up front.
fn empty_signon_field(f: impl FnOnce(&mut kxtd1232::SignOn)) -> kxtd1232::error::LoginFailure {
    let mut s = kxtd1232::SignOn::default();
    f(&mut s);
    kxtd1232::session::Login::with_signon("0000", s).unwrap_err()
}

#[test]
fn test_signon_rejects_empty_password_prompt() {
    let e = empty_signon_field(|s| s.password_prompt.clear());
    assert_eq!(
        e,
        kxtd1232::error::LoginFailure::InvalidSignOn {
            field: "password_prompt"
        }
    );
}

#[test]
fn test_signon_rejects_empty_mode_start() {
    let e = empty_signon_field(|s| s.mode_start = " ".into());
    assert_eq!(
        e,
        kxtd1232::error::LoginFailure::InvalidSignOn {
            field: "mode_start"
        }
    );
}

#[test]
fn test_signon_rejects_empty_in_use() {
    let e = empty_signon_field(|s| s.in_use.clear());
    assert_eq!(
        e,
        kxtd1232::error::LoginFailure::InvalidSignOn { field: "in_use" }
    );
}

#[test]
fn test_signon_text_with_surrounding_whitespace_is_rejected() {
    use kxtd1232::SignOn;
    for (field, signon) in [
        (
            "password_prompt",
            SignOn {
                password_prompt: " Password:".into(),
                ..SignOn::default()
            },
        ),
        (
            "mode_start",
            SignOn {
                mode_start: "<MODE_START>\r".into(),
                ..SignOn::default()
            },
        ),
        (
            "in_use",
            SignOn {
                in_use: "<TERMINAL_IN_USE>\t".into(),
                ..SignOn::default()
            },
        ),
    ] {
        assert_eq!(
            Login::with_signon("1234", signon).unwrap_err(),
            LoginFailure::InvalidSignOn { field }
        );
    }
}

#[test]
fn test_step_yields_one_send_at_a_time_and_hides_the_password() {
    use kxtd1232::session::{LineClass, Seen, SendKind};
    let mut l = Login::new("s3cr3t").unwrap();
    let mut greeting = vec![XON];
    greeting.extend_from_slice(b"<SIGNON_BANNER>\r\nPassword:\r\n");
    l.push(&greeting);
    let first = l.step().unwrap();
    assert_eq!(first.seen, Seen::Xon);
    let line_start = first.send.unwrap();
    assert_eq!(
        (line_start.kind(), line_start.bytes()),
        (SendKind::LineStart, b"\r\n".as_slice())
    );
    assert_eq!(l.state(), &LoginState::WaitPrompt);
    let banner = l.step().unwrap();
    assert_eq!(
        (banner.seen, banner.send),
        (Seen::Line(LineClass::Other), None)
    );
    let prompt = l.step().unwrap();
    assert_eq!(prompt.seen, Seen::Line(LineClass::Prompt));
    let password = prompt.send.unwrap();
    assert_eq!(
        (password.kind(), password.bytes()),
        (SendKind::Password, b"s3cr3t\r\n".as_slice())
    );
    assert!(!format!("{password:?}").contains("s3cr3t"));
    assert_eq!(l.step(), None);
}

#[test]
fn test_a_due_send_can_be_replaced_or_dropped_before_it_is_confirmed() {
    use kxtd1232::session::{LineClass, Seen, SendKind};
    let mut l = Login::new("1234").unwrap();
    l.push(&[XON]);
    assert_eq!(l.step().unwrap().seen, Seen::Xon);
    assert_eq!(l.due(), Some(SendKind::LineStart));
    l.push(b"Password:\r\n");
    let replaced = l.step().unwrap();
    assert_eq!(replaced.seen, Seen::Line(LineClass::Prompt));
    assert_eq!(replaced.send.unwrap().kind(), SendKind::Password);
    assert_eq!(l.due(), Some(SendKind::Password));
    l.push(b"Password:\r\n");
    let again = l.step().unwrap();
    assert_eq!(again.send.unwrap().kind(), SendKind::Password);
    assert_eq!(l.state(), &LoginState::WaitEia);
    l.sent();
    assert_eq!(l.due(), None);
    l.push(b"Password:\r\n");
    assert_eq!(l.step().unwrap().send, None);
    assert_eq!(
        l.state(),
        &LoginState::Failed(LoginFailure::PasswordRejected)
    );

    let mut l = Login::new("1234").unwrap();
    l.push(&[XON]);
    l.step().unwrap();
    l.sent();
    l.push(b"Password:\r\nNG\r\n");
    assert_eq!(l.step().unwrap().send.unwrap().kind(), SendKind::Password);
    assert_eq!(l.step().unwrap().send, None);
    assert_eq!(l.state(), &LoginState::Failed(LoginFailure::Ng));
    assert_eq!(l.due(), None);
}
