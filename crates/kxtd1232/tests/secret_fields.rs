//! The secret field kinds: account codes (0x0C), DISA codes (0x1F) and the three
//! passwords (0x14). Every value here is synthetic.

use kxtd1232::error::FieldError;
use kxtd1232::tables::{self, ACCOUNT_CODES, DISA_CODES, PASSWORDS};
use kxtd1232::{build_plan, field_patch, FieldKind, Granularity};

const SECRET_KINDS: [FieldKind; 5] = [
    FieldKind::AccountCode,
    FieldKind::DisaCode,
    FieldKind::PasswordSystem,
    FieldKind::PasswordUser,
    FieldKind::PasswordCos,
];

#[test]
fn the_secret_kinds_are_the_secret_tables() {
    for k in FieldKind::ALL {
        assert_eq!(k.is_secret(), SECRET_KINDS.contains(&k), "{k}");
        assert_eq!(k.is_secret(), tables::is_secret_table(k.table()), "{k}");
        assert_eq!(k.is_secret(), k.digit_rule().is_some(), "{k}");
        assert_eq!(k.name().parse::<FieldKind>(), Ok(k));
    }
    assert_eq!(FieldKind::AccountCode.table(), ACCOUNT_CODES);
    assert_eq!(FieldKind::DisaCode.table(), DISA_CODES);
    assert_eq!(FieldKind::PasswordCos.table(), PASSWORDS);
}

/// The RE's layouts: where each field sits, how far apart the slots are, and how many.
#[test]
fn the_layouts_are_the_reverse_engineers() {
    let layout = |k: FieldKind| (k.records(), k.stride(), k.field_offset(), k.field_len());
    assert_eq!(layout(FieldKind::AccountCode), (128, 6, 0, 6));
    assert_eq!(layout(FieldKind::DisaCode), (8, 8, 0, 6));
    assert_eq!(layout(FieldKind::PasswordSystem), (1, 16, 0, 4));
    assert_eq!(layout(FieldKind::PasswordUser), (1, 16, 8, 4));
    assert_eq!(layout(FieldKind::PasswordCos), (1, 16, 12, 4));
    for k in SECRET_KINDS {
        let spec = tables::spec(k.table()).expect("spec");
        let last = k.image_offset(k.records() - 1) + k.field_len();
        assert!(
            last <= spec.wire_bytes(),
            "{k}: {last} > {}",
            spec.wire_bytes()
        );
    }
}

#[test]
fn digits_are_counted_in_the_first_nibble_with_zero_as_a() {
    assert_eq!(
        FieldKind::AccountCode.encode("1203"),
        Ok(vec![0x41, 0x2A, 0x30, 0, 0, 0])
    );
    assert_eq!(FieldKind::AccountCode.encode(""), Ok(vec![0; 6]));
    assert_eq!(
        FieldKind::PasswordUser.encode("9080706"),
        Ok(vec![0x79, 0xA8, 0xA7, 0xA6])
    );
    assert_eq!(
        FieldKind::DisaCode.encode("1234567890"),
        Ok(vec![0xA1, 0x23, 0x45, 0x67, 0x89, 0xA0])
    );
    for k in SECRET_KINDS {
        let rule = k.digit_rule().expect("rule");
        let longest = "8".repeat(rule.max);
        let raw = k.encode(&longest).expect("longest");
        assert_eq!(k.decode(&raw).as_deref(), Ok(longest.as_str()), "{k}");
        if rule.min == 0 {
            assert_eq!(k.decode(&[0; 6][..k.field_len()]).as_deref(), Ok(""), "{k}");
        }
    }
}

/// A refused value is told only the rule: nothing of what was typed.
#[test]
fn a_refused_secret_names_only_the_rule() {
    for (k, value) in [
        (FieldKind::AccountCode, "12345678901"),
        (FieldKind::AccountCode, "12a4"),
        (FieldKind::DisaCode, ""),
        (FieldKind::DisaCode, "99999999999"),
        (FieldKind::PasswordSystem, "12345678"),
        (FieldKind::PasswordUser, ""),
        (FieldKind::PasswordSystem, "123"),
        (FieldKind::PasswordCos, "٣٣"),
        (FieldKind::PasswordCos, "1 2"),
    ] {
        let refused = k.encode(value).expect_err(value);
        assert!(
            matches!(refused, FieldError::SecretRule { .. }),
            "{k} {value}"
        );
        let said = refused.to_string();
        assert!(said.contains("digits"), "{said}");
        for digit in value.chars().filter(char::is_ascii_digit) {
            if !said.contains(digit) {
                continue;
            }
            let rule = k.digit_rule().expect("rule");
            assert!(
                [rule.min, rule.max]
                    .iter()
                    .any(|n| n.to_string().contains(digit)),
                "{k}: {said} echoes {value}"
            );
        }
    }
    assert_eq!(
        FieldKind::PasswordUser
            .encode("")
            .map_err(|e| e.to_string()),
        Err("must be 1 to 7 digits".into())
    );
    assert_eq!(
        FieldKind::AccountCode
            .encode("x")
            .map_err(|e| e.to_string()),
        Err("must be at most 10 digits".into())
    );
}

/// Whatever is wrong with stored bytes, the error is one and says nothing of them.
#[test]
fn a_stored_secret_that_does_not_decode_says_nothing_of_it() {
    for raw in [
        vec![0xB1, 0x11, 0x11, 0x11, 0x11, 0x11],
        vec![0x2C, 0xD0, 0, 0, 0, 0],
        vec![0x31, 0xF0, 0, 0, 0, 0],
        vec![0x31, 0x2A],
    ] {
        let refused = FieldKind::AccountCode.decode(&raw).expect_err("refused");
        assert_eq!(refused, FieldError::SecretUnreadable);
        assert_eq!(
            refused.to_string(),
            "a stored secret value could not be read"
        );
    }
    assert_eq!(
        FieldKind::PasswordSystem.decode(&[0x81, 0x11, 0x11, 0x11]),
        Err(FieldError::SecretUnreadable)
    );
}

/// A change to one field writes only its bytes: the slot's other bytes go back as read.
#[test]
fn a_field_change_keeps_the_bytes_around_it() {
    let mut image = vec![0u8; tables::spec(DISA_CODES).expect("spec").wire_bytes()];
    for (i, b) in image.iter_mut().enumerate() {
        *b = 0x11 + i as u8;
    }
    let patch = field_patch(FieldKind::DisaCode, 3, "5150").expect("patch");
    assert_eq!((patch.offset, patch.data.len()), (24, 6));
    let mut new = image.clone();
    new[24..30].copy_from_slice(&patch.data);
    assert_eq!(new[30..32], image[30..32], "unknown byte and COS kept");
    assert_eq!(new[..24], image[..24]);
    assert_eq!(new[32..], image[32..]);

    let image = vec![0x5Au8; 16];
    let patch = field_patch(FieldKind::PasswordCos, 0, "4321").expect("patch");
    assert_eq!((patch.offset, patch.data.len()), (12, 4));
    let mut new = image.clone();
    new[12..16].copy_from_slice(&patch.data);
    assert_eq!(
        new[..12],
        image[..12],
        "system/user passwords and SMDR kept"
    );

    assert!(field_patch(FieldKind::DisaCode, 8, "1").is_err());
    assert!(field_patch(FieldKind::PasswordUser, 1, "1").is_err());
}

/// Reading slots: the records to read, and each slot's field out of them.
#[test]
fn slots_are_read_from_the_records_that_hold_them() {
    let k = FieldKind::DisaCode;
    assert_eq!(k.record_span(0, 8), Some((0, 1)));
    let raw: Vec<u8> = (0..64u8).collect();
    let slots = k.slots_of(&raw, 2, 3).expect("slots");
    assert_eq!(slots, vec![&raw[16..22], &raw[24..30], &raw[32..38]]);

    let k = FieldKind::AccountCode;
    assert_eq!(k.record_span(33, 2), Some((33, 2)));
    let raw: Vec<u8> = (0..12u8).collect();
    assert_eq!(k.slots_of(&raw, 33, 2), Some(vec![&raw[0..6], &raw[6..12]]));

    let k = FieldKind::PasswordUser;
    assert_eq!(k.record_span(0, 1), Some((0, 1)));
    let raw: Vec<u8> = (0..16u8).collect();
    assert_eq!(k.slots_of(&raw, 0, 1), Some(vec![&raw[8..12]]));

    let k = FieldKind::CidNumber;
    assert_eq!(k.record_span(7, 2), Some((7, 2)));
    let raw: Vec<u8> = (0..12u8).collect();
    assert_eq!(k.slots_of(&raw, 7, 2), Some(vec![&raw[0..6], &raw[6..12]]));
    assert_eq!(k.slots_of(&raw[..11], 7, 2), None);
}

/// The diff of a secret table names fields, never bytes. Built with the table guard
/// bypassed by hand: no secret table is writable yet.
#[test]
fn a_secret_tables_diff_names_fields_not_bytes() {
    let plan = kxtd1232::WritePlan {
        table: ACCOUNT_CODES,
        record_size: 6,
        writes: vec![kxtd1232::ChunkWrite {
            table: ACCOUNT_CODES,
            record: 11,
            word: 0,
            base: vec![0; 6],
            new: FieldKind::AccountCode.encode("739152").expect("encode"),
        }],
    };
    assert_eq!(plan.diff(), vec!["account code 12: changed".to_string()]);

    let mut new = vec![0u8; 16];
    new[4] = 0x01;
    new[8..12].copy_from_slice(&FieldKind::PasswordUser.encode("7391").expect("encode"));
    let plan = kxtd1232::WritePlan {
        table: PASSWORDS,
        record_size: 16,
        writes: vec![kxtd1232::ChunkWrite {
            table: PASSWORDS,
            record: 0,
            word: 0,
            base: vec![0; 16],
            new,
        }],
    };
    assert_eq!(
        plan.diff(),
        vec![
            "user password: changed".to_string(),
            "T14 +0x0004: changed".to_string()
        ]
    );
    let shown = format!("{:?} {:?}", plan, plan.diff());
    assert!(!shown.contains("73") && !shown.contains("91"), "{shown}");
    assert!(build_plan(ACCOUNT_CODES, &[0; 768], &[], Granularity::Chunk).is_err());
}

/// Every plan type's Debug prints lengths, for every table.
#[test]
fn plan_types_print_lengths_not_bytes() {
    let base = vec![0u8; tables::spec(tables::CID_NAMES).expect("spec").wire_bytes()];
    let patch = field_patch(FieldKind::CidName, 4, "QZQZQZ").expect("patch");
    let plan = build_plan(
        tables::CID_NAMES,
        &base,
        std::slice::from_ref(&patch),
        Granularity::Chunk,
    )
    .expect("plan");
    let shown = format!("{patch:?} {plan:?} {plan:#?}");
    assert!(!shown.contains("81, 90"), "{shown}");
    assert!(!shown.contains("51"), "{shown}");
    assert!(shown.contains("len"), "{shown}");
    let unacked = kxtd1232::error::UnackedWrite {
        table: 0x25,
        record: 4,
        word: 0,
        payload: b"QZQZQZ".to_vec(),
        reason: kxtd1232::error::UnackedReason::Timeout,
    };
    let shown = format!("{unacked:?}");
    assert!(!shown.contains("81") && shown.contains("len: 6"), "{shown}");
}

#[test]
fn secret_rules_fit_their_fields() {
    for k in SECRET_KINDS {
        let rule = k.digit_rule().expect("rule");
        assert!(rule.min <= rule.max, "{k}");
        assert!(rule.max < 2 * k.field_len(), "{k}");
        assert!(rule.max <= 0xF, "{k}: the count is one nibble");
    }
}

#[test]
fn whether_a_secret_is_set_needs_only_its_count() {
    assert_eq!(FieldKind::AccountCode.is_set(&[0; 6]), Some(false));
    assert_eq!(
        FieldKind::AccountCode.is_set(&[0x0F, 0xFF, 0, 0, 0, 0]),
        Some(false)
    );
    let unreadable = [0xB1, 0x11, 0x11, 0x11, 0x11, 0x11];
    assert!(FieldKind::AccountCode.decode(&unreadable).is_err());
    assert_eq!(FieldKind::AccountCode.is_set(&unreadable), Some(true));
    assert_eq!(FieldKind::CidNumber.is_set(&[0x31, 0x23]), None);
}

#[test]
fn the_system_password_is_never_patched() {
    assert!(!FieldKind::PasswordSystem.is_writable());
    let refused = field_patch(FieldKind::PasswordSystem, 0, "4718").expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "not allowed: password_system is not writable"
    );
    for k in FieldKind::ALL
        .into_iter()
        .filter(|k| *k != FieldKind::PasswordSystem)
    {
        assert!(k.is_writable(), "{k}");
    }
}
