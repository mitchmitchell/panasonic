//! Typed field codecs. Layouts are HYPOTHESIS unless noted (RE handoff §2.6, table spec §3).

use crate::error::FieldError;
use crate::tables;
use std::fmt;
use std::str::FromStr;

pub const CID_NUMBER_SIZE: usize = 6;
pub const CID_NAME_SIZE: usize = 16;
pub const EXT_NAME_SIZE: usize = 10;
pub const MAX_CID_DIGITS: usize = 11;
/// A full 15-character caller-ID name (no `00` before the `FF`) is UNTESTED on hardware,
/// so at most 14 characters are accepted until Reverse Engineer confirms it.
pub const MAX_CID_NAME_CHARS: usize = CID_NAME_SIZE - 2;

/// Table 0x0C: 128 account codes of 6 bytes, count-nibble digits.
pub const ACCOUNT_CODE_SIZE: usize = 6;
/// Table 0x1F: 8 DISA users of 8 bytes. The code is bytes 0-5; byte 6 is unknown and
/// byte 7 is the user's class of service, both kept as they are.
pub const DISA_USER_SIZE: usize = 8;
pub const DISA_CODE_SIZE: usize = 6;
pub const DISA_USERS: u16 = 8;
/// Table 0x14: one 16-byte record. Bytes 0-3 are the system password, 8-11 the user
/// password and 12-15 the class-of-service password. Bytes 4-7 (one unknown byte and the
/// SMDR settings) are kept as they are.
pub const PASSWORD_RECORD_SIZE: usize = 16;
pub const PASSWORD_SIZE: usize = 4;
pub const MAX_CODE_DIGITS: usize = 10;
pub const MAX_PASSWORD_DIGITS: usize = 7;
pub const MIN_SYSTEM_PASSWORD_DIGITS: usize = 4;

/// The typed fields the library knows.
///
/// A field is `slots()` values, `stride()` bytes apart in the table image, each
/// `field_len()` bytes at `field_offset()` within its slot. The bytes of a slot outside
/// the field are never written by a field change: they are re-sent as they were read.
///
/// The secret kinds ([`FieldKind::is_secret`]) hold passwords and codes. Their values
/// are never shown: a value that does not decode gives one fixed error that says
/// nothing of the stored bytes, and a value that is refused names only the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKind {
    /// Table 0x24: nibble 0 = digit count, `A` = digit 0, `F` pad.
    CidNumber,
    /// Table 0x25: 15 ASCII bytes `00`-padded, then a fixed `FF`.
    CidName,
    /// Table 0x05: 10 ASCII bytes `00`-padded (readable; not writable before G6).
    ExtName,
    /// Table 0x0C: account code of LOC n at slot n-1. 0 to 10 digits; empty clears it.
    AccountCode,
    /// Table 0x1F: the DISA code of user k at slot k-1. 1 to 10 digits.
    DisaCode,
    /// Table 0x14 bytes 0-3: the system password, which signs the daemon on. 4 to 7
    /// digits. Not writable: changing it needs the sign-on swap the Reverse Engineer set
    /// out, in a PR of its own.
    PasswordSystem,
    /// Table 0x14 bytes 8-11: the user password. 1 to 7 digits.
    PasswordUser,
    /// Table 0x14 bytes 12-15: the class-of-service password. 1 to 7 digits.
    PasswordCos,
}

/// The digit rule of a secret kind: the only thing said about a value that is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigitRule {
    pub min: usize,
    pub max: usize,
}

impl FieldKind {
    pub const ALL: [FieldKind; 8] = [
        Self::CidName,
        Self::CidNumber,
        Self::ExtName,
        Self::AccountCode,
        Self::DisaCode,
        Self::PasswordSystem,
        Self::PasswordUser,
        Self::PasswordCos,
    ];

    pub const fn table(self) -> u8 {
        match self {
            Self::CidNumber => tables::CID_NUMBERS,
            Self::CidName => tables::CID_NAMES,
            Self::ExtName => tables::EXT_NAMES,
            Self::AccountCode => tables::ACCOUNT_CODES,
            Self::DisaCode => tables::DISA_CODES,
            Self::PasswordSystem | Self::PasswordUser | Self::PasswordCos => tables::PASSWORDS,
        }
    }

    /// Whether the kind holds a password or a code, whose value is never shown.
    pub const fn is_secret(self) -> bool {
        match self {
            Self::CidNumber | Self::CidName | Self::ExtName => false,
            Self::AccountCode
            | Self::DisaCode
            | Self::PasswordSystem
            | Self::PasswordUser
            | Self::PasswordCos => true,
        }
    }

    /// Whether a plan may write the field, its table allowing. Not the system password:
    /// it signs the daemon on, and changing it needs the sign-on swap the Reverse
    /// Engineer set out, which does not exist yet.
    pub const fn is_writable(self) -> bool {
        !matches!(self, Self::PasswordSystem)
    }

    /// The digits a secret kind takes. `None` for the kinds that are not secret.
    pub const fn digit_rule(self) -> Option<DigitRule> {
        match self {
            Self::CidNumber | Self::CidName | Self::ExtName => None,
            Self::AccountCode => Some(DigitRule {
                min: 0,
                max: MAX_CODE_DIGITS,
            }),
            Self::DisaCode => Some(DigitRule {
                min: 1,
                max: MAX_CODE_DIGITS,
            }),
            Self::PasswordSystem => Some(DigitRule {
                min: MIN_SYSTEM_PASSWORD_DIGITS,
                max: MAX_PASSWORD_DIGITS,
            }),
            Self::PasswordUser | Self::PasswordCos => Some(DigitRule {
                min: 1,
                max: MAX_PASSWORD_DIGITS,
            }),
        }
    }

    /// The field's bytes in one slot. For the caller-ID and name kinds this is the
    /// whole record.
    pub const fn record_size(self) -> usize {
        self.field_len()
    }

    /// Bytes of the field itself.
    pub const fn field_len(self) -> usize {
        match self {
            Self::CidNumber => CID_NUMBER_SIZE,
            Self::CidName => CID_NAME_SIZE,
            Self::ExtName => EXT_NAME_SIZE,
            Self::AccountCode => ACCOUNT_CODE_SIZE,
            Self::DisaCode => DISA_CODE_SIZE,
            Self::PasswordSystem | Self::PasswordUser | Self::PasswordCos => PASSWORD_SIZE,
        }
    }

    /// Where the field starts within its slot.
    pub const fn field_offset(self) -> usize {
        match self {
            Self::PasswordUser => 8,
            Self::PasswordCos => 12,
            _ => 0,
        }
    }

    /// Bytes from one slot to the next in the table image.
    pub const fn stride(self) -> usize {
        match self {
            Self::CidNumber => CID_NUMBER_SIZE,
            Self::CidName => CID_NAME_SIZE,
            Self::ExtName => EXT_NAME_SIZE,
            Self::AccountCode => ACCOUNT_CODE_SIZE,
            Self::DisaCode => DISA_USER_SIZE,
            Self::PasswordSystem | Self::PasswordUser | Self::PasswordCos => PASSWORD_RECORD_SIZE,
        }
    }

    /// Slot count. For the record-per-value kinds it is the table spec's record count
    /// (single-cabinet KX-TD1232).
    pub fn records(self) -> u16 {
        match self {
            Self::DisaCode => DISA_USERS,
            Self::PasswordSystem | Self::PasswordUser | Self::PasswordCos => 1,
            _ => tables::spec(self.table()).map_or(0, |s| s.records),
        }
    }

    /// Byte offset of slot `index`'s field in the table image.
    pub const fn image_offset(self, index: u16) -> usize {
        index as usize * self.stride() + self.field_offset()
    }

    /// The records of the table to read for slots `first..first + count`: the first
    /// record and how many. With [`FieldKind::slots_of`] it turns a record read into
    /// field values.
    pub fn record_span(self, first: u16, count: u16) -> Option<(u16, u16)> {
        let rs = tables::spec(self.table())?.record_bytes as usize;
        if count == 0 || rs == 0 {
            return None;
        }
        let start = first as usize * self.stride();
        let end = (first as usize + count as usize) * self.stride();
        let r0 = start / rs;
        let r1 = end.div_ceil(rs);
        Some((u16::try_from(r0).ok()?, u16::try_from(r1 - r0).ok()?))
    }

    /// The field bytes of slots `first..first + count` out of `raw`, the records read
    /// for [`FieldKind::record_span`]. `None` if `raw` is too short.
    pub fn slots_of(self, raw: &[u8], first: u16, count: u16) -> Option<Vec<&[u8]>> {
        let (r0, _) = self.record_span(first, count)?;
        let rs = tables::spec(self.table())?.record_bytes as usize;
        let base = r0 as usize * rs;
        (0..count)
            .map(|i| {
                let at = self.image_offset(first + i).checked_sub(base)?;
                raw.get(at..at + self.field_len())
            })
            .collect()
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::CidNumber => "cid_number",
            Self::CidName => "cid_name",
            Self::ExtName => "ext_name",
            Self::AccountCode => "account_code",
            Self::DisaCode => "disa_code",
            Self::PasswordSystem => "password_system",
            Self::PasswordUser => "password_user",
            Self::PasswordCos => "password_cos",
        }
    }

    /// How a slot is named to a person: "account code 12" for LOC 12 (slot 11).
    pub fn slot_label(self, index: u16) -> String {
        let n = u32::from(index) + 1;
        match self {
            Self::CidNumber => format!("caller-ID number {index}"),
            Self::CidName => format!("caller-ID name {index}"),
            Self::ExtName => format!("extension name {index}"),
            Self::AccountCode => format!("account code {n}"),
            Self::DisaCode => format!("DISA code {n}"),
            Self::PasswordSystem => "system password".into(),
            Self::PasswordUser => "user password".into(),
            Self::PasswordCos => "class-of-service password".into(),
        }
    }

    pub fn encode(self, value: &str) -> Result<Vec<u8>, FieldError> {
        match self {
            Self::CidNumber => encode_cid_number(value),
            Self::CidName => encode_cid_name(value),
            Self::ExtName => encode_ext_name(value),
            Self::AccountCode
            | Self::DisaCode
            | Self::PasswordSystem
            | Self::PasswordUser
            | Self::PasswordCos => encode_secret_digits(self, value),
        }
    }

    pub fn decode(self, raw: &[u8]) -> Result<String, FieldError> {
        match self {
            Self::CidNumber => decode_cid_number(raw),
            Self::CidName => decode_cid_name(raw),
            Self::ExtName => decode_ext_name(raw),
            Self::AccountCode
            | Self::DisaCode
            | Self::PasswordSystem
            | Self::PasswordUser
            | Self::PasswordCos => decode_secret_digits(self, raw),
        }
    }

    /// For a secret kind, whether the stored field holds a value: its count nibble is
    /// not 0. It decodes nothing else, so a field that would not decode still answers.
    /// `None` for the kinds that are not secret.
    pub fn is_set(self, raw: &[u8]) -> Option<bool> {
        self.is_secret()
            .then(|| raw.first().is_some_and(|b| b >> 4 != 0))
    }
}

impl fmt::Display for FieldKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for FieldKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|k| k.name() == s)
            .ok_or_else(|| {
                let names: Vec<&str> = Self::ALL.iter().map(|k| k.name()).collect();
                format!("unknown field kind {s:?} ({})", names.join(", "))
            })
    }
}

/// A secret kind's digits, as the PBX keeps them: the high nibble of byte 0 is the count,
/// the digits follow one per nibble with 0 stored as `A`, and the rest is `0`. An empty
/// value is all `00`. Any value outside the kind's rule is refused with the rule alone.
/// Every secret kind's rule fits its field and a nibble (`secret_rules_fit_their_fields`).
fn encode_secret_digits(kind: FieldKind, value: &str) -> Result<Vec<u8>, FieldError> {
    let (Some(rule), size) = (kind.digit_rule(), kind.field_len()) else {
        return Err(FieldError::SecretRule { min: 0, max: 0 });
    };
    if !value.bytes().all(|b| b.is_ascii_digit())
        || value.len() < rule.min
        || value.len() > rule.max
        || value.len() > 2 * size - 1
    {
        return Err(FieldError::SecretRule {
            min: rule.min,
            max: rule.max,
        });
    }
    let mut nibbles = vec![value.len() as u8];
    nibbles.extend(value.bytes().map(|b| match b - b'0' {
        0 => 0xA,
        d => d,
    }));
    nibbles.resize(2 * size, 0);
    Ok(nibbles.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
}

/// Reads a secret kind's digits. Whatever is wrong with the stored bytes, the error is
/// [`FieldError::SecretUnreadable`], which holds nothing of them.
fn decode_secret_digits(kind: FieldKind, raw: &[u8]) -> Result<String, FieldError> {
    let Some(max) = kind.digit_rule().map(|r| r.max) else {
        return Err(FieldError::SecretUnreadable);
    };
    if raw.is_empty() || raw.len() != kind.field_len() {
        return Err(FieldError::SecretUnreadable);
    }
    let nibbles: Vec<u8> = raw.iter().flat_map(|b| [b >> 4, b & 0xF]).collect();
    let count = nibbles[0] as usize;
    if count > max || count > nibbles.len() - 1 {
        return Err(FieldError::SecretUnreadable);
    }
    nibbles[1..=count]
        .iter()
        .map(|&d| match d {
            0xA => Ok('0'),
            1..=9 => Ok((b'0' + d) as char),
            _ => Err(FieldError::SecretUnreadable),
        })
        .collect()
}

pub fn encode_cid_number(number: &str) -> Result<Vec<u8>, FieldError> {
    // ASCII only: char::is_numeric would accept non-ASCII digits.
    if !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FieldError::NotDigits);
    }
    if number.len() > MAX_CID_DIGITS {
        return Err(FieldError::TooManyDigits {
            max: MAX_CID_DIGITS,
        });
    }
    let mut nibbles = vec![number.len() as u8];
    nibbles.extend(number.bytes().map(|b| match b - b'0' {
        0 => 0xA,
        d => d,
    }));
    nibbles.resize(2 * CID_NUMBER_SIZE, 0xF);
    Ok(nibbles.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
}

pub fn decode_cid_number(raw: &[u8]) -> Result<String, FieldError> {
    if raw.len() != CID_NUMBER_SIZE {
        return Err(FieldError::BadRecordSize {
            expected: CID_NUMBER_SIZE,
            got: raw.len(),
        });
    }
    let nibbles: Vec<u8> = raw.iter().flat_map(|b| [b >> 4, b & 0xF]).collect();
    let count = nibbles[0];
    if count as usize > MAX_CID_DIGITS {
        return Err(FieldError::BadDigitCount(count));
    }
    nibbles[1..=count as usize]
        .iter()
        .map(|&d| match d {
            0xA => Ok('0'),
            1..=9 => Ok((b'0' + d) as char),
            _ => Err(FieldError::BadDigitNibble(d)),
        })
        .collect()
}

fn encode_ascii(text: &str, room: usize) -> Result<Vec<u8>, FieldError> {
    if !text.bytes().all(|b| (0x20..0x7F).contains(&b)) {
        return Err(FieldError::NotPrintableAscii);
    }
    if text.len() > room {
        return Err(FieldError::TooLong { max: room });
    }
    let mut v = text.as_bytes().to_vec();
    v.resize(room, 0x00);
    Ok(v)
}

fn decode_ascii(raw: &[u8]) -> Result<String, FieldError> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = &raw[..end];
    if !s.iter().all(|b| (0x20..0x7F).contains(b)) {
        return Err(FieldError::NotPrintableAscii);
    }
    Ok(s.iter().map(|&b| b as char).collect())
}

pub fn encode_cid_name(name: &str) -> Result<Vec<u8>, FieldError> {
    let mut v = encode_ascii(name, MAX_CID_NAME_CHARS)?;
    v.resize(CID_NAME_SIZE - 1, 0x00);
    v.push(0xFF);
    Ok(v)
}

pub fn decode_cid_name(raw: &[u8]) -> Result<String, FieldError> {
    if raw.len() != CID_NAME_SIZE || raw[CID_NAME_SIZE - 1] != 0xFF {
        return Err(FieldError::MissingFfTerminator);
    }
    decode_ascii(&raw[..CID_NAME_SIZE - 1])
}

pub fn encode_ext_name(name: &str) -> Result<Vec<u8>, FieldError> {
    encode_ascii(name, EXT_NAME_SIZE)
}

pub fn decode_ext_name(raw: &[u8]) -> Result<String, FieldError> {
    if raw.len() != EXT_NAME_SIZE {
        return Err(FieldError::BadRecordSize {
            expected: EXT_NAME_SIZE,
            got: raw.len(),
        });
    }
    decode_ascii(raw)
}
