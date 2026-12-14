//! A secret value of the PBX: a password, a DISA code or an account code.
//!
//! [`Secret`] holds the value as it was typed or read. Its `Debug` and `Display` print a
//! fixed `<redacted>`, so a log line, an error or a panic message that formats it says
//! nothing about it. The value comes out only through [`Secret::expose_secret`], whose
//! name marks each place that does. It is zeroized when it is dropped.
//!
//! With the `serde` feature it is sent over the daemon's socket as a string, and read
//! back from any JSON with an error whose text is fixed: a value of the wrong type is
//! never echoed, as serde's own "invalid type: integer 4821" would echo it.

#![forbid(unsafe_code)]

use std::fmt;
use zeroize::Zeroizing;

/// What every redacted value prints as.
pub const REDACTED: &str = "<redacted>";

/// The one error a secret that does not read gives, whatever was sent in its place.
pub const NOT_A_SECRET: &str = "a secret value must be a string";

/// A secret value. See the crate docs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Takes `value` as a secret. The `String` is moved in, so no copy is left behind.
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The value itself. Every call is a place where the secret leaves this type: it is
    /// for encoding it for the PBX and for sending it over the socket, and for nothing
    /// that is shown or kept.
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Whether no value was given. It says nothing else about the value.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

#[cfg(feature = "serde")]
mod wire {
    use super::{Secret, NOT_A_SECRET};
    use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
    use serde::{Deserialize, Serialize, Serializer};
    use std::fmt;

    /// Sent as the string it is. Only the socket client sends one: nothing that is shown
    /// or kept serializes a request.
    impl Serialize for Secret {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(self.expose_secret())
        }
    }

    /// Read with `deserialize_any`, so that a value of another type reaches the visitor,
    /// which refuses it with fixed text. `deserialize_string` would let the
    /// deserializer refuse it first, in words that echo the value.
    impl<'de> Deserialize<'de> for Secret {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_any(SecretVisitor)
        }
    }

    struct SecretVisitor;

    fn refused<E: de::Error>() -> E {
        E::custom(NOT_A_SECRET)
    }

    impl<'de> Visitor<'de> for SecretVisitor {
        type Value = Secret;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Secret, E> {
            Ok(Secret::new(v.to_owned()))
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<Secret, E> {
            Ok(Secret::new(v))
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_i128<E: de::Error>(self, _: i128) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_u128<E: de::Error>(self, _: u128) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_char<E: de::Error>(self, _: char) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_bytes<E: de::Error>(self, _: &[u8]) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_none<E: de::Error>(self) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_some<D: Deserializer<'de>>(self, _: D) -> Result<Secret, D::Error> {
            Err(refused())
        }

        fn visit_unit<E: de::Error>(self) -> Result<Secret, E> {
            Err(refused())
        }

        fn visit_newtype_struct<D: Deserializer<'de>>(self, _: D) -> Result<Secret, D::Error> {
            Err(refused())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<Secret, A::Error> {
            Err(refused())
        }

        fn visit_map<A: MapAccess<'de>>(self, _: A) -> Result<Secret, A::Error> {
            Err(refused())
        }

        fn visit_enum<A: de::EnumAccess<'de>>(self, _: A) -> Result<Secret, A::Error> {
            Err(refused())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Secret, NOT_A_SECRET, REDACTED};

    const SENTINEL: &str = "7391528406";

    #[test]
    fn it_prints_as_redacted_and_nothing_of_the_value() {
        let secret = Secret::from(SENTINEL);
        for shown in [
            format!("{secret}"),
            format!("{secret:?}"),
            format!("{secret:#?}"),
            format!("{:?}", Some(secret.clone())),
            format!("{:?}", vec![secret.clone()]),
        ] {
            assert!(shown.contains(REDACTED), "{shown}");
            assert!(!shown.contains(SENTINEL), "{shown}");
            assert!(!shown.contains("7391"), "{shown}");
        }
        assert_eq!(secret.expose_secret(), SENTINEL);
    }

    #[test]
    fn empty_says_only_whether_a_value_was_given() {
        assert!(Secret::default().is_empty());
        assert!(!Secret::from(SENTINEL).is_empty());
        assert_eq!(format!("{:?}", Secret::default()), REDACTED);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn it_goes_over_the_socket_as_the_string_it_is() -> Result<(), serde_json::Error> {
        let secret = Secret::from(SENTINEL);
        let sent = serde_json::to_string(&secret)?;
        assert_eq!(sent, format!("\"{SENTINEL}\""));
        assert_eq!(serde_json::from_str::<Secret>(&sent)?, secret);
        Ok(())
    }

    /// Whatever is sent in its place, a secret that does not read is refused with the
    /// same words, which hold nothing that was sent.
    #[cfg(feature = "serde")]
    #[test]
    fn a_secret_of_the_wrong_type_is_refused_without_echoing_it() {
        for sent in [
            "7391528406",
            "-7391528406",
            "7391528406.5",
            "true",
            "null",
            "[7391528406]",
            "{\"digits\":\"7391528406\"}",
            "[\"7391528406\"]",
        ] {
            let refused = match serde_json::from_str::<Secret>(sent) {
                Err(refused) => refused.to_string(),
                Ok(read) => panic!("{sent} read as {read:?}"),
            };
            assert!(refused.starts_with(NOT_A_SECRET), "{sent}: {refused}");
            assert!(!refused.contains("7391"), "{sent}: {refused}");
            assert!(!refused.contains("true"), "{sent}: {refused}");
            assert!(!refused.contains("digits"), "{sent}: {refused}");
        }
    }

    /// Inside a struct, as a request carries it, the field's refusal is the fixed one too.
    #[cfg(feature = "serde")]
    #[test]
    fn a_field_of_the_wrong_type_is_refused_without_echoing_it() {
        #[derive(Debug, serde::Deserialize)]
        #[expect(
            dead_code,
            reason = "the field is only deserialized, to see its refusal"
        )]
        struct Params {
            value: Secret,
        }
        let refused = match serde_json::from_str::<Params>(r#"{"value":7391528406}"#) {
            Err(refused) => refused.to_string(),
            Ok(read) => panic!("read as {read:?}"),
        };
        assert!(refused.contains(NOT_A_SECRET), "{refused}");
        assert!(!refused.contains("7391"), "{refused}");
    }
}
