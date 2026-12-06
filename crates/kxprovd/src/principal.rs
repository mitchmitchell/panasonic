//! Who a change to the unit was by, as the daemon's records name them.

use std::fmt;

use kxprov_api::TokenId;
use serde::{Deserialize, Serialize};

/// Who an apply was by, or who approved it.
///
/// Every apply and every approval there is comes in under a bearer token, so a token is
/// the only kind there is. A kind is added here when the daemon can let another one
/// act, and every place that has to tell the kinds apart is then a `match` that no
/// longer compiles until it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    /// A bearer token of tokens.json, by its id.
    Token(TokenId),
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(id) => write!(f, "token:{}", id.as_str()),
        }
    }
}

/// A principal as a record holds it: the text a [`Principal`] is written as, which is
/// `token:<id>` for a token.
///
/// In this daemon it is made from a [`Principal`] and from nothing else, so a record
/// the daemon writes names a principal the daemon knew. It is read from a record as
/// whatever text is there. A record written by a later daemon may name a kind of
/// principal this one does not know, and such a record still reads: the write log is
/// what a rollback and a restore go by, and it does not become unreadable because of
/// how it says who an apply was by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecordedPrincipal(String);

impl RecordedPrincipal {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&Principal> for RecordedPrincipal {
    fn from(principal: &Principal) -> Self {
        Self(principal.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_recorded_as_the_word_token_and_its_id() -> Result<(), serde_json::Error> {
        let writer = Principal::Token(TokenId("writer".into()));
        assert_eq!(writer.to_string(), "token:writer");

        let recorded = RecordedPrincipal::from(&writer);
        assert_eq!(recorded.as_str(), "token:writer");
        assert_eq!(serde_json::to_string(&recorded)?, r#""token:writer""#);
        assert_eq!(
            serde_json::from_str::<RecordedPrincipal>(r#""token:writer""#)?,
            recorded
        );
        Ok(())
    }

    #[test]
    fn a_record_that_names_a_kind_this_daemon_does_not_know_still_reads(
    ) -> Result<(), serde_json::Error> {
        let of_a_later_daemon = r#""some_later_kind:0123456789abcdef#89abcdef""#;
        let read: RecordedPrincipal = serde_json::from_str(of_a_later_daemon)?;
        assert_eq!(read.as_str(), "some_later_kind:0123456789abcdef#89abcdef");
        assert_eq!(serde_json::to_string(&read)?, of_a_later_daemon);
        Ok(())
    }
}
