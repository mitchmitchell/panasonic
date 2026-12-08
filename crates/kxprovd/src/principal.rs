//! Who a change to the unit was by, as the daemon's records name them.

use std::fmt;

use kxprov_api::{SessionHash, TokenId};

use crate::grants::GrantId;
use serde::{Deserialize, Serialize};

/// Who an apply was by, or who approved it.
///
/// Every place that has to tell the kinds apart is a `match`, so that a kind added here
/// is a place that does not compile until it is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    /// A bearer token of tokens.json, by its id.
    Token(TokenId),
    /// The admin, signed in on the web, who gave the web login password again for this
    /// one act.
    WebAdmin(WebAdmin),
}

/// The web session an act came from, and the step-up grant it was let through on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAdmin {
    pub session: SessionHash,
    pub grant: GrantId,
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(id) => write!(f, "token:{}", id.as_str()),
            Self::WebAdmin(web) => write!(
                f,
                "web_admin:{}#{}",
                web.session.shown(),
                web.grant.as_str()
            ),
        }
    }
}

/// A principal as a record holds it: the text a [`Principal`] is written as, which is
/// `token:<id>` for a token and `web_admin:<session>#<grant>` for the web admin, with
/// the session's 16 hex digits and the grant's id.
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
    fn the_web_admin_is_recorded_by_the_session_shown_and_the_grant_id() {
        let session = SessionHash::of_session_id("a session");
        let grant = GrantId::for_a_test("0123456789abcdef");
        let web = Principal::WebAdmin(WebAdmin {
            session: session.clone(),
            grant,
        });
        let recorded = RecordedPrincipal::from(&web);
        assert_eq!(
            recorded.as_str(),
            format!("web_admin:{}#0123456789abcdef", session.shown())
        );
        assert_eq!(session.shown().len(), 16);
        assert!(!recorded.as_str().contains(session.as_str()));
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
