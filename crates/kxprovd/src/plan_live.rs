//! Live PBX base re-read for DiffHash verification (v2.6 F1).

use crate::config::Config;
use crate::plan_store::{diff_hash_with_live_table, PlanError, PlanRecord, PlanStore};
use crate::transport::open;
use kxprov_api::{DiffHash, PlanId, Profile};
use thiserror::Error;

/// Why the records a plan was made against could not be shown to be the phone
/// system's records as they are now. Only [`LiveBaseError::Changed`] says that they
/// differ; every other variant is a refusal of the plan or a fault on the way to the
/// phone system, and says nothing of its records.
#[derive(Debug, Error)]
pub enum LiveBaseError {
    /// The plan store refused the plan, or failed.
    #[error("plan: {0}")]
    Plan(#[from] PlanError),
    /// The line to the phone system did not open.
    #[error("transport: {0}")]
    Transport(String),
    /// The phone system did not sign on, or did not give the table.
    #[error("protocol: {0}")]
    Protocol(#[source] kxtd1232::Error),
    /// The phone system gave a table shorter than the records the plan writes.
    #[error("protocol: the table read is {got} bytes, and the plan writes up to byte {needed}")]
    ShortTable { needed: usize, got: usize },
    /// The phone system's records differ from those the plan was made against.
    #[error("the phone system's records changed since the plan was made")]
    Changed,
}

/// Reads the plan's table from the phone system and checks that the plan's hash, made
/// again over the records as they are now, is the hash it was made with.
///
/// # Errors
///
/// [`LiveBaseError::Plan`] where the store refuses or fails, or where `expected` is not
/// the plan's hash; [`LiveBaseError::Transport`] and [`LiveBaseError::Protocol`] where
/// the phone system could not be read; [`LiveBaseError::Changed`] where its records
/// are not those the plan was made against.
pub fn verify_live_diff_hash(
    config: &Config,
    port: &crate::port::DeviceArbiter,
    holder: &str,
    profile: Profile,
    plans: &PlanStore,
    plan_id: &PlanId,
    expected: &DiffHash,
) -> Result<(), LiveBaseError> {
    let rec = plans.get(plan_id)?;
    if rec.diff_hash != *expected {
        return Err(PlanError::DiffMismatch.into());
    }
    let transport = open(config, port, holder).map_err(LiveBaseError::Transport)?;
    let mut client = crate::transport::client(config, transport, kxtd1232::frame::Access::ReadOnly);
    crate::transport::login(&mut client, &config.password).map_err(LiveBaseError::Protocol)?;
    let table = client
        .read_table(rec.table)
        .map_err(LiveBaseError::Protocol)?;
    crate::discard::end_kxtd_session_binary(&mut client);
    let live = the_live_hash(profile, &rec, &table)?;
    if live != rec.diff_hash {
        return Err(LiveBaseError::Changed);
    }
    Ok(())
}

/// The plan's hash, made again over `table` as the phone system gave it.
///
/// # Errors
///
/// [`LiveBaseError::ShortTable`] where `table` is shorter than the records the plan
/// writes.
fn the_live_hash(
    profile: Profile,
    rec: &PlanRecord,
    table: &[u8],
) -> Result<DiffHash, LiveBaseError> {
    let needed = bytes_written_up_to(rec);
    if table.len() < needed {
        return Err(LiveBaseError::ShortTable {
            needed,
            got: table.len(),
        });
    }
    Ok(diff_hash_with_live_table(profile, rec, table)?)
}

/// How far into its table the plan's writes reach, in bytes: a table read shorter than
/// this is not the table the plan was made against.
fn bytes_written_up_to(rec: &PlanRecord) -> usize {
    rec.writes
        .iter()
        .map(|w| {
            usize::from(w.record)
                .saturating_mul(rec.record_size)
                .saturating_add(2 * usize::from(w.word))
                .saturating_add(w.new.len())
        })
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{bytes_written_up_to, the_live_hash, LiveBaseError};
    use crate::plan_store::{PlanRecord, StoredWrite};
    use kxprov_api::{DiffHash, PlanId, Profile, TokenId};

    #[test]
    fn a_plan_reaches_as_far_as_its_furthest_write() {
        let write = |record, word, new: &[u8]| StoredWrite {
            table: 0x24,
            record,
            word,
            base: vec![0; new.len()],
            new: new.to_vec(),
        };
        let mut rec = PlanRecord {
            id: PlanId::from_bytes([1; 16]),
            diff_hash: DiffHash("h".into()),
            profile: Profile::Test,
            creator_token: TokenId("t".into()),
            created_at_ms: 0,
            expires_at_ms: 0,
            table: 0x24,
            record_size: 32,
            writes: vec![write(2, 3, b"ab"), write(1, 0, b"abcd")],
            diff: Vec::new(),
            applied_at_ms: None,
        };
        assert_eq!(bytes_written_up_to(&rec), 2 * 32 + 2 * 3 + 2);

        let whole = vec![0u8; 2 * 32 + 2 * 3 + 2];
        assert!(the_live_hash(Profile::Test, &rec, &whole).is_ok());
        let short = &whole[..whole.len() - 1];
        assert!(
            matches!(
                the_live_hash(Profile::Test, &rec, short),
                Err(LiveBaseError::ShortTable {
                    needed: 72,
                    got: 71
                })
            ),
            "a table read short is the phone system's fault, and no plan's hash"
        );
        rec.writes.clear();
        assert_eq!(bytes_written_up_to(&rec), 0);
    }
}
