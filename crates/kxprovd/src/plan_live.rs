//! Live PBX base re-read for DiffHash verification (v2.6 F1).

use crate::config::Config;
use crate::plan_store::{diff_hash_with_live_table, PlanError, PlanStore};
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
    let live = diff_hash_with_live_table(profile, &rec, &table)?;
    if live != rec.diff_hash {
        return Err(LiveBaseError::Changed);
    }
    Ok(())
}
