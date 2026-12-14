//! Immutable server-side plans (v2.3 §5b F7): random PlanId, canonical DiffHash, token-bound.

use kxprov_api::{diff_hash, CanonicalPlan, CanonicalWrite, PLAN_EXPIRY_SECS};
use kxprov_api::{DiffHash, PlanId, Profile, TokenId};
use kxtd1232::plan::{ChunkWrite, WritePlan};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlanError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("plan not found")]
    NotFound,
    #[error("plan expired")]
    Expired,
    #[error("plan id mismatch")]
    IdMismatch,
    #[error("diff hash mismatch")]
    DiffMismatch,
    #[error("token mismatch")]
    TokenMismatch,
    #[error("random plan id")]
    Random,
    #[error("plan already applied")]
    AlreadyApplied,
    /// The plan is of another profile than the one its apply runs under.
    #[error("plan profile mismatch")]
    ProfileMismatch,
}

/// One write of a stored plan. Its `Debug` prints the length, never the bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredWrite {
    pub table: u8,
    pub record: u16,
    pub word: u16,
    pub base: Vec<u8>,
    pub new: Vec<u8>,
}

impl StoredWrite {
    /// Where in its table this write starts, in bytes, for records of `record_size`.
    pub fn start_in(&self, record_size: usize) -> usize {
        usize::from(self.record)
            .saturating_mul(record_size)
            .saturating_add(2 * usize::from(self.word))
    }

    /// Where in its table this write ends, in bytes, for records of `record_size`. A
    /// table shorter than this is not one the write can be checked against.
    pub fn end_in(&self, record_size: usize) -> usize {
        self.start_in(record_size).saturating_add(self.new.len())
    }
}

impl From<&ChunkWrite> for StoredWrite {
    fn from(w: &ChunkWrite) -> Self {
        Self {
            table: w.table,
            record: w.record,
            word: w.word,
            base: w.base.clone(),
            new: w.new.clone(),
        }
    }
}

/// A stored plan. Its `Debug` prints neither its writes' bytes nor its salt.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRecord {
    pub id: PlanId,
    pub diff_hash: DiffHash,
    pub profile: Profile,
    pub creator_token: TokenId,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub table: u8,
    pub record_size: usize,
    pub writes: Vec<StoredWrite>,
    pub diff: Vec<String>,
    #[serde(default)]
    pub applied_at_ms: Option<u64>,
    /// Where the applies of the write log stood when the plan was made, so that its
    /// status reads the log and the apply audit back to there and no further. Absent in
    /// a plan made before this was recorded, and where the log could not be read then:
    /// the status of such a plan reads both whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_log_floor: Option<crate::write_log::WriteLogFloor>,
    /// The random salt of a plan of a secret table, hashed into its diff hash. Absent
    /// for every other plan, and in a plan made before salts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    /// Whether the bytes of the plan's writes were zeroed. A plan of a secret table is
    /// scrubbed once its apply ends, and once it expires; it can then never be applied.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scrubbed: bool,
}

impl std::fmt::Debug for StoredWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredWrite")
            .field("table", &self.table)
            .field("record", &self.record)
            .field("word", &self.word)
            .field("len", &self.new.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PlanRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanRecord")
            .field("id", &self.id)
            .field("diff_hash", &self.diff_hash)
            .field("profile", &self.profile)
            .field("creator_token", &self.creator_token)
            .field("created_at_ms", &self.created_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("table", &self.table)
            .field("record_size", &self.record_size)
            .field("writes", &self.writes)
            .field("diff", &self.diff)
            .field("applied_at_ms", &self.applied_at_ms)
            .field("write_log_floor", &self.write_log_floor)
            .field("salted", &self.salt.is_some())
            .field("scrubbed", &self.scrubbed)
            .finish()
    }
}

impl PlanRecord {
    /// Whether the plan writes a table of passwords or codes.
    pub fn is_secret(&self) -> bool {
        kxtd1232::tables::is_secret_table(self.table)
    }
}

/// The mode of the plans directory: its files hold the bytes a plan will write.
pub const PLANS_DIR_MODE: u32 = 0o700;

#[derive(Clone)]
pub struct PlanStore {
    dir: PathBuf,
    /// Held across each read-modify-write of a plan file, so that the sweep, which runs
    /// beside the worker, cannot write back a copy read before `mark_applied` wrote.
    rewrite: std::sync::Arc<std::sync::Mutex<()>>,
}

/// How often the daemon looks for expired plans of secret tables to scrub.
pub const PLAN_SWEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

impl PlanStore {
    /// The store in `dir`, made if it is not there. The directory is set to
    /// [`PLANS_DIR_MODE`] whatever the umask, and whatever it was before.
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(PLANS_DIR_MODE))?;
        Ok(Self {
            dir,
            rewrite: std::sync::Arc::default(),
        })
    }

    fn path(&self, id: &PlanId) -> PathBuf {
        self.dir.join(format!("{}.json", id.as_str()))
    }

    pub fn put(
        &self,
        profile: Profile,
        creator: &TokenId,
        snap: &PlanSnapshot,
        now_ms: u64,
    ) -> Result<PlanRecord, PlanError> {
        self.put_with_floor(profile, creator, snap, now_ms, None)
    }

    /// As [`PlanStore::put`], for a plan whose write log stood at `write_log_floor`
    /// when it was made.
    ///
    /// # Errors
    ///
    /// As [`PlanStore::put`].
    pub fn put_with_floor(
        &self,
        profile: Profile,
        creator: &TokenId,
        snap: &PlanSnapshot,
        now_ms: u64,
        write_log_floor: Option<crate::write_log::WriteLogFloor>,
    ) -> Result<PlanRecord, PlanError> {
        let id = PlanId::new_random().map_err(|_| PlanError::Random)?;
        let salt = if kxtd1232::tables::is_secret_table(snap.table) {
            Some(
                PlanId::new_random()
                    .map_err(|_| PlanError::Random)?
                    .as_str()
                    .to_owned(),
            )
        } else {
            None
        };
        let dh = compute_diff_hash(profile, snap, salt.as_deref());
        let rec = PlanRecord {
            id: id.clone(),
            diff_hash: dh,
            profile,
            creator_token: creator.clone(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + u64::from(PLAN_EXPIRY_SECS) * 1000,
            table: snap.table,
            record_size: snap.record_size,
            writes: snap.writes.clone(),
            diff: snap.diff.clone(),
            applied_at_ms: None,
            write_log_floor,
            salt,
            scrubbed: false,
        };
        let data = serde_json::to_vec_pretty(&rec)?;
        crate::atomic_write::write(&self.path(&id), &data)?;
        Ok(rec)
    }

    /// The plan `id`, read from its file.
    ///
    /// The id becomes the name of a file. A [`PlanId`] is 32 hex digits and nothing
    /// else, whoever made it, so the file is one in the plans directory.
    ///
    /// # Errors
    ///
    /// [`PlanError::NotFound`] where there is no such plan. The file's own failures,
    /// and [`PlanError::IdMismatch`] for a file that holds another plan.
    pub fn get(&self, id: &PlanId) -> Result<PlanRecord, PlanError> {
        let path = self.path(id);
        if !path.exists() {
            return Err(PlanError::NotFound);
        }
        let rec: PlanRecord = serde_json::from_slice(&std::fs::read(path)?)?;
        if rec.id != *id {
            return Err(PlanError::IdMismatch);
        }
        Ok(rec)
    }

    pub fn verify_for_apply(
        &self,
        id: &PlanId,
        expected: &DiffHash,
        profile: Profile,
        token: &TokenId,
        now_ms: u64,
    ) -> Result<PlanRecord, PlanError> {
        let rec = self.get(id)?;
        if now_ms >= rec.expires_at_ms {
            return Err(PlanError::Expired);
        }
        if rec.diff_hash != *expected {
            return Err(PlanError::DiffMismatch);
        }
        if rec.profile != profile {
            return Err(PlanError::ProfileMismatch);
        }
        if rec.creator_token != *token {
            return Err(PlanError::TokenMismatch);
        }
        if rec.applied_at_ms.is_some() {
            return Err(PlanError::AlreadyApplied);
        }
        if rec.scrubbed {
            return Err(PlanError::Expired);
        }
        let recomputed = compute_diff_hash(
            profile,
            &PlanSnapshot::from_record(&rec),
            rec.salt.as_deref(),
        );
        if recomputed != rec.diff_hash {
            return Err(PlanError::DiffMismatch);
        }
        Ok(rec)
    }

    pub fn mark_applied(&self, id: &PlanId, now_ms: u64) -> Result<(), PlanError> {
        let _held = self.hold();
        let mut rec = self.get(id)?;
        if rec.applied_at_ms.is_some() {
            return Err(PlanError::AlreadyApplied);
        }
        rec.applied_at_ms = Some(now_ms);
        if rec.is_secret() {
            scrub(&mut rec);
        }
        crate::atomic_write::write(&self.path(id), &serde_json::to_vec_pretty(&rec)?)?;
        Ok(())
    }

    /// Zeroes the bytes of plan `id` if it writes a secret table and is not scrubbed
    /// yet. Says whether it did. Its apply ended, or it is to be: it is never applied
    /// after this.
    ///
    /// # Errors
    ///
    /// As [`PlanStore::get`], and the file's own failures.
    pub fn scrub_secret(&self, id: &PlanId) -> Result<bool, PlanError> {
        let _held = self.hold();
        let mut rec = self.get(id)?;
        if !rec.is_secret() || rec.scrubbed {
            return Ok(false);
        }
        scrub(&mut rec);
        crate::atomic_write::write(&self.path(id), &serde_json::to_vec_pretty(&rec)?)?;
        Ok(true)
    }

    fn hold(&self) -> std::sync::MutexGuard<'_, ()> {
        self.rewrite
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Scrubs every plan of a secret table that is applied or expired at `now_ms` and
    /// not scrubbed yet. Run when the daemon starts and then at intervals. A file that
    /// cannot be read or written is logged, by name, and the sweep goes on. Gives how
    /// many it scrubbed.
    pub fn sweep_secret(&self, now_ms: u64) -> usize {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            tracing::warn!("plan sweep: the plans directory could not be read");
            return 0;
        };
        let mut scrubbed = 0;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(id) = path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<PlanId>().ok())
            else {
                continue;
            };
            let due = match self.get(&id) {
                Ok(rec) => {
                    rec.is_secret()
                        && !rec.scrubbed
                        && (rec.applied_at_ms.is_some() || now_ms >= rec.expires_at_ms)
                }
                Err(e) => {
                    tracing::warn!(plan = %id.as_str(), error = %e, "plan sweep: a plan could not be read");
                    false
                }
            };
            if due {
                match self.scrub_secret(&id) {
                    Ok(true) => scrubbed += 1,
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(plan = %id.as_str(), error = %e, "plan sweep: a plan could not be scrubbed");
                    }
                }
            }
        }
        scrubbed
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Zeroes the bytes a plan would write and the bytes it was made against, and drops its
/// salt: without it, the hash kept beside it can no longer check a guess.
fn scrub(rec: &mut PlanRecord) {
    for w in &mut rec.writes {
        w.base.iter_mut().for_each(|b| *b = 0);
        w.new.iter_mut().for_each(|b| *b = 0);
    }
    rec.salt = None;
    rec.scrubbed = true;
}

/// A plan as built. Its `Debug` prints no bytes: [`StoredWrite`]'s prints lengths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSnapshot {
    pub table: u8,
    pub record_size: usize,
    pub writes: Vec<StoredWrite>,
    pub diff: Vec<String>,
}

impl From<&WritePlan> for PlanSnapshot {
    fn from(p: &WritePlan) -> Self {
        Self {
            table: p.table,
            record_size: p.record_size,
            writes: p.writes.iter().map(StoredWrite::from).collect(),
            diff: p.diff(),
        }
    }
}

impl PlanSnapshot {
    fn from_record(rec: &PlanRecord) -> Self {
        Self {
            table: rec.table,
            record_size: rec.record_size,
            writes: rec.writes.clone(),
            diff: rec.diff.clone(),
        }
    }
}

/// Recompute DiffHash using live table bytes as write bases (v2.6 F1 apply gate).
pub fn diff_hash_with_live_table(
    profile: Profile,
    rec: &PlanRecord,
    table_image: &[u8],
) -> Result<DiffHash, PlanError> {
    let writes: Vec<CanonicalWrite<'_>> = rec
        .writes
        .iter()
        .map(|w| {
            let start = w.start_in(rec.record_size);
            let end = w.end_in(rec.record_size);
            if end > table_image.len() {
                return Err(PlanError::DiffMismatch);
            }
            Ok(CanonicalWrite {
                table: w.table,
                record: w.record,
                word: w.word,
                base: &table_image[start..end],
                new: &w.new,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(diff_hash(&CanonicalPlan {
        profile,
        table: rec.table,
        record_size: rec.record_size,
        writes,
        salt: rec.salt.as_deref(),
    }))
}

/// The diff hash of `snap` under `profile`, with `salt` for a plan of a secret table.
pub fn compute_diff_hash(profile: Profile, snap: &PlanSnapshot, salt: Option<&str>) -> DiffHash {
    let writes: Vec<CanonicalWrite<'_>> = snap
        .writes
        .iter()
        .map(|w| CanonicalWrite {
            table: w.table,
            record: w.record,
            word: w.word,
            base: &w.base,
            new: &w.new,
        })
        .collect();
    diff_hash(&CanonicalPlan {
        profile,
        table: snap.table,
        record_size: snap.record_size,
        writes,
        salt,
    })
}

#[cfg(test)]
mod secret_plan_tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test setup failures should abort the test"
    )]

    use super::{compute_diff_hash, PlanSnapshot, PlanStore, StoredWrite, PLANS_DIR_MODE};
    use kxprov_api::{PlanId, Profile, TokenId};
    use std::os::unix::fs::PermissionsExt;

    /// A synthetic secret's encoding, to look for.
    const SECRET: [u8; 4] = [0x59, 0x37, 0x18, 0x40];

    fn snapshot(table: u8) -> PlanSnapshot {
        PlanSnapshot {
            table,
            record_size: 16,
            writes: vec![StoredWrite {
                table,
                record: 0,
                word: 4,
                base: vec![0; 4],
                new: SECRET.to_vec(),
            }],
            diff: vec!["user password: changed".into()],
        }
    }

    fn token() -> TokenId {
        TokenId("writer".into())
    }

    fn file_of(store: &PlanStore, id: &PlanId) -> Vec<u8> {
        std::fs::read(store.dir().join(format!("{}.json", id.as_str()))).unwrap()
    }

    /// Whether any array of numbers in the plan file holds the secret's bytes in a row.
    fn holds_secret(bytes: &[u8]) -> bool {
        fn arrays(v: &serde_json::Value, out: &mut Vec<Vec<u64>>) {
            match v {
                serde_json::Value::Array(items) => {
                    out.push(items.iter().filter_map(serde_json::Value::as_u64).collect());
                    items.iter().for_each(|i| arrays(i, out));
                }
                serde_json::Value::Object(map) => map.values().for_each(|i| arrays(i, out)),
                _ => {}
            }
        }
        let mut found = Vec::new();
        arrays(&serde_json::from_slice(bytes).unwrap(), &mut found);
        let want: Vec<u64> = SECRET.iter().map(|b| u64::from(*b)).collect();
        found
            .iter()
            .any(|a| a.windows(want.len()).any(|w| w == want.as_slice()))
    }

    #[test]
    fn a_secret_plan_is_salted_and_no_other_is() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PlanStore::new(tmp.path().join("plans")).unwrap();
        let secret = store
            .put(Profile::Sim, &token(), &snapshot(0x14), 0)
            .unwrap();
        let salt = secret.salt.clone().unwrap();
        assert_eq!(salt.len(), 32);
        assert_ne!(
            secret.diff_hash,
            compute_diff_hash(Profile::Sim, &snapshot(0x14), None),
            "the salt is in the hash"
        );
        assert_eq!(
            secret.diff_hash,
            compute_diff_hash(Profile::Sim, &snapshot(0x14), Some(&salt))
        );
        let again = store
            .put(Profile::Sim, &token(), &snapshot(0x14), 0)
            .unwrap();
        assert_ne!(again.diff_hash, secret.diff_hash, "each plan its own salt");
        let shown = format!("{secret:?} {:?}", snapshot(0x14));
        assert!(!shown.contains(&salt), "{shown}");
        assert!(!shown.contains("89, 55"), "Debug prints no bytes: {shown}");

        let public = store
            .put(Profile::Sim, &token(), &snapshot(0x25), 0)
            .unwrap();
        assert!(public.salt.is_none());
        assert_eq!(
            public.diff_hash,
            compute_diff_hash(Profile::Sim, &snapshot(0x25), None),
            "the hash of a plan of any other table is as it was"
        );
    }

    #[test]
    fn a_secret_plan_is_scrubbed_once_applied_and_never_applied_again() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PlanStore::new(tmp.path().join("plans")).unwrap();
        let rec = store
            .put(Profile::Sim, &token(), &snapshot(0x14), 0)
            .unwrap();
        assert!(holds_secret(&file_of(&store, &rec.id)), "the test finds it");
        store.mark_applied(&rec.id, 1).unwrap();
        let after = store.get(&rec.id).unwrap();
        assert!(after.scrubbed);
        assert!(after.salt.is_none(), "the salt goes with the bytes");
        assert!(after.writes.iter().all(|w| w.new.iter().all(|b| *b == 0)));
        assert!(!holds_secret(&file_of(&store, &rec.id)));

        let public = store
            .put(Profile::Sim, &token(), &snapshot(0x25), 0)
            .unwrap();
        store.mark_applied(&public.id, 1).unwrap();
        assert!(
            !store.get(&public.id).unwrap().scrubbed,
            "only secret plans"
        );
    }

    #[test]
    fn a_scrubbed_plan_is_refused_for_apply() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PlanStore::new(tmp.path().join("plans")).unwrap();
        let rec = store
            .put(Profile::Sim, &token(), &snapshot(0x14), 0)
            .unwrap();
        assert!(store.scrub_secret(&rec.id).unwrap());
        assert!(!store.scrub_secret(&rec.id).unwrap(), "once");
        assert!(matches!(
            store.verify_for_apply(&rec.id, &rec.diff_hash, Profile::Sim, &token(), 1),
            Err(super::PlanError::Expired)
        ));
    }

    #[test]
    fn the_sweep_scrubs_expired_and_applied_secret_plans_only() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PlanStore::new(tmp.path().join("plans")).unwrap();
        let live = store
            .put(Profile::Sim, &token(), &snapshot(0x14), 1_000_000)
            .unwrap();
        let old = store
            .put(Profile::Sim, &token(), &snapshot(0x14), 0)
            .unwrap();
        let public_old = store
            .put(Profile::Sim, &token(), &snapshot(0x25), 0)
            .unwrap();
        let now = old.expires_at_ms;
        assert_eq!(store.sweep_secret(now), 1);
        assert!(store.get(&old.id).unwrap().scrubbed);
        assert!(!store.get(&live.id).unwrap().scrubbed);
        assert!(!store.get(&public_old.id).unwrap().scrubbed);
        assert!(!holds_secret(&file_of(&store, &old.id)));
        assert_eq!(store.sweep_secret(now), 0, "nothing left to do");
    }

    /// The umask is the process's, so the test under a permissive umask is in the
    /// `secret_leaks` test binary, which runs alone. Here: a directory that was open is
    /// made private.
    #[test]
    fn the_plans_directory_is_made_private_whatever_it_was() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("plans");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        PlanStore::new(dir.clone()).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, PLANS_DIR_MODE);
    }
}
