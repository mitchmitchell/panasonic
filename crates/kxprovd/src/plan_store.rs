//! Immutable server-side plans (v2.3 §5b F7): random PlanId, canonical DiffHash, token-bound.

use kxprov_api::{diff_hash, CanonicalPlan, CanonicalWrite, PLAN_EXPIRY_SECS, PLAN_ID_PREFIX_LEN};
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
    #[error("ambiguous plan prefix")]
    AmbiguousPrefix,
    #[error("invalid plan ref")]
    InvalidRef,
    #[error("plan already applied")]
    AlreadyApplied,
    /// The plan is of another profile than the one its apply runs under.
    #[error("plan profile mismatch")]
    ProfileMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

#[derive(Clone)]
pub struct PlanStore {
    dir: PathBuf,
}

impl PlanStore {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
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
        let dh = compute_diff_hash(profile, snap);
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
        let recomputed = compute_diff_hash(profile, &PlanSnapshot::from_record(&rec));
        if recomputed != rec.diff_hash {
            return Err(PlanError::DiffMismatch);
        }
        Ok(rec)
    }

    pub fn mark_applied(&self, id: &PlanId, now_ms: u64) -> Result<(), PlanError> {
        let mut rec = self.get(id)?;
        if rec.applied_at_ms.is_some() {
            return Err(PlanError::AlreadyApplied);
        }
        rec.applied_at_ms = Some(now_ms);
        crate::atomic_write::write(&self.path(id), &serde_json::to_vec_pretty(&rec)?)?;
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn list_plan_ids(&self) -> Result<Vec<PlanId>, PlanError> {
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Some(Ok(id)) = name.strip_suffix(".json").map(str::parse) {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    /// Resolve full plan id or 8-hex prefix (v2.7 F1).
    pub fn resolve_plan_ref(&self, plan_ref: &str) -> Result<PlanId, PlanError> {
        let plan_ref = plan_ref.trim();
        if let Ok(id) = plan_ref.to_ascii_lowercase().parse::<PlanId>() {
            self.get(&id)?;
            return Ok(id);
        }
        if plan_ref.len() != PLAN_ID_PREFIX_LEN || !plan_ref.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(PlanError::InvalidRef);
        }
        let prefix = plan_ref.to_ascii_lowercase();
        let matches: Vec<PlanId> = self
            .list_plan_ids()?
            .into_iter()
            .filter(|id| id.as_str().starts_with(&prefix))
            .collect();
        match matches.len() {
            0 => Err(PlanError::NotFound),
            1 => Ok(matches[0].clone()),
            _ => Err(PlanError::AmbiguousPrefix),
        }
    }
}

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
    }))
}

pub fn compute_diff_hash(profile: Profile, snap: &PlanSnapshot) -> DiffHash {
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
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod resolve_tests {
    use super::*;
    use kxprov_api::TokenId;

    fn a_stored_plan(store: &PlanStore) -> Result<PlanRecord, PlanError> {
        let snap = PlanSnapshot {
            table: 0x24,
            record_size: 34,
            writes: Vec::new(),
            diff: Vec::new(),
        };
        store.put(Profile::Test, &TokenId("writer".into()), &snap, 1_000)
    }

    #[test]
    fn a_reference_that_is_no_plan_id_and_no_prefix_of_one_is_refused(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = PlanStore::new(dir.path().join("plans"))?;
        let stored = a_stored_plan(&store)?;
        std::fs::write(
            dir.path().join("outside.json"),
            serde_json::to_vec_pretty(&stored)?,
        )?;
        let whole = stored.id.as_str();

        for not_a_reference in [
            "../outside",
            "../nothing-there",
            "",
            &whole[..7],
            &whole[..9],
            &format!("{whole}/"),
            &format!("./{whole}"),
        ] {
            let refused = store.resolve_plan_ref(not_a_reference);
            assert!(
                matches!(refused, Err(PlanError::InvalidRef)),
                "{not_a_reference:?}: {refused:?}"
            );
        }
        for a_reference in [
            whole,
            &whole.to_ascii_uppercase(),
            &whole[..8],
            &format!(" {whole}\n"),
        ] {
            assert_eq!(
                store.resolve_plan_ref(a_reference)?,
                stored.id,
                "{a_reference:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_file_among_the_plans_that_no_plan_id_names_is_not_a_plan(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let plans = dir.path().join("plans");
        let store = PlanStore::new(plans.clone())?;
        let stored = a_stored_plan(&store)?;
        let whole = stored.id.as_str();
        let prefix = &whole[..8];
        for not_named_by_an_id in [
            format!("{prefix}.json"),
            format!("{prefix}-copy.json"),
            format!("{whole}-copy.json"),
            format!("{whole}0.json"),
            format!("{whole}.json.json"),
            format!("{}.json", whole.to_ascii_uppercase()),
        ] {
            std::fs::write(
                plans.join(not_named_by_an_id),
                serde_json::to_vec_pretty(&stored)?,
            )?;
        }

        assert_eq!(store.resolve_plan_ref(prefix)?, stored.id);

        let of_no_plan = PlanId::from_bytes([0x5c; 16]);
        std::fs::write(
            plans.join(format!("{}.json.json", of_no_plan.as_str())),
            serde_json::to_vec_pretty(&stored)?,
        )?;
        let by_its_start = store.resolve_plan_ref(&of_no_plan.as_str()[..8]);
        assert!(
            matches!(by_its_start, Err(PlanError::NotFound)),
            "a file that ends in `.json` twice is no plan's file: {by_its_start:?}"
        );
        Ok(())
    }

    #[test]
    fn ambiguous_prefix_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = PlanStore::new(dir.path().to_path_buf()).unwrap();
        for rest in [0x11, 0x22] {
            let mut bytes = [rest; 16];
            bytes[..4].fill(0xaa);
            let id = PlanId::from_bytes(bytes);
            let rec = PlanRecord {
                id: id.clone(),
                diff_hash: DiffHash("00".into()),
                profile: Profile::Sim,
                creator_token: TokenId("w".into()),
                created_at_ms: 0,
                expires_at_ms: 999_999,
                table: 0x24,
                record_size: 32,
                writes: vec![],
                diff: vec![],
                applied_at_ms: None,
                write_log_floor: None,
            };
            std::fs::write(
                dir.path().join(format!("{id}.json")),
                serde_json::to_vec(&rec).unwrap(),
            )
            .unwrap();
        }
        assert!(matches!(
            store.resolve_plan_ref("aaaaaaaa"),
            Err(PlanError::AmbiguousPrefix)
        ));
    }
}
