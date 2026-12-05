//! The backup store with headerless wire images next to `.dbh` backups.

use kxprov_api::{
    DiffHash, OperationalMode, PlanId, Profile, TokenId, BACKUP_ID_HEX_DIGITS, DEFAULT_BACKUP_KEEP,
};
use kxprovd::apply::{run_apply, ApplyError, ApplyFailure, ApplyJob};
use kxprovd::backup::{
    image_from_wire, table_manifest, BackupError, BackupForWrite, BackupHeader, BackupImage,
    BackupLine, BackupMeta, BackupStore, HeaderSource, HeaderTail, Taken, DBH_EXTENSION,
    WIRE_EXTENSION,
};
use kxprovd::config::{profile_data_dir, Config, TransportKind};
use kxprovd::goliath::GoliathQueue;
use kxprovd::plan_store::PlanStore;
use kxprovd::restore::{plan_restore, RestoreRefused, RestoreRequest, RestoreScope};
use kxprovd::transition::{caller_id_wire_digest, verify_enter_production, TransitionError};
use kxprovd::transport::{device_arbiter, open};
use kxprovd::write_log::{WriteLog, WriteTarget};
use kxtd1232::dbh_image;
use kxtd1232::tables::TABLES;
use kxtd1232::wire_image;
use kxtd1232_sim::synthetic_db;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;
type Wire = HashMap<u8, Vec<u8>>;

const COPY_DEADLINE: Duration = Duration::from_secs(10);
const BETWEEN_LOOKS_AT_THE_COPY: Duration = Duration::from_millis(3);

/// How far apart the save helpers place the backups they save: wide enough for a test to
/// place one of its own between two of them.
const BETWEEN_PLACED_SAVES_MS: u64 = 1_000;

struct Fixture {
    tmp: tempfile::TempDir,
    config: Config,
    store: BackupStore,
    plans: PlanStore,
    goliath: GoliathQueue,
}

fn fixture() -> Result<Fixture, TestError> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().to_path_buf();
    let config = Config::sim_test(root.clone(), root.join("kxprovd.sock"), 1000);
    std::fs::create_dir_all(&config.data_dir)?;
    Ok(Fixture {
        store: BackupStore::new(root.join("backups"), Profile::Prod)?,
        plans: PlanStore::new(root.join("plans"))?,
        goliath: GoliathQueue::new(root.join("goliath"))?,
        config,
        tmp,
    })
}

fn db_marked(marker: u8) -> Result<Wire, TestError> {
    let mut db = synthetic_db();
    let first = TABLES.first().ok_or("no tables")?;
    let table = db.get_mut(&first.id).ok_or("first table absent")?;
    *table.first_mut().ok_or("first table empty")? = marker;
    Ok(db)
}

fn simulator_header_tail() -> Result<HeaderTail, TestError> {
    let fx = fixture()?;
    let port = device_arbiter(&fx.config);
    let simulator = open(&fx.config, &port, "job-header")?;
    let nothing_saved = BackupStore::new(fx.tmp.path().join("empty"), Profile::Prod)?;
    Ok(nothing_saved.pre_write_header_tail(&simulator)?)
}

/// The line an image of this kind comes from: the simulator saves its own header, and
/// only the serial line saves an image with no header or with the unit's.
fn line_of(image: &BackupImage) -> BackupLine {
    match image.header {
        BackupHeader::Simulator => BackupLine::Simulator,
        BackupHeader::None | BackupHeader::Unit => BackupLine::Serial,
    }
}

fn taken(image: &BackupImage, mode: OperationalMode) -> Taken {
    Taken {
        line: line_of(image),
        operational_mode: mode,
        profile: Profile::Prod,
    }
}

/// A time for a backup a save helper has just saved: later than every time given before
/// it, and long before any time the clock reads.
fn the_next_placed_ms() -> u64 {
    static PLACED_SO_FAR: AtomicU64 = AtomicU64::new(0);
    PLACED_SO_FAR.fetch_add(BETWEEN_PLACED_SAVES_MS, Ordering::Relaxed) + BETWEEN_PLACED_SAVES_MS
}

/// Writes the metadata of `saved` again as if its latest save had happened at `at_ms`,
/// and gives the metadata as it now reads. A test that needs one backup to be older than
/// another says so with a time, and none waits for the clock to move.
///
/// Only the latest save is moved. The store goes by the latest time among a backup's
/// saves, so an earlier save left at or after `at_ms` would still decide the backup's
/// place, and the saves would no longer be in the order they happened in. That is so
/// when the earlier save was not placed by a helper and has the clock's time. It is
/// refused, and nothing is written.
fn with_its_latest_save_at(saved: &BackupMeta, at_ms: u64) -> Result<BackupMeta, TestError> {
    let mut placed = saved.clone();
    placed.created_at_ms = at_ms;
    let (latest, earlier) = placed
        .saves
        .split_last_mut()
        .ok_or("the backup records no save")?;
    if let Some(not_before) = earlier.iter().find(|save| save.at_ms >= at_ms) {
        return Err(format!(
            "an earlier save of backup {} is at {} ms, which is not before {at_ms} ms",
            saved.id, not_before.at_ms
        )
        .into());
    }
    latest.at_ms = at_ms;
    std::fs::write(
        saved.path.with_extension("meta"),
        serde_json::to_vec_pretty(&placed)?,
    )?;
    Ok(placed)
}

/// Places `saved` after every backup a save helper has saved so far. Those times are in
/// the first minutes of 1970, so a backup saved after this one, at the clock's time, is
/// newer than it without the clock having to move in between.
fn placed_after_the_earlier_ones(saved: &BackupMeta) -> Result<BackupMeta, TestError> {
    with_its_latest_save_at(saved, the_next_placed_ms())
}

/// Saves a backup of `wire` in `store` as a daemon on `profile` would, and places it so
/// that the next one saved is newer.
fn save_under(
    store: &BackupStore,
    fx: &Fixture,
    wire: &Wire,
    header_tail: Option<&HeaderTail>,
    profile: Profile,
) -> Result<BackupMeta, TestError> {
    let image = image_from_wire(wire, header_tail)?;
    let meta = store.save_verified(
        &image,
        &fx.goliath,
        Taken {
            profile,
            ..taken(&image, OperationalMode::Production)
        },
    )?;
    placed_after_the_earlier_ones(&meta)
}

/// Rewrites the metadata of `saved` as a daemon from before the profile was recorded
/// wrote it: with no `profile` at all, and no record of its saves. Gives the metadata as
/// it now reads.
fn as_saved_before_the_profile_was_recorded(saved: &BackupMeta) -> Result<BackupMeta, TestError> {
    let meta_path = saved.path.with_extension("meta");
    let mut json: serde_json::Value = serde_json::from_slice(&std::fs::read(&meta_path)?)?;
    let fields = json.as_object_mut().ok_or("metadata is not an object")?;
    for from_a_later_version in ["profile", "saves"] {
        fields
            .remove(from_a_later_version)
            .ok_or_else(|| format!("the metadata recorded no {from_a_later_version}"))?;
    }
    std::fs::write(&meta_path, serde_json::to_vec_pretty(&json)?)?;
    Ok(BackupMeta {
        profile: None,
        saves: Vec::new(),
        ..saved.clone()
    })
}

fn save(
    fx: &Fixture,
    wire: &Wire,
    header_tail: Option<&HeaderTail>,
    mode: OperationalMode,
) -> Result<BackupMeta, TestError> {
    let image = image_from_wire(wire, header_tail)?;
    let meta = fx
        .store
        .save_verified(&image, &fx.goliath, taken(&image, mode))?;
    placed_after_the_earlier_ones(&meta)
}

fn save_headerless(fx: &Fixture, marker: u8) -> Result<BackupMeta, TestError> {
    save(fx, &db_marked(marker)?, None, OperationalMode::Testing)
}

fn with_extension(dir: &Path, extension: &str) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == extension) {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

fn mode_of(path: &Path) -> std::io::Result<u32> {
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
}

/// An apply of a plan that does not exist, behind `gate`. It can only be refused before
/// any write, and the refusal is what comes back. A failure that may have sent a write
/// comes back as a transport error that says so, which no test here expects.
fn apply_with_no_plan_behind(
    fx: &Fixture,
    profile: Profile,
    gate: &BackupForWrite,
) -> Result<usize, ApplyError> {
    let write_log = kxprovd::write_log::WriteLog::new(&fx.config.data_dir);
    let log = write_log
        .start_apply("job-test", profile, fx.config.transport.into())
        .map_err(|e| ApplyError::Transport(format!("no apply id: {e}")))?;
    run_apply(
        &fx.config,
        &device_arbiter(&fx.config),
        profile,
        &fx.plans,
        ApplyJob {
            job_id: "job-test",
            plan_id: &PlanId("0".repeat(32)),
            diff_hash: &DiffHash("0".repeat(64)),
            token: &TokenId("t".into()),
            backup: gate,
            log: &log,
        },
    )
    .map_err(|failure| match failure {
        ApplyFailure::NothingSent(refused) => refused,
        ApplyFailure::RolledBack(failed) | ApplyFailure::MayHaveSent(failed) => {
            ApplyError::Transport(format!("an apply with no plan sent a write: {failed}"))
        }
    })
}

/// An apply of a plan that does not exist, as a job runs it: the gate is asked, and the
/// apply runs behind its answer.
fn apply_with_no_plan(fx: &Fixture, profile: Profile) -> Result<usize, ApplyError> {
    let gate = fx
        .store
        .require_backup_for_write(profile, fx.config.transport)?;
    apply_with_no_plan_behind(fx, profile, &gate)
}

#[test]
fn a_headerless_image_is_a_private_wire_file_with_every_table_in_its_manifest() -> TestResult {
    let fx = fixture()?;
    let db = synthetic_db();
    let meta = save(&fx, &db, None, OperationalMode::Testing)?;

    assert_eq!(meta.header, BackupHeader::None);
    assert_eq!(meta.tables, table_manifest(&db)?);
    assert_eq!(meta.tables.len(), TABLES.len());
    assert_eq!(
        meta.path.extension().and_then(|e| e.to_str()),
        Some(WIRE_EXTENSION)
    );
    assert_eq!(mode_of(&meta.path)?, 0o600);
    assert_eq!(
        mode_of(&fx.store.dir().join(format!("{}.meta", meta.id)))?,
        0o600
    );
    assert!(with_extension(fx.store.dir(), DBH_EXTENSION)?.is_empty());

    let saved = std::fs::read(&meta.path)?;
    assert_eq!(meta.bytes, saved.len() as u64);
    let read_back: Wire = wire_image::decode(&saved)?.into_iter().collect();
    assert_eq!(read_back, db);
    assert_eq!(fx.store.list()?, vec![meta]);
    Ok(())
}

#[test]
fn a_backup_with_a_header_is_a_private_dbh_file_with_the_same_manifest() -> TestResult {
    let fx = fixture()?;
    let db = synthetic_db();
    let tail = simulator_header_tail()?;
    let meta = save(&fx, &db, Some(&tail), OperationalMode::Testing)?;

    assert_eq!(meta.header, BackupHeader::Simulator);
    assert_eq!(meta.tables, table_manifest(&db)?);
    assert_eq!(
        meta.path.extension().and_then(|e| e.to_str()),
        Some(DBH_EXTENSION)
    );
    assert_eq!(mode_of(&meta.path)?, 0o600);
    assert!(with_extension(fx.store.dir(), WIRE_EXTENSION)?.is_empty());
    assert_eq!(fx.store.header_tail_from_backup(TransportKind::Sim)?, tail);
    Ok(())
}

#[test]
fn with_only_headerless_backups_the_gate_goes_by_the_line_and_not_by_the_header() -> TestResult {
    let fx = fixture()?;
    let first = save_headerless(&fx, 1)?;
    save_headerless(&fx, 2)?;
    assert_eq!(first.line, Some(BackupLine::Serial));
    assert_eq!(fx.config.transport, TransportKind::Sim);

    fx.store
        .require_backup_for_write(Profile::Prod, TransportKind::Serial)?;
    let on_the_simulator = fx
        .store
        .require_backup_for_write(Profile::Prod, TransportKind::Sim);
    assert!(
        matches!(on_the_simulator, Err(BackupError::NoSimulatorBackup)),
        "{on_the_simulator:?}"
    );
    let prod_apply = apply_with_no_plan(&fx, Profile::Prod);
    assert!(
        matches!(
            prod_apply,
            Err(ApplyError::Backup(BackupError::NoSimulatorBackup))
        ),
        "{prod_apply:?}"
    );

    for profile in [Profile::Test, Profile::Sim] {
        for line in [TransportKind::Sim, TransportKind::Serial] {
            fx.store.require_backup_for_write(profile, line)?;
        }
        let apply = apply_with_no_plan(&fx, profile);
        assert!(
            matches!(apply, Err(ApplyError::Plan(_))),
            "{profile:?}: no backup is needed off the prod profile, so only the missing plan \
             stops it: {apply:?}"
        );
    }
    assert!(matches!(
        fx.store.header_tail_from_backup(TransportKind::Sim),
        Err(BackupError::HeaderlessOnly)
    ));
    Ok(())
}

#[test]
fn with_no_backup_at_all_only_the_prod_profile_refuses_a_write() -> TestResult {
    let fx = fixture()?;
    assert!(matches!(
        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim),
        Err(BackupError::NoBackupForWrite)
    ));
    assert!(matches!(
        apply_with_no_plan(&fx, Profile::Prod),
        Err(ApplyError::Backup(BackupError::NoBackupForWrite))
    ));
    fx.store
        .require_backup_for_write(Profile::Sim, TransportKind::Sim)?;
    assert!(matches!(
        apply_with_no_plan(&fx, Profile::Sim),
        Err(ApplyError::Plan(_))
    ));
    Ok(())
}

#[test]
fn a_newer_headerless_backup_never_becomes_the_header_source() -> TestResult {
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    let with_header = save(&fx, &db_marked(1)?, Some(&tail), OperationalMode::Testing)?;
    let newer = save_headerless(&fx, 2)?;
    let newest = save_headerless(&fx, 3)?;

    let listed: Vec<String> = fx.store.list()?.into_iter().map(|meta| meta.id).collect();
    assert_eq!(listed, [newest.id, newer.id, with_header.id]);
    assert_eq!(fx.store.header_tail_from_backup(TransportKind::Sim)?, tail);
    fx.store
        .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
    Ok(())
}

#[test]
fn a_headerless_production_backup_still_supplies_the_caller_id_digest() -> TestResult {
    let fx = fixture()?;
    assert_eq!(
        fx.store
            .latest_prod_caller_id_digest(TransportKind::Serial)?,
        None
    );
    let mut other_numbers = db_marked(2)?;
    let table = other_numbers.get_mut(&0x24).ok_or("no table 0x24")?;
    *table.first_mut().ok_or("table 0x24 is empty")? ^= 0x01;
    let production = save(&fx, &db_marked(1)?, None, OperationalMode::Production)?;
    let testing = save(&fx, &other_numbers, None, OperationalMode::Testing)?;
    assert_ne!(testing.caller_id_digest, production.caller_id_digest);

    assert_eq!(
        fx.store
            .latest_prod_caller_id_digest(TransportKind::Serial)?,
        Some(caller_id_wire_digest(&db_marked(1)?)?),
        "of the Production backup, though the Testing one is newer"
    );
    fx.store
        .require_backup_for_write(Profile::Prod, TransportKind::Serial)?;
    assert!(matches!(
        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim),
        Err(BackupError::NoSimulatorBackup)
    ));
    Ok(())
}

/// A Production backup recorded as taken on the fixture's own line, whatever kind of
/// image it is, so that the fixture's switch to Production looks at it.
fn save_production(
    fx: &Fixture,
    wire: &Wire,
    header_tail: Option<&HeaderTail>,
) -> Result<BackupMeta, TestError> {
    let image = image_from_wire(wire, header_tail)?;
    let meta = fx.store.save_verified(
        &image,
        &fx.goliath,
        Taken {
            line: fx.config.transport.into(),
            operational_mode: OperationalMode::Production,
            profile: Profile::Prod,
        },
    )?;
    placed_after_the_earlier_ones(&meta)
}

#[test]
fn the_caller_id_digest_is_of_the_two_tables_only_whichever_kind_of_backup() -> TestResult {
    use sha2::{Digest, Sha256};
    let db = synthetic_db();
    let caller_id_numbers = db.get(&0x24).ok_or("no table 0x24")?;
    let caller_id_names = db.get(&0x25).ok_or("no table 0x25")?;
    let of_the_tables = hex::encode(Sha256::digest(
        [caller_id_numbers.as_slice(), caller_id_names.as_slice()].concat(),
    ));
    assert_eq!(caller_id_wire_digest(&db)?, of_the_tables);

    let tail = simulator_header_tail()?;
    for header_tail in [None, Some(&tail)] {
        let fx = fixture()?;
        let meta = save_production(&fx, &db, header_tail)?;
        assert_eq!(
            meta.caller_id_digest.as_deref(),
            Some(of_the_tables.as_str())
        );
        assert_ne!(
            meta.caller_id_digest.as_deref(),
            Some(meta.sha256.as_str()),
            "the digest is not of the image"
        );
    }

    let mut short = db.clone();
    short.entry(0x25).and_modify(|bytes| {
        bytes.pop();
    });
    let mut missing = db;
    missing.remove(&0x24);
    assert!(caller_id_wire_digest(&short).is_err());
    assert!(caller_id_wire_digest(&missing).is_err());
    Ok(())
}

#[test]
fn the_switch_to_production_passes_on_a_headerless_production_backup_alone() -> TestResult {
    let fx = fixture()?;
    let port = device_arbiter(&fx.config);
    assert!(matches!(
        verify_enter_production(&fx.config, &port, &fx.store),
        Err(TransitionError::NoDigest)
    ));

    let headerless = save_production(&fx, &synthetic_db(), None)?;
    assert_eq!(headerless.header, BackupHeader::None);
    verify_enter_production(&fx.config, &port, &fx.store)?;
    assert_eq!(
        fx.store
            .latest_prod_caller_id_digest(TransportKind::Serial)?,
        None,
        "it was taken on the fixture's line, and gives no digest for the other"
    );

    let mut other_numbers = synthetic_db();
    let table = other_numbers.get_mut(&0x24).ok_or("no table 0x24")?;
    *table.first_mut().ok_or("table 0x24 is empty")? ^= 0x01;
    save_production(&fx, &other_numbers, None)?;
    assert!(matches!(
        verify_enter_production(&fx.config, &port, &fx.store),
        Err(TransitionError::Mismatch)
    ));
    Ok(())
}

#[test]
fn metadata_written_before_the_header_was_recorded_reads_as_the_simulators() -> TestResult {
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    let image = image_from_wire(&synthetic_db(), Some(&tail))?;
    let sha256 = hex::encode(Sha256::digest(&image.bytes));
    let id = sha256.get(..BACKUP_ID_HEX_DIGITS).ok_or("a short hash")?;
    let path = fx.store.dir().join(format!("{id}.dbh"));
    std::fs::write(&path, &image.bytes)?;
    let old = serde_json::json!({
        "id": id,
        "created_at_ms": 1,
        "bytes": image.bytes.len(),
        "sha256": sha256,
        "path": path,
    });
    std::fs::write(fx.store.dir().join(format!("{id}.meta")), old.to_string())?;

    let listed = fx.store.list()?;
    let [meta] = listed.as_slice() else {
        return Err(format!("expected one backup, found {}", listed.len()).into());
    };
    assert_eq!(meta.header, BackupHeader::Simulator);
    assert!(meta.tables.is_empty());
    assert_eq!(meta.line, None);
    assert_eq!(meta.taken_on(), BackupLine::Simulator);
    fx.store
        .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
    assert_eq!(fx.store.header_tail_from_backup(TransportKind::Sim)?, tail);
    assert!(matches!(
        fx.store.header_tail_from_backup(TransportKind::Serial),
        Err(BackupError::NoUnitHeader)
    ));
    assert!(matches!(
        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Serial),
        Err(BackupError::NoSerialBackup)
    ));
    Ok(())
}

#[test]
fn an_apply_is_refused_on_prod_once_the_only_backups_image_is_gone_or_changed() -> TestResult {
    let tail = simulator_header_tail()?;
    for damage in [None, Some(b"not the image".as_slice())] {
        let fx = fixture()?;
        let saved = save(
            &fx,
            &synthetic_db(),
            Some(&tail),
            OperationalMode::Production,
        )?;
        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
        assert!(
            matches!(
                apply_with_no_plan(&fx, Profile::Prod),
                Err(ApplyError::Plan(_))
            ),
            "with its backup whole, an apply gets as far as its plan"
        );

        match damage {
            None => std::fs::remove_file(&saved.path)?,
            Some(other) => std::fs::write(&saved.path, other)?,
        }
        assert!(
            matches!(
                apply_with_no_plan(&fx, Profile::Prod),
                Err(ApplyError::Backup(BackupError::NoBackupForWrite))
            ),
            "{damage:?}"
        );
        assert!(fx.store.list()?.is_empty(), "{damage:?}");
    }
    Ok(())
}

#[test]
fn the_switch_to_production_looks_only_at_backups_of_the_daemons_own_line() -> TestResult {
    let fx = fixture()?;
    let port = device_arbiter(&fx.config);
    let tail = simulator_header_tail()?;
    let on_the_simulator = save(
        &fx,
        &synthetic_db(),
        Some(&tail),
        OperationalMode::Production,
    )?;
    assert_eq!(on_the_simulator.line, Some(BackupLine::Simulator));
    assert_eq!(fx.config.transport, TransportKind::Sim);
    verify_enter_production(&fx.config, &port, &fx.store)?;

    let mut on_a_serial_line = fx.config.clone();
    on_a_serial_line.transport = TransportKind::Serial;
    let refused = verify_enter_production(&on_a_serial_line, &port, &fx.store);
    assert!(
        matches!(refused, Err(TransitionError::NoDigest)),
        "a daemon on a serial line has no backup of its own line here, and says so before \
         it opens the line: {refused:?}"
    );
    Ok(())
}

#[test]
fn the_switch_to_production_takes_no_digest_from_metadata_that_records_another() -> TestResult {
    let fx = fixture()?;
    let port = device_arbiter(&fx.config);
    let saved = save_production(&fx, &synthetic_db(), None)?;
    verify_enter_production(&fx.config, &port, &fx.store)?;
    let meta_path = fx.store.dir().join(format!("{}.meta", saved.id));

    let records_another = BackupMeta {
        caller_id_digest: Some("0".repeat(64)),
        ..saved.clone()
    };
    std::fs::write(&meta_path, serde_json::to_vec_pretty(&records_another)?)?;
    assert!(fx.store.list()?.is_empty(), "the image is untouched");
    assert_eq!(
        fx.store.latest_prod_caller_id_digest(fx.config.transport)?,
        None
    );
    assert!(matches!(
        verify_enter_production(&fx.config, &port, &fx.store),
        Err(TransitionError::NoDigest)
    ));

    let records_none = BackupMeta {
        caller_id_digest: None,
        ..saved
    };
    std::fs::write(&meta_path, serde_json::to_vec_pretty(&records_none)?)?;
    verify_enter_production(&fx.config, &port, &fx.store)?;
    Ok(())
}

#[test]
fn the_switch_to_production_says_so_when_the_backup_directory_cannot_be_read() -> TestResult {
    let fx = fixture()?;
    let port = device_arbiter(&fx.config);
    save_production(&fx, &synthetic_db(), None)?;
    verify_enter_production(&fx.config, &port, &fx.store)?;

    std::fs::remove_dir_all(fx.store.dir())?;
    std::fs::write(fx.store.dir(), b"not a directory")?;

    let looked_up = fx.store.latest_prod_caller_id_digest(fx.config.transport);
    assert!(
        matches!(looked_up, Err(BackupError::Io(_))),
        "{looked_up:?}"
    );
    let refused = verify_enter_production(&fx.config, &port, &fx.store);
    assert!(
        matches!(refused, Err(TransitionError::Backup(BackupError::Io(_)))),
        "a directory that cannot be read is not a directory with no Production backup: \
         {refused:?}"
    );
    Ok(())
}

#[test]
fn the_switch_to_production_says_so_when_the_latest_image_does_not_decode() -> TestResult {
    let fx = fixture()?;
    let port = device_arbiter(&fx.config);
    let tail = simulator_header_tail()?;
    let older = save_production(&fx, &synthetic_db(), Some(&tail))?;
    verify_enter_production(&fx.config, &port, &fx.store)?;

    let written_on = last_byte_written_over(&std::fs::read(&older.path)?)?;
    assert!(dbh_image::tables(&written_on).is_err());
    let sha256 = hex::encode(Sha256::digest(&written_on));
    let id = sha256
        .get(..BACKUP_ID_HEX_DIGITS)
        .ok_or("a short hash")?
        .to_string();
    let path = fx.store.dir().join(format!("{id}.dbh"));
    std::fs::write(&path, &written_on)?;
    let latest = BackupMeta {
        id: id.clone(),
        created_at_ms: older.created_at_ms + 1,
        bytes: u64::try_from(written_on.len())?,
        sha256,
        tables_sha256: None,
        path: path.clone(),
        caller_id_digest: None,
        operational_mode: Some(OperationalMode::Production),
        header: BackupHeader::Simulator,
        tables: Vec::new(),
        line: None,
        profile: None,
        saves: Vec::new(),
    };
    std::fs::write(
        fx.store.dir().join(format!("{id}.meta")),
        serde_json::to_vec_pretty(&latest)?,
    )?;

    let listed: Vec<String> = fx.store.list()?.into_iter().map(|meta| meta.id).collect();
    assert_eq!(
        listed,
        [latest.id, older.id],
        "both count, the placed one first"
    );
    let looked_up = fx.store.latest_prod_caller_id_digest(fx.config.transport);
    assert!(
        matches!(looked_up, Err(BackupError::DbhImage(_))),
        "the latest one does not decode, and the lookup says so: {looked_up:?}"
    );
    let refused = verify_enter_production(&fx.config, &port, &fx.store);
    assert!(
        matches!(
            refused,
            Err(TransitionError::Backup(BackupError::DbhImage(_)))
        ),
        "an image that does not decode is not a missing Production backup: {refused:?}"
    );
    Ok(())
}

#[test]
fn the_digest_lookup_goes_by_the_recorded_mode_and_not_by_the_recorded_profile() -> TestResult {
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    let taken = |mode: OperationalMode, profile: Profile| Taken {
        line: fx.config.transport.into(),
        operational_mode: mode,
        profile,
    };
    for (nth, not_prod) in [Profile::Test, Profile::Sim].into_iter().enumerate() {
        let dir = fx
            .tmp
            .path()
            .join(format!("production-mode-on-{not_prod:?}"));
        let store = BackupStore::new(dir, Profile::Prod)?;
        let wire = db_marked(u8::try_from(nth)? + 1)?;
        let image = image_from_wire(&wire, Some(&tail))?;
        let in_production_mode = store.save_verified(
            &image,
            &fx.goliath,
            taken(OperationalMode::Production, not_prod),
        )?;
        assert_eq!(in_production_mode.profile, Some(not_prod));
        assert_eq!(
            store.latest_prod_caller_id_digest(fx.config.transport)?,
            Some(caller_id_wire_digest(&wire)?),
            "{not_prod:?}: a backup taken in Production mode supplies the digest whatever \
             profile it records"
        );
        assert!(
            matches!(
                store.require_backup_for_write(Profile::Prod, fx.config.transport),
                Err(BackupError::NoProdProfileBackup)
            ),
            "{not_prod:?}: the write gate asks the other question, and its answer is no"
        );

        placed_after_the_earlier_ones(&in_production_mode)?;
        let mut other_names = wire.clone();
        let names = other_names.get_mut(&0x25).ok_or("no table 0x25")?;
        *names.first_mut().ok_or("table 0x25 is empty")? ^= 0xFF;
        assert_ne!(
            caller_id_wire_digest(&other_names)?,
            caller_id_wire_digest(&wire)?
        );
        let in_testing_mode = store.save_verified(
            &image_from_wire(&other_names, Some(&tail))?,
            &fx.goliath,
            taken(OperationalMode::Testing, Profile::Prod),
        )?;
        assert_eq!(
            store.list()?.first().map(|meta| meta.id.clone()),
            Some(in_testing_mode.id),
            "{not_prod:?}: the Testing backup is the newest"
        );
        assert_eq!(
            store.latest_prod_caller_id_digest(fx.config.transport)?,
            Some(caller_id_wire_digest(&wire)?),
            "{not_prod:?}: a newer backup taken in Testing mode is passed over, though it \
             records the prod profile"
        );
    }

    let only_testing_mode =
        BackupStore::new(fx.tmp.path().join("testing-mode-on-prod"), Profile::Prod)?;
    only_testing_mode.save_verified(
        &image_from_wire(&synthetic_db(), Some(&tail))?,
        &fx.goliath,
        taken(OperationalMode::Testing, Profile::Prod),
    )?;
    assert_eq!(
        only_testing_mode.latest_prod_caller_id_digest(fx.config.transport)?,
        None,
        "a backup taken in Testing mode supplies no digest, though it records the prod profile"
    );
    only_testing_mode.require_backup_for_write(Profile::Prod, fx.config.transport)?;
    Ok(())
}

#[test]
fn the_switch_to_production_takes_no_digest_from_a_backup_whose_image_is_gone() -> TestResult {
    let fx = fixture()?;
    let port = device_arbiter(&fx.config);
    let saved = save_production(&fx, &synthetic_db(), None)?;
    verify_enter_production(&fx.config, &port, &fx.store)?;

    std::fs::remove_file(&saved.path)?;
    assert_eq!(
        fx.store.latest_prod_caller_id_digest(fx.config.transport)?,
        None
    );
    assert!(matches!(
        verify_enter_production(&fx.config, &port, &fx.store),
        Err(TransitionError::NoDigest)
    ));
    Ok(())
}

#[test]
fn a_backup_that_does_not_count_takes_no_place_from_one_that_does() -> TestResult {
    let fx = fixture()?;
    let mut saved = Vec::new();
    for marker in 0..DEFAULT_BACKUP_KEEP {
        saved.push(save_headerless(&fx, u8::try_from(marker + 1)?)?);
    }
    let newest = saved.last().ok_or("nothing saved")?;
    std::fs::remove_file(&newest.path)?;

    save_headerless(&fx, u8::try_from(DEFAULT_BACKUP_KEEP + 1)?)?;
    let oldest = saved.first().ok_or("nothing saved")?;
    assert!(
        oldest.path.exists(),
        "the oldest backup is not pruned to make room for metadata that does not count"
    );
    assert_eq!(fx.store.list()?.len(), DEFAULT_BACKUP_KEEP);
    Ok(())
}

#[test]
fn pruning_never_touches_a_file_outside_the_directory_whatever_metadata_says() -> TestResult {
    let fx = fixture()?;
    let oldest = save_headerless(&fx, 1)?;
    let image = std::fs::read(&oldest.path)?;
    let outside = tempfile::tempdir()?;
    let moved_out = outside
        .path()
        .join(oldest.path.file_name().ok_or("the image has no name")?);
    std::fs::rename(&oldest.path, &moved_out)?;
    let its_metadata = fx.store.dir().join(format!("{}.meta", oldest.id));
    let points_outside = BackupMeta {
        path: moved_out.clone(),
        ..oldest.clone()
    };
    std::fs::write(&its_metadata, serde_json::to_vec_pretty(&points_outside)?)?;
    assert!(
        fx.store.list()?.is_empty(),
        "an image that hashes rightly, but outside the directory, is not this store's backup"
    );

    for marker in 0..=DEFAULT_BACKUP_KEEP {
        save_headerless(&fx, u8::try_from(marker + 2)?)?;
    }
    assert_eq!(
        fx.store.list()?.len(),
        DEFAULT_BACKUP_KEEP,
        "one more than is kept was saved, so pruning has run"
    );
    assert_eq!(std::fs::read(&moved_out)?, image);
    assert!(
        its_metadata.exists(),
        "metadata that does not count is left where it is"
    );
    Ok(())
}

#[test]
fn pruning_removes_the_oldest_wire_files_with_their_metadata() -> TestResult {
    let fx = fixture()?;
    let extra = 2;
    let mut saved = Vec::new();
    for marker in 0..DEFAULT_BACKUP_KEEP + extra {
        saved.push(save_headerless(&fx, u8::try_from(marker + 1)?)?);
    }

    assert_eq!(
        with_extension(fx.store.dir(), WIRE_EXTENSION)?.len(),
        DEFAULT_BACKUP_KEEP
    );
    assert_eq!(
        with_extension(fx.store.dir(), "meta")?.len(),
        DEFAULT_BACKUP_KEEP
    );
    for (age, meta) in saved.iter().enumerate() {
        assert_eq!(meta.path.exists(), age >= extra, "backup {age}");
    }
    Ok(())
}

/// Waits for the off-site copy of `meta` to end, and gives how it ended.
fn copy_ended(fx: &Fixture, meta: &BackupMeta) -> Result<kxprov_api::GoliathCopyStatus, TestError> {
    let deadline = Instant::now() + COPY_DEADLINE;
    loop {
        match fx.goliath.status(&meta.id) {
            kxprov_api::GoliathCopyStatus::Pending if Instant::now() < deadline => {
                std::thread::sleep(BETWEEN_LOOKS_AT_THE_COPY);
            }
            kxprov_api::GoliathCopyStatus::Pending => {
                return Err("the off-site copy did not finish".into());
            }
            ended => return Ok(ended),
        }
    }
}

#[test]
fn a_save_of_tables_stored_as_another_kind_of_file_copies_the_stored_file_off_site() -> TestResult {
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    let stored = save_headerless(&fx, 7)?;
    assert_eq!(copy_ended(&fx, &stored)?, kxprov_api::GoliathCopyStatus::Ok);

    let again = save(&fx, &db_marked(7)?, Some(&tail), OperationalMode::Testing)?;
    assert_eq!(
        (again.id.as_str(), again.path.as_path()),
        (stored.id.as_str(), stored.path.as_path()),
        "the stored .wire stands for the same tables saved as a .dbh"
    );
    assert_eq!(
        copy_ended(&fx, &again)?,
        kxprov_api::GoliathCopyStatus::Ok,
        "what is copied is the stored image, from its own place"
    );
    let copy = fx.goliath.target().join(format!("{}.wire", again.id));
    assert_eq!(std::fs::read(&copy)?, std::fs::read(&stored.path)?);
    assert!(
        with_extension(fx.goliath.target(), DBH_EXTENSION)?.is_empty(),
        "no .dbh is copied, for none was saved"
    );
    let beside: serde_json::Value = serde_json::from_slice(&std::fs::read(
        fx.goliath.target().join(format!("{}.meta.json", again.id)),
    )?)?;
    assert_eq!(beside["backup_id"], serde_json::json!(again.id));
    assert_eq!(beside["sha256"], serde_json::json!(again.sha256));
    assert_eq!(
        beside["tables_sha256"],
        serde_json::json!(again.tables_sha256),
        "the metadata beside the copy says which digest its id is cut from"
    );
    assert!(again.tables_sha256.is_some());
    Ok(())
}

#[test]
fn the_off_site_copy_of_a_headerless_backup_keeps_its_wire_name() -> TestResult {
    let fx = fixture()?;
    let meta = save_headerless(&fx, 7)?;
    let deadline = Instant::now() + COPY_DEADLINE;
    while fx.goliath.status(&meta.id) == kxprov_api::GoliathCopyStatus::Pending {
        if Instant::now() >= deadline {
            return Err("the off-site copy did not finish".into());
        }
        std::thread::sleep(BETWEEN_LOOKS_AT_THE_COPY);
    }
    assert_eq!(
        fx.goliath.status(&meta.id),
        kxprov_api::GoliathCopyStatus::Ok
    );

    let copy = fx.goliath.target().join(format!("{}.wire", meta.id));
    assert_eq!(std::fs::read(&copy)?, std::fs::read(&meta.path)?);
    assert_eq!(mode_of(&copy)?, 0o600);
    assert!(with_extension(fx.goliath.target(), DBH_EXTENSION)?.is_empty());
    Ok(())
}

#[test]
fn a_short_or_missing_table_is_refused_by_name_whichever_kind_of_backup() -> TestResult {
    let tail = simulator_header_tail()?;
    let spec = TABLES.get(TABLES.len() / 2).ok_or("no middle table")?;
    let full = spec.wire_bytes();

    let mut short = synthetic_db();
    short
        .get_mut(&spec.id)
        .ok_or("middle table absent")?
        .truncate(full - 1);
    let mut missing = synthetic_db();
    missing.remove(&spec.id);

    let short_text = format!(
        "table {:#04x} is {} bytes, expected {full}",
        spec.id,
        full - 1
    );
    let missing_text = format!("table {:#04x} is missing, expected {full} bytes", spec.id);
    for header_tail in [None, Some(&tail)] {
        for (wire, text) in [(&short, &short_text), (&missing, &missing_text)] {
            match image_from_wire(wire, header_tail) {
                Err(BackupError::Table(e)) => assert_eq!(&e.to_string(), text),
                other => return Err(format!("expected a table error, got {other:?}").into()),
            }
        }
    }
    Ok(())
}

#[test]
fn an_image_that_does_not_match_what_describes_it_is_not_saved() -> TestResult {
    let fx = fixture()?;
    let good = image_from_wire(&db_marked(1)?, None)?;
    let other_tables = table_manifest(&db_marked(2)?)?;

    let wrong_manifest = BackupImage {
        tables: other_tables,
        ..good.clone()
    };
    let cut_short = BackupImage {
        bytes: good.bytes[..good.bytes.len() - 1].to_vec(),
        ..good.clone()
    };
    let not_a_dbh = BackupImage {
        header: BackupHeader::Simulator,
        ..good.clone()
    };

    let refused = |image: &BackupImage| {
        fx.store
            .save_verified(image, &fx.goliath, taken(image, OperationalMode::Testing))
    };
    assert!(matches!(refused(&wrong_manifest), Err(BackupError::Verify)));
    assert!(matches!(
        refused(&cut_short),
        Err(BackupError::WireImage(
            wire_image::WireImageError::Truncated { .. }
        ))
    ));
    assert!(matches!(refused(&not_a_dbh), Err(BackupError::Dbh(_))));

    let tail = simulator_header_tail()?;
    for header_tail in [tail, the_units_own(&tail)] {
        let with_a_header = image_from_wire(&db_marked(1)?, Some(&header_tail))?;
        let a_dbh_that_lists_other_tables = BackupImage {
            tables: table_manifest(&db_marked(2)?)?,
            ..with_a_header.clone()
        };
        let with_a_header_bytes = with_a_header.bytes.clone();
        let a_dbh_that_lists_none = BackupImage {
            tables: Vec::new(),
            ..with_a_header
        };
        let refused_for_its_tables = refused(&a_dbh_that_lists_other_tables);
        assert!(
            matches!(refused_for_its_tables, Err(BackupError::Verify)),
            "{:?}: a .dbh is saved only with the tables it holds: {refused_for_its_tables:?}",
            header_tail.source
        );
        let second_half_written_on = BackupImage {
            bytes: last_byte_written_over(&with_a_header_bytes)?,
            ..a_dbh_that_lists_none.clone()
        };
        let its_true_tables = BackupImage {
            tables: table_manifest(&db_marked(1)?)?,
            ..second_half_written_on
        };
        let refused_for_its_second_half = refused(&its_true_tables);
        assert!(
            matches!(
                refused_for_its_second_half,
                Err(BackupError::DbhImage(
                    dbh_image::DbhImageError::SecondHalfNotBlank { .. }
                ))
            ),
            "{:?}: a .dbh that does not decode says why, and is not \"verify failed\": \
             {refused_for_its_second_half:?}",
            header_tail.source
        );
        let refused_for_listing_none = refused(&a_dbh_that_lists_none);
        assert!(
            matches!(refused_for_listing_none, Err(BackupError::NoTablesListed)),
            "{:?}: only metadata from before tables were listed lists none, and no save \
             writes that any more: {refused_for_listing_none:?}",
            header_tail.source
        );
    }
    assert_eq!(std::fs::read_dir(fx.store.dir())?.count(), 0);
    Ok(())
}

#[test]
fn a_failed_save_keeps_its_image_when_the_metadata_path_cannot_be_cleared() -> TestResult {
    let tail = simulator_header_tail()?;
    for (header_tail, extension) in [(None, WIRE_EXTENSION), (Some(&tail), DBH_EXTENSION)] {
        let fx = fixture()?;
        let image = image_from_wire(&db_marked(9)?, header_tail)?;
        let id =
            kxprovd::backup::tables_sha256(&db_marked(9)?)?[..BACKUP_ID_HEX_DIGITS].to_string();
        let cannot_be_replaced_or_removed = fx.store.dir().join(format!("{id}.meta"));
        std::fs::create_dir(&cannot_be_replaced_or_removed)?;

        let saved =
            fx.store
                .save_verified(&image, &fx.goliath, taken(&image, OperationalMode::Testing));
        assert!(matches!(saved, Err(BackupError::Io(_))), "{saved:?}");
        let kept = with_extension(fx.store.dir(), extension)?;
        let [image_path] = kept.as_slice() else {
            return Err(format!("expected the image to be kept, found {}", kept.len()).into());
        };
        assert_eq!(
            std::fs::read(image_path)?,
            image.bytes,
            "whatever is at the metadata path may still be listed, so its image stays"
        );
        std::fs::remove_dir(&cannot_be_replaced_or_removed)?;
        assert!(fx.store.list()?.is_empty());
    }
    Ok(())
}

/// A `.dbh` image with its last byte written over. The last byte of a `.dbh` is in the
/// half of a table that never goes over the wire, which a `.dbh` keeps blank.
fn last_byte_written_over(dbh: &[u8]) -> Result<Vec<u8>, TestError> {
    let (last, rest) = dbh.split_last().ok_or("an empty image")?;
    Ok([rest, [!last].as_slice()].concat())
}

fn the_units_own(tail: &HeaderTail) -> HeaderTail {
    HeaderTail {
        bytes: tail.bytes.map(|byte| !byte),
        source: HeaderSource::Unit,
    }
}

#[test]
fn on_the_serial_line_a_backup_taken_on_the_simulator_counts_for_nothing() -> TestResult {
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    assert_eq!(tail.source, HeaderSource::Simulator);
    let made_on_the_simulator = save(&fx, &db_marked(1)?, Some(&tail), OperationalMode::Testing)?;
    assert_eq!(made_on_the_simulator.header, BackupHeader::Simulator);
    assert_eq!(made_on_the_simulator.line, Some(BackupLine::Simulator));

    fx.store
        .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
    let for_the_unit = fx
        .store
        .require_backup_for_write(Profile::Prod, TransportKind::Serial);
    assert!(
        matches!(for_the_unit, Err(BackupError::NoSerialBackup)),
        "{for_the_unit:?}"
    );
    for profile in [Profile::Test, Profile::Sim] {
        for line in [TransportKind::Sim, TransportKind::Serial] {
            fx.store.require_backup_for_write(profile, line)?;
        }
    }
    assert!(matches!(
        fx.store.header_tail_from_backup(TransportKind::Serial),
        Err(BackupError::NoUnitHeader)
    ));

    let from_the_unit = save(
        &fx,
        &db_marked(2)?,
        Some(&the_units_own(&tail)),
        OperationalMode::Testing,
    )?;
    assert_eq!(from_the_unit.header, BackupHeader::Unit);
    save(&fx, &db_marked(3)?, Some(&tail), OperationalMode::Testing)?;
    save_headerless(&fx, 4)?;
    for line in [TransportKind::Serial, TransportKind::Sim] {
        fx.store.require_backup_for_write(Profile::Prod, line)?;
    }
    assert_eq!(
        fx.store.header_tail_from_backup(TransportKind::Serial)?,
        the_units_own(&tail),
        "the newest backup with the unit's own header, not the newer simulator one"
    );
    assert_eq!(
        fx.store.header_tail_from_backup(TransportKind::Sim)?,
        tail,
        "on the simulator, the newest backup made on the simulator"
    );
    Ok(())
}

#[test]
fn on_the_simulator_a_backup_of_a_unit_counts_for_nothing() -> TestResult {
    let tail = simulator_header_tail()?;
    let units_own = the_units_own(&tail);
    assert_ne!(units_own.bytes, tail.bytes);
    for from_the_unit in [Some(&units_own), None] {
        let fx = fixture()?;
        let saved = save(&fx, &db_marked(1)?, from_the_unit, OperationalMode::Testing)?;
        assert_eq!(saved.line, Some(BackupLine::Serial));

        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Serial)?;
        let for_the_simulator = fx
            .store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim);
        assert!(
            matches!(for_the_simulator, Err(BackupError::NoSimulatorBackup)),
            "{:?}: {for_the_simulator:?}",
            saved.header
        );
        for profile in [Profile::Test, Profile::Sim] {
            for line in [TransportKind::Sim, TransportKind::Serial] {
                fx.store.require_backup_for_write(profile, line)?;
            }
        }
    }

    let fx = fixture()?;
    save(
        &fx,
        &db_marked(1)?,
        Some(&units_own),
        OperationalMode::Testing,
    )?;
    assert!(matches!(
        fx.store.header_tail_from_backup(TransportKind::Sim),
        Err(BackupError::NoSimulatorHeader)
    ));
    let made_on_the_simulator = save(&fx, &db_marked(2)?, Some(&tail), OperationalMode::Testing)?;
    assert_eq!(made_on_the_simulator.header, BackupHeader::Simulator);
    save(
        &fx,
        &db_marked(3)?,
        Some(&units_own),
        OperationalMode::Testing,
    )?;
    save_headerless(&fx, 4)?;
    for line in [TransportKind::Serial, TransportKind::Sim] {
        fx.store.require_backup_for_write(Profile::Prod, line)?;
    }
    assert_eq!(
        fx.store.header_tail_from_backup(TransportKind::Sim)?,
        tail,
        "the newest backup made on the simulator, not the newer one with the unit's header"
    );
    assert_eq!(
        fx.store.header_tail_from_backup(TransportKind::Serial)?,
        units_own
    );
    Ok(())
}

#[test]
fn a_prod_apply_on_the_simulator_is_gated_on_backups_taken_on_the_simulator() -> TestResult {
    let tail = simulator_header_tail()?;
    let fx = fixture()?;
    assert_eq!(fx.config.transport, TransportKind::Sim);
    save(
        &fx,
        &db_marked(1)?,
        Some(&the_units_own(&tail)),
        OperationalMode::Testing,
    )?;
    let with_only_a_units_backup = apply_with_no_plan(&fx, Profile::Prod);
    assert!(
        matches!(
            with_only_a_units_backup,
            Err(ApplyError::Backup(BackupError::NoSimulatorBackup))
        ),
        "{with_only_a_units_backup:?}"
    );
    for profile in [Profile::Test, Profile::Sim] {
        let off_the_prod_profile = apply_with_no_plan(&fx, profile);
        assert!(
            matches!(off_the_prod_profile, Err(ApplyError::Plan(_))),
            "{profile:?}: a store that holds only a unit's backups refuses no more than an \
             empty one: {off_the_prod_profile:?}"
        );
    }

    save(&fx, &db_marked(2)?, Some(&tail), OperationalMode::Testing)?;
    let with_one_of_its_own = apply_with_no_plan(&fx, Profile::Prod);
    assert!(
        matches!(with_one_of_its_own, Err(ApplyError::Plan(_))),
        "past the backup gate, and stopped only by there being no plan: {with_one_of_its_own:?}"
    );
    Ok(())
}

#[test]
fn an_apply_runs_only_behind_the_gate_passed_for_its_own_profile_and_line() -> TestResult {
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    assert_eq!(fx.config.transport, TransportKind::Sim);

    for off_prod in [Profile::Test, Profile::Sim] {
        let asked_for_nothing = fx
            .store
            .require_backup_for_write(off_prod, fx.config.transport)?;
        assert_eq!(asked_for_nothing.backup(), None, "{off_prod:?}");
        let on_prod = apply_with_no_plan_behind(&fx, Profile::Prod, &asked_for_nothing);
        assert!(
            matches!(on_prod, Err(ApplyError::GateForAnotherWrite)),
            "{off_prod:?}: a gate that asked for no backup lets no prod write through: \
             {on_prod:?}"
        );
    }

    save_headerless(&fx, 1)?;
    let for_the_serial_line = fx
        .store
        .require_backup_for_write(Profile::Prod, TransportKind::Serial)?;
    let on_the_simulator = apply_with_no_plan_behind(&fx, Profile::Prod, &for_the_serial_line);
    assert!(
        matches!(on_the_simulator, Err(ApplyError::GateForAnotherWrite)),
        "{on_the_simulator:?}"
    );

    save(
        &fx,
        &db_marked(2)?,
        Some(&tail),
        OperationalMode::Production,
    )?;
    let for_this_write = fx
        .store
        .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
    let behind_its_own = apply_with_no_plan_behind(&fx, Profile::Prod, &for_this_write);
    assert!(
        matches!(behind_its_own, Err(ApplyError::Plan(_))),
        "{behind_its_own:?}"
    );
    let on_the_test_profile = apply_with_no_plan_behind(&fx, Profile::Test, &for_this_write);
    assert!(
        matches!(on_the_test_profile, Err(ApplyError::GateForAnotherWrite)),
        "{on_the_test_profile:?}"
    );
    Ok(())
}

#[test]
fn the_gate_gives_the_newest_backup_of_the_writes_own_line_and_profile() -> TestResult {
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    let accepted = save_under(&fx.store, &fx, &db_marked(1)?, Some(&tail), Profile::Prod)?;
    let of_the_other_line = save_under(&fx.store, &fx, &db_marked(2)?, None, Profile::Prod)?;
    let of_another_profile =
        save_under(&fx.store, &fx, &db_marked(3)?, Some(&tail), Profile::Test)?;
    let newest_first: Vec<String> = fx.store.list()?.into_iter().map(|meta| meta.id).collect();
    assert_eq!(
        newest_first,
        [
            of_another_profile.id.clone(),
            of_the_other_line.id.clone(),
            accepted.id.clone()
        ],
        "two backups are newer than the one a prod write on the simulator stands on"
    );

    let on_the_simulator = fx
        .store
        .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
    assert_eq!(on_the_simulator.backup(), Some(&accepted));
    assert!(on_the_simulator.is_for(Profile::Prod, TransportKind::Sim));
    assert!(!on_the_simulator.is_for(Profile::Prod, TransportKind::Serial));
    assert!(!on_the_simulator.is_for(Profile::Test, TransportKind::Sim));

    let on_the_serial_line = fx
        .store
        .require_backup_for_write(Profile::Prod, TransportKind::Serial)?;
    assert_eq!(on_the_serial_line.backup(), Some(&of_the_other_line));

    let a_newer_one = save_under(&fx.store, &fx, &db_marked(4)?, Some(&tail), Profile::Prod)?;
    let once_there_is_a_newer_one = fx
        .store
        .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
    assert_eq!(once_there_is_a_newer_one.backup(), Some(&a_newer_one));

    let on_the_test_profile = fx
        .store
        .require_backup_for_write(Profile::Test, TransportKind::Sim)?;
    assert_eq!(on_the_test_profile.backup(), Some(&of_another_profile));
    let where_none_is_asked_for_and_none_is_there = fx
        .store
        .require_backup_for_write(Profile::Sim, TransportKind::Sim)?;
    assert_eq!(where_none_is_asked_for_and_none_is_there.backup(), None);
    Ok(())
}

#[test]
fn a_backup_taken_under_another_profile_is_refused_for_a_prod_write_after_a_switch() -> TestResult {
    for before_the_switch in [Profile::Test, Profile::Sim] {
        let fx = fixture()?;
        let tail = simulator_header_tail()?;
        save_under(
            &fx.store,
            &fx,
            &db_marked(1)?,
            Some(&tail),
            before_the_switch,
        )?;
        assert_eq!(fx.store.list()?.len(), 1, "it counts as a backup");

        let after_the_switch = fx
            .store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim);
        assert!(
            matches!(after_the_switch, Err(BackupError::NoProdProfileBackup)),
            "{before_the_switch:?}: {after_the_switch:?}"
        );
        let applied = apply_with_no_plan(&fx, Profile::Prod);
        assert!(
            matches!(
                applied,
                Err(ApplyError::Backup(BackupError::NoProdProfileBackup))
            ),
            "{before_the_switch:?}: {applied:?}"
        );
        let on_the_other_line = fx
            .store
            .require_backup_for_write(Profile::Prod, TransportKind::Serial);
        assert!(
            matches!(on_the_other_line, Err(BackupError::NoSerialBackup)),
            "{before_the_switch:?}: the line is what is missing there: {on_the_other_line:?}"
        );

        let on_prod = save_under(&fx.store, &fx, &db_marked(2)?, Some(&tail), Profile::Prod)?;
        let with_one_taken_on_prod = fx
            .store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
        assert_eq!(with_one_taken_on_prod.backup(), Some(&on_prod));
    }
    Ok(())
}

#[test]
fn a_prod_backup_taken_again_on_another_profile_still_stands_behind_an_apply_on_prod() -> TestResult
{
    for again_under in [Profile::Test, Profile::Sim] {
        let fx = fixture()?;
        let tail = simulator_header_tail()?;
        let unchanged = db_marked(1)?;
        let on_prod = save_under(&fx.store, &fx, &unchanged, Some(&tail), Profile::Prod)?;
        let again = save_under(&fx.store, &fx, &unchanged, Some(&tail), again_under)?;
        assert_eq!(again.id, on_prod.id, "the unit has not changed");
        assert_eq!(again.profile, Some(again_under));
        assert_eq!(fx.store.profiles_of(&again), [again_under, Profile::Prod]);
        assert_eq!(fx.store.list()?, vec![again.clone()]);

        let for_prod = fx
            .store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
        assert_eq!(
            for_prod.backup(),
            Some(&again),
            "{again_under:?}: the later save takes nothing from the one on prod"
        );
        let applied = apply_with_no_plan(&fx, Profile::Prod);
        assert!(
            matches!(applied, Err(ApplyError::Plan(_))),
            "{again_under:?}: the apply gets past the backup gate, and is refused only for \
             having no plan: {applied:?}"
        );
    }
    Ok(())
}

#[test]
fn a_backup_that_records_no_profile_is_of_the_profile_whose_data_directory_it_is_in() -> TestResult
{
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    for (home, counts_for_prod) in [
        (Profile::Prod, true),
        (Profile::Test, false),
        (Profile::Sim, false),
    ] {
        let mut on_its_profile = fx.config.clone();
        on_its_profile.profile = home;
        on_its_profile.data_dir = profile_data_dir(&on_its_profile.provision_root, home);
        let store = BackupStore::for_daemon(&on_its_profile)?;
        assert_eq!(store.dir(), on_its_profile.data_dir.join("backups"));
        let saved = save_under(&store, &fx, &db_marked(1)?, Some(&tail), Profile::Test)?;
        let older = as_saved_before_the_profile_was_recorded(&saved)?;
        assert_eq!(store.list()?, vec![older.clone()], "{home:?}");
        assert_eq!(store.profiles_of(&older), [home]);

        let for_prod = store.require_backup_for_write(Profile::Prod, TransportKind::Sim);
        if counts_for_prod {
            assert_eq!(for_prod?.backup(), Some(&older), "{home:?}");
        } else {
            assert!(
                matches!(for_prod, Err(BackupError::NoProdProfileBackup)),
                "{home:?}: {for_prod:?}"
            );
        }
        let for_its_home = store.require_backup_for_write(home, TransportKind::Sim)?;
        assert_eq!(for_its_home.backup(), Some(&older), "{home:?}");
    }
    Ok(())
}

#[test]
fn a_backup_taken_on_the_simulator_never_gets_the_units_header() -> TestResult {
    let fx = fixture()?;
    let port = device_arbiter(&fx.config);
    let simulator = open(&fx.config, &port, "job-simulator")?;
    let its_own = fx.store.pre_write_header_tail(&simulator)?;
    assert_eq!(its_own.source, HeaderSource::Simulator);

    let units_own = the_units_own(&its_own);
    save(
        &fx,
        &db_marked(1)?,
        Some(&units_own),
        OperationalMode::Testing,
    )?;
    assert_eq!(
        fx.store.pre_write_header_tail(&simulator)?,
        its_own,
        "with only a unit-headed backup in the store, the simulator still uses its own header"
    );
    assert_eq!(fx.store.backup_header_tail(&simulator)?, Some(its_own));
    let taken_on_the_simulator = image_from_wire(&db_marked(2)?, Some(&its_own))?;
    assert_eq!(taken_on_the_simulator.header, BackupHeader::Simulator);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn the_serial_transport_takes_a_header_only_from_a_backup_with_the_units_own() -> TestResult {
    let mut fx = fixture()?;
    let pty = nix::pty::openpty(None, None)?;
    let _unit_side = std::fs::File::from(pty.master);
    fx.config.transport = TransportKind::Serial;
    fx.config.serial_device = nix::unistd::ttyname(&pty.slave)?;
    let port = device_arbiter(&fx.config);
    let serial = open(&fx.config, &port, "job-serial")?;

    assert!(matches!(
        fx.store.pre_write_header_tail(&serial),
        Err(BackupError::NoBackupForWrite)
    ));
    assert_eq!(fx.store.backup_header_tail(&serial)?, None);

    save_headerless(&fx, 1)?;
    assert!(matches!(
        fx.store.pre_write_header_tail(&serial),
        Err(BackupError::HeaderlessOnly)
    ));
    assert_eq!(fx.store.backup_header_tail(&serial)?, None);

    let tail = simulator_header_tail()?;
    save(&fx, &db_marked(2)?, Some(&tail), OperationalMode::Testing)?;
    assert!(matches!(
        fx.store.pre_write_header_tail(&serial),
        Err(BackupError::NoUnitHeader)
    ));
    assert_eq!(
        fx.store.backup_header_tail(&serial)?,
        None,
        "the simulator's header never reaches the serial transport"
    );

    let units_own = the_units_own(&tail);
    save(
        &fx,
        &db_marked(3)?,
        Some(&units_own),
        OperationalMode::Testing,
    )?;
    assert_eq!(fx.store.pre_write_header_tail(&serial)?, units_own);
    assert_eq!(fx.store.backup_header_tail(&serial)?, Some(units_own));
    Ok(())
}

#[test]
fn verified_takes_a_backup_id_and_never_a_path() -> TestResult {
    let fx = fixture()?;
    let saved = save_headerless(&fx, 1)?;
    assert!(fx.store.verified(&saved.id).is_ok());
    std::fs::copy(
        fx.tmp
            .path()
            .join("backups")
            .join(format!("{}.meta", saved.id)),
        fx.tmp.path().join(format!("{}.meta", saved.id)),
    )?;
    assert!(fx.store.verified(&format!("../{}", saved.id)).is_err());
    Ok(())
}

/// Whether `why` is the refusal of `with_its_latest_save_at` to set a time that an earlier
/// save of the backup is not before, and not some other failure on the way.
fn is_the_refusal_to_place(why: &TestError) -> bool {
    why.to_string().contains("which is not before")
}

#[test]
fn a_latest_save_is_not_placed_before_an_earlier_save_of_the_same_backup() -> TestResult {
    let fx = fixture()?;
    let image = image_from_wire(&db_marked(1)?, None)?;
    let at_the_clocks_time = |line, profile| {
        fx.store.save_verified(
            &image,
            &fx.goliath,
            Taken {
                line,
                operational_mode: OperationalMode::Production,
                profile,
            },
        )
    };
    at_the_clocks_time(BackupLine::Serial, Profile::Prod)?;
    let saved_twice = at_the_clocks_time(BackupLine::Simulator, Profile::Test)?;
    assert_eq!(saved_twice.saves.len(), 2);

    let refused = with_its_latest_save_at(&saved_twice, the_next_placed_ms());

    assert!(
        refused.as_ref().is_err_and(is_the_refusal_to_place),
        "the earlier save has the clock's time: {refused:?}"
    );
    assert_eq!(
        fx.store.list()?,
        vec![saved_twice],
        "and the metadata is as the save left it"
    );

    let fx = fixture()?;
    let wire = db_marked(2)?;
    let placed_first = save_under(&fx.store, &fx, &wire, None, Profile::Prod)?;
    let again = fx.store.save_verified(
        &image_from_wire(&wire, None)?,
        &fx.goliath,
        Taken {
            profile: Profile::Test,
            ..taken(&image_from_wire(&wire, None)?, OperationalMode::Production)
        },
    )?;
    assert_eq!(again.saves.len(), 2);
    let at_the_same_time = with_its_latest_save_at(&again, placed_first.created_at_ms);
    assert!(
        at_the_same_time
            .as_ref()
            .is_err_and(is_the_refusal_to_place),
        "two saves at one time are in no order: {at_the_same_time:?}"
    );
    assert_eq!(
        fx.store.list()?,
        vec![again.clone()],
        "and the metadata is as the save left it"
    );
    let a_millisecond_later = with_its_latest_save_at(&again, placed_first.created_at_ms + 1)?;
    assert_eq!(fx.store.list()?, vec![a_millisecond_later]);
    Ok(())
}

/// One frame of table 0x25 that may be written, as a restore names it.
fn a_writable_frame() -> Result<WriteTarget, TestError> {
    let spec = kxtd1232::tables::spec(0x25).ok_or("no table 0x25")?;
    let (record, word, words) = spec
        .frames()
        .first()
        .copied()
        .ok_or("the table has no frames")?;
    Ok(WriteTarget {
        table: 0x25,
        record,
        word,
        words: u16::from(words),
    })
}

fn save_headerless_on(
    fx: &Fixture,
    wire: &Wire,
    line: BackupLine,
    profile: Profile,
) -> Result<BackupMeta, TestError> {
    let image = image_from_wire(wire, None)?;
    Ok(fx.store.save_verified(
        &image,
        &fx.goliath,
        Taken {
            line,
            operational_mode: OperationalMode::Production,
            profile,
        },
    )?)
}

#[test]
fn a_restore_goes_by_every_save_of_the_backup_and_not_only_by_its_latest() -> TestResult {
    for (first, then) in [
        (BackupLine::Serial, BackupLine::Simulator),
        (BackupLine::Simulator, BackupLine::Serial),
    ] {
        let fx = fixture()?;
        let wire = db_marked(1)?;
        save_headerless_on(&fx, &wire, first, Profile::Prod)?;
        let backup = save_headerless_on(&fx, &wire, then, Profile::Test)?;
        assert_eq!(
            (backup.taken_on(), backup.profile),
            (then, Some(Profile::Test)),
            "its latest save"
        );
        let log = WriteLog::new(&fx.config.data_dir);
        let request = RestoreRequest {
            backup_id: backup.id.clone(),
            scope: RestoreScope::Frames(vec![a_writable_frame()?]),
        };

        for (profile, line) in [(Profile::Prod, first), (Profile::Test, then)] {
            let planned = plan_restore(&request, &log, &fx.store, profile, line)?;
            assert_eq!(
                (planned.b0.profile, planned.b0.line),
                (profile, line),
                "{first:?} then {then:?}: the restore point is named for the save the restore \
                 stands on"
            );
        }
        for (profile, line) in [(Profile::Prod, then), (Profile::Test, first)] {
            let refused = plan_restore(&request, &log, &fx.store, profile, line);
            assert!(
                matches!(refused, Err(RestoreRefused::BackupOfAnotherWrite)),
                "{first:?} then {then:?}: no save under {profile:?} on {line:?}: {refused:?}"
            );
        }
    }
    Ok(())
}
