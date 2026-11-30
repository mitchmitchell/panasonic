//! The backup store with headerless wire images next to `.dbh` backups.

use kxprov_api::{
    DiffHash, OperationalMode, PlanId, Profile, TokenId, BACKUP_ID_HEX_DIGITS, DEFAULT_BACKUP_KEEP,
};
use kxprovd::apply::{run_apply, ApplyError, ApplyFailure, ApplyJob};
use kxprovd::backup::{
    image_from_wire, table_manifest, BackupError, BackupHeader, BackupImage, BackupMeta,
    BackupStore, HeaderSource, HeaderTail, DBH_EXTENSION, WIRE_EXTENSION,
};
use kxprovd::config::{Config, TransportKind};
use kxprovd::goliath::GoliathQueue;
use kxprovd::plan_store::PlanStore;
use kxprovd::transition::{caller_id_wire_digest, verify_enter_production, TransitionError};
use kxprovd::transport::{device_arbiter, open};
use kxtd1232::tables::TABLES;
use kxtd1232::wire_image;
use kxtd1232_sim::synthetic_db;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;
type Wire = HashMap<u8, Vec<u8>>;

const DISTINCT_TIMESTAMP_PAUSE: Duration = Duration::from_millis(3);
const COPY_DEADLINE: Duration = Duration::from_secs(10);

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
        store: BackupStore::new(root.join("backups"))?,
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
    let nothing_saved = BackupStore::new(fx.tmp.path().join("empty"))?;
    Ok(nothing_saved.pre_write_header_tail(&simulator)?)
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
        .save_verified(&image, &fx.goliath, Some("digest".into()), mode)?;
    std::thread::sleep(DISTINCT_TIMESTAMP_PAUSE);
    Ok(meta)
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

/// An apply of a plan that does not exist. It can only be refused before any write, and
/// the refusal is what comes back. A failure that may have sent a write comes back as a
/// transport error that says so, which no test here expects.
fn apply_with_no_plan(fx: &Fixture, profile: Profile) -> Result<usize, ApplyError> {
    run_apply(
        &fx.config,
        &device_arbiter(&fx.config),
        profile,
        &fx.plans,
        &fx.store,
        ApplyJob {
            job_id: "job-test",
            plan_id: &PlanId("0".repeat(32)),
            diff_hash: &DiffHash("0".repeat(64)),
            token: &TokenId("t".into()),
        },
    )
    .map_err(|failure| match failure {
        ApplyFailure::NothingSent(refused) => refused,
        ApplyFailure::MayHaveSent(failed) => {
            ApplyError::Transport(format!("an apply with no plan sent a write: {failed}"))
        }
    })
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
fn with_only_headerless_backups_a_write_is_refused_on_every_profile() -> TestResult {
    let fx = fixture()?;
    save_headerless(&fx, 1)?;
    save_headerless(&fx, 2)?;

    for profile in [Profile::Prod, Profile::Sim] {
        assert!(
            matches!(
                fx.store
                    .require_backup_for_write(profile, TransportKind::Sim),
                Err(BackupError::HeaderlessOnly)
            ),
            "{profile:?}"
        );
        assert!(
            matches!(
                apply_with_no_plan(&fx, profile),
                Err(ApplyError::Backup(BackupError::HeaderlessOnly))
            ),
            "{profile:?}"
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
    assert_eq!(fx.store.latest_prod_caller_id_digest(), None);
    save(&fx, &db_marked(1)?, None, OperationalMode::Production)?;
    save(&fx, &db_marked(2)?, None, OperationalMode::Testing)?;

    assert_eq!(
        fx.store.latest_prod_caller_id_digest().as_deref(),
        Some("digest")
    );
    assert!(matches!(
        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim),
        Err(BackupError::HeaderlessOnly)
    ));
    Ok(())
}

fn save_production(
    fx: &Fixture,
    wire: &Wire,
    header_tail: Option<&HeaderTail>,
) -> Result<BackupMeta, TestError> {
    let image = image_from_wire(wire, header_tail)?;
    let digest = Some(caller_id_wire_digest(wire)?);
    let meta = fx
        .store
        .save_verified(&image, &fx.goliath, digest, OperationalMode::Production)?;
    std::thread::sleep(DISTINCT_TIMESTAMP_PAUSE);
    Ok(meta)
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

    save_production(&fx, &synthetic_db(), None)?;
    verify_enter_production(&fx.config, &port, &fx.store)?;
    assert!(matches!(
        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim),
        Err(BackupError::HeaderlessOnly)
    ));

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
        Err(BackupError::NoUnitHeader)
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
fn the_switch_to_production_takes_no_digest_from_a_backup_whose_image_is_gone() -> TestResult {
    let fx = fixture()?;
    let port = device_arbiter(&fx.config);
    let saved = save_production(&fx, &synthetic_db(), None)?;
    verify_enter_production(&fx.config, &port, &fx.store)?;

    std::fs::remove_file(&saved.path)?;
    assert_eq!(fx.store.latest_prod_caller_id_digest(), None);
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

#[test]
fn the_off_site_copy_of_a_headerless_backup_keeps_its_wire_name() -> TestResult {
    let fx = fixture()?;
    let meta = save_headerless(&fx, 7)?;
    let deadline = Instant::now() + COPY_DEADLINE;
    while fx.goliath.status(&meta.id) == kxprov_api::GoliathCopyStatus::Pending {
        if Instant::now() >= deadline {
            return Err("the off-site copy did not finish".into());
        }
        std::thread::sleep(DISTINCT_TIMESTAMP_PAUSE);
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
            .save_verified(image, &fx.goliath, None, OperationalMode::Testing)
    };
    assert!(matches!(refused(&wrong_manifest), Err(BackupError::Verify)));
    assert!(matches!(
        refused(&cut_short),
        Err(BackupError::WireImage(
            wire_image::WireImageError::Truncated { .. }
        ))
    ));
    assert!(matches!(refused(&not_a_dbh), Err(BackupError::Dbh(_))));
    assert_eq!(std::fs::read_dir(fx.store.dir())?.count(), 0);
    Ok(())
}

#[test]
fn a_failed_save_keeps_its_image_when_the_metadata_path_cannot_be_cleared() -> TestResult {
    let tail = simulator_header_tail()?;
    for (header_tail, extension) in [(None, WIRE_EXTENSION), (Some(&tail), DBH_EXTENSION)] {
        let fx = fixture()?;
        let image = image_from_wire(&db_marked(9)?, header_tail)?;
        let id = hex::encode(Sha256::digest(&image.bytes))[..16].to_string();
        let cannot_be_replaced_or_removed = fx.store.dir().join(format!("{id}.meta"));
        std::fs::create_dir(&cannot_be_replaced_or_removed)?;

        let saved = fx
            .store
            .save_verified(&image, &fx.goliath, None, OperationalMode::Testing);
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

fn the_units_own(tail: &HeaderTail) -> HeaderTail {
    HeaderTail {
        bytes: tail.bytes.map(|byte| !byte),
        source: HeaderSource::Unit,
    }
}

#[test]
fn on_the_serial_line_a_backup_made_with_the_simulators_header_counts_for_nothing() -> TestResult {
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    assert_eq!(tail.source, HeaderSource::Simulator);
    let made_on_the_simulator = save(&fx, &db_marked(1)?, Some(&tail), OperationalMode::Testing)?;
    assert_eq!(made_on_the_simulator.header, BackupHeader::Simulator);

    for profile in [Profile::Prod, Profile::Sim] {
        fx.store
            .require_backup_for_write(profile, TransportKind::Sim)?;
        assert!(
            matches!(
                fx.store
                    .require_backup_for_write(profile, TransportKind::Serial),
                Err(BackupError::NoUnitHeader)
            ),
            "{profile:?}"
        );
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
fn on_the_simulator_a_backup_with_the_units_own_header_counts_for_nothing() -> TestResult {
    let fx = fixture()?;
    let tail = simulator_header_tail()?;
    let units_own = the_units_own(&tail);
    assert_ne!(units_own.bytes, tail.bytes);
    let from_the_unit = save(
        &fx,
        &db_marked(1)?,
        Some(&units_own),
        OperationalMode::Testing,
    )?;
    assert_eq!(from_the_unit.header, BackupHeader::Unit);

    for profile in [Profile::Prod, Profile::Sim] {
        fx.store
            .require_backup_for_write(profile, TransportKind::Serial)?;
        assert!(
            matches!(
                fx.store
                    .require_backup_for_write(profile, TransportKind::Sim),
                Err(BackupError::NoSimulatorHeader)
            ),
            "{profile:?}"
        );
    }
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
fn an_apply_on_the_simulator_is_gated_on_the_simulators_own_backups() -> TestResult {
    let tail = simulator_header_tail()?;
    for profile in [Profile::Prod, Profile::Sim] {
        let fx = fixture()?;
        assert_eq!(fx.config.transport, TransportKind::Sim);
        save(
            &fx,
            &db_marked(1)?,
            Some(&the_units_own(&tail)),
            OperationalMode::Testing,
        )?;
        let with_only_a_units_backup = apply_with_no_plan(&fx, profile);
        assert!(
            matches!(
                with_only_a_units_backup,
                Err(ApplyError::Backup(BackupError::NoSimulatorHeader))
            ),
            "{profile:?}: {with_only_a_units_backup:?}"
        );

        save(&fx, &db_marked(2)?, Some(&tail), OperationalMode::Testing)?;
        let with_one_of_its_own = apply_with_no_plan(&fx, profile);
        assert!(
            matches!(with_one_of_its_own, Err(ApplyError::Plan(_))),
            "{profile:?}: past the backup gate, and stopped only by there being no plan: \
             {with_one_of_its_own:?}"
        );
    }

    let fx = fixture()?;
    save(&fx, &db_marked(1)?, Some(&tail), OperationalMode::Testing)?;
    let with_only_its_own = apply_with_no_plan(&fx, Profile::Prod);
    assert!(
        matches!(with_only_its_own, Err(ApplyError::Plan(_))),
        "{with_only_its_own:?}"
    );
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
