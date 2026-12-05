//! Off-box backup copy queue (A3: local directory target; SSH/age in later phases).

use crate::backup::BackupMeta;
use kxprov_api::GoliathCopyStatus;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct GoliathQueue {
    target: PathBuf,
    state: Arc<Mutex<HashMap<String, GoliathCopyStatus>>>,
    fail_next_copy: Arc<AtomicBool>,
}

impl GoliathQueue {
    pub fn new(target: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&target)?;
        Ok(Self {
            target,
            state: Arc::new(Mutex::new(HashMap::new())),
            fail_next_copy: Arc::new(AtomicBool::new(false)),
        })
    }

    #[cfg(feature = "sim-fault-triggers")]
    pub fn trigger_next_copy_fail(&self) {
        self.fail_next_copy.store(true, Ordering::SeqCst);
    }

    /// Queues the off-site copy of the backup `meta`, whose image is at `image`. The
    /// store passes its own place for the image; the path a metadata file records is
    /// never what is copied.
    pub fn enqueue_copy(&self, meta: &BackupMeta, image: &Path) {
        let mut st = self.state.lock().expect("goliath lock");
        st.insert(meta.id.clone(), GoliathCopyStatus::Pending);
        drop(st);
        let target = self.target.clone();
        let id = meta.id.clone();
        let src = image.to_path_buf();
        let sha = meta.sha256.clone();
        let tables_sha = meta.tables_sha256.clone();
        let state = Arc::clone(&self.state);
        let fail = self.fail_next_copy.swap(false, Ordering::SeqCst);
        std::thread::spawn(move || {
            let result = if fail {
                false
            } else {
                match copy_one(&target, &id, &src, &sha, tables_sha.as_deref()) {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::warn!(error_kind = ?e.kind(), "off-site backup copy failed");
                        false
                    }
                }
            };
            let mut st = state.lock().expect("goliath lock");
            st.insert(
                id,
                if result {
                    GoliathCopyStatus::Ok
                } else {
                    GoliathCopyStatus::Failed
                },
            );
        });
    }

    pub fn status(&self, backup_id: &str) -> GoliathCopyStatus {
        self.state
            .lock()
            .expect("goliath lock")
            .get(backup_id)
            .cloned()
            .unwrap_or(GoliathCopyStatus::Pending)
    }

    pub fn target(&self) -> &PathBuf {
        &self.target
    }
}

fn copy_one(
    target: &std::path::Path,
    id: &str,
    src: &std::path::Path,
    sha256: &str,
    tables_sha256: Option<&str>,
) -> std::io::Result<()> {
    let name = src
        .file_name()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let data = std::fs::read(src)?;
    crate::atomic_write::write_committed(&target.join(name), &data)?;
    let mut meta = serde_json::json!({
        "backup_id": id,
        "sha256": sha256,
        "profile": "sim",
    });
    if let (Some(tables_sha256), Some(fields)) = (tables_sha256, meta.as_object_mut()) {
        fields.insert("tables_sha256".to_string(), tables_sha256.into());
    }
    crate::atomic_write::write_committed(
        &target.join(format!("{id}.meta.json")),
        meta.to_string().as_bytes(),
    )
}
