//! Per-machine device identity for the sync LWW tie-break.
//!
//! The in-vault `device_id` (DB `metadata` row) is copied verbatim by the
//! whole-file `pull()`, so every replica of a vault lineage shares one id —
//! useless as a per-replica LWW tie-break. THIS id instead lives in
//! `device.json` in the app config dir, OUTSIDE any synced vault, so each
//! machine keeps a distinct id that survives `pull()`. The sync orchestrator
//! stamps `SyncMeta.device` from here (not the in-vault id), giving
//! `resolve_lww` a real tie-break.

use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    device_id: String,
}

fn file(dir: &Path) -> std::path::PathBuf {
    dir.join("device.json")
}

/// Stable per-machine id (uuid v4), minted on first read and persisted to
/// `<app_config_dir>/device.json`. Subsequent calls return the same id.
/// Unlike the in-vault `device_id`, this never travels with a synced vault, so
/// it distinguishes replicas of the same vault lineage.
pub fn machine_id(dir: &Path) -> std::io::Result<String> {
    if let Ok(s) = std::fs::read_to_string(file(dir)) {
        if let Ok(stored) = serde_json::from_str::<Stored>(&s) {
            if !stored.device_id.is_empty() {
                return Ok(stored.device_id);
            }
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    let json = serde_json::to_string_pretty(&Stored { device_id: id.clone() })
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    std::fs::create_dir_all(dir)?;
    crate::paths::safe_io::write_atomic_inherited_acl(&file(dir), json.as_bytes())?;
    Ok(id)
}

use std::sync::{Mutex, PoisonError};

static CACHED: Mutex<Option<String>> = Mutex::new(None);

/// Per-process cached machine id. Runs `machine_id(dir)` until it succeeds
/// once, one caller at a time — two racing first calls must not mint two ids —
/// and returns the cached value on every later call (`dir` is ignored then).
/// Empty string only if both the read and the mint fail; a failure is not
/// cached, so the next call tries again.
pub fn cached(dir: &Path) -> String {
    cached_in(&CACHED, dir)
}

fn cached_in(slot: &Mutex<Option<String>>, dir: &Path) -> String {
    let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(id) = slot.as_ref() {
        return id.clone();
    }
    match machine_id(dir) {
        Ok(id) => {
            *slot = Some(id.clone());
            id
        }
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mints_a_uuid_and_persists_it() {
        let dir = tempfile::tempdir().unwrap();
        let id = machine_id(dir.path()).unwrap();
        assert_eq!(id.len(), 36);
        assert!(file(dir.path()).exists());
    }

    #[test]
    fn second_call_returns_the_same_id() {
        let dir = tempfile::tempdir().unwrap();
        let a = machine_id(dir.path()).unwrap();
        let b = machine_id(dir.path()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn distinct_dirs_get_distinct_ids() {
        let d1 = tempfile::tempdir().unwrap();
        let d2 = tempfile::tempdir().unwrap();
        assert_ne!(machine_id(d1.path()).unwrap(), machine_id(d2.path()).unwrap());
    }

    #[test]
    fn corrupt_file_is_reminted_and_then_stable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(file(dir.path()), b"not json").unwrap();
        let id = machine_id(dir.path()).unwrap();
        assert_eq!(id.len(), 36);
        assert_eq!(id, machine_id(dir.path()).unwrap());
    }

    #[test]
    fn cached_returns_stable_nonempty_id() {
        let dir = tempfile::tempdir().unwrap();
        let a = cached(dir.path());
        assert!(!a.is_empty());
        assert_eq!(a, cached(dir.path()));
    }

    #[test]
    fn a_failed_first_call_is_retried_and_a_success_is_cached() {
        let dir = tempfile::tempdir().unwrap();
        let slot = Mutex::new(None);
        let blocked = dir.path().join("cfg");
        std::fs::write(&blocked, b"a file where the directory should be").unwrap();
        assert_eq!(cached_in(&slot, &blocked), "");
        std::fs::remove_file(&blocked).unwrap();
        let id = cached_in(&slot, &blocked);
        assert_eq!(id.len(), 36);
        let other = tempfile::tempdir().unwrap();
        assert_eq!(cached_in(&slot, other.path()), id);
        assert!(!file(other.path()).exists(), "a cached id must not be minted again");
    }

    #[cfg(unix)]
    #[test]
    fn device_json_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        machine_id(dir.path()).unwrap();
        assert_eq!(std::fs::metadata(file(dir.path())).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
