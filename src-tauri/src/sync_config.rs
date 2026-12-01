//! Per-vault sync target, persisted OUTSIDE the encrypted vault so it can be
//! read before unlock (folder-mode materialize) and holds the last-synced
//! baseline (Drive file id + revision) for the post-open LWW reconcile. Mirrors
//! `recent.json` / `auth_failures`: a single `sync.json` in the app config dir,
//! keyed by the normalized vault path. Never holds secrets — OAuth tokens live
//! in the keyring; only a Drive file id + revision + last-sync timestamp here.

use std::collections::BTreeMap;
use std::io::{Error, ErrorKind, Result};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum SyncTarget {
    None,
    Folder {
        path: String,
    },
    Gdrive {
        file_id: Option<String>,
        rev: u64,
        last_sync: i64,
        /// Per-vault filename in Drive's appDataFolder (`kokos-<device_id>.kokos`),
        /// derived at gdrive_connect from the vault's in-vault `device_id` (see
        /// `remote_name_for_device`) and stable across syncs AND machines: the
        /// same vault lineage always derives the same name (multi-device
        /// convergence on one remote file), while distinct vaults get distinct
        /// names (no cross-vault collision). `None` for legacy records — the
        /// client then falls back to the shared `FILE_NAME`.
        #[serde(default)]
        remote_name: Option<String>,
        /// Optional user-set backup note (e.g. "From my Macbook"), written into
        /// the Drive file's appProperties and shown on the restore list. `None`
        /// = unset (legacy records default here via serde).
        #[serde(default)]
        note: Option<String>,
    },
}

fn file(dir: &Path) -> std::path::PathBuf {
    dir.join("sync.json")
}

fn key(vault_path: &str) -> String {
    crate::paths::normalise(std::path::Path::new(vault_path))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| vault_path.to_string())
}

/// The stable per-vault remote filename in Drive's appDataFolder, derived from
/// the vault's in-vault `device_id` (DB `metadata`). That id is minted once at
/// vault creation and copied verbatim by whole-file `pull()`, so every replica
/// of one vault lineage — including the same vault opened on another machine —
/// derives the SAME name and converges on ONE remote file, while two
/// separately-created vaults get distinct names and never collide. (A vault file
/// manually COPIED into a second vault shares its lineage id, so both would map
/// to one remote file — a rare, deliberate case treated as the same sync unit.)
pub fn remote_name_for_device(device_id: &str) -> String {
    format!("kokos-{device_id}.kokos")
}

/// Records stay raw JSON: one this version cannot read must neither hide the
/// others nor be lost when the file is rewritten.
type Records = BTreeMap<String, serde_json::Value>;

/// Serialises `save`'s read-modify-write, so two vaults saved at once cannot
/// drop each other's record.
static SAVE: Mutex<()> = Mutex::new(());

/// Best-effort: an unreadable file or record reads as "no sync target".
pub fn load(dir: &Path, vault_path: &str) -> SyncTarget {
    std::fs::read(file(dir))
        .ok()
        .and_then(|b| serde_json::from_slice::<Records>(&b).ok())
        .and_then(|mut m| m.remove(&key(vault_path)))
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or(SyncTarget::None)
}

/// The records `save` builds on. Strict, unlike `load`: writing the file back
/// from an empty map after a failed read would wipe every other vault's
/// target. A file that does not parse is set aside and a fresh one started.
fn read_for_save(dir: &Path) -> Result<Records> {
    let bytes = match std::fs::read(file(dir)) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Records::new()),
        Err(e) => return Err(e),
    };
    match serde_json::from_slice(&bytes) {
        Ok(map) => Ok(map),
        Err(_) => {
            std::fs::rename(file(dir), free_corrupt_path(dir)?)?;
            Ok(Records::new())
        }
    }
}

/// `sync.json.corrupt`, or with a number appended when that name is taken.
fn free_corrupt_path(dir: &Path) -> Result<std::path::PathBuf> {
    let mut n = 0u32;
    loop {
        let name = match n {
            0 => "sync.json.corrupt".to_string(),
            n => format!("sync.json.corrupt.{n}"),
        };
        let path = dir.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(path),
            Err(e) => return Err(e),
            Ok(_) => n += 1,
        }
    }
}

pub fn save(dir: &Path, vault_path: &str, target: &SyncTarget) -> Result<()> {
    let _serial = SAVE.lock().unwrap_or_else(PoisonError::into_inner);
    let mut map = read_for_save(dir)?;
    match target {
        SyncTarget::None => {
            map.remove(&key(vault_path));
        }
        t => {
            let record = serde_json::to_value(t).map_err(|e| Error::new(ErrorKind::Other, e))?;
            map.insert(key(vault_path), record);
        }
    }
    let json = serde_json::to_string_pretty(&map)
        .map_err(|e| Error::new(ErrorKind::Other, e))?;
    std::fs::create_dir_all(dir)?;
    crate::paths::safe_io::write_atomic_inherited_acl(&file(dir), json.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_missing_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(load(dir.path(), "/a/b/v.kokos"), SyncTarget::None));
    }

    #[test]
    fn save_then_load_roundtrips_per_path() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), "/a/v.kokos", &SyncTarget::Folder { path: "/ic/v.kokos".into() }).unwrap();
        save(dir.path(), "/b/v.kokos", &SyncTarget::Gdrive { file_id: Some("fid".into()), rev: 3, last_sync: 42, remote_name: Some("v-abcd1234.kokos".into()), note: Some("From my Macbook".into()) }).unwrap();
        assert!(matches!(load(dir.path(), "/a/v.kokos"), SyncTarget::Folder { path } if path == "/ic/v.kokos"));
        match load(dir.path(), "/b/v.kokos") {
            SyncTarget::Gdrive { file_id, rev, last_sync, remote_name, note } => { assert_eq!(file_id.as_deref(), Some("fid")); assert_eq!(rev, 3); assert_eq!(last_sync, 42); assert_eq!(remote_name.as_deref(), Some("v-abcd1234.kokos")); assert_eq!(note.as_deref(), Some("From my Macbook")); }
            _ => panic!("expected gdrive"),
        }
        assert!(matches!(load(dir.path(), "/c/v.kokos"), SyncTarget::None));
    }

    #[test]
    fn overwrite_replaces_target_for_path() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), "/a/v.kokos", &SyncTarget::Folder { path: "/x".into() }).unwrap();
        save(dir.path(), "/a/v.kokos", &SyncTarget::None).unwrap();
        assert!(matches!(load(dir.path(), "/a/v.kokos"), SyncTarget::None));
    }

    #[test]
    fn remote_name_for_device_is_stable_and_lineage_keyed() {
        let id = "9f3c1e4a-1111-2222-3333-444455556666";
        let a = remote_name_for_device(id);
        assert_eq!(a, "kokos-9f3c1e4a-1111-2222-3333-444455556666.kokos");
        assert_eq!(a, remote_name_for_device(id));
        assert_ne!(a, remote_name_for_device("a1b8c2d0-0000-0000-0000-000000000000"));
        assert!(a.ends_with(".kokos"));
    }

    fn folder(p: &str) -> SyncTarget {
        SyncTarget::Folder { path: p.into() }
    }

    #[test]
    fn a_corrupt_file_is_set_aside_never_over_an_earlier_one() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("sync.json.corrupt"), b"earlier").unwrap();
        std::fs::write(file(dir.path()), b"{ not json").unwrap();
        assert!(matches!(load(dir.path(), "/a/v.kokos"), SyncTarget::None));
        save(dir.path(), "/a/v.kokos", &folder("/x")).unwrap();
        assert!(matches!(load(dir.path(), "/a/v.kokos"), SyncTarget::Folder { path } if path == "/x"));
        assert_eq!(std::fs::read(dir.path().join("sync.json.corrupt")).unwrap(), b"earlier");
        assert_eq!(std::fs::read(dir.path().join("sync.json.corrupt.1")).unwrap(), b"{ not json");
    }

    #[test]
    fn a_read_error_fails_the_save_and_leaves_the_file_alone() {
        let dir = tempfile::tempdir().unwrap();
        // A directory in the file's place: reading it fails, and not with NotFound.
        std::fs::create_dir(file(dir.path())).unwrap();
        assert!(save(dir.path(), "/a/v.kokos", &folder("/x")).is_err());
        assert!(file(dir.path()).is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn an_unknown_record_neither_hides_nor_loses_anything() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            file(dir.path()),
            r#"{"/a/v.kokos":{"kind":"folder","path":"/x"},"/b/v.kokos":{"kind":"webdav","url":"u"}}"#,
        )
        .unwrap();
        assert!(matches!(load(dir.path(), "/a/v.kokos"), SyncTarget::Folder { path } if path == "/x"));
        assert!(matches!(load(dir.path(), "/b/v.kokos"), SyncTarget::None));
        save(dir.path(), "/c/v.kokos", &folder("/y")).unwrap();
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(file(dir.path())).unwrap()).unwrap();
        assert_eq!(v["/b/v.kokos"], serde_json::json!({ "kind": "webdav", "url": "u" }));
        assert_eq!(v["/a/v.kokos"]["path"], "/x");
        assert_eq!(v["/c/v.kokos"]["path"], "/y");
    }

    #[test]
    fn concurrent_saves_keep_every_record() {
        let dir = tempfile::tempdir().unwrap();
        std::thread::scope(|s| {
            for i in 0..8 {
                let d = dir.path();
                s.spawn(move || save(d, &format!("/v{i}.kokos"), &folder("/x")).unwrap());
            }
        });
        for i in 0..8 {
            assert!(matches!(load(dir.path(), &format!("/v{i}.kokos")), SyncTarget::Folder { .. }));
        }
    }

    #[cfg(unix)]
    #[test]
    fn sync_json_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), "/a/v.kokos", &folder("/x")).unwrap();
        assert_eq!(std::fs::metadata(file(dir.path())).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn legacy_gdrive_without_note_deserializes_to_none() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_json = r#"{"/legacy/v.kokos":{"kind":"gdrive","file_id":"fid","rev":1,"last_sync":10,"remote_name":"v-legacy.kokos"}}"#;
        std::fs::write(file(dir.path()), legacy_json).unwrap();
        match load(dir.path(), "/legacy/v.kokos") {
            SyncTarget::Gdrive { note, .. } => assert_eq!(note, None),
            _ => panic!("expected gdrive"),
        }
    }
}
