//! Path allowlist: open/create only accept a path the Rust side itself handed
//! out (from pick_vault_path or recent_files), compared canonically so that
//! `..` and symlinks cannot smuggle a path past the check.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

// Object-bound file I/O helpers (declared here so the allowlist and the
// write/read side that must accompany it live side by side).
#[path = "safe_io.rs"]
pub mod safe_io;

/// Canonicalise for comparison. Existing files resolve directly; a save-mode
/// path does not exist yet, so canonicalise the PARENT and re-attach the file
/// name. Returns Err (→ path not allowed) when even the parent cannot be
/// resolved: the guard fails CLOSED.
pub fn normalise(p: &Path) -> std::io::Result<PathBuf> {
    match p.canonicalize() {
        Ok(c) => Ok(c),
        Err(_) => {
            let parent = p
                .parent()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no parent"))?;
            let name = p
                .file_name()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
            Ok(parent.canonicalize()?.join(name))
        }
    }
}

pub fn allow(set: &Mutex<HashSet<PathBuf>>, raw: &str) {
    if let Ok(c) = normalise(Path::new(raw)) {
        if let Ok(mut s) = set.lock() {
            s.insert(c);
        }
    }
}

/// A path the allowlist authorised, resolved once. Show and name things after
/// `raw`; do the I/O through `safe_io`, which opens exactly `canonical`.
#[derive(Debug, Clone)]
pub struct PickedPath {
    pub raw: PathBuf,
    pub canonical: PathBuf,
}

impl PickedPath {
    /// For a path that is canonical already.
    pub fn from_canonical(canonical: PathBuf) -> Self {
        Self { raw: canonical.clone(), canonical }
    }
}

/// `raw` resolved, when the result is in the allowlist.
pub fn resolve_allowed(set: &Mutex<HashSet<PathBuf>>, raw: &str) -> Option<PickedPath> {
    let canonical = normalise(Path::new(raw)).ok()?;
    let allowed = set.lock().map(|s| s.contains(&canonical)).unwrap_or(false);
    allowed.then(|| PickedPath { raw: PathBuf::from(raw), canonical })
}

/// Advisory for the PATHNAME only: it proves the canonical path was handed out
/// by this app, not that the file system object stays the same afterwards. A
/// caller that reads the file itself MUST use `resolve_allowed` and
/// `safe_io::read_picked_capped` instead of reopening the raw pathname.
/// Opening, creating and syncing a vault go by pathname after this check.
pub fn is_allowed(set: &Mutex<HashSet<PathBuf>>, raw: &str) -> bool {
    resolve_allowed(set, raw).is_some()
}

/// Every pending write grant holds its directory open (on Windows that blocks
/// renaming it, everywhere it blocks unmounting the volume), and a pick is
/// normally followed by its write at once.
const MAX_WRITE_GRANTS: usize = 4;

/// Records a picked write destination. A newer pick of the same destination
/// replaces the older one; past the limit the oldest is dropped.
pub fn add_write_grant(grants: &Mutex<Vec<safe_io::WriteGrant>>, grant: safe_io::WriteGrant) {
    if let Ok(mut g) = grants.lock() {
        g.retain(|old| !old.same_dest(&grant));
        if g.len() >= MAX_WRITE_GRANTS {
            g.remove(0);
        }
        g.push(grant);
    }
}

/// The grant for `raw`, removed: one pick, one write. Compared by directory
/// (canonically) and file name, so a directory that now resolves elsewhere is
/// refused; from here on the write is bound to the directory as picked.
pub fn take_write_grant(grants: &Mutex<Vec<safe_io::WriteGrant>>, raw: &str) -> Option<safe_io::WriteGrant> {
    let (dir, name) = safe_io::split_dest(Path::new(raw)).ok()?;
    let mut g = grants.lock().ok()?;
    let i = g.iter().position(|grant| grant.is_for(&dir, name))?;
    Some(g.remove(i))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(grants: &Mutex<Vec<safe_io::WriteGrant>>, p: &Path) {
        add_write_grant(grants, safe_io::WriteGrant::new(p).unwrap());
    }

    #[test]
    fn write_grant_is_taken_once() {
        let dir = tempfile::tempdir().unwrap();
        let grants = Mutex::new(Vec::new());
        let p = dir.path().join("out.json");
        grant(&grants, &p);
        grant(&grants, &p);
        let traversal = dir.path().join("sub/../out.json");
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        assert!(take_write_grant(&grants, dir.path().join("other.json").to_str().unwrap()).is_none(), "unpicked path denied");
        assert!(take_write_grant(&grants, traversal.to_str().unwrap()).is_some(), "picked path is granted, compared canonically");
        assert!(take_write_grant(&grants, p.to_str().unwrap()).is_none(), "a second write needs a new pick");
    }

    #[test]
    fn pending_write_grants_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let grants = Mutex::new(Vec::new());
        let p = |i: usize| dir.path().join(format!("{i}.json"));
        for i in 0..=MAX_WRITE_GRANTS {
            grant(&grants, &p(i));
        }
        assert_eq!(grants.lock().unwrap().len(), MAX_WRITE_GRANTS);
        assert!(take_write_grant(&grants, p(0).to_str().unwrap()).is_none(), "the oldest pick is dropped");
        assert!(take_write_grant(&grants, p(MAX_WRITE_GRANTS).to_str().unwrap()).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn write_grant_is_refused_once_its_directory_is_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("picked")).unwrap();
        std::fs::create_dir(dir.path().join("elsewhere")).unwrap();
        let grants = Mutex::new(Vec::new());
        let p = dir.path().join("picked/out.json");
        grant(&grants, &p);
        std::fs::rename(dir.path().join("picked"), dir.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), dir.path().join("picked")).unwrap();
        assert!(take_write_grant(&grants, p.to_str().unwrap()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn picked_symlink_resolves_until_it_points_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        for n in ["a.csv", "b.csv"] {
            std::fs::write(dir.path().join(n), n).unwrap();
        }
        let link = dir.path().join("link.csv");
        std::os::unix::fs::symlink(dir.path().join("a.csv"), &link).unwrap();
        let set = Mutex::new(HashSet::new());
        allow(&set, link.to_str().unwrap());

        let picked = resolve_allowed(&set, link.to_str().unwrap()).expect("picked link is allowed");
        assert_eq!(picked.raw, link);
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(dir.path().join("b.csv"), &link).unwrap();
        assert!(resolve_allowed(&set, link.to_str().unwrap()).is_none(), "a retargeted link is a different file");
        assert_eq!(
            safe_io::read_picked_capped(&picked, 100).unwrap().as_deref(),
            Some(&b"a.csv"[..]),
            "a link retargeted after the check still reads the authorised file"
        );
    }

    #[test]
    fn traversal_and_direct_forms_match_after_allow() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("real.vault"), b"x").unwrap();
        let set = Mutex::new(HashSet::new());

        let direct = dir.path().join("real.vault");
        allow(&set, direct.to_str().unwrap());

        let traversal = dir.path().join("sub/../real.vault");
        assert!(is_allowed(&set, traversal.to_str().unwrap()), "traversal form must resolve equal");
        assert!(!is_allowed(&set, dir.path().join("other.vault").to_str().unwrap()), "unlisted path denied");
    }

    #[test]
    fn save_mode_nonexistent_path_normalises_via_parent() {
        let dir = tempfile::tempdir().unwrap();
        let set = Mutex::new(HashSet::new());
        let newp = dir.path().join("brand-new.vault");
        allow(&set, newp.to_str().unwrap());
        assert!(is_allowed(&set, newp.to_str().unwrap()), "a save-mode path must be allowable before it exists");
    }

    #[test]
    fn missing_parent_fails_closed() {
        let set = Mutex::new(HashSet::new());
        assert!(!is_allowed(&set, "/no/such/dir/x.vault"), "unresolvable parent -> denied");
    }

    #[test]
    fn open_style_guard_refuses_a_path_never_handed_out() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("real.vault"), b"x").unwrap();
        let set = Mutex::new(HashSet::new());
        assert!(!is_allowed(&set, dir.path().join("real.vault").to_str().unwrap()));
    }
}
