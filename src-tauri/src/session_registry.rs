//! N concurrently-open vault sessions, keyed by canonical path (the same key
//! the keychain uses). One entry is `active`; commands with no explicit
//! `vault_id` operate on it. Dep-free `Vec` backing: N is a handful, so linear
//! scans are cheaper than pulling in a map crate and churning the MSRV policy.
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use kokos_core::session::Session;

pub type VaultId = String;

struct Entry {
    id: VaultId,
    session: Session,
}

pub struct SessionRegistry {
    entries: Vec<Entry>,
    active: Option<VaultId>,
    /// Bumped by every `lock_all`. An unlock reads it before its slow KDF and
    /// publishes the session only if it is unchanged, so a lock-all that lands
    /// in between (Lock All, idle lock, sleep, hide-to-tray with lock on
    /// close) is not undone by an unlock that started earlier.
    lock_epoch: u64,
    /// How often each vault was unlocked, see `unlock_mark`.
    unlocks: HashMap<VaultId, u64>,
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self { entries: Vec::new(), active: None, lock_epoch: 0, unlocks: HashMap::new() }
    }

    fn pos(&self, id: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.id == id)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.pos(id).is_some()
    }

    /// Add or replace by id; a genuinely new id is appended (tab order) and
    /// becomes active. Re-inserting an existing id swaps its session in place
    /// and does NOT change order or active.
    pub fn insert(&mut self, id: VaultId, session: Session) {
        self.note_unlock(&id);
        match self.pos(&id) {
            Some(i) => self.entries[i].session = session,
            None => {
                self.active = Some(id.clone());
                self.entries.push(Entry { id, session });
            }
        }
    }

    pub fn get(&self, id: &str) -> Option<&Session> {
        self.pos(id).map(|i| &self.entries[i].session)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Session> {
        self.pos(id).map(|i| &mut self.entries[i].session)
    }

    pub fn active_id(&self) -> Option<&str> {
        self.active.as_deref()
    }

    pub fn set_active(&mut self, id: &str) -> bool {
        if self.contains(id) {
            self.active = Some(id.to_string());
            true
        } else {
            false
        }
    }

    /// `id` when present AND known, else the active id. An unknown explicit id
    /// resolves to `None` (fail closed) rather than silently using active.
    pub fn resolve<'a>(&'a self, id: Option<&'a str>) -> Option<&'a str> {
        match id {
            Some(i) => self.contains(i).then_some(i),
            None => self.active_id(),
        }
    }

    pub fn active_mut(&mut self) -> Option<&mut Session> {
        let id = self.active.clone()?;
        self.get_mut(&id)
    }

    /// Drops the entry (its `Session` is zeroized on drop). If it was active,
    /// active moves to the now-previous entry, or `None` when the set is empty.
    pub fn remove(&mut self, id: &str) -> Option<Session> {
        let i = self.pos(id)?;
        let entry = self.entries.remove(i);
        if self.active.as_deref() == Some(id) {
            let prev = i.saturating_sub(1);
            self.active = self.entries.get(prev).map(|e| e.id.clone());
        }
        Some(entry.session)
    }

    pub fn lock_one(&mut self, id: &str) -> bool {
        match self.get_mut(id) {
            Some(s) => {
                s.lock();
                true
            }
            None => false,
        }
    }

    /// Also starts a new lock epoch, see `lock_epoch`. `lock_one` does not:
    /// it targets an open vault, while an unlock in flight targets a locked
    /// one, and a second unlock of the same vault is already refused at
    /// publish time by the `AlreadyOpen` check.
    pub fn lock_all(&mut self) {
        self.lock_epoch = self.lock_epoch.wrapping_add(1);
        for e in &mut self.entries {
            e.session.lock();
        }
    }

    pub fn lock_epoch(&self) -> u64 {
        self.lock_epoch
    }

    /// Changes with every unlock of `id`, also across closing its tab. An
    /// unlock that waits on a system prompt compares it: the vault may have
    /// been unlocked by password meanwhile and locked again, which neither
    /// `lock_epoch` nor the `AlreadyOpen` check shows.
    pub fn unlock_mark(&self, id: &str) -> u64 {
        self.unlocks.get(id).copied().unwrap_or(0)
    }

    /// For an unlock that puts the vault into an existing session; `insert`
    /// does this itself.
    pub fn note_unlock(&mut self, id: &str) {
        let n = self.unlocks.entry(id.to_string()).or_default();
        *n = n.wrapping_add(1);
    }

    pub fn open_paths(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.id.clone()).collect()
    }

    /// Reorder `entries` so ids listed in `ordered_ids` come first in that
    /// relative order; ids not mentioned keep their current relative order,
    /// appended after. Unknown ids in `ordered_ids` are ignored. `active` is
    /// untouched — tab order is independent of which vault is selected. Returns
    /// `true` iff the entry order actually changed, so the caller can skip a
    /// needless (and, for an empty/no-op registry, destructive) re-persist.
    pub fn reorder(&mut self, ordered_ids: &[String]) -> bool {
        let before: Vec<VaultId> = self.entries.iter().map(|e| e.id.clone()).collect();
        self.entries.sort_by_key(|e| {
            ordered_ids.iter().position(|o| o == &e.id).unwrap_or(usize::MAX)
        });
        self.entries.iter().zip(before.iter()).any(|(e, b)| &e.id != b)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Session> {
        self.entries.iter_mut().map(|e| &mut e.session)
    }
}

/// Audits, saves and locks every open vault. Locking never depends on the
/// audit or the save succeeding: a panic in one vault's save is contained, and
/// a poisoned registry is locked without touching the vaults' contents, which
/// may be half-changed.
pub fn lock_all_vaults(sessions: &Mutex<SessionRegistry>) {
    match sessions.lock() {
        Ok(mut reg) => {
            for s in reg.iter_mut() {
                if let Some(v) = s.vault.as_mut() {
                    let _ = catch_unwind(AssertUnwindSafe(|| {
                        let _ = kokos_core::vault::save_with_audit(v, "lock", None);
                    }));
                }
            }
            reg.lock_all();
        }
        Err(poisoned) => poisoned.into_inner().lock_all(),
    }
}

/// Whether any session holds an unlocked vault, read even from a poisoned
/// registry: the auto-lock watcher must still see the vault it has to lock.
pub fn any_vault_open(sessions: &Mutex<SessionRegistry>) -> bool {
    let reg = crate::state::lock_recovered(sessions);
    reg.entries.iter().any(|e| e.session.vault.is_some())
}

impl Default for SessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kokos_core::session::Session;

    fn reg_with(ids: &[&str]) -> SessionRegistry {
        let mut r = SessionRegistry::new();
        for id in ids {
            r.insert((*id).to_string(), Session::new());
        }
        r
    }

    #[test]
    fn insert_sets_active_and_preserves_order() {
        let r = reg_with(&["/a", "/b", "/c"]);
        assert_eq!(r.open_paths(), vec!["/a", "/b", "/c"]);
        assert_eq!(r.active_id(), Some("/c"), "the last inserted is active");
    }

    #[test]
    fn insert_existing_id_replaces_without_duplicating_order() {
        let mut r = reg_with(&["/a", "/b"]);
        r.insert("/a".to_string(), Session::new());
        assert_eq!(r.open_paths(), vec!["/a", "/b"], "re-insert must not duplicate the id");
        assert_eq!(r.active_id(), Some("/b"), "re-inserting an existing id must not change which vault is active");
    }

    #[test]
    fn contains_reports_membership() {
        let r = reg_with(&["/a"]);
        assert!(r.contains("/a"));
        assert!(!r.contains("/missing"));
    }

    #[test]
    fn resolve_prefers_explicit_id_then_falls_back_to_active() {
        let r = reg_with(&["/a", "/b"]);
        assert_eq!(r.resolve(Some("/a")), Some("/a"), "explicit known id wins");
        assert_eq!(r.resolve(None), Some("/b"), "None falls back to active");
        assert_eq!(r.resolve(Some("/missing")), None, "an unknown explicit id resolves to None, not active");
    }

    #[test]
    fn set_active_switches_only_to_a_known_id() {
        let mut r = reg_with(&["/a", "/b"]);
        assert!(r.set_active("/a"));
        assert_eq!(r.active_id(), Some("/a"));
        assert!(!r.set_active("/missing"));
        assert_eq!(r.active_id(), Some("/a"), "a failed switch leaves active unchanged");
    }

    #[test]
    fn remove_active_moves_active_to_previous_entry() {
        let mut r = reg_with(&["/a", "/b", "/c"]);
        assert!(r.remove("/c").is_some());
        assert_eq!(r.active_id(), Some("/b"), "removing active moves to the previous in order");
        assert_eq!(r.open_paths(), vec!["/a", "/b"]);
    }

    #[test]
    fn remove_last_clears_active() {
        let mut r = reg_with(&["/a"]);
        r.remove("/a");
        assert_eq!(r.active_id(), None);
        assert!(r.open_paths().is_empty());
    }

    #[test]
    fn lock_one_locks_only_that_session_lock_all_locks_every() {
        let mut r = reg_with(&["/a", "/b"]);
        assert!(r.lock_one("/a"));
        assert!(!r.lock_one("/missing"));
        r.lock_all();
    }

    #[test]
    fn lock_all_starts_a_new_epoch_lock_one_does_not() {
        let mut r = reg_with(&["/a", "/b"]);
        let before = r.lock_epoch();
        r.lock_one("/a");
        assert_eq!(r.lock_epoch(), before, "locking one vault must not cancel unlocks of others");
        r.lock_all();
        let after = r.lock_epoch();
        assert_ne!(after, before, "an unlock started before lock-all must see a changed epoch");
        r.insert("/c".into(), Session::new());
        assert_eq!(r.lock_epoch(), after, "an unlock after lock-all keeps the new epoch and goes through");
    }

    #[test]
    fn unlock_mark_tells_an_unlock_since_even_after_a_lock() {
        let mut r = reg_with(&["/a", "/b"]);
        let (a, b) = (r.unlock_mark("/a"), r.unlock_mark("/b"));
        r.lock_one("/a");
        assert_eq!(r.unlock_mark("/a"), a, "locking is not an unlock");
        r.insert("/a".into(), Session::new());
        r.lock_one("/a");
        assert_ne!(r.unlock_mark("/a"), a);
        assert_eq!(r.unlock_mark("/b"), b, "other vaults are not affected");
        assert_eq!(r.unlock_mark("/never"), 0);
    }

    #[test]
    fn lock_all_bumps_the_epoch_even_with_nothing_open() {
        let mut r = SessionRegistry::new();
        let before = r.lock_epoch();
        r.lock_all();
        assert_ne!(r.lock_epoch(), before, "restored locked tabs live outside the registry, so an unlock can be in flight with nothing in it");
    }

    #[test]
    fn lock_all_then_reinsert_unlocks_only_the_reopened_one() {
        let mut r = SessionRegistry::new();
        r.insert("/a".into(), Session::new());
        r.insert("/b".into(), Session::new());
        r.lock_all();
        r.insert("/a".into(), Session::new());
        assert!(r.contains("/a") && r.contains("/b"), "both remain present after a single-vault unlock");
    }

    /// A registry holding one really open vault, behind a mutex.
    fn open_vault_registry(dir: &std::path::Path) -> Mutex<SessionRegistry> {
        let fast = kokos_core::crypto::Argon2Params { memory_kib: 19_456, time_cost: 2, parallelism: 1 };
        let path = dir.join("v.kokos");
        let v = kokos_core::vault::create(&path, b"pw", "", fast, None).unwrap();
        let mut s = Session::new();
        s.vault = Some(v);
        let mut r = SessionRegistry::new();
        r.insert("/v".into(), s);
        Mutex::new(r)
    }

    fn poison(m: &Mutex<SessionRegistry>) {
        let r = catch_unwind(AssertUnwindSafe(|| {
            let _guard = m.lock().unwrap();
            panic!("poison the registry");
        }));
        assert!(r.is_err());
        assert!(m.is_poisoned());
    }

    #[test]
    fn lock_all_vaults_audits_and_locks() {
        let dir = tempfile::tempdir().unwrap();
        let m = open_vault_registry(dir.path());
        assert!(any_vault_open(&m));
        lock_all_vaults(&m);
        assert!(!any_vault_open(&m));
        let v = kokos_core::vault::open(&dir.path().join("v.kokos"), b"pw", None).unwrap();
        assert_eq!(kokos_core::audit::list(&v.conn, 1).unwrap()[0].event, "lock");
    }

    #[test]
    fn a_poisoned_registry_is_still_locked_but_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let m = open_vault_registry(dir.path());
        let before = std::fs::read(dir.path().join("v.kokos")).unwrap();
        poison(&m);
        assert!(any_vault_open(&m), "the open vault must be visible through the poison");
        let epoch = crate::state::lock_recovered(&m).lock_epoch();
        lock_all_vaults(&m);
        assert!(!any_vault_open(&m));
        assert_ne!(crate::state::lock_recovered(&m).lock_epoch(), epoch);
        assert_eq!(
            std::fs::read(dir.path().join("v.kokos")).unwrap(),
            before,
            "a possibly half-changed vault must not be written"
        );
    }

    #[test]
    fn reorder_applies_the_given_order() {
        let mut r = reg_with(&["/a", "/b", "/c"]);
        r.reorder(&["/c".into(), "/a".into(), "/b".into()]);
        assert_eq!(r.open_paths(), vec!["/c", "/a", "/b"]);
    }

    #[test]
    fn reorder_puts_unlisted_ids_after_listed_keeping_their_order() {
        let mut r = reg_with(&["/a", "/b", "/c", "/d"]);
        r.reorder(&["/c".into(), "/a".into()]);
        assert_eq!(r.open_paths(), vec!["/c", "/a", "/b", "/d"]);
    }

    #[test]
    fn reorder_ignores_unknown_ids() {
        let mut r = reg_with(&["/a", "/b"]);
        r.reorder(&["/x".into(), "/b".into(), "/a".into()]);
        assert_eq!(r.open_paths(), vec!["/b", "/a"], "unknown /x is ignored, present ids reorder");
    }

    #[test]
    fn reorder_leaves_active_unchanged() {
        let mut r = reg_with(&["/a", "/b", "/c"]);
        r.reorder(&["/c".into(), "/b".into(), "/a".into()]);
        assert_eq!(r.active_id(), Some("/c"), "reorder is order-only, never touches selection");
    }

    #[test]
    fn reorder_with_empty_list_is_a_noop() {
        let mut r = reg_with(&["/a", "/b", "/c"]);
        r.reorder(&[]);
        assert_eq!(r.open_paths(), vec!["/a", "/b", "/c"]);
    }

    #[test]
    fn reorder_reports_true_when_order_changes() {
        let mut r = reg_with(&["/a", "/b", "/c"]);
        assert!(r.reorder(&["/c".into(), "/b".into(), "/a".into()]), "a real permutation reports changed");
    }

    #[test]
    fn reorder_reports_false_when_order_unchanged() {
        let mut r = reg_with(&["/a", "/b", "/c"]);
        assert!(!r.reorder(&["/a".into(), "/b".into(), "/c".into()]), "identical order reports no change");
    }

    #[test]
    fn reorder_on_empty_registry_reports_no_change() {
        let mut r = SessionRegistry::new();
        assert!(!r.reorder(&["/a".into(), "/b".into()]), "empty registry can't change — caller must skip persist");
        assert!(r.open_paths().is_empty());
    }
}
