//! Per-vault master-password storage in the OS keyring (macOS Keychain /
//! Windows Credential Manager / Linux Secret Service). Opt-in fast-unlock:
//! the master password is stored deliberately and read back only in the
//! backend — it is never returned to the WebView. Keyed by the
//! canonical vault path so a moved vault simply misses (graceful fallback).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(target_os = "macos")]
use security_framework::item::{ItemClass, ItemSearchOptions};

pub(crate) const SERVICE: &str = "Kokos";

/// Canonical vault path used as the keyring account. Must match across
/// store/fetch/delete/has or entries never line up. Falls back to the raw
/// string when the path cannot be canonicalised (e.g. file already moved).
fn account(path: &str) -> String {
    crate::paths::normalise(Path::new(path))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string())
}

/// Process-local cache of one `keyring::Entry` handle per account.
///
/// The real backends (macOS Keychain, Windows Credential Manager, Linux
/// Secret Service) always query the OS store live on every call and never
/// cache the secret itself, so reusing a handle changes nothing for
/// production behaviour or the secret boundary — the cached
/// value here is only the (service, account) descriptor, never the
/// password. keyring's mock backend, however, has
/// `CredentialPersistence::EntryOnly`: its in-memory data lives on the
/// single `Entry` object that created it, with no persistence tied to the
/// (service, user) pair across independent `Entry::new` calls (this is by
/// design — the mock exists so a test can inject errors on a held entry,
/// not to model a real store). Without this cache, `store(path, ..)`
/// followed by `fetch(path)` in a test would always see `None`, because
/// each call would build its own throwaway mock credential.
fn entries() -> &'static Mutex<HashMap<String, Arc<keyring::Entry>>> {
    static ENTRIES: OnceLock<Mutex<HashMap<String, Arc<keyring::Entry>>>> = OnceLock::new();
    ENTRIES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Run `f` against the cached entry for `path`, creating it on first use.
fn with_entry<T>(
    path: &str,
    f: impl FnOnce(&keyring::Entry) -> keyring::Result<T>,
) -> keyring::Result<T> {
    let acct = account(path);
    let entry = {
        let mut cache = entries().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(e) = cache.get(&acct) {
            Arc::clone(e)
        } else {
            let e = Arc::new(keyring::Entry::new(SERVICE, &acct)?);
            cache.insert(acct, Arc::clone(&e));
            e
        }
    };
    f(&entry)
}

pub fn store(path: &str, master_pw: &str) -> keyring::Result<()> {
    with_entry(path, |entry| entry.set_password(master_pw))
}

pub fn fetch(path: &str) -> keyring::Result<Option<String>> {
    with_entry(path, |entry| match entry.get_password() {
        Ok(pw) => Ok(Some(pw)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e),
    })
}

pub fn delete(path: &str) -> keyring::Result<()> {
    let acct = account(path);
    let result = with_entry(path, |entry| match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) if absent(&acct) => Ok(()),
        Err(e) => Err(e),
    });
    if result.is_ok() {
        let mut cache = entries().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.remove(&acct);
    }
    result
}

/// Whether a saved entry exists, as far as it can be told without prompting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Presence {
    Yes,
    No,
    /// The store is there but did not answer.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only the Linux probe can fail
    Unknown,
}

pub fn has(path: &str) -> bool {
    probe(path) == Presence::Yes
}

/// Existence check for the fast-unlock master-password entry — MUST NOT read
/// the secret. The Settings screen and every lock screen call this on mount
/// just to decide whether to render a "saved password" button, so it runs
/// unattended and often. Reading the item's DATA (`get_password`) makes macOS
/// present an "authenticate to continue" Keychain dialog whenever the item is
/// foreign to the running code signature (e.g. after re-signing the app), and
/// costs a live secret access for nothing. A metadata-only
/// `SecItemCopyMatching` that requests neither `kSecReturnData` nor a ref only
/// confirms presence via the returned metadata without decrypting the payload,
/// so it never prompts — mirrors `biometric_macos::has_biometric`. As there,
/// `.load_attributes(true)` (`kSecReturnAttributes`, unprotected metadata) is
/// REQUIRED: a search with no `kSecReturn*` key makes macOS fall back toward
/// data access, which for a foreign/re-signed item raises the very keychain
/// authorization prompt this avoids.
#[cfg(target_os = "macos")]
pub fn probe(path: &str) -> Presence {
    let found = ItemSearchOptions::new()
        .class(ItemClass::generic_password())
        .service(SERVICE)
        .account(&account(path))
        .load_attributes(true)
        .limit(1i64)
        .search()
        .is_ok();
    if found { Presence::Yes } else { Presence::No }
}

/// Linux: ask the Secret Service whether a matching item exists, without
/// unlocking anything. `fetch` would not do: keyring unlocks a locked match,
/// which puts up the system's unlock prompt and waits for the answer. Locked
/// items count, since the prompt is wanted once the user picks fast unlock.
#[cfg(target_os = "linux")]
pub fn probe(path: &str) -> Presence {
    presence(&account(path))
}

/// `probe` for a finished keyring account.
#[cfg(target_os = "linux")]
fn presence(acct: &str) -> Presence {
    match search(acct) {
        Ok(m) if m.unlocked || m.locked => Presence::Yes,
        Ok(_) | Err(SearchError::NoService) => Presence::No,
        Err(SearchError::Failed) => Presence::Unknown,
    }
}

/// Whether the store answered that it holds no entry for `acct`. Deleting one
/// is then a success even if keyring reports an error, as it does with no
/// default collection. A store that cannot be reached proves nothing: an entry
/// saved earlier may still be there, so the deletion has failed.
#[cfg(target_os = "linux")]
fn absent(acct: &str) -> bool {
    matches!(search(acct), Ok(m) if !m.unlocked && !m.locked)
}

/// The other backends report a missing entry as `NoEntry`.
#[cfg(not(target_os = "linux"))]
fn absent(_acct: &str) -> bool {
    false
}

/// Others: the Windows Credential Manager has neither the foreign-item prompt
/// nor a locked state, and the `keyring` crate exposes no metadata-only probe,
/// so keep the `fetch`-based existence check there.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn probe(path: &str) -> Presence {
    match fetch(path) {
        Ok(Some(_)) => Presence::Yes,
        _ => Presence::No,
    }
}

/// Where the Secret Service found items for an account.
#[cfg(target_os = "linux")]
struct Matches {
    unlocked: bool,
    locked: bool,
}

#[cfg(target_os = "linux")]
enum SearchError {
    /// No session bus, no secret service, or no access to it: nothing can be
    /// stored there.
    NoService,
    /// The service is there but did not answer, e.g. it is still starting.
    Failed,
}

/// Whether a D-Bus error means there is no secret service to ask. `AccessDenied`
/// is a sandbox that keeps the app away from it (a snap whose plug is not
/// connected).
#[cfg(any(target_os = "linux", test))]
fn is_no_service(error_name: Option<&str>) -> bool {
    matches!(
        error_name,
        Some(
            "org.freedesktop.DBus.Error.ServiceUnknown"
                | "org.freedesktop.DBus.Error.NameHasNoOwner"
                | "org.freedesktop.DBus.Error.AccessDenied"
        )
    )
}

/// The attributes keyring's Secret Service backend searches by. It stores
/// entries made without a target under the target `default`.
#[cfg(target_os = "linux")]
fn search_attributes(acct: &str) -> HashMap<&str, &str> {
    HashMap::from([("target", "default"), ("service", SERVICE), ("username", acct)])
}

/// `SearchItems` on the Secret Service: returns item paths only and needs no
/// session. The specification has it answer for locked items without a prompt,
/// and GNOME Keyring does; KeePassXC has a setting to unlock the database
/// before searching, and may ask. Even then the wait here is bounded.
/// `acct` is a finished keyring account.
#[cfg(target_os = "linux")]
fn search(acct: &str) -> Result<Matches, SearchError> {
    // Bounds an unresponsive service; a running one answers at once, and a
    // D-Bus activated one needs a moment to start.
    const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
    let conn = dbus::blocking::Connection::new_session().map_err(|_| SearchError::NoService)?;
    let service = conn.with_proxy("org.freedesktop.secrets", "/org/freedesktop/secrets", TIMEOUT);
    let (unlocked, locked): (Vec<dbus::Path<'static>>, Vec<dbus::Path<'static>>) = service
        .method_call("org.freedesktop.Secret.Service", "SearchItems", (search_attributes(acct),))
        .map_err(|e: dbus::Error| {
            if is_no_service(e.name()) { SearchError::NoService } else { SearchError::Failed }
        })?;
    Ok(Matches { unlocked: !unlocked.is_empty(), locked: !locked.is_empty() })
}

/// Gdrive refresh-token account, prefixed so it never collides with the
/// master-pw entry keyed by the bare path above.
fn gdrive_account(path: &str) -> String {
    format!("gdrive:{}", account(path))
}

pub fn gdrive_store(path: &str, refresh_token: &str) -> keyring::Result<()> {
    with_entry(&gdrive_account(path), |e| e.set_password(refresh_token))
}

/// Whether the token can be read without the system asking the user to unlock
/// the keyring. Only a Linux keyring has such a state; one that does not answer
/// counts as locked.
#[cfg(target_os = "linux")]
fn gdrive_readable(path: &str) -> bool {
    matches!(search(&account(&gdrive_account(path))), Ok(m) if !m.locked)
}

#[cfg(not(target_os = "linux"))]
fn gdrive_readable(_path: &str) -> bool {
    true
}

/// Makes the token readable if the keyring it is in is locked: the system asks
/// the user and this waits for the answer, so call it only for something the user
/// asked for and while holding nothing. A no-op outside Linux.
pub fn gdrive_unlock(path: &str) -> keyring::Result<()> {
    if !gdrive_readable(path) {
        gdrive_read(path)?;
    }
    Ok(())
}

/// Reads the token, failing on a keyring that is locked or does not answer
/// rather than asking the user: syncs run unattended and while a vault is being
/// locked or closed, which must not wait for that answer. See `gdrive_unlock`.
pub fn gdrive_fetch(path: &str) -> keyring::Result<Option<String>> {
    if !gdrive_readable(path) {
        return Err(keyring::Error::NoStorageAccess("the keyring is locked or not available".into()));
    }
    gdrive_read(path)
}

fn gdrive_read(path: &str) -> keyring::Result<Option<String>> {
    with_entry(&gdrive_account(path), |e| match e.get_password() {
        Ok(p) => Ok(Some(p)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e),
    })
}

pub fn gdrive_delete(path: &str) -> keyring::Result<()> {
    let acct = gdrive_account(path);
    with_entry(&acct, |e| match e.delete_credential() {
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) if absent(&account(&acct)) => Ok(()),
        r => r,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock() {
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
    }

    #[test]
    fn store_fetch_delete_roundtrip() {
        mock();
        let p = "/tmp/kokos-kr-roundtrip.vault";
        store(p, "pw1").unwrap();
        assert_eq!(fetch(p).unwrap().as_deref(), Some("pw1"));
        // Elsewhere `has` asks the OS store directly, not the mock.
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        assert!(has(p));
        delete(p).unwrap();
        assert_eq!(fetch(p).unwrap(), None);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        assert!(!has(p));
    }

    /// The probe builds its own query, so it must stay a subset of what
    /// keyring stores or `has` never finds anything.
    #[cfg(target_os = "linux")]
    #[test]
    fn probe_searches_by_the_attributes_keyring_stores() {
        let acct = account("/tmp/kokos-kr-probe.vault");
        let cred =
            keyring::secret_service::SsCredential::new_with_target(None, SERVICE, &acct).unwrap();
        for (key, value) in search_attributes(&acct) {
            assert_eq!(cred.attributes.get(key).map(String::as_str), Some(value));
        }
    }

    /// A missing or unreachable service holds nothing; any other failure, a
    /// timeout above all, says nothing about what is stored.
    #[test]
    fn only_a_missing_service_proves_absence() {
        for name in ["ServiceUnknown", "NameHasNoOwner", "AccessDenied"] {
            assert!(is_no_service(Some(&format!("org.freedesktop.DBus.Error.{name}"))), "{name}");
        }
        for name in ["NoReply", "Timeout", "Spawn.ChildExited"] {
            assert!(!is_no_service(Some(&format!("org.freedesktop.DBus.Error.{name}"))), "{name}");
        }
        assert!(!is_no_service(None));
    }

    #[test]
    fn fetch_absent_is_none_not_err() {
        mock();
        assert_eq!(fetch("/tmp/kokos-kr-absent.vault").unwrap(), None);
        assert!(!has("/tmp/kokos-kr-absent.vault"));
    }

    #[test]
    fn delete_absent_is_ok() {
        mock();
        delete("/tmp/kokos-kr-neverstored.vault").unwrap();
    }

    #[test]
    fn store_overwrites_existing() {
        mock();
        let p = "/tmp/kokos-kr-overwrite.vault";
        store(p, "old").unwrap();
        store(p, "new").unwrap();
        assert_eq!(fetch(p).unwrap().as_deref(), Some("new"));
    }

    #[test]
    fn gdrive_store_fetch_delete_roundtrip_and_no_master_pw_collision() {
        mock();
        let p = "/tmp/kokos-kr-gdrive.vault";
        store(p, "MASTERPW").unwrap();
        gdrive_store(p, "REFRESH").unwrap();
        // Not `gdrive_fetch`: on Linux it asks the real keyring first.
        assert_eq!(gdrive_read(p).unwrap().as_deref(), Some("REFRESH"));
        assert_eq!(fetch(p).unwrap().as_deref(), Some("MASTERPW"));
        gdrive_delete(p).unwrap();
        assert_eq!(gdrive_read(p).unwrap(), None);
        assert_eq!(fetch(p).unwrap().as_deref(), Some("MASTERPW"));
        delete(p).unwrap();
    }
}
