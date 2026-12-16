//! One-time removal of master passwords saved for fast unlock on Windows and
//! Linux.
//!
//! There the plain keyring entry (service `Kokos`, see `keyring_store.rs`) can
//! be read by any process of the same user without asking: Windows Credential
//! Manager has no per-app binding, and a Secret Service item is open to every
//! client while its keyring is unlocked. The app no longer stores one there
//! and removes those written by older versions. Google Drive refresh tokens
//! share the service under a `gdrive:` account and are kept. macOS keeps its
//! saved password: the Keychain item is bound to the app's code signature.

// Only the Windows and Linux startup uses this module.
#![cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]

/// What one purge run did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PurgeOutcome {
    /// Saved master passwords deleted.
    pub removed: usize,
    /// Something may be left: the store could not be listed or was locked,
    /// or an entry could not be deleted. Try again on a later launch.
    pub pending: bool,
    /// The store wanted the user to confirm a deletion, which is never asked
    /// for at startup: the user has to remove the entry themselves.
    pub blocked: bool,
}

/// Whether a `Kokos` keyring account holds a saved master password. Its
/// account is the vault path; a Drive token's is `gdrive:<path>`.
fn is_master_password_account(account: &str) -> bool {
    !account.is_empty() && !account.starts_with("gdrive:")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemAction {
    Delete,
    Keep,
    /// The item does not say whose it is.
    Unsure,
}

/// What to do with a Secret Service item, from its `username` attribute.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn item_action(username: Option<&str>) -> ItemAction {
    match username {
        None => ItemAction::Unsure,
        Some(a) if is_master_password_account(a) => ItemAction::Delete,
        Some(_) => ItemAction::Keep,
    }
}

/// The start of a run, given how many matches the search found locked. A
/// locked item is not looked at at all: its attributes may not be readable,
/// and deleting it would need the user to unlock the keyring.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn after_search(locked: usize) -> PurgeOutcome {
    PurgeOutcome { pending: locked > 0, ..PurgeOutcome::default() }
}

/// A failed search. Only a bus with no secret service on it proves there is
/// nothing to remove; anything else, a sandbox denying access included, may
/// hide entries saved earlier.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn search_failed(error_name: Option<&str>) -> PurgeOutcome {
    let gone = matches!(
        error_name,
        Some("org.freedesktop.DBus.Error.ServiceUnknown" | "org.freedesktop.DBus.Error.NameHasNoOwner")
    );
    PurgeOutcome { pending: !gone, ..PurgeOutcome::default() }
}

/// The account of a plain `Kokos` credential (`<account>.Kokos`); `None` for
/// any other credential of ours, a Windows Hello blob above all.
#[cfg_attr(not(windows), allow(dead_code))]
fn legacy_account(target: &str) -> Option<&str> {
    target.strip_suffix(crate::keyring_store::SERVICE).and_then(|t| t.strip_suffix('.'))
}

/// Deletes every saved master password. Blocking: it talks to the credential
/// store and, on Linux, waits a bounded time for D-Bus replies. Never asks the
/// user anything.
#[cfg(windows)]
pub fn purge() -> PurgeOutcome {
    use crate::uninstall::platform;
    let targets = match platform::kokos_credentials() {
        Ok(t) => t,
        Err(_) => return PurgeOutcome { pending: true, ..PurgeOutcome::default() },
    };
    let mut out = PurgeOutcome::default();
    for target in targets {
        let name = String::from_utf16_lossy(&target);
        let account = legacy_account(&name).unwrap_or("");
        if !is_master_password_account(account) {
            continue;
        }
        match platform::delete_credential(&target) {
            Ok(()) => out.removed += 1,
            Err(_) => out.pending = true,
        }
    }
    out
}

#[cfg(target_os = "linux")]
pub fn purge() -> PurgeOutcome {
    linux::purge()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::time::Duration;

    use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
    use dbus::blocking::Connection;

    use super::{after_search, item_action, search_failed, ItemAction, PurgeOutcome};

    const BUS: &str = "org.freedesktop.secrets";
    const ITEM: &str = "org.freedesktop.Secret.Item";
    /// Same bound as the presence probe in `keyring_store`.
    const TIMEOUT: Duration = Duration::from_secs(3);

    pub fn purge() -> PurgeOutcome {
        // No session bus may be a one-off (a launcher without one): retry.
        let Ok(conn) = Connection::new_session() else {
            return PurgeOutcome { pending: true, ..PurgeOutcome::default() };
        };
        let service = conn.with_proxy(BUS, "/org/freedesktop/secrets", TIMEOUT);
        // keyring files entries made without a target under `default`.
        let query = HashMap::from([("target", "default"), ("service", crate::keyring_store::SERVICE)]);
        let found: Result<(Vec<dbus::Path<'static>>, Vec<dbus::Path<'static>>), dbus::Error> =
            service.method_call("org.freedesktop.Secret.Service", "SearchItems", (query,));
        let (unlocked, locked) = match found {
            Ok(r) => r,
            Err(e) => return search_failed(e.name()),
        };
        let mut out = after_search(locked.len());
        for path in unlocked {
            let item = conn.with_proxy(BUS, path, TIMEOUT);
            let attrs: Result<HashMap<String, String>, dbus::Error> = item.get(ITEM, "Attributes");
            let action = match &attrs {
                Ok(a) => item_action(a.get("username").map(String::as_str)),
                Err(_) => ItemAction::Unsure,
            };
            match action {
                ItemAction::Keep => continue,
                ItemAction::Unsure => {
                    out.pending = true;
                    continue;
                }
                ItemAction::Delete => {}
            }
            let reply: Result<(dbus::Path<'static>,), dbus::Error> = item.method_call(ITEM, "Delete", ());
            match reply {
                Ok((prompt,)) if &*prompt == "/" => out.removed += 1,
                Ok((prompt,)) => {
                    // The store wants a confirmation (KeePassXC can be set to
                    // ask). Never shown at startup: withdraw it and let the
                    // user remove the entry.
                    let p = conn.with_proxy(BUS, prompt, TIMEOUT);
                    let _: Result<(), dbus::Error> = p.method_call("org.freedesktop.Secret.Prompt", "Dismiss", ());
                    out.pending = true;
                    out.blocked = true;
                }
                Err(_) => out.pending = true,
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_password_accounts_are_purged() {
        assert!(is_master_password_account("C:\\Users\\a\\v.kokos"));
        assert!(is_master_password_account("/home/a/v.kokos"));
    }

    #[test]
    fn gdrive_targets_are_kept() {
        assert!(!is_master_password_account("gdrive:/home/a/v.kokos"));
        assert!(!is_master_password_account("gdrive:C:\\Users\\a\\v.kokos"));
    }

    #[test]
    fn locked_items_keep_the_purge_pending() {
        assert!(after_search(1).pending);
        assert!(!after_search(0).pending);
    }

    #[test]
    fn only_a_missing_service_finishes_the_purge() {
        for name in ["ServiceUnknown", "NameHasNoOwner"] {
            let o = search_failed(Some(&format!("org.freedesktop.DBus.Error.{name}")));
            assert!(!o.pending, "{name}");
        }
        for name in ["AccessDenied", "NoReply", "Timeout"] {
            let o = search_failed(Some(&format!("org.freedesktop.DBus.Error.{name}")));
            assert!(o.pending, "{name}");
        }
        assert!(search_failed(None).pending);
    }

    #[test]
    fn item_without_a_username_is_unsure() {
        assert_eq!(item_action(None), ItemAction::Unsure);
        assert_eq!(item_action(Some("gdrive:/a.kokos")), ItemAction::Keep);
        assert_eq!(item_action(Some("/a.kokos")), ItemAction::Delete);
    }

    #[test]
    fn hello_blobs_are_not_legacy_entries() {
        assert_eq!(legacy_account(r"C:\a.kokos.Kokos"), Some(r"C:\a.kokos"));
        assert_eq!(legacy_account(r"C:\a.kokos.Kokos-Hello"), None);
        assert_eq!(legacy_account(r"gdrive:C:\a.kokos.Kokos"), Some(r"gdrive:C:\a.kokos"));
    }

    #[test]
    fn empty_account_is_kept() {
        assert!(!is_master_password_account(""));
    }
}
