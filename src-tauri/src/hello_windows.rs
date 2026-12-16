//! Windows: Windows Hello gate on a stored master password.
//!
//! Each vault gets its own Windows Hello key (`KeyCredentialManager`), kept by
//! Windows (in the TPM where there is one). Enabling signs a fresh random salt
//! with it; the signature, which Windows hands out only after the user passes
//! Hello (face, fingerprint or the Windows PIN), is turned into the key that
//! seals the master password (`hello_blob`). Only the sealed blob is stored,
//! in Credential Manager under its own service, so the Credential Manager
//! copy is useless to a process that cannot get past Hello. Unlocking signs
//! the same salt again, which gives the same signature and so the same key.
//!
//! Non-Windows targets get a no-op/Err twin for every public fn so the
//! command layer stays cfg-free, as with `biometric_macos.rs`.

// The key name and service are only used by the Windows build outside tests.
#![cfg_attr(not(windows), allow(dead_code))]

use sha2::{Digest, Sha256};

/// Credential Manager service of the sealed blobs. Distinct from the plain
/// `Kokos` service, so a blob is never mistaken for a saved password.
pub(crate) const SERVICE: &str = "Kokos-Hello";

/// The Windows Hello key name for a vault: short and stable, and not the
/// vault path itself, which Windows would otherwise keep in its key list.
/// Letters, digits and '-' only.
fn key_name(account: &str) -> String {
    let digest = Sha256::digest(account.as_bytes());
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("kokos-{hex}")
}

/// Hello unlock is set up when both halves are there: the sealed blob and
/// the key that opens it.
fn hello_present(blob: bool, key: bool) -> bool {
    blob && key
}

/// Deletes the Hello key of a Credential Manager account, for the
/// uninstaller. Idempotent.
#[cfg(windows)]
pub(crate) fn delete_key_of(account: &str) -> Result<(), String> {
    imp::delete_key(&key_name(account))
}

#[cfg(windows)]
mod imp {
    use windows::core::{Array, HSTRING};
    use windows::Security::Credentials::{
        KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
    };
    use windows::Security::Cryptography::CryptographicBuffer;
    use zeroize::Zeroizing;

    use super::{key_name, SERVICE};
    use crate::hello_blob;

    /// Every unlock failure looks the same: no blob, no key, cancelled,
    /// wrong PIN, damaged blob.
    use crate::gated_unlock::UNLOCK_FAILED;
    const STORE_FAILED: &str = "biometric_store_failed";

    /// Same canonical account as the other stores, so the entries line up.
    fn account(path: &str) -> String {
        crate::paths::normalise(std::path::Path::new(path))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string())
    }

    fn entry(acct: &str) -> keyring::Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, acct)
    }

    /// Whether Windows Hello is set up for this user and usable in this
    /// session (it is not in a Remote Desktop session). Never prompts.
    pub fn is_available() -> bool {
        KeyCredentialManager::IsSupportedAsync()
            .and_then(|op| op.join())
            .unwrap_or(false)
    }

    /// Opens the vault's Hello key without prompting.
    fn open_key(name: &str) -> Option<KeyCredential> {
        let result = KeyCredentialManager::OpenAsync(&HSTRING::from(name)).ok()?.join().ok()?;
        if result.Status().ok()? != KeyCredentialStatus::Success {
            return None;
        }
        result.Credential().ok()
    }

    /// Asks Windows to sign `data` with `key`, which shows the Hello prompt.
    /// Blocks until the user answers.
    fn sign(key: &KeyCredential, data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let buffer = CryptographicBuffer::CreateFromByteArray(data).ok()?;
        let op = key.RequestSignAsync(&buffer).ok()?;
        let _focus = super::focus::bring_prompt_forward();
        let result = op.join().ok()?;
        if result.Status().ok()? != KeyCredentialStatus::Success {
            return None;
        }
        let signed = result.Result().ok()?;
        let mut bytes = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&signed, &mut bytes).ok()?;
        let signature = Zeroizing::new(bytes.to_vec());
        // The WinRT buffer itself cannot be wiped; this copy can.
        bytes.iter_mut().for_each(|b| *b = 0);
        Some(signature)
    }

    /// Whether Hello unlock is set up for `path`: the sealed blob is there
    /// and so is the Hello key that opens it. A key lost to a Hello or PIN
    /// reset reads as not set up. Never prompts.
    pub fn has(path: &str) -> bool {
        let acct = account(path);
        let blob = entry(&acct).and_then(|e| e.get_secret()).is_ok();
        super::hello_present(blob, open_key(&key_name(&acct)).is_some())
    }

    /// Creates the vault's Hello key (replacing an old one) and stores `pw`
    /// sealed under its signature. Shows the Hello prompt to create the key
    /// and again to sign. Blocking.
    pub fn store(path: &str, pw: &str) -> Result<(), String> {
        let acct = account(path);
        let name = key_name(&acct);
        let op = KeyCredentialManager::RequestCreateAsync(&HSTRING::from(name.as_str()), KeyCredentialCreationOption::ReplaceExisting)
            .map_err(|_| STORE_FAILED.to_string())?;
        let created = {
            let _focus = super::focus::bring_prompt_forward();
            op.join().map_err(|_| STORE_FAILED.to_string())?
        };
        if created.Status().map_err(|_| STORE_FAILED.to_string())? != KeyCredentialStatus::Success {
            return Err(STORE_FAILED.to_string());
        }
        let key = created.Credential().map_err(|_| STORE_FAILED.to_string())?;
        let mut salt = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
        let Some(signature) = sign(&key, &salt) else {
            let _ = delete_key(&name);
            return Err(STORE_FAILED.to_string());
        };
        let blob = hello_blob::seal(&signature, &salt, pw.as_bytes());
        entry(&acct).and_then(|e| e.set_secret(&blob)).map_err(|_| {
            let _ = delete_key(&name);
            STORE_FAILED.to_string()
        })
    }

    /// Re-seals `pw` (a new master password) under the vault's existing Hello
    /// key with a fresh salt: one Hello prompt, and the key survives a
    /// cancel. Falls back to `store` when there is no key yet. Blocking.
    pub fn reseal(path: &str, pw: &str) -> Result<(), String> {
        let acct = account(path);
        let Some(key) = open_key(&key_name(&acct)) else {
            return store(path, pw);
        };
        let mut salt = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
        let signature = sign(&key, &salt).ok_or_else(|| STORE_FAILED.to_string())?;
        let blob = hello_blob::seal(&signature, &salt, pw.as_bytes());
        entry(&acct).and_then(|e| e.set_secret(&blob)).map_err(|_| STORE_FAILED.to_string())
    }

    /// Shows the Hello prompt and returns the stored master password. Runs
    /// off the async runtime: it blocks while the prompt is up. The password
    /// stays in the backend.
    pub fn unlock(path: &str) -> Result<String, String> {
        let acct = account(path);
        let blob = Zeroizing::new(entry(&acct).and_then(|e| e.get_secret()).map_err(|_| UNLOCK_FAILED.to_string())?);
        let salt = hello_blob::salt_of(&blob).ok_or_else(|| UNLOCK_FAILED.to_string())?;
        let key = open_key(&key_name(&acct)).ok_or_else(|| UNLOCK_FAILED.to_string())?;
        let signature = sign(&key, &salt).ok_or_else(|| UNLOCK_FAILED.to_string())?;
        let pw = hello_blob::open(&signature, &blob).map_err(|_| UNLOCK_FAILED.to_string())?;
        String::from_utf8(pw.to_vec()).map_err(|e| {
            let _ = Zeroizing::new(e.into_bytes());
            UNLOCK_FAILED.to_string()
        })
    }

    /// Removes the blob and the vault's Hello key. Idempotent.
    /// The key goes first: the uninstaller finds keys only through their
    /// blobs, so a blob is kept until its key is gone.
    pub fn delete(path: &str) -> Result<(), String> {
        let acct = account(path);
        delete_key(&key_name(&acct))?;
        match entry(&acct).and_then(|e| e.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err("failed to delete biometric entry".to_string()),
        }
    }

    pub(super) fn delete_key(name: &str) -> Result<(), String> {
        let Ok(op) = KeyCredentialManager::DeleteAsync(&HSTRING::from(name)) else {
            return Err("failed to delete biometric entry".to_string());
        };
        match op.join() {
            Ok(()) => Ok(()),
            // A key that is already gone is deleted.
            Err(_) if open_key(name).is_none() => Ok(()),
            Err(_) => Err("failed to delete biometric entry".to_string()),
        }
    }
}

/// Brings the Windows Hello prompt in front of the app. For a desktop app
/// Windows may open it behind the window that asked for it, where the user
/// would not see it.
#[cfg(windows)]
mod focus {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, FindWindowW, SetForegroundWindow, ASFW_ANY,
    };

    /// Stops the search when dropped.
    pub struct Guard(Arc<AtomicBool>);

    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    pub fn bring_prompt_forward() -> Guard {
        // Let whichever process shows the prompt take the foreground.
        // SAFETY: plain call with a constant.
        unsafe { AllowSetForegroundWindow(ASFW_ANY) };
        let done = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&done);
        std::thread::spawn(move || {
            let class: Vec<u16> = "Credential Dialog Xaml Host\0".encode_utf16().collect();
            // Until the request is answered: the window found first may be
            // the previous prompt closing, so every new one is raised too.
            let mut raised: HWND = std::ptr::null_mut();
            while !stop.load(Ordering::Relaxed) {
                // SAFETY: `class` is NUL-terminated and outlives the call; a
                // NULL window name matches any title.
                let hwnd = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
                if !hwnd.is_null() && hwnd != raised {
                    // SAFETY: `hwnd` was just returned by FindWindowW.
                    unsafe { SetForegroundWindow(hwnd) };
                    raised = hwnd;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        Guard(done)
    }
}

#[cfg(windows)]
pub use imp::{delete, has, is_available, reseal, store, unlock};

#[cfg(not(windows))]
pub fn is_available() -> bool {
    false
}

#[cfg(not(windows))]
pub fn has(_path: &str) -> bool {
    false
}

#[cfg(not(windows))]
pub fn store(_path: &str, _pw: &str) -> Result<(), String> {
    Err("hello unavailable on this platform".to_string())
}

#[cfg(not(windows))]
pub fn reseal(_path: &str, _pw: &str) -> Result<(), String> {
    Err("hello unavailable on this platform".to_string())
}

#[cfg(not(windows))]
pub fn unlock(_path: &str) -> Result<String, String> {
    Err("hello unavailable on this platform".to_string())
}

#[cfg(not(windows))]
pub fn delete(_path: &str) -> Result<(), String> {
    Err("hello unavailable on this platform".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_name_is_short_and_stable() {
        let a = key_name("C:\\Users\\a\\v.kokos");
        // Letters, digits and '-' only: the name shape Windows Hello was
        // checked with on a real machine.
        assert!(a.starts_with("kokos-"));
        assert_eq!(a.len(), "kokos-".len() + 16);
        assert!(a["kokos-".len()..].chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(a, key_name("C:\\Users\\a\\v.kokos"));
    }

    #[test]
    fn has_requires_key_and_blob() {
        assert!(hello_present(true, true));
        assert!(!hello_present(true, false), "key lost to a PIN reset");
        assert!(!hello_present(false, true));
    }

    #[test]
    fn each_vault_gets_its_own_key() {
        assert_ne!(key_name("C:\\Users\\a\\v.kokos"), key_name("C:\\Users\\a\\w.kokos"));
    }

    #[test]
    fn stays_off_the_other_stores() {
        assert_ne!(SERVICE, crate::keyring_store::SERVICE);
        assert_eq!(SERVICE, "Kokos-Hello");
    }
}
