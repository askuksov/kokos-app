//! Fast unlock behind an OS gate: Touch ID on macOS, Windows Hello on
//! Windows, nothing on Linux. The commands call this instead of a platform
//! module, so they stay cfg-free.

/// The one error every gated unlock failure returns, on either platform.
pub const UNLOCK_FAILED: &str = "biometric_unlock_failed";

#[cfg(target_os = "macos")]
use crate::biometric_macos as platform;
#[cfg(not(target_os = "macos"))]
use crate::hello_windows as platform;

/// Whether the gate can be used here. Never prompts.
pub fn is_available() -> bool {
    #[cfg(target_os = "macos")]
    return platform::is_biometric_available();
    #[cfg(not(target_os = "macos"))]
    return platform::is_available();
}

/// Whether a gated copy exists for `path`. Never prompts.
pub fn has(path: &str) -> bool {
    #[cfg(target_os = "macos")]
    return platform::has_biometric(path);
    #[cfg(not(target_os = "macos"))]
    return platform::has(path);
}

/// Stores `pw` behind the gate. May prompt (Windows Hello). Blocking.
pub fn store(path: &str, pw: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    return platform::store_biometric(path, pw);
    #[cfg(not(target_os = "macos"))]
    return platform::store(path, pw);
}

/// Replaces the stored copy with `pw` after a master-password change. On
/// Windows this keeps the Hello key and asks once. Blocking.
pub fn reseal(path: &str, pw: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    return platform::store_biometric(path, pw);
    #[cfg(not(target_os = "macos"))]
    return platform::reseal(path, pw);
}

/// Prompts and returns the stored master password. Blocking.
pub fn unlock(path: &str) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    return platform::unlock_biometric(path);
    #[cfg(not(target_os = "macos"))]
    return platform::unlock(path);
}

/// Removes the gated copy. Idempotent where the gate exists.
pub fn delete(path: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    return platform::delete_biometric(path);
    #[cfg(not(target_os = "macos"))]
    return platform::delete(path);
}

#[cfg(test)]
mod tests {
    /// The front end translates this token; every gated unlock failure, on
    /// either platform, is this one string.
    #[test]
    fn unlock_failure_is_one_token() {
        assert_eq!(super::UNLOCK_FAILED, "biometric_unlock_failed");
    }
}
