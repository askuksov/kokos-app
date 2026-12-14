use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::legacy_fast_unlock::PurgeOutcome;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Settings {
    pub lang: String,
    pub auto_lock_minutes: u32,
    pub lock_on_blur: bool,
    pub lock_on_sleep: bool,
    pub clipboard_seconds: u32,
    pub clear_clipboard_on_exit: bool,
    pub conceal_on_blur: bool,
    pub conceal_seconds: u32,
    pub density: String,
    /// Native-messaging host: master switch. Off = no socket is bound at all.
    pub nmh_enabled: bool,
    /// "always" | "session_domain" | "remember_site" | "trust_extension".
    pub nmh_confirm_mode: String,
    /// Lifetime of a session_domain grant, in minutes.
    pub nmh_session_minutes: u32,
    /// Whitelisted extension origins/ids.
    pub nmh_chrome_ids: Vec<String>,
    pub nmh_firefox_ids: Vec<String>,
    /// AI-assistant (MCP) channel: master switch. Off = no socket is bound.
    /// Each vault must additionally be opted in (vault metadata).
    pub mcp_enabled: bool,
    /// HIBP breach check: opt-in, off by default. When true the Health
    /// dashboard may call `hibp_check`, which sends only a 5-char SHA-1 prefix.
    pub hibp_enabled: bool,
    /// Ordered paths of vaults open in tabs, for restore-on-restart (reopened
    /// LOCKED). Paths only — no key/password ever persists here.
    pub open_vaults: Vec<String>,
    /// Which of `open_vaults` was active. Restored as the focused tab.
    pub active_vault: Option<String>,
    /// Local-AI feature master switch. Off by default, audited on toggle.
    pub ai_enabled: bool,
    /// Active embedding model id ("small" | "mid" | "large"). Dev-facing in v1.
    pub ai_model: String,
    /// Getting-started card. App-global, never per vault.
    /// Set only when settings.json is created from scratch, so the card
    /// reaches fresh installs and not existing users on upgrade.
    pub onboarding_eligible: bool,
    /// The user closed the card for good.
    pub onboarding_dismissed: bool,
    /// The card is collapsed to a single line.
    pub onboarding_collapsed: bool,
    /// Sticky: an export succeeded at least once. Backend-written, because
    /// an export leaves no live state to query (the in-vault audit log is
    /// capped at 500 rows and the user can clear it).
    pub onboarding_backup_done: bool,
    /// Sticky: an import succeeded at least once. Same reasoning.
    pub onboarding_import_done: bool,
    /// The user answered "Later" on the sync step, which completes it.
    pub onboarding_sync_deferred: bool,
    /// Closing the main window hides it to the tray / menu bar instead of
    /// quitting. Ignored (close quits) when no tray icon can be shown.
    pub close_to_tray: bool,
    /// Lock every vault when the window is hidden to the tray.
    pub lock_on_close: bool,
    /// The one-time "Kokos keeps running in the tray" dialog was answered
    /// with "Hide to tray". Backend-written by `tray_hide_window`.
    pub tray_intro_seen: bool,
    /// Windows/Linux: every master password saved for fast unlock by an
    /// older version has been removed (`legacy_fast_unlock::purge`).
    /// Backend-written.
    pub legacy_fast_unlock_purged: bool,
    /// The purge removed something and the user has not dismissed the notice
    /// saying so yet. Backend-written.
    pub legacy_fast_unlock_notice: bool,
    /// The store asked to confirm a deletion, so an entry is left for the user
    /// to remove. Backend-written.
    pub legacy_fast_unlock_blocked: bool,
    /// The generator's last used options. The in-app generator starts from
    /// them, and a browser extension asking for a password without options
    /// gets one made with them. A malformed value falls back to the defaults
    /// on its own instead of failing the whole file.
    #[serde(deserialize_with = "generator_or_default")]
    pub generator: GeneratorSettings,
}

fn generator_or_default<'de, D: serde::Deserializer<'de>>(d: D) -> Result<GeneratorSettings, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(v).unwrap_or_default())
}

/// Generator options as the UI edits them: both modes' options side by side,
/// `mode` choosing which one generates.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct GeneratorSettings {
    /// "password" | "passphrase".
    pub mode: String,
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub min_upper: usize,
    pub min_lower: usize,
    pub min_digits: usize,
    pub min_symbols: usize,
    pub exclude_similar: bool,
    pub exclude: String,
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_digit: bool,
}

impl Default for GeneratorSettings {
    fn default() -> Self {
        Self {
            mode: "password".into(),
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            min_upper: 1,
            min_lower: 1,
            min_digits: 1,
            min_symbols: 1,
            exclude_similar: false,
            exclude: String::new(),
            words: 5,
            separator: "-".into(),
            capitalize: false,
            include_digit: false,
        }
    }
}

impl GeneratorSettings {
    /// The core request for the selected mode. Option values are checked by
    /// the generator itself; only the mode name is checked here.
    pub fn to_request(&self) -> Result<kokos_core::generator::GenRequest, String> {
        use kokos_core::generator::{GenOpts, GenRequest, PassphraseOpts};
        match self.mode.as_str() {
            "password" => Ok(GenRequest::Password(GenOpts {
                length: self.length,
                upper: self.upper,
                lower: self.lower,
                digits: self.digits,
                symbols: self.symbols,
                min_upper: if self.upper { self.min_upper } else { 0 },
                min_lower: if self.lower { self.min_lower } else { 0 },
                min_digits: if self.digits { self.min_digits } else { 0 },
                min_symbols: if self.symbols { self.min_symbols } else { 0 },
                exclude_similar: self.exclude_similar,
                exclude: self.exclude.clone(),
            })),
            "passphrase" => Ok(GenRequest::Passphrase(PassphraseOpts {
                words: self.words,
                separator: self.separator.clone(),
                capitalize: self.capitalize,
                include_digit: self.include_digit,
            })),
            other => Err(format!("unknown generator mode: {other}")),
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            lang: "en".into(),
            auto_lock_minutes: 15,
            lock_on_blur: false,
            lock_on_sleep: true,
            clipboard_seconds: 30,
            clear_clipboard_on_exit: true,
            conceal_on_blur: true,
            conceal_seconds: 30,
            density: "comfortable".into(),
            nmh_enabled: false,
            nmh_confirm_mode: "always".into(),
            nmh_session_minutes: 5,
            nmh_chrome_ids: Vec::new(),
            nmh_firefox_ids: Vec::new(),
            mcp_enabled: false,
            hibp_enabled: false,
            open_vaults: Vec::new(),
            active_vault: None,
            ai_enabled: false,
            ai_model: "mid".into(),
            onboarding_eligible: false,
            onboarding_dismissed: false,
            onboarding_collapsed: false,
            onboarding_backup_done: false,
            onboarding_import_done: false,
            onboarding_sync_deferred: false,
            close_to_tray: true,
            lock_on_close: true,
            tray_intro_seen: false,
            legacy_fast_unlock_purged: false,
            legacy_fast_unlock_notice: false,
            legacy_fast_unlock_blocked: false,
            generator: GeneratorSettings::default(),
        }
    }
}

fn file(dir: &Path) -> std::path::PathBuf {
    dir.join("settings.json")
}

/// A readable settings.json — even a corrupt one — means an existing user, so
/// `onboarding_eligible` stays false and the getting-started card never
/// surprises someone mid-upgrade. Only a missing file is a fresh install.
/// Any other read error (permission denied, ACL issues, antivirus locks, etc.)
/// is treated as an existing user whose file we failed to read.
pub fn load(dir: &Path) -> Settings {
    match std::fs::read_to_string(file(dir)) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settings { onboarding_eligible: true, ..Default::default() },
        Err(_) => Settings::default(),
    }
}

pub fn save(dir: &Path, s: &Settings) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let data = serde_json::to_string_pretty(s)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    crate::paths::safe_io::write_atomic_inherited_acl(&file(dir), data.as_bytes())
}

/// Overwrite the backend-owned fields of an incoming (WebView-supplied)
/// `Settings` with the trusted `cached` values, so a `set_settings` payload can
/// never clobber them. `open_vaults`/`active_vault` are written only by
/// `persist_open_vaults`; `ai_enabled`/`ai_model` are changed only via
/// `ai_enable`/`ai_disable` (audited download+verify) and the dev config — a
/// direct flip here would bypass that audit.
/// `onboarding_eligible`/`onboarding_backup_done`/`onboarding_import_done` are
/// observations the backend makes, so the WebView cannot forge them, and so is
/// `tray_intro_seen` (set by `tray_hide_window`) and the
/// `legacy_fast_unlock_*` flags (set by the startup purge); the other
/// `onboarding_*` fields are plain user choices and stay editable.
/// Everything else stays user-editable.
pub fn preserve_backend_managed(incoming: &mut Settings, cached: &Settings) {
    incoming.open_vaults = cached.open_vaults.clone();
    incoming.active_vault = cached.active_vault.clone();
    incoming.ai_enabled = cached.ai_enabled;
    incoming.ai_model = cached.ai_model.clone();
    incoming.onboarding_eligible = cached.onboarding_eligible;
    incoming.onboarding_backup_done = cached.onboarding_backup_done;
    incoming.onboarding_import_done = cached.onboarding_import_done;
    incoming.tray_intro_seen = cached.tray_intro_seen;
    incoming.legacy_fast_unlock_purged = cached.legacy_fast_unlock_purged;
    incoming.legacy_fast_unlock_notice = cached.legacy_fast_unlock_notice;
    incoming.legacy_fast_unlock_blocked = cached.legacy_fast_unlock_blocked;
}

/// Records a purge run. The purge counts as done only once nothing may be
/// left; a notice raised by an earlier run stays until the user dismisses it.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub fn apply_purge(s: &mut Settings, outcome: PurgeOutcome) {
    if outcome.removed > 0 || outcome.blocked {
        s.legacy_fast_unlock_notice = true;
    }
    if outcome.blocked {
        s.legacy_fast_unlock_blocked = true;
    }
    if !outcome.pending {
        s.legacy_fast_unlock_purged = true;
    }
}

/// A one-shot event the getting-started card has no live state to query for.
#[derive(Clone, Copy, Debug)]
pub enum OnboardingFact {
    Backup,
    Import,
}

/// Records a one-shot onboarding fact in the cached settings and flushes them
/// to disk. Already-set facts return early, so the common path writes nothing.
/// Callers ignore the error: failing to remember a tick must never fail the
/// export or import that earned it.
pub fn mark_done(dir: &Path, s: &mut Settings, fact: OnboardingFact) -> std::io::Result<()> {
    let slot = match fact {
        OnboardingFact::Backup => &mut s.onboarding_backup_done,
        OnboardingFact::Import => &mut s.onboarding_import_done,
    };
    if *slot {
        return Ok(());
    }
    *slot = true;
    save(dir, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_missing_file_returns_default() {
        let d = tempfile::tempdir().unwrap();
        let s = load(d.path());
        assert_eq!(s.auto_lock_minutes, 15);
        assert_eq!(s.clipboard_seconds, 30);
        assert!(s.lock_on_sleep);
        assert_eq!(s.lang, "en");
    }

    #[test]
    fn save_then_load_roundtrips() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Settings::default();
        s.auto_lock_minutes = 5;
        s.lang = "ru".into();
        save(d.path(), &s).unwrap();
        let got = load(d.path());
        assert_eq!(got.auto_lock_minutes, 5);
        assert_eq!(got.lang, "ru");
    }

    #[test]
    fn corrupt_json_returns_default_not_err() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("settings.json"), b"{ not json").unwrap();
        assert_eq!(load(d.path()).auto_lock_minutes, 15);
    }

    #[test]
    fn save_is_atomic_no_tmp_left() {
        let d = tempfile::tempdir().unwrap();
        save(d.path(), &Settings::default()).unwrap();
        assert!(!d.path().join("settings.json.tmp").exists());
    }

    /// The actual no-migration guarantee: a `settings.json` written by a
    /// build that predates the `nmh_*` fields must still load, and the new
    /// fields must come back as their defaults. `load_missing_file_returns_default`
    /// covers a MISSING file, not an EXISTING file with an older shape.
    #[test]
    fn pre_nmh_settings_json_still_loads_with_nmh_defaults() {
        let d = tempfile::tempdir().unwrap();
        let old_json = r#"{
            "lang": "en",
            "auto_lock_minutes": 15,
            "lock_on_blur": false,
            "lock_on_sleep": true,
            "clipboard_seconds": 30,
            "clear_clipboard_on_exit": true,
            "conceal_on_blur": true,
            "conceal_seconds": 30,
            "density": "comfortable"
        }"#;
        std::fs::write(d.path().join("settings.json"), old_json).unwrap();
        let s = load(d.path());
        assert_eq!(s.lang, "en", "the pre-existing fields still load");
        assert!(!s.nmh_enabled);
        assert_eq!(s.nmh_confirm_mode, "always");
        assert_eq!(s.nmh_session_minutes, 5);
        assert!(s.nmh_chrome_ids.is_empty());
        assert!(s.nmh_firefox_ids.is_empty());
    }

    #[test]
    fn hibp_enabled_defaults_off_and_roundtrips() {
        let d = tempfile::tempdir().unwrap();
        assert!(!load(d.path()).hibp_enabled, "off by default");
        let mut s = Settings::default();
        s.hibp_enabled = true;
        save(d.path(), &s).unwrap();
        assert!(load(d.path()).hibp_enabled, "persists true");
    }

    #[test]
    fn pre_hibp_settings_json_loads_with_hibp_off() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("settings.json"),
            br#"{ "lang": "en", "auto_lock_minutes": 15 }"#,
        )
        .unwrap();
        assert!(!load(d.path()).hibp_enabled);
    }

    #[test]
    fn open_vaults_default_empty_and_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        assert!(load(d.path()).open_vaults.is_empty(), "default empty");
        assert!(load(d.path()).active_vault.is_none());
        let mut s = Settings::default();
        s.open_vaults = vec!["/x/a.kokos".into(), "/y/b.kokos".into()];
        s.active_vault = Some("/y/b.kokos".into());
        save(d.path(), &s).unwrap();
        let got = load(d.path());
        assert_eq!(got.open_vaults, vec!["/x/a.kokos", "/y/b.kokos"]);
        assert_eq!(got.active_vault.as_deref(), Some("/y/b.kokos"));
    }

    #[test]
    fn pre_multivault_settings_json_loads_with_empty_open_vaults() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("settings.json"), br#"{ "lang": "en" }"#).unwrap();
        let s = load(d.path());
        assert!(s.open_vaults.is_empty());
        assert!(s.active_vault.is_none());
    }

    #[test]
    fn ai_defaults_off_mid_and_roundtrips() {
        let d = tempfile::tempdir().unwrap();
        let s = load(d.path());
        assert!(!s.ai_enabled, "AI off by default");
        assert_eq!(s.ai_model, "mid", "default model id (MiniLM)");

        let mut s = Settings::default();
        s.ai_enabled = true;
        s.ai_model = "large".into();
        save(d.path(), &s).unwrap();
        let got = load(d.path());
        assert!(got.ai_enabled);
        assert_eq!(got.ai_model, "large");
    }

    #[test]
    fn pre_ai_settings_json_loads_with_ai_off() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("settings.json"),
            br#"{ "lang": "en", "auto_lock_minutes": 15 }"#,
        )
        .unwrap();
        let s = load(d.path());
        assert!(!s.ai_enabled);
        assert_eq!(s.ai_model, "mid");
    }

    #[test]
    fn preserve_backend_managed_locks_backend_owned_fields() {
        let mut cached = Settings::default();
        cached.ai_enabled = true;
        cached.ai_model = "large".into();
        cached.open_vaults = vec!["/x/a.kokos".into()];
        cached.active_vault = Some("/x/a.kokos".into());

        let mut incoming = Settings::default();
        incoming.ai_enabled = false;
        incoming.ai_model = "small".into();
        incoming.lang = "ru".into();

        preserve_backend_managed(&mut incoming, &cached);

        assert!(incoming.ai_enabled, "ai_enabled is only changed via ai_enable/ai_disable");
        assert_eq!(incoming.ai_model, "large", "ai_model is dev-managed, not WebView-settable");
        assert_eq!(incoming.open_vaults, vec!["/x/a.kokos".to_string()]);
        assert_eq!(incoming.active_vault.as_deref(), Some("/x/a.kokos"));
        assert_eq!(incoming.lang, "ru");
    }

    #[test]
    fn preserve_backend_managed_locks_legacy_fast_unlock_flags() {
        let mut cached = Settings::default();
        cached.legacy_fast_unlock_purged = true;
        cached.legacy_fast_unlock_notice = true;
        let mut incoming = Settings::default();
        preserve_backend_managed(&mut incoming, &cached);
        assert!(incoming.legacy_fast_unlock_purged);
        assert!(incoming.legacy_fast_unlock_notice);
    }

    #[test]
    fn pending_purge_keeps_flag_unset() {
        let mut s = Settings::default();
        apply_purge(&mut s, PurgeOutcome { removed: 1, pending: true, blocked: false });
        assert!(!s.legacy_fast_unlock_purged);
        assert!(s.legacy_fast_unlock_notice);
    }

    #[test]
    fn finished_purge_sets_flag() {
        let mut s = Settings::default();
        apply_purge(&mut s, PurgeOutcome { removed: 0, pending: false, blocked: false });
        assert!(s.legacy_fast_unlock_purged);
        assert!(!s.legacy_fast_unlock_notice);
    }

    #[test]
    fn blocked_delete_raises_the_manual_notice() {
        let mut s = Settings::default();
        apply_purge(&mut s, PurgeOutcome { removed: 0, pending: true, blocked: true });
        assert!(s.legacy_fast_unlock_notice);
        assert!(s.legacy_fast_unlock_blocked);
        assert!(!s.legacy_fast_unlock_purged);
    }

    #[test]
    fn a_later_empty_run_keeps_the_notice() {
        let mut s = Settings::default();
        apply_purge(&mut s, PurgeOutcome { removed: 2, pending: true, blocked: false });
        apply_purge(&mut s, PurgeOutcome { removed: 0, pending: false, blocked: false });
        assert!(s.legacy_fast_unlock_purged);
        assert!(s.legacy_fast_unlock_notice, "the notice waits until the user dismisses it");
    }

    #[test]
    fn fresh_install_marks_onboarding_eligible() {
        let d = tempfile::tempdir().unwrap();
        let s = load(d.path());
        assert!(s.onboarding_eligible, "a missing settings.json means a fresh install");
        assert!(!s.onboarding_dismissed);
        assert!(!s.onboarding_collapsed);
        assert!(!s.onboarding_backup_done);
        assert!(!s.onboarding_import_done);
        assert!(!s.onboarding_sync_deferred);
    }

    /// The "new users only" guarantee: an existing settings.json predates the
    /// feature, so its owner is not a fresh install and never sees the card.
    #[test]
    fn existing_settings_json_is_not_onboarding_eligible() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("settings.json"), br#"{ "lang": "en" }"#).unwrap();
        assert!(!load(d.path()).onboarding_eligible);
    }

    #[test]
    fn corrupt_settings_json_is_not_onboarding_eligible() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("settings.json"), b"{ not json").unwrap();
        let s = load(d.path());
        assert!(!s.onboarding_eligible, "a corrupt file still means an existing user");
        assert_eq!(s.auto_lock_minutes, 15, "and the rest still falls back to defaults");
    }

    /// A settings.json that exists but cannot be read is an existing user
    /// whose file we failed to open — not a fresh install. Only NotFound
    /// means fresh.
    #[test]
    #[cfg(unix)]
    fn unreadable_settings_json_is_not_onboarding_eligible() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("settings.json");
        std::fs::write(&f, br#"{ "lang": "en" }"#).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        let s = load(d.path());
        // Restore permissions so the tempdir can clean itself up.
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!s.onboarding_eligible, "an unreadable file is not a fresh install");
    }

    #[test]
    fn onboarding_flags_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Settings::default();
        s.onboarding_eligible = true;
        s.onboarding_collapsed = true;
        s.onboarding_sync_deferred = true;
        save(d.path(), &s).unwrap();
        let got = load(d.path());
        assert!(got.onboarding_eligible);
        assert!(got.onboarding_collapsed);
        assert!(got.onboarding_sync_deferred);
        assert!(!got.onboarding_dismissed);
    }

    #[test]
    fn preserve_backend_managed_locks_onboarding_backend_fields() {
        let mut cached = Settings::default();
        cached.onboarding_eligible = true;
        cached.onboarding_backup_done = true;
        cached.onboarding_import_done = true;

        let mut incoming = Settings::default();
        incoming.onboarding_eligible = false;
        incoming.onboarding_backup_done = false;
        incoming.onboarding_import_done = false;
        incoming.onboarding_dismissed = true;
        incoming.onboarding_collapsed = true;
        incoming.onboarding_sync_deferred = true;

        preserve_backend_managed(&mut incoming, &cached);

        assert!(incoming.onboarding_eligible, "the WebView cannot forge eligibility");
        assert!(incoming.onboarding_backup_done, "backup is backend-observed");
        assert!(incoming.onboarding_import_done, "import is backend-observed");
        assert!(incoming.onboarding_dismissed, "dismiss stays user-editable");
        assert!(incoming.onboarding_collapsed, "collapse stays user-editable");
        assert!(incoming.onboarding_sync_deferred, "deferring sync stays user-editable");
    }

    #[test]
    fn tray_settings_default_on_for_new_and_upgraded_installs() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("settings.json"), r#"{"lang":"ru"}"#).unwrap();
        let s = load(d.path());
        assert!(s.close_to_tray, "an existing settings.json without the field gets the default");
        assert!(s.lock_on_close);
        assert!(!s.tray_intro_seen);
    }

    #[test]
    fn tray_intro_seen_is_backend_managed() {
        let mut cached = Settings::default();
        cached.tray_intro_seen = true;
        let mut incoming = Settings::default();
        incoming.close_to_tray = false;
        incoming.lock_on_close = false;
        preserve_backend_managed(&mut incoming, &cached);
        assert!(incoming.tray_intro_seen, "the WebView cannot reset the intro flag");
        assert!(!incoming.close_to_tray, "close_to_tray stays user-editable");
        assert!(!incoming.lock_on_close, "lock_on_close stays user-editable");
    }

    #[test]
    fn mark_done_sets_the_flag_and_persists() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Settings::default();
        mark_done(d.path(), &mut s, OnboardingFact::Backup).unwrap();
        assert!(s.onboarding_backup_done, "the in-memory cache is updated too");
        assert!(load(d.path()).onboarding_backup_done, "and it survives a reload");
        assert!(!load(d.path()).onboarding_import_done, "other facts are untouched");
    }

    #[test]
    fn mark_done_is_idempotent_and_skips_the_write() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Settings::default();
        s.onboarding_import_done = true;
        mark_done(d.path(), &mut s, OnboardingFact::Import).unwrap();
        assert!(s.onboarding_import_done);
        assert!(
            !d.path().join("settings.json").exists(),
            "an already-set fact writes nothing, so a read-only config dir cannot fail an import"
        );
    }

    /// A failing save must surface as an Err the caller can ignore — never a
    /// panic inside an export/import command.
    #[test]
    fn mark_done_reports_io_error() {
        let d = tempfile::tempdir().unwrap();
        let blocked = d.path().join("settings.json");
        std::fs::create_dir(&blocked).unwrap();
        let mut s = Settings::default();
        let r = mark_done(d.path(), &mut s, OnboardingFact::Backup);
        assert!(r.is_err(), "a directory where the file belongs makes the rename fail");
        assert!(s.onboarding_backup_done, "the cache still reflects the fact");
    }

    #[test]
    fn generator_settings_default_and_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load(d.path()).generator, GeneratorSettings::default());
        let mut s = Settings::default();
        s.generator.mode = "passphrase".into();
        s.generator.words = 7;
        s.generator.separator = " ".into();
        save(d.path(), &s).unwrap();
        assert_eq!(load(d.path()).generator, s.generator);
    }

    #[test]
    fn partial_generator_settings_fill_in_defaults() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("settings.json"),
            br#"{ "lang": "ru", "generator": { "mode": "passphrase" } }"#,
        )
        .unwrap();
        let s = load(d.path());
        assert_eq!(s.lang, "ru", "the rest of the file is kept");
        assert_eq!(s.generator.mode, "passphrase");
        assert_eq!(s.generator.words, 5);
        assert_eq!(s.generator.length, 20);
    }

    #[test]
    fn generator_settings_map_to_the_selected_mode() {
        use kokos_core::generator::GenRequest;
        let g = GeneratorSettings::default();
        assert!(matches!(g.to_request(), Ok(GenRequest::Password(_))));
        let p = GeneratorSettings { mode: "passphrase".into(), ..GeneratorSettings::default() };
        assert!(matches!(p.to_request(), Ok(GenRequest::Passphrase(o)) if o.words == 5 && o.separator == "-"));
        assert!(GeneratorSettings { mode: "pin".into(), ..GeneratorSettings::default() }.to_request().is_err());
        // A disabled class carries no minimum, whatever the stored value.
        let no_upper = GeneratorSettings { upper: false, ..GeneratorSettings::default() };
        match no_upper.to_request() {
            Ok(GenRequest::Password(o)) => assert_eq!(o.min_upper, 0),
            other => panic!("expected a password request, got {other:?}"),
        }
    }

    #[test]
    fn a_malformed_generator_value_resets_only_the_generator() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("settings.json"),
            br#"{ "lang": "uk", "auto_lock_minutes": 7, "generator": { "length": -1, "words": "x" } }"#,
        )
        .unwrap();
        let s = load(d.path());
        assert_eq!((s.lang.as_str(), s.auto_lock_minutes), ("uk", 7), "the rest of the file is kept");
        assert_eq!(s.generator, GeneratorSettings::default());
    }
}
