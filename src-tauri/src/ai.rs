//! Local-AI Tauri surface: opt-in enable/disable + model status, with a
//! download-progress event. The only network egress in the app besides sync:
//! a pinned model URL, SHA-256-verified inside kokos-ai.
//! Enable/disable is audited into the active vault (keychain_enable precedent).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::settings::Settings;
use crate::state::{AiEngine, AppState};
use kokos_ai::registry;
use kokos_core::vault::OpenVault;

type CmdResult<T> = Result<T, String>;

/// `<app_local_data_dir>/models/<model_id>/` — large binaries live in data,
/// not config (settings.json stays in app_config_dir).
pub fn model_dir(base_local_data: &Path, model_id: &str) -> PathBuf {
    base_local_data.join("models").join(model_id)
}

const MODEL_FILE: &str = "model.onnx";
const TOKENIZER_FILE: &str = "tokenizer.json";

/// True when every file `load_engine` needs is on disk.
pub fn model_files_present(base_local_data: &Path, model_id: &str) -> bool {
    let d = model_dir(base_local_data, model_id);
    d.join(MODEL_FILE).exists() && d.join(TOKENIZER_FILE).exists()
}

/// Domain-separation label for the vector-store subkey (must match the
/// vector-store reader).
pub const SUBKEY_LABEL: &[u8] = b"kokos-ai:vectors:v1";

/// `<app_local_data_dir>/vectors/` — sibling of `models/`, machine-local, not synced.
pub fn vectors_dir(app: &AppHandle) -> CmdResult<PathBuf> {
    Ok(app.path().app_local_data_dir().map_err(|e| e.to_string())?.join("vectors"))
}

/// Whether to eagerly load the embedding engine at startup. Only when AI is
/// enabled AND the model file is present — otherwise the cache stays empty and
/// `ai_enable` loads it on demand. Pure seam so the setup-hook decision is
/// testable without a Tauri harness.
pub fn should_prime_engine(ai_enabled: bool, model_present: bool) -> bool {
    ai_enabled && model_present
}

/// Build an `OrtEmbedder` for `model_id` from the app model dir. The files must
/// already be present (downloaded by `ai_enable`, or placed manually); a
/// missing/incompatible model surfaces as an error.
pub fn load_engine(app: &AppHandle, model_id: &str) -> CmdResult<AiEngine> {
    let def = registry::resolve(model_id).ok_or_else(|| "unknown model".to_string())?;
    let dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    let mdir = model_dir(&dir, def.id);
    let emb = kokos_ai::embed::OrtEmbedder::load(def, &mdir.join(MODEL_FILE), &mdir.join(TOKENIZER_FILE))
        .map_err(|e| e.to_string())?;
    Ok(AiEngine { model_id: def.id.to_string(), dim: def.dim as u32, embedder: std::sync::Arc::new(emb) })
}

/// Cache a freshly loaded engine, unless AI was switched off while it loaded.
/// The settings lock is held across the store, so an `ai_disable` either sees
/// the engine and clears it, or is seen here. Returns whether it was cached.
pub fn cache_if_enabled<T>(settings: &Mutex<Settings>, cache: &Mutex<Option<T>>, engine: T) -> bool {
    let Ok(settings) = settings.lock() else { return false };
    if !settings.ai_enabled {
        return false;
    }
    let Ok(mut cache) = cache.lock() else { return false };
    *cache = Some(engine);
    true
}

/// Load the embedding engine off the async runtime and cache it. `Ok(false)`
/// when AI was switched off meanwhile.
async fn load_engine_into_cache(app: &AppHandle, model_id: &str) -> CmdResult<bool> {
    let (app2, id) = (app.clone(), model_id.to_string());
    let engine = tauri::async_runtime::spawn_blocking(move || load_engine(&app2, &id))
        .await
        .map_err(|e| e.to_string())??;
    let state = app.state::<AppState>();
    Ok(cache_if_enabled(&state.settings, &state.ai_embedder, engine))
}

#[derive(Serialize)]
pub struct AiStatus {
    pub enabled: bool,
    pub model_id: String,
    pub model_present: bool,
}

/// Best-effort: append audit events into the active vault and persist them,
/// mirroring keychain_enable's begin_borrow → spawn_blocking → end_borrow
/// hand-off so the blocking write never runs on the async runtime while the
/// sessions lock is held. No active/open vault ⇒ silently skip (AI enable is
/// app-level, not vault-scoped). `events` = (event_name, optional detail).
pub(crate) async fn audit_active_vault(state: &AppState, events: Vec<(&'static str, Option<String>)>) {
    let id = {
        let Ok(reg) = state.sessions.lock() else { return };
        let Some(id) = reg.active_id().map(|s| s.to_string()) else { return };
        id
    };
    audit_vault(state, &id, events).await;
}

/// `audit_active_vault` for one named vault; the rows are dropped when it is
/// locked or closed by now.
pub(crate) async fn audit_vault(state: &AppState, id: &str, events: Vec<(&'static str, Option<String>)>) {
    let borrowed = {
        let Ok(mut reg) = state.sessions.lock() else { return };
        reg.get_mut(id).and_then(|s| s.begin_borrow())
    };
    let Some(mut v) = borrowed else { return };
    let v = match tauri::async_runtime::spawn_blocking(move || {
        for (event, detail) in &events {
            let _ = v.audit(event, detail.as_deref());
        }
        let _ = kokos_core::vault::save(&mut v);
        v
    })
    .await
    {
        Ok(v) => v,
        Err(_) => {
            crate::commands::abort_borrow(state, id);
            return;
        }
    };
    if let Ok(mut reg) = state.sessions.lock() {
        if let Some(s) = reg.get_mut(id) {
            s.end_borrow(v);
        }
    }
}

/// How long a backfill waits for a vault that is on loan to another command
/// (an entry save, a sync) before giving up.
const BACKFILL_VAULT_WAIT: Duration = Duration::from_secs(60);

/// Run `f` on the open vault `id` under the sessions lock, waiting while the
/// vault is on loan. `unlock` pins one unlock: a vault locked (and possibly
/// reopened) since then is refused. Blocking; `f` must be brief.
fn with_idle_vault<T>(
    state: &AppState,
    id: &str,
    unlock: Option<u64>,
    f: impl FnOnce(&OpenVault, u64) -> CmdResult<T>,
) -> CmdResult<T> {
    let start = Instant::now();
    loop {
        {
            let reg = state.sessions.lock().map_err(|e| e.to_string())?;
            let s = reg.get(id).ok_or_else(|| "no_vault".to_string())?;
            let current = s.lock_generation();
            if !s.is_open_or_borrowed() || unlock.is_some_and(|u| u != current) {
                return Err("vault_locked".to_string());
            }
            if let Some(v) = s.vault.as_ref() {
                return f(v, current);
            }
        }
        if start.elapsed() >= BACKFILL_VAULT_WAIT {
            return Err("vault_busy".to_string());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Backfill the vector sidecar of vault `id` against the loaded engine. The
/// vault is only read at the start and at the end, never held while embedding:
/// a backfill started by an unlock must not make the vault look closed to the
/// UI for as long as it runs. Stops when the vault is locked (nothing is
/// written then). Emits `ai_backfill_progress { done, total }`; returns the
/// count embedded. Blocking.
fn backfill_blocking(app: &AppHandle, id: &str) -> CmdResult<usize> {
    let state = app.state::<AppState>();
    let state: &AppState = &state;
    let engine = state
        .ai_embedder
        .lock()
        .map_err(|e| e.to_string())?
        .clone()
        .ok_or_else(|| "ai_not_enabled".to_string())?;
    let vdir = vectors_dir(app)?;

    state.ai_backfill_cancel.store(false, Ordering::SeqCst);
    let cancel = state.ai_backfill_cancel.clone();

    let load = |v: &OpenVault| -> CmdResult<_> {
        let vault_id = kokos_core::db::get_device_id(&v.conn).map_err(|e| e.to_string())?;
        let wanted = kokos_ai::meta::collect_metadata(&v.conn, &engine.model_id).map_err(|e| e.to_string())?;
        let subkey = kokos_core::crypto::derive_subkey(&v.key, SUBKEY_LABEL);
        let path = kokos_ai::store::store_path(&vdir, &vault_id);
        let store = kokos_ai::store::load(&path, &subkey, &engine.model_id, engine.dim);
        Ok((path, subkey, wanted, store))
    };

    let (wanted, mut built, unlock) = with_idle_vault(state, id, None, |v, unlock| {
        let (_, _, wanted, store) = load(v)?;
        Ok((wanted, store, unlock))
    })?;
    let locked = || {
        state
            .sessions
            .lock()
            .map(|reg| !reg.get(id).is_some_and(|s| s.is_open_or_borrowed() && s.lock_generation() == unlock))
            .unwrap_or(true)
    };
    let done = kokos_ai::index::run_backfill(
        &mut built,
        &wanted,
        engine.embedder.as_ref(),
        |d, t| {
            let _ = app.emit("ai_backfill_progress", serde_json::json!({ "done": d, "total": t }));
        },
        || cancel.load(Ordering::SeqCst) || locked(),
    )
    .map_err(|e| e.to_string())?;

    // Entry edits write the sidecar only while the vault is on loan, so under
    // the sessions lock with the vault at home nothing else writes it.
    with_idle_vault(state, id, Some(unlock), |v, _| {
        let (path, subkey, wanted, mut store) = load(v)?;
        // A partial index is fine on top of a working one, but over an
        // unreadable file it would hide that a full rebuild is still due.
        if cancel.load(Ordering::SeqCst)
            && kokos_ai::store::sidecar_state(&path, &subkey) == kokos_ai::store::SidecarState::Unreadable
        {
            return Ok(());
        }
        kokos_ai::index::merge_backfill(&mut store, built, &wanted);
        kokos_ai::store::save(&path, &store, &subkey).map_err(|e| e.to_string())
    })?;
    Ok(done)
}

/// Eager backfill of the ACTIVE vault (see `backfill_blocking`).
pub async fn run_backfill_for_active(app: &AppHandle, state: &AppState) -> CmdResult<usize> {
    let id = {
        let reg = state.sessions.lock().map_err(|e| e.to_string())?;
        reg.active_id().map(str::to_string)
    }
    .ok_or_else(|| "no_vault".to_string())?;
    let app2 = app.clone();
    tauri::async_runtime::spawn_blocking(move || backfill_blocking(&app2, &id))
        .await
        .map_err(|e| e.to_string())?
}

/// In the background, rebuild the vector sidecar of `vault_id` (`None`: of
/// every open vault) if the file exists but does not open with the vault key,
/// e.g. the master password was changed on another device and the vault pulled
/// here. No-op without a loaded engine: the engine load calls this again.
pub fn spawn_index_repair(app: &AppHandle, vault_id: Option<&str>) {
    let (app, only) = (app.clone(), vault_id.map(str::to_string));
    let _ = tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        if !state.ai_embedder.lock().is_ok_and(|e| e.is_some()) {
            return;
        }
        let Ok(vdir) = vectors_dir(&app) else { return };
        let ids = match only {
            Some(id) => vec![id],
            None => state.sessions.lock().map(|reg| reg.open_paths()).unwrap_or_default(),
        };
        for id in ids {
            let r = with_idle_vault(&state, &id, None, |v, _| {
                Ok(sidecar_state(v, &vdir)? == kokos_ai::store::SidecarState::Unreadable)
            })
            .and_then(|broken| if broken { backfill_blocking(&app, &id).map(|_| ()) } else { Ok(()) });
            match r {
                Ok(()) => {}
                Err(e) if e == "vault_locked" || e == "no_vault" => {}
                Err(e) => eprintln!("[ai] vector index rebuild skipped: {e}"),
            }
        }
    });
}

fn sidecar_state(v: &OpenVault, vectors_dir: &Path) -> CmdResult<kokos_ai::store::SidecarState> {
    let vault_id = kokos_core::db::get_device_id(&v.conn).map_err(|e| e.to_string())?;
    let subkey = kokos_core::crypto::derive_subkey(&v.key, SUBKEY_LABEL);
    Ok(kokos_ai::store::sidecar_state(&kokos_ai::store::store_path(vectors_dir, &vault_id), &subkey))
}

/// Re-encrypt the sidecar after `v`'s key changed; `old_subkey` was derived
/// from the previous key. Works without the model, so also while AI is off.
/// Runs inside the caller's `spawn_blocking`. Returns `false` (logged) when the
/// sidecar could not be carried over and needs a rebuild; a key change itself
/// never fails because of it.
pub fn rekey_vectors_blocking(
    v: &OpenVault,
    old_subkey: &[u8; kokos_core::crypto::KEY_LEN],
    vectors_dir: &Path,
) -> bool {
    let r = kokos_core::db::get_device_id(&v.conn).map_err(|e| e.to_string()).and_then(|vault_id| {
        let subkey = kokos_core::crypto::derive_subkey(&v.key, SUBKEY_LABEL);
        kokos_ai::store::rekey(&kokos_ai::store::store_path(vectors_dir, &vault_id), old_subkey, &subkey)
            .map_err(|e| e.to_string())
    });
    if let Err(e) = &r {
        eprintln!("[ai] vector index not carried over to the new key: {e}");
    }
    r.is_ok()
}

#[tauri::command]
pub async fn ai_backfill(app: AppHandle, state: State<'_, AppState>) -> CmdResult<usize> {
    run_backfill_for_active(&app, &state).await
}

#[tauri::command]
pub fn ai_backfill_cancel(state: State<'_, AppState>) -> CmdResult<()> {
    state.ai_backfill_cancel.store(true, Ordering::SeqCst);
    Ok(())
}

#[derive(Serialize)]
pub struct AiIndexStatus {
    pub model_id: String,
    pub indexed: usize,
    pub total: usize,
}

/// How much of the active vault is embedded for the active model. Read-only:
/// briefly borrows the session (no spawn_blocking, no save). Returns zeros when
/// AI is disabled or no engine is loaded.
#[tauri::command]
pub fn ai_index_status(app: AppHandle, state: State<'_, AppState>) -> CmdResult<AiIndexStatus> {
    let engine = state.ai_embedder.lock().map_err(|e| e.to_string())?.clone();
    let Some(engine) = engine else {
        let model_id = state.settings.lock().map_err(|e| e.to_string())?.ai_model.clone();
        return Ok(AiIndexStatus { model_id, indexed: 0, total: 0 });
    };
    let vdir = vectors_dir(&app)?;
    let mut reg = state.sessions.lock().map_err(|e| e.to_string())?;
    let id = reg.active_id().map(str::to_string).ok_or_else(|| "no_vault".to_string())?;
    let s = reg.get_mut(&id).ok_or_else(|| "no_vault".to_string())?;
    let v = s.vault.as_ref().ok_or("no vault open")?;
    let vault_id = kokos_core::db::get_device_id(&v.conn).map_err(|e| e.to_string())?;
    let total = kokos_ai::meta::collect_metadata(&v.conn, &engine.model_id).map_err(|e| e.to_string())?.len();
    let subkey = kokos_core::crypto::derive_subkey(&v.key, SUBKEY_LABEL);
    let path = kokos_ai::store::store_path(&vdir, &vault_id);
    let indexed = kokos_ai::store::load(&path, &subkey, &engine.model_id, engine.dim).records.len();
    Ok(AiIndexStatus { model_id: engine.model_id, indexed, total })
}

#[tauri::command]
pub fn ai_status(app: AppHandle, state: State<'_, AppState>) -> CmdResult<AiStatus> {
    let s = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let def = registry::resolve(&s.ai_model).ok_or_else(|| "unknown model".to_string())?;
    let dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    let present = model_files_present(&dir, def.id);
    Ok(AiStatus {
        enabled: s.ai_enabled,
        model_id: def.id.to_string(),
        model_present: present,
    })
}

/// Fetch and verify the active model's files, without touching the setting.
///
/// Downloading and enabling are two decisions, not one. Keeping them apart means
/// the user consents to a specific transfer ("470 MB") rather than to a switch,
/// the model can be fetched before the feature is wanted, and — the case that
/// forced the split — a vault whose model file has gone missing can be repaired
/// in place instead of only by toggling the feature off and on again. Only what
/// is missing or damaged is fetched. If AI is on, the engine is loaded right
/// away.
#[tauri::command]
pub async fn ai_model_download(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    let model_id = state.settings.lock().map_err(|e| e.to_string())?.ai_model.clone();
    let def = registry::resolve(&model_id).ok_or_else(|| "unknown model".to_string())?;
    let dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    let mdir = model_dir(&dir, def.id);
    let model_dest = mdir.join(MODEL_FILE);
    let tok_dest = mdir.join(TOKENIZER_FILE);
    // Present is not enough: a damaged file is what this command repairs.
    let (m, t, msha, tsha) = (model_dest.clone(), tok_dest.clone(), def.sha256, def.tokenizer_sha256);
    let intact = tauri::async_runtime::spawn_blocking(move || {
        kokos_ai::download::file_matches(&t, tsha) && kokos_ai::download::file_matches(&m, msha)
    })
    .await
    .map_err(|e| e.to_string())?;
    if intact {
        return Ok(());
    }

    // One download at a time: a second call would reset the first one's
    // cancel flag and write the same `.part` files. The guard moves into the
    // worker, so the flag clears on every exit path of the actual download.
    let guard = DownloadGuard::claim(&state.ai_download_active).ok_or_else(|| "download_in_progress".to_string())?;

    let app2 = app.clone();
    let cancel = state.ai_download_cancel.clone();
    cancel.store(false, Ordering::SeqCst);
    let (url, sha, turl, tsha) = (
        def.url.to_string(),
        def.sha256.to_string(),
        def.tokenizer_url.to_string(),
        def.tokenizer_sha256.to_string(),
    );
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let _guard = guard;
        let emit = |downloaded: u64, total: u64| {
            let _ = app2.emit(
                "ai_download_progress",
                serde_json::json!({ "downloaded": downloaded, "total": total }),
            );
        };
        let cancelled = || cancel.load(Ordering::SeqCst);
        for (url, dest, sha, what) in
            [(&turl, &tok_dest, &tsha, TOKENIZER_FILE), (&url, &model_dest, &sha, MODEL_FILE)]
        {
            if kokos_ai::download::file_matches(dest, sha) {
                continue;
            }
            kokos_ai::download::download_verified(url, dest, sha, what, &emit, &cancelled)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())??;

    audit_active_vault(&state, vec![("ai_model_downloaded", Some(def.id.to_string()))]).await;

    let enabled = state.settings.lock().map_err(|e| e.to_string())?.ai_enabled;
    if enabled {
        match load_engine_into_cache(&app, def.id).await {
            Ok(true) => spawn_index_repair(&app, None),
            Ok(false) => {}
            Err(e) => eprintln!("[ai] engine load after download skipped: {e}"),
        }
    }
    Ok(())
}

/// Holds the "download running" flag; clears it when dropped.
struct DownloadGuard(Arc<AtomicBool>);

impl DownloadGuard {
    /// `None` when another download already holds the flag.
    fn claim(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self(flag.clone()))
    }
}

impl Drop for DownloadGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Stop an in-flight `ai_model_download`. The download loop checks the flag
/// after every chunk, deletes the half-written `.part` file and reports
/// `cancelled`; the awaiting `ai_model_download` call then fails with it.
#[tauri::command]
pub fn ai_model_download_cancel(state: State<'_, AppState>) -> CmdResult<()> {
    state
        .ai_download_cancel
        .store(true, Ordering::SeqCst);
    Ok(())
}

/// Saves `ai_enabled` under the settings guard, then updates the cache (the
/// `set_settings` order): the file never lags the cache, a concurrent settings
/// write is not overwritten by a stale copy, and two saves never race on the
/// shared temp file.
fn set_ai_enabled(app: &AppHandle, state: &AppState, enabled: bool) -> CmdResult<()> {
    let cfg = app.path().app_config_dir().map_err(|e| e.to_string())?;
    let mut guard = state.settings.lock().map_err(|e| e.to_string())?;
    let mut new_settings = guard.clone();
    new_settings.ai_enabled = enabled;
    crate::settings::save(&cfg, &new_settings).map_err(|e| e.to_string())?;
    *guard = new_settings;
    Ok(())
}

#[tauri::command]
pub async fn ai_enable(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    let model_id = state.settings.lock().map_err(|e| e.to_string())?.ai_model.clone();
    let def = registry::resolve(&model_id).ok_or_else(|| "unknown model".to_string())?;
    let dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;

    if !model_files_present(&dir, def.id) {
        return Err("model_missing".to_string());
    }

    set_ai_enabled(&app, &state, true)?;

    audit_active_vault(&state, vec![("ai_enabled", None)]).await;

    // Not awaited: text import is a separate model, and neither the switch nor
    // the backfill below should wait for its gigabyte to load.
    let app2 = app.clone();
    let _ = tauri::async_runtime::spawn(async move {
        if let Err(e) = crate::text_import::prime_gen_engine(&app2).await {
            eprintln!("[gen] engine load after enable skipped: {e}");
        }
    });

    match load_engine_into_cache(&app, def.id).await {
        Ok(true) => {
            if let Err(e) = run_backfill_for_active(&app, &state).await {
                eprintln!("[ai] eager backfill after enable skipped: {e}");
            }
            // The other open vaults, if their index no longer opens.
            spawn_index_repair(&app, None);
        }
        Ok(false) => {}
        Err(e) => eprintln!("[ai] engine load after enable skipped (model files present?): {e}"),
    }
    Ok(())
}

#[tauri::command]
pub async fn ai_disable(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    set_ai_enabled(&app, &state, false)?;
    state.ai_backfill_cancel.store(true, Ordering::SeqCst);
    audit_active_vault(&state, vec![("ai_disabled", None)]).await;
    *state.ai_embedder.lock().map_err(|e| e.to_string())? = None;
    *state.gen_engine.lock().map_err(|e| e.to_string())? = None;
    Ok(())
}

/// Best-effort: re-embed ONE entry into its sidecar record (create/edit path).
/// Runs inside the caller's existing `spawn_blocking` (it borrows `v.conn` +
/// `v.key`). A failure is logged and swallowed — vectors are derived data and
/// must never fail an entry save.
pub fn reembed_entry_blocking(v: &kokos_core::vault::OpenVault, engine: &AiEngine, entry_id: &str, vectors_dir: &Path) {
    let r = (|| -> Result<(), String> {
        let Some(entry) = kokos_core::entries::get(&v.conn, entry_id).map_err(|e| e.to_string())? else {
            return Ok(());
        };
        let fmap = kokos_ai::meta::folder_names(&v.conn).map_err(|e| e.to_string())?;
        let fname = entry.folder_id.as_deref().and_then(|id| fmap.get(id)).map(String::as_str);
        let meta = kokos_ai::meta::metadata_from_entry(&entry, fname);
        let input = kokos_ai::meta::embedding_input(&meta);
        let content_hash = kokos_ai::meta::content_hash(&input, &engine.model_id);
        let em = kokos_ai::meta::EntryMeta { entry_id: entry.id.clone(), input, content_hash };

        let vault_id = kokos_core::db::get_device_id(&v.conn).map_err(|e| e.to_string())?;
        let subkey = kokos_core::crypto::derive_subkey(&v.key, SUBKEY_LABEL);
        let path = kokos_ai::store::store_path(vectors_dir, &vault_id);
        // Writing one record over a file this key cannot open would hide that
        // it needs a full rebuild.
        if kokos_ai::store::sidecar_state(&path, &subkey) == kokos_ai::store::SidecarState::Unreadable {
            return Err("vector index awaits a rebuild".into());
        }
        let mut store = kokos_ai::store::load(&path, &subkey, &engine.model_id, engine.dim);
        kokos_ai::index::upsert_one(&mut store, &em, engine.embedder.as_ref()).map_err(|e| e.to_string())?;
        kokos_ai::store::save(&path, &store, &subkey).map_err(|e| e.to_string())
    })();
    if let Err(e) = r {
        eprintln!("[ai] reembed {entry_id} skipped: {e}");
    }
}

/// Best-effort: drop an entry's sidecar record (delete path). Trash/restore is
/// reconciled at the next backfill (a trashed entry is `is_deleted=1` so it
/// leaves the live set and `plan_backfill` removes it); this just keeps the
/// eager path tidy.
pub fn remove_entry_vector_blocking(v: &kokos_core::vault::OpenVault, engine: &AiEngine, entry_id: &str, vectors_dir: &Path) {
    let r = (|| -> Result<(), String> {
        let vault_id = kokos_core::db::get_device_id(&v.conn).map_err(|e| e.to_string())?;
        let subkey = kokos_core::crypto::derive_subkey(&v.key, SUBKEY_LABEL);
        let path = kokos_ai::store::store_path(vectors_dir, &vault_id);
        let mut store = kokos_ai::store::load(&path, &subkey, &engine.model_id, engine.dim);
        if store.records.remove(entry_id).is_some() {
            kokos_ai::store::save(&path, &store, &subkey).map_err(|e| e.to_string())?;
        }
        Ok(())
    })();
    if let Err(e) = r {
        eprintln!("[ai] remove-vector {entry_id} skipped: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_dir_is_under_models_by_id() {
        let p = model_dir(Path::new("/data"), "small");
        assert!(p.ends_with("models/small"), "got {p:?}");
    }

    #[test]
    fn primes_only_when_enabled_and_model_present() {
        assert!(should_prime_engine(true, true), "enabled + model present -> load");
        assert!(!should_prime_engine(true, false), "enabled but no model -> skip");
        assert!(!should_prime_engine(false, true), "disabled -> skip even if present");
        assert!(!should_prime_engine(false, false), "disabled + no model -> skip");
    }

    #[test]
    fn model_counts_as_present_only_with_its_tokenizer() {
        let d = tempfile::tempdir().unwrap();
        assert!(!model_files_present(d.path(), "mid"));
        let m = model_dir(d.path(), "mid");
        std::fs::create_dir_all(&m).unwrap();
        std::fs::write(m.join(MODEL_FILE), "x").unwrap();
        assert!(!model_files_present(d.path(), "mid"), "model without tokenizer");
        std::fs::write(m.join(TOKENIZER_FILE), "x").unwrap();
        assert!(model_files_present(d.path(), "mid"));
    }

    #[test]
    fn a_loaded_engine_is_cached_only_while_ai_is_on() {
        let settings = Mutex::new(Settings::default());
        let cache = Mutex::new(None);
        assert!(!cache_if_enabled(&settings, &cache, 1), "switched off while loading");
        assert!(cache.lock().unwrap().is_none());
        settings.lock().unwrap().ai_enabled = true;
        assert!(cache_if_enabled(&settings, &cache, 1));
        assert_eq!(*cache.lock().unwrap(), Some(1));
    }

    const FAST: kokos_core::crypto::Argon2Params =
        kokos_core::crypto::Argon2Params { memory_kib: 19_456, time_cost: 2, parallelism: 1 };

    fn fake_engine() -> AiEngine {
        AiEngine { model_id: "mid".into(), dim: 8, embedder: Arc::new(kokos_ai::embed::FakeEmbedder { dim: 8 }) }
    }

    fn vault_with_entry(dir: &Path) -> (OpenVault, String) {
        let v = kokos_core::vault::create(&dir.join("v.kokos"), b"one", "", FAST, None).unwrap();
        let new = kokos_core::entries::NewEntry {
            title: "Mail".into(),
            folder_id: None,
            notes: None,
            entry_type: "login".into(),
            fields: Vec::new(),
        };
        let id = kokos_core::entries::create(&v.conn, new, 1).unwrap().id;
        (v, id)
    }

    #[test]
    fn vectors_survive_a_password_change() {
        let d = tempfile::tempdir().unwrap();
        let (mut v, id) = vault_with_entry(d.path());
        let vdir = d.path().join("vectors");
        reembed_entry_blocking(&v, &fake_engine(), &id, &vdir);

        let old = kokos_core::crypto::derive_subkey(&v.key, SUBKEY_LABEL);
        kokos_core::vault::change_password(&mut v, b"two", None, kokos_core::vault::KeyfileAction::Keep).unwrap();
        assert_eq!(sidecar_state(&v, &vdir).unwrap(), kokos_ai::store::SidecarState::Unreadable);
        assert!(rekey_vectors_blocking(&v, &old, &vdir));

        let path = kokos_ai::store::store_path(&vdir, &kokos_core::db::get_device_id(&v.conn).unwrap());
        let subkey = kokos_core::crypto::derive_subkey(&v.key, SUBKEY_LABEL);
        assert!(kokos_ai::store::load(&path, &subkey, "mid", 8).records.contains_key(&id));
    }

    #[test]
    fn a_single_edit_never_replaces_an_unreadable_index() {
        let d = tempfile::tempdir().unwrap();
        let (mut v, id) = vault_with_entry(d.path());
        let vdir = d.path().join("vectors");
        reembed_entry_blocking(&v, &fake_engine(), &id, &vdir);
        kokos_core::vault::change_password(&mut v, b"two", None, kokos_core::vault::KeyfileAction::Keep).unwrap();

        reembed_entry_blocking(&v, &fake_engine(), &id, &vdir);
        assert_eq!(
            sidecar_state(&v, &vdir).unwrap(),
            kokos_ai::store::SidecarState::Unreadable,
            "still marked for a full rebuild"
        );
    }

    #[test]
    fn with_idle_vault_refuses_a_vault_locked_since() {
        let d = tempfile::tempdir().unwrap();
        let (v, _) = vault_with_entry(d.path());
        let state = AppState::new();
        {
            let mut s = kokos_core::session::Session::new();
            s.vault = Some(v);
            state.sessions.lock().unwrap().insert("v".into(), s);
        }
        let unlock = with_idle_vault(&state, "v", None, |_, u| Ok(u)).unwrap();
        assert!(with_idle_vault(&state, "v", Some(unlock), |_, _| Ok(())).is_ok());
        state.sessions.lock().unwrap().lock_one("v");
        assert_eq!(with_idle_vault(&state, "v", Some(unlock), |_, _| Ok(())).unwrap_err(), "vault_locked");
        assert_eq!(with_idle_vault(&state, "nope", None, |_, _| Ok(())).unwrap_err(), "no_vault");
    }

    #[test]
    fn download_guard_is_single_flight_and_clears_on_drop() {
        let flag = Arc::new(AtomicBool::new(false));
        let first = DownloadGuard::claim(&flag).expect("a free flag can be claimed");
        assert!(DownloadGuard::claim(&flag).is_none(), "a second claim is refused while the first is held");
        drop(first);
        assert!(!flag.load(Ordering::SeqCst), "dropping the guard clears the flag");
        assert!(DownloadGuard::claim(&flag).is_some(), "the flag can be claimed again");
    }
}
