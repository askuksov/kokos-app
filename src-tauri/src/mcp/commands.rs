//! Tauri commands for the AI-assistant (MCP) channel.

use serde::Serialize;
use tauri::{Manager, State};

use crate::state::AppState;

type CmdResult<T> = Result<T, String>;

fn internal<E>(_: E) -> String {
    "internal".to_string()
}

#[derive(Serialize)]
pub struct McpStatus {
    pub enabled: bool,
    pub running: bool,
    pub name_taken: bool,
    pub clients: Vec<String>,
}

#[tauri::command]
pub fn mcp_status(app: tauri::AppHandle, state: State<'_, AppState>) -> CmdResult<McpStatus> {
    let enabled = state.settings.lock().map_err(internal)?.mcp_enabled;
    Ok(McpStatus {
        enabled,
        running: super::is_running(&app),
        name_taken: super::name_taken(&app),
        clients: super::connected_clients(&app),
    })
}

/// Master switch. Persists to `settings.json` FIRST, then updates the cache,
/// then starts or stops the listener. The settings guard is held from the
/// clone to the write-back, so a concurrent settings writer (closing a tab)
/// is not overwritten by a stale copy; it is never held across start/stop.
#[tauri::command]
pub fn mcp_set_enabled(app: tauri::AppHandle, state: State<'_, AppState>, enabled: bool) -> CmdResult<()> {
    let dir = app.path().app_config_dir().map_err(internal)?;
    {
        let mut settings = state.settings.lock().map_err(internal)?;
        let mut new_settings = settings.clone();
        new_settings.mcp_enabled = enabled;
        crate::settings::save(&dir, &new_settings).map_err(internal)?;
        *settings = new_settings;
    }
    if enabled {
        if !super::is_running(&app) {
            super::start(app.clone());
        }
    } else {
        super::stop(&app);
    }
    Ok(())
}

// ---- Review, undo, per-vault access -------------------------------------

use kokos_core::changeset::{OpError, PublicOp, Ref};
use kokos_core::mcp_view::VaultFlags;
use tauri::Emitter;

use super::store::Status;

/// Borrows a vault for one write, saves it, hands it back. `check` runs under
/// the sessions lock before the borrow (e.g. "is this still the same
/// unlock?"); `f` and the save run on the borrowed vault without the lock,
/// in `spawn_blocking` so serialize + encrypt + fsync never freeze the window.
/// The vault goes back to the session whether `f` or the save failed.
///
/// An `f` error is the outer `Err`. Once `f` succeeded its change is in the
/// vault in memory, so its result comes back with the save outcome: the
/// caller records what changed (e.g. undo data) before reporting a failed
/// save.
async fn with_borrowed<T: Send + 'static>(
    state: &State<'_, AppState>,
    vault_id: &str,
    check: impl FnOnce(&kokos_core::session::Session) -> Result<(), String> + Send,
    f: impl FnOnce(&mut kokos_core::vault::OpenVault) -> Result<T, String> + Send + 'static,
) -> CmdResult<(T, Result<(), String>)> {
    let mut v = {
        let mut reg = state.sessions.lock().map_err(internal)?;
        let s = reg.get_mut(vault_id).ok_or_else(|| "no_vault".to_string())?;
        check(s)?;
        s.begin_borrow().ok_or_else(|| "locked".to_string())?
    };
    let (v, out) = tauri::async_runtime::spawn_blocking(move || {
        let out = f(&mut v).map(|t| (t, kokos_core::vault::save(&mut v).map(|_| ()).map_err(|e| e.to_string())));
        (v, out)
    })
    .await
    .map_err(|e| {
        // The vault went down with the closure; callers release their claim on `Err`.
        crate::commands::abort_borrow(state, vault_id);
        internal(e)
    })?;
    let mut reg = state.sessions.lock().map_err(internal)?;
    match reg.get_mut(vault_id) {
        Some(s) => s.end_borrow(v),
        None => return Err("internal".into()),
    }
    out
}

fn same_unlock(want: super::store::Unlock) -> impl FnOnce(&kokos_core::session::Session) -> Result<(), String> + Send {
    move |s| {
        if s.lock_generation() == want.lock_generation {
            Ok(())
        } else {
            Err("expired".into())
        }
    }
}

fn vault_name(id: &str) -> String {
    std::path::Path::new(id).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

#[derive(Serialize)]
pub struct OpView {
    pub index: usize,
    pub op: PublicOp,
    pub entry_title: Option<String>,
    pub from_folder: Option<String>,
    pub to_folder: Option<String>,
    pub tag_name: Option<String>,
}

#[derive(Serialize)]
pub struct ChangesetView {
    pub id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub client_name: String,
    pub summary: String,
    pub status: Status,
    pub created_at: i64,
    pub ops: Vec<OpView>,
}

#[derive(Serialize)]
pub struct ApplyResultView {
    pub status: Status,
    pub applied: usize,
    pub skipped: Vec<OpError>,
}

#[derive(Serialize)]
pub struct HistoryItem {
    pub id: String,
    pub client_name: String,
    pub summary: String,
    pub created_at: i64,
    pub applied: usize,
    pub skipped: usize,
    pub undone: bool,
    pub can_undo: bool,
}

fn q1(conn: &rusqlite::Connection, sql: &str, id: &str) -> Option<String> {
    use rusqlite::OptionalExtension;
    conn.query_row(sql, [id], |r| r.get::<_, Option<String>>(0)).optional().ok().flatten().flatten()
}

/// Human-readable names for each op (titles, folder and tag names); temp
/// refs resolve to the name their `create_*` op gives.
fn describe(conn: &rusqlite::Connection, ops: &[PublicOp]) -> Vec<OpView> {
    use std::collections::HashMap;
    let mut temp_names: HashMap<&str, &str> = HashMap::new();
    for op in ops {
        match op {
            PublicOp::CreateFolder { temp_id, name, .. } | PublicOp::CreateTag { temp_id, name, .. } => {
                temp_names.insert(temp_id, name);
            }
            _ => {}
        }
    }
    let title = |id: &str| q1(conn, "SELECT title FROM entries WHERE id = ?1", id);
    let folder = |id: &str| {
        if id == "root" {
            None
        } else {
            q1(conn, "SELECT name FROM folders WHERE id = ?1", id)
        }
    };
    let tag = |id: &str| q1(conn, "SELECT name FROM tags WHERE id = ?1", id);
    let by_ref = |r: &Ref, f: &dyn Fn(&str) -> Option<String>| match r {
        Ref::Id(id) => f(id),
        Ref::Temp(t) => temp_names.get(t.as_str()).map(|s| s.to_string()),
    };
    ops.iter()
        .enumerate()
        .map(|(index, op)| {
            let mut v = OpView { index, op: op.clone(), entry_title: None, from_folder: None, to_folder: None, tag_name: None };
            match op {
                PublicOp::CreateFolder { parent, .. } => v.to_folder = parent.as_ref().and_then(|r| by_ref(r, &folder)),
                PublicOp::CreateTag { .. } => {}
                PublicOp::RenameEntry { entry_id, .. } | PublicOp::TrashEntry { entry_id } => v.entry_title = title(entry_id),
                PublicOp::MoveEntry { entry_id, folder: to } => {
                    v.entry_title = title(entry_id);
                    v.from_folder = q1(conn, "SELECT folder_id FROM entries WHERE id = ?1", entry_id).and_then(|f| folder(&f));
                    v.to_folder = to.as_ref().and_then(|r| by_ref(r, &folder));
                }
                PublicOp::AddTag { entry_id, tag: t } => {
                    v.entry_title = title(entry_id);
                    v.tag_name = by_ref(t, &tag);
                }
                PublicOp::RemoveTag { entry_id, tag_id } => {
                    v.entry_title = title(entry_id);
                    v.tag_name = tag(tag_id);
                }
            }
            v
        })
        .collect()
}

#[tauri::command]
pub fn mcp_pending(app: tauri::AppHandle, state: State<'_, AppState>) -> CmdResult<Vec<String>> {
    super::expire(&app);
    Ok(state.mcp.changesets.lock().map_err(internal)?.pending_ids())
}

#[tauri::command]
pub fn mcp_changeset_get(app: tauri::AppHandle, state: State<'_, AppState>, id: String) -> CmdResult<ChangesetView> {
    super::expire(&app);
    let (vault_id, client_name, summary, status, created_at, ops) = {
        let cs = state.mcp.changesets.lock().map_err(internal)?;
        let c = cs.get(&id).ok_or_else(|| "not_found".to_string())?;
        (c.vault_id.clone(), c.client_name.clone(), c.summary.clone(), c.status, c.created_at, c.ops.clone())
    };
    let views = {
        let reg = state.sessions.lock().map_err(internal)?;
        match reg.get(&vault_id).and_then(|s| s.vault.as_ref()) {
            Some(v) => describe(&v.conn, &ops),
            None => return Err("locked".into()),
        }
    };
    Ok(ChangesetView { id, vault_name: vault_name(&vault_id), vault_id, client_name, summary, status, created_at, ops: views })
}

#[tauri::command]
pub async fn mcp_changeset_apply(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
    selected: Vec<usize>,
) -> CmdResult<ApplyResultView> {
    super::expire(&app);
    // Claimed under the changesets lock before the borrow: a second apply,
    // a reject or an expiry of this id cannot run while this one writes.
    let (vault_id, unlock, ops, client_name) = {
        let mut cs = state.mcp.changesets.lock().map_err(internal)?;
        let c = cs.claim_apply(&id)?;
        (c.vault_id.clone(), c.unlock, c.ops.clone(), c.client_name.clone())
    };
    let written = with_borrowed(&state, &vault_id, same_unlock(unlock), move |v| {
        let r = kokos_core::changeset::apply(&v.conn, &ops, &selected, kokos_core::db::now_unix()).map_err(|e| e.to_string())?;
        let detail = format!("{client_name} applied={} skipped={}", r.applied.len(), r.skipped.len());
        let _ = v.audit("mcp_changeset_applied", Some(&detail));
        Ok(r)
    })
    .await;
    let (report, saved) = match written {
        Ok(w) => w,
        Err(e) => {
            // Nothing was applied: back to pending (an expiry it missed
            // while claimed catches up on the next pass).
            state.mcp.changesets.lock().map_err(internal)?.release(&id);
            return Err(e);
        }
    };
    let view = ApplyResultView {
        status: if report.skipped.is_empty() { Status::Applied } else { Status::PartiallyApplied },
        applied: report.applied.len(),
        skipped: report.skipped.clone(),
    };
    // Recorded even when the save failed: the ops are committed in the open
    // vault, so the set must leave `pending` and keep its undo data.
    state.mcp.changesets.lock().map_err(internal)?.record_apply(&id, report);
    let _ = app.emit("vault-changed", serde_json::json!({ "vault_id": vault_id }));
    saved?;
    Ok(view)
}

#[tauri::command]
pub fn mcp_changeset_reject(app: tauri::AppHandle, state: State<'_, AppState>, id: String) -> CmdResult<()> {
    let (vault_id, client_name) = {
        let mut cs = state.mcp.changesets.lock().map_err(internal)?;
        let c = cs.reject(&id)?;
        (c.vault_id.clone(), c.client_name.clone())
    };
    crate::nmh::handlers::audit_event_in(&app, &vault_id, "mcp_changeset_rejected", Some(&client_name));
    Ok(())
}

#[tauri::command]
pub async fn mcp_changeset_undo(app: tauri::AppHandle, state: State<'_, AppState>, id: String) -> CmdResult<ApplyResultView> {
    super::expire(&app);
    // Claimed like an apply, so two undos of one set cannot interleave.
    let (vault_id, unlock, inverse, client_name) = {
        let mut cs = state.mcp.changesets.lock().map_err(internal)?;
        let c = cs.claim_undo(&id)?;
        (c.vault_id.clone(), c.unlock, c.report.as_ref().map(|r| r.inverse.clone()).unwrap_or_default(), c.client_name.clone())
    };
    let written = with_borrowed(&state, &vault_id, same_unlock(unlock), move |v| {
        let r = kokos_core::changeset::undo(&v.conn, &inverse, kokos_core::db::now_unix()).map_err(|e| e.to_string())?;
        let detail = format!("{client_name} restored={} skipped={}", r.applied.len(), r.skipped.len());
        let _ = v.audit("mcp_changeset_undone", Some(&detail));
        Ok(r)
    })
    .await;
    let (report, saved) = match written {
        Ok(w) => w,
        Err(e) => {
            state.mcp.changesets.lock().map_err(internal)?.release(&id);
            return Err(e);
        }
    };
    // Recorded even when the save failed, as for an apply.
    state.mcp.changesets.lock().map_err(internal)?.record_undo(&id);
    let _ = app.emit("vault-changed", serde_json::json!({ "vault_id": vault_id }));
    saved?;
    Ok(ApplyResultView {
        status: if report.skipped.is_empty() { Status::Applied } else { Status::PartiallyApplied },
        applied: report.applied.len(),
        skipped: report.skipped,
    })
}

#[tauri::command]
pub fn mcp_history(app: tauri::AppHandle, state: State<'_, AppState>, vault_id: String) -> CmdResult<Vec<HistoryItem>> {
    super::expire(&app);
    let cs = state.mcp.changesets.lock().map_err(internal)?;
    Ok(cs
        .history(&vault_id)
        .into_iter()
        .map(|c| HistoryItem {
            id: c.id.clone(),
            client_name: c.client_name.clone(),
            summary: c.summary.clone(),
            created_at: c.created_at,
            applied: c.report.as_ref().map_or(0, |r| r.applied.len()),
            skipped: c.report.as_ref().map_or(0, |r| r.skipped.len()),
            undone: c.undone,
            can_undo: c.can_undo(),
        })
        .collect())
}

#[tauri::command]
pub fn mcp_vault_flags_get(state: State<'_, AppState>, vault_id: String) -> CmdResult<VaultFlags> {
    let reg = state.sessions.lock().map_err(internal)?;
    let v = reg.get(&vault_id).and_then(|s| s.vault.as_ref()).ok_or_else(|| "locked".to_string())?;
    kokos_core::mcp_view::read_flags(&v.conn).map_err(internal)
}

#[tauri::command]
pub async fn mcp_vault_flags_set(state: State<'_, AppState>, vault_id: String, flags: VaultFlags) -> CmdResult<()> {
    let flags = VaultFlags {
        enabled: flags.enabled,
        share_notes: flags.enabled && flags.share_notes,
        share_logins: flags.enabled && flags.share_logins,
    };
    let ((), saved) = with_borrowed(&state, &vault_id, |_| Ok(()), move |v| {
        kokos_core::mcp_view::write_flags(&v.conn, flags).map_err(|e| e.to_string())?;
        let _ = v.audit(
            "mcp_access_changed",
            Some(match (flags.enabled, flags.share_notes, flags.share_logins) {
                (false, _, _) => "off",
                (true, false, false) => "on",
                (true, true, false) => "on+notes",
                (true, false, true) => "on+logins",
                (true, true, true) => "on+notes+logins",
            }),
        );
        Ok(())
    })
    .await?;
    if !flags.enabled {
        state.mcp.changesets.lock().map_err(internal)?.expire_vault(&vault_id);
        state.mcp.clients.lock().map_err(internal)?.drop_drafts_for(&vault_id);
    }
    // The flags already govern the open vault, so the drops above follow
    // them even when the save failed.
    saved
}


// ---- MCP client registration ----------------------------------------------

#[tauri::command]
pub fn mcp_install_claude_desktop() -> CmdResult<String> {
    let sidecar = super::client_config::sidecar_path().map_err(str::to_string)?;
    let path = super::client_config::claude_desktop_config_path().ok_or_else(|| "no_config_dir".to_string())?;
    let existing = match std::fs::read_to_string(&path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("config_unreadable".into()),
    };
    let merged = super::client_config::merge_server(existing.as_deref(), &sidecar).map_err(|_| "config_invalid".to_string())?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|_| "config_unwritable".to_string())?;
    }
    let p = path.to_string_lossy().into_owned();
    crate::paths::safe_io::write_atomic_owner_only(&p, merged.as_bytes()).map_err(|_| "config_unwritable".to_string())?;
    Ok(p)
}

#[tauri::command]
pub fn mcp_config_snippet() -> CmdResult<String> {
    let sidecar = super::client_config::sidecar_path().map_err(str::to_string)?;
    Ok(super::client_config::snippet(&sidecar))
}
