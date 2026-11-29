//! App-side AI-assistant (MCP) channel. The `kokos-mcp` sidecar is only a
//! pipe between the AI client's stdio and this channel; every policy --
//! which vaults are visible, what an entry looks like without its secrets,
//! how proposed changes are queued and applied -- lives here.
//!
//! The channel is off unless the user enables it in Settings, and a vault is
//! invisible to it unless the user marks that vault "Available to AI".

use std::sync::Mutex;
use std::time::Instant;

use kokos_nmh::protocol::{codes, Request, Response};
use tauri::{Emitter, Manager};

#[cfg(any(unix, windows))]
use kokos_nmh::framing::{read_frame, write_frame};
#[cfg(any(unix, windows))]
use std::io::{Read, Write};

use crate::ipc_listener::{Channel, ListenerCore};

pub mod client_config;
pub mod commands;
pub mod read;
pub mod session;
pub mod store;

/// Event the frontend listens to for the "AI connected" indicator.
pub const EV_CLIENTS_CHANGED: &str = "mcp-clients-changed";
/// A change set is waiting for review (`{ changeset_id, vault_id }`).
pub const EV_CHANGESET_PENDING: &str = "mcp-changeset-pending";

/// Handshake refusals are audited at most once per this window, so a local
/// process hammering the socket cannot flood the audit log.
const DENY_AUDIT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Default)]
pub struct McpState {
    pub core: ListenerCore,
    pub clients: Mutex<session::Clients>,
    pub changesets: Mutex<store::ChangesetStore>,
    last_denied: Mutex<Option<Instant>>,
}

/// The AI-assistant channel on the shared local listener.
pub struct Mcp;

impl Channel for Mcp {
    const ENDPOINT: kokos_nmh::transport::Endpoint = kokos_nmh::transport::MCP;

    fn core(app: &tauri::AppHandle) -> &ListenerCore {
        &app.state::<crate::state::AppState>().inner().mcp.core
    }

    fn peer_denied(app: &tauri::AppHandle, detail: &str) {
        audit_denied(app, detail);
    }

    #[cfg(any(unix, windows))]
    fn serve_session<S: Read + Write>(app: tauri::AppHandle, stream: &mut S) {
        serve_session(app, stream);
    }
}

pub fn start(app: tauri::AppHandle) {
    crate::ipc_listener::start::<Mcp>(app);
}

pub fn stop(app: &tauri::AppHandle) {
    crate::ipc_listener::stop::<Mcp>(app);
}

pub fn is_running(app: &tauri::AppHandle) -> bool {
    crate::ipc_listener::is_running::<Mcp>(app)
}

/// Ids of open, unlocked vaults whose user opted them in for AI.
pub fn ai_vault_ids(app: &tauri::AppHandle) -> Vec<String> {
    let st = app.state::<crate::state::AppState>();
    let Ok(reg) = st.sessions.lock() else {
        return Vec::new();
    };
    reg.open_paths()
        .into_iter()
        .filter(|id| {
            reg.get(id)
                .and_then(|s| s.vault.as_ref())
                .and_then(|v| kokos_core::mcp_view::read_flags(&v.conn).ok())
                .is_some_and(|f| f.enabled)
        })
        .collect()
}

/// Audits into every AI-enabled vault. `detail` is a client name or a fixed
/// string, never vault content.
fn audit_ai_vaults(app: &tauri::AppHandle, event: &str, detail: Option<&str>) {
    for id in ai_vault_ids(app) {
        crate::nmh::handlers::audit_event_in(app, &id, event, detail);
    }
}

fn audit_denied(app: &tauri::AppHandle, detail: &str) {
    let st = app.state::<crate::state::AppState>();
    let now = Instant::now();
    let should = match st.mcp.last_denied.lock() {
        Ok(mut last) => {
            let fire = last.is_none_or(|t| now.saturating_duration_since(t) >= DENY_AUDIT_WINDOW);
            if fire {
                *last = Some(now);
            }
            fire
        }
        Err(_) => false,
    };
    if should {
        crate::nmh::handlers::audit_event(app, "mcp_handshake_denied", Some(detail));
    }
}

/// Emits under the `clients` lock: two handlers racing must not deliver an
/// older list after a newer one, since the frontend keeps the last payload.
fn emit_clients(app: &tauri::AppHandle) {
    let st = app.state::<crate::state::AppState>();
    let Ok(clients) = st.mcp.clients.lock() else { return };
    let _ = app.emit(EV_CLIENTS_CHANGED, serde_json::json!({ "clients": clients.connected_names() }));
}

/// The listener generation running now; `None` on a poisoned lock.
#[cfg(any(unix, windows))]
fn generation(app: &tauri::AppHandle) -> Option<u64> {
    Mcp::core(app).generation.lock().ok().map(|g| *g)
}

/// Names of currently connected AI clients.
pub fn connected_clients(app: &tauri::AppHandle) -> Vec<String> {
    app.state::<crate::state::AppState>()
        .mcp
        .clients
        .lock()
        .map(|c| c.connected_names())
        .unwrap_or_default()
}

#[cfg(any(unix, windows))]
fn encode(resp: &Response) -> Vec<u8> {
    match serde_json::to_vec(resp) {
        Ok(bytes) if bytes.len() <= kokos_nmh::framing::MAX_FRAME => bytes,
        _ => serde_json::to_vec(&Response::err(
            &resp.id.chars().take(128).collect::<String>(),
            codes::TOO_LARGE,
            "response exceeds the frame size limit",
        ))
        .expect("a too_large fallback with a bounded id cannot itself overflow"),
    }
}

/// Error code for a request read on a stream that is no longer live (MCP
/// turned off, or off and on again, while the read was parked). It promises
/// the request was not dispatched; the sidecar's bridge matches this exact
/// string to re-send on a fresh connection.
#[cfg(any(unix, windows))]
const STALE_STREAM: &str = "stale_stream";

#[cfg(any(unix, windows))]
fn serve_session<S: Read + Write>(app: tauri::AppHandle, stream: &mut S) {
    use session::HelloError;
    let Ok(Some(bytes)) = read_frame(stream) else {
        return;
    };
    // The stream is bound to the generation current at its handshake. Read
    // before the token: `start` bumps the generation first and publishes the
    // token last, so an old token can never pair with a newer generation.
    let Some(my_generation) = generation(&app) else {
        return;
    };
    let token = crate::ipc_listener::current_token::<Mcp>(&app);
    let hello = match session::check_hello(&bytes, token.as_deref()) {
        Ok(h) => h,
        Err(HelloError::BadToken) => {
            audit_denied(&app, "handshake_token_mismatch");
            return;
        }
        Err(HelloError::Malformed | HelloError::BadSession) => {
            let _ = write_frame(stream, &encode(&Response::err("", codes::BAD_REQUEST, "expected an mcp_hello frame")));
            return;
        }
    };
    let sid = hello.client_session.clone();
    {
        let st = app.state::<crate::state::AppState>();
        let Ok(mut clients) = st.mcp.clients.lock() else {
            return;
        };
        clients.connect(&sid, &hello.client_name, Instant::now());
    }
    emit_clients(&app);
    audit_ai_vaults(&app, "mcp_connected", Some(&hello.client_name));

    // A disable (or a disable and re-enable while a read was parked) ends
    // this stream; the sidecar re-dials and does a fresh handshake.
    let live = || crate::ipc_listener::is_enabled::<Mcp>(&app) && generation(&app) == Some(my_generation);
    // No liveness check before the read: a request the sidecar already wrote
    // must get the explicit stale answer below, not a bare close.
    while let Ok(Some(bytes)) = read_frame(stream) {
        let parsed = kokos_nmh::protocol::parse_request(&bytes);
        if !live() {
            // Say so instead of just closing: a bare EOF after a delivered
            // request leaves the sidecar unable to tell "not applied" from
            // "applied, answer lost", so it could not safely re-send. This
            // answer proves the request was NOT dispatched; the sidecar
            // re-dials and re-sends it once.
            let id = parsed.as_ref().map(|r| r.id.as_str()).unwrap_or("");
            let _ = write_frame(stream, &encode(&Response::err(id, STALE_STREAM, "this connection is no longer current; reconnect")));
            break;
        }
        let resp = match parsed {
            Ok(req) => dispatch(&app, &sid, &req),
            Err(resp) => resp,
        };
        if write_frame(stream, &encode(&resp)).is_err() {
            break;
        }
    }

    if let Ok(mut clients) = app.state::<crate::state::AppState>().mcp.clients.lock() {
        clients.disconnect(&sid, Instant::now());
    }
    emit_clients(&app);
    audit_ai_vaults(&app, "mcp_disconnected", Some(&hello.client_name));
}

fn respond(id: &str, r: read::ToolResult) -> Response {
    match r {
        Ok(v) => Response::ok(id, v),
        Err((code, msg)) => Response::err(id, code, &msg),
    }
}

/// The pseudonym key of a connected client (minted at hello).
fn pseudo_key(app: &tauri::AppHandle, client_session: &str) -> Option<[u8; 32]> {
    app.state::<crate::state::AppState>().mcp.clients.lock().ok()?.get(client_session).map(|c| c.pseudo_key)
}

/// Runs `f` on an AI-visible vault's connection under the sessions lock.
/// Every vault-scoped tool goes through here, so the gate cannot be skipped.
pub(crate) fn with_vault<T>(
    app: &tauri::AppHandle,
    vault_id: &str,
    f: impl FnOnce(&kokos_core::vault::OpenVault, kokos_core::mcp_view::VaultFlags) -> Result<T, read::ToolError>,
) -> Result<T, read::ToolError> {
    with_vault_reg(app, vault_id, |_, v, flags| f(v, flags))
}

/// `with_vault` that also hands `f` the registry it holds locked, so `f`
/// acts on the same unlock the gate just checked.
fn with_vault_reg<T>(
    app: &tauri::AppHandle,
    vault_id: &str,
    f: impl FnOnce(
        &crate::session_registry::SessionRegistry,
        &kokos_core::vault::OpenVault,
        kokos_core::mcp_view::VaultFlags,
    ) -> Result<T, read::ToolError>,
) -> Result<T, read::ToolError> {
    let st = app.state::<crate::state::AppState>();
    let reg = st.sessions.lock().map_err(|_| (codes::LOCKED, "vault session is unavailable".to_string()))?;
    let state = match reg.get(vault_id) {
        None => read::VaultState::Missing,
        Some(s) => match s.vault.as_ref() {
            None => read::VaultState::Locked,
            Some(v) => read::VaultState::Open(
                kokos_core::mcp_view::read_flags(&v.conn).map_err(|_| (codes::INTERNAL, "failed to read the vault".to_string()))?,
            ),
        },
    };
    let flags = read::gate(state)?;
    let v = reg.get(vault_id).and_then(|s| s.vault.as_ref()).expect("gate passed: vault is open");
    f(&reg, v, flags)
}

/// Maps an AI-facing vault id back to the registry key (the file path).
/// Only ids minted by `Pseudonymizer::vault_id` resolve; a raw path does not.
pub(crate) fn resolve_vault_id(p: &kokos_core::mcp_view::Pseudonymizer, paths: &[String], public: &str) -> Option<String> {
    paths.iter().find(|path| p.vault_id(path) == public).cloned()
}

fn list_vaults(app: &tauri::AppHandle, pseudo: &kokos_core::mcp_view::Pseudonymizer) -> read::ToolResult {
    let st = app.state::<crate::state::AppState>();
    let reg = st.sessions.lock().map_err(|_| (codes::LOCKED, "vault session is unavailable".to_string()))?;
    let mut out = Vec::new();
    for id in reg.open_paths() {
        let Some(v) = reg.get(&id).and_then(|s| s.vault.as_ref()) else { continue };
        if !kokos_core::mcp_view::read_flags(&v.conn).is_ok_and(|f| f.enabled) {
            continue;
        }
        let name = std::path::Path::new(&id).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        out.push(serde_json::json!({ "vault_id": pseudo.vault_id(&id), "name": name, "entry_count": read::live_entry_count(&v.conn)? }));
    }
    Ok(serde_json::Value::Array(out))
}

fn suggest_folder(app: &tauri::AppHandle, vault_id: &str, payload: &serde_json::Value) -> read::ToolResult {
    let entry_id = read::str_arg(payload, "entry_id")?.to_string();
    // Gate + existence check first; the ranking itself runs without the lock.
    with_vault(app, vault_id, |v, _| match read::entry_view(&v.conn, &entry_id, Default::default(), &kokos_core::mcp_view::Pseudonymizer::new([0; 32]))? {
        Some(_) => Ok(()),
        None => Err((codes::ENTRY_NOT_FOUND, "no such entry".into())),
    })?;
    let st = app.state::<crate::state::AppState>();
    let has_engine = st.ai_embedder.lock().map(|e| e.is_some()).unwrap_or(false);
    if !has_engine {
        return Ok(serde_json::json!({ "unavailable": true }));
    }
    let ranked = crate::commands::ai_suggest_folders(app.clone(), st, Some(vault_id.to_string()), entry_id, 3)
        .map_err(|_| (codes::INTERNAL, "folder suggestion failed".to_string()))?;
    Ok(serde_json::json!({
        "suggestions": ranked.into_iter().map(|s| serde_json::json!({ "folder_id": s.folder_id, "score": s.score })).collect::<Vec<_>>()
    }))
}

/// The current unlock of an open (or momentarily borrowed) vault.
pub(crate) fn current_unlock(reg: &crate::session_registry::SessionRegistry, id: &str) -> Option<store::Unlock> {
    reg.get(id)
        .filter(|s| s.is_open_or_borrowed())
        .map(|s| store::Unlock { lock_generation: s.lock_generation() })
}

/// Expires change sets whose vault was locked since they were made. The
/// sessions lock is held through the store update (lock order: sessions,
/// then changesets), so a lock and reopen cannot land between reading an
/// unlock and expiring against it.
pub(crate) fn expire(app: &tauri::AppHandle) {
    let st = app.state::<crate::state::AppState>();
    let reg = st.sessions.lock();
    let Ok(mut cs) = st.mcp.changesets.lock() else { return };
    match &reg {
        Ok(reg) => cs.expire_stale(|id| current_unlock(reg, id)),
        Err(_) => cs.expire_stale(|_| None),
    }
}

fn submit(app: &tauri::AppHandle, client_session: &str, vault_id: &str, p: &serde_json::Value) -> read::ToolResult {
    let summary = p.get("summary").and_then(serde_json::Value::as_str).unwrap_or("").to_string();
    // Gate, unlock identity, expiry and the insert share one sessions lock:
    // the set is stamped with the unlock that passed the gate, and a vault
    // locked in between fails the gate with the draft left in place.
    let id = with_vault_reg(app, vault_id, |reg, _, _| {
        let unlock = current_unlock(reg, vault_id).ok_or((codes::LOCKED, "vault is locked".to_string()))?;
        let st = app.state::<crate::state::AppState>();
        let mut clients = st.mcp.clients.lock().map_err(|_| (codes::INTERNAL, "internal".to_string()))?;
        let mut cs = st.mcp.changesets.lock().map_err(|_| (codes::INTERNAL, "internal".to_string()))?;
        cs.expire_stale(|id| current_unlock(reg, id));
        store::submit(&mut cs, &mut clients, client_session, vault_id, &summary, unlock, kokos_core::db::now_unix())
    })?;
    let _ = app.emit(EV_CHANGESET_PENDING, serde_json::json!({ "changeset_id": id, "vault_id": vault_id }));
    crate::tray::show_main(app);
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.request_user_attention(Some(tauri::UserAttentionType::Informational));
    }
    Ok(serde_json::json!({ "changeset_id": id }))
}

/// Routes one request. `client_session` identifies the sidecar process.
/// Reads do NOT touch `last_activity`: an AI polling the vault must never
/// keep it from auto-locking.
pub fn dispatch(app: &tauri::AppHandle, client_session: &str, req: &Request) -> Response {
    let p = &req.payload;
    let Some(key) = pseudo_key(app, client_session) else {
        return Response::err(&req.id, codes::DENIED, "unknown client session");
    };
    let pseudo = kokos_core::mcp_view::Pseudonymizer::new(key);
    // AI-facing ids are opaque; an unknown one resolves to a key no vault has,
    // which the gate answers as `vault_not_found`.
    let vault_id = || {
        read::str_arg(p, "vault_id").map(|public| {
            let paths = app
                .state::<crate::state::AppState>()
                .sessions
                .lock()
                .map(|reg| reg.open_paths())
                .unwrap_or_default();
            resolve_vault_id(&pseudo, &paths, public).unwrap_or_default()
        })
    };
    let r = match req.action.as_str() {
        "list_vaults" => list_vaults(app, &pseudo),
        "list_folders" => vault_id().and_then(|v| with_vault(app, &v, |o, _| read::list_folders(&o.conn))),
        "list_tags" => vault_id().and_then(|v| with_vault(app, &v, |o, _| read::list_tags(&o.conn))),
        "list_entries" => vault_id().and_then(|v| with_vault(app, &v, |o, f| read::list_entries(&o.conn, f, &pseudo, p))),
        "get_entry" => vault_id().and_then(|v| with_vault(app, &v, |o, f| read::get_entry(&o.conn, f, &pseudo, p))),
        "search_entries" => vault_id().and_then(|v| with_vault(app, &v, |o, f| read::search_entries(&o.conn, f, &pseudo, p))),
        "find_duplicates" => vault_id().and_then(|v| with_vault(app, &v, |o, _| read::find_duplicates(&o.conn))),
        "suggest_folder" => vault_id().and_then(|v| suggest_folder(app, &v, p)),
        "propose_changes" => vault_id().and_then(|v| {
            with_vault(app, &v, |o, _| {
                let st = app.state::<crate::state::AppState>();
                let mut clients = st.mcp.clients.lock().map_err(|_| (codes::INTERNAL, "internal".to_string()))?;
                // Validation writes and rolls back; `dry_run` keeps that from
                // marking the vault edited (which would bump its sync revision).
                o.dry_run(|conn| store::propose(&mut clients, client_session, &v, conn, p))
            })
        }),
        "discard_draft" => vault_id().and_then(|v| {
            with_vault(app, &v, |_, _| Ok(()))?;
            let st = app.state::<crate::state::AppState>();
            let mut clients = st.mcp.clients.lock().map_err(|_| (codes::INTERNAL, "internal".to_string()))?;
            store::discard(&mut clients, client_session, &v)
        }),
        "submit_changeset" => vault_id().and_then(|v| submit(app, client_session, &v, p)),
        "get_changeset_status" => read::str_arg(p, "changeset_id").and_then(|id| {
            expire(app);
            let st = app.state::<crate::state::AppState>();
            let store = st.mcp.changesets.lock().map_err(|_| (codes::INTERNAL, "internal".to_string()))?;
            store::status(&store, client_session, id)
        }),
        _ => Err((codes::UNKNOWN_ACTION, "unknown action".to_string())),
    };
    respond(&req.id, r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_registry::SessionRegistry;
    use kokos_core::session::Session;

    fn open_session(dir: &std::path::Path, name: &str) -> Session {
        let fast = kokos_core::crypto::Argon2Params { memory_kib: 19_456, time_cost: 2, parallelism: 1 };
        let v = kokos_core::vault::create(&dir.join(name), b"pw", "", fast, None).unwrap();
        let mut s = Session::new();
        s.vault = Some(v);
        s
    }

    #[test]
    fn public_vault_id_resolves_back_and_raw_path_does_not() {
        let p = kokos_core::mcp_view::Pseudonymizer::new([3; 32]);
        let paths = vec!["/Users/x/A.kokos".to_string(), "/Users/x/B.kokos".to_string()];
        let pub_b = p.vault_id(&paths[1]);
        assert_eq!(resolve_vault_id(&p, &paths, &pub_b).as_deref(), Some("/Users/x/B.kokos"));
        assert_eq!(resolve_vault_id(&p, &paths, "/Users/x/B.kokos"), None, "a raw path is not an id");
        assert_eq!(resolve_vault_id(&p, &paths, "vault-0000000000"), None);
    }

    #[test]
    fn pending_set_expires_after_lock_and_unlock_via_registry_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let mut reg = SessionRegistry::new();
        reg.insert("v".into(), open_session(dir.path(), "a.vault"));
        let before = current_unlock(&reg, "v").unwrap();
        let mut cs = store::ChangesetStore::default();
        let ops = vec![kokos_core::changeset::PublicOp::TrashEntry { entry_id: "e".into() }];
        let id = cs.submit("v", "s", "c", "", ops, before, 1).unwrap();
        // Auto-lock, then the unlock path builds a brand-new Session.
        reg.lock_one("v");
        assert!(current_unlock(&reg, "v").is_none());
        reg.insert("v".into(), open_session(dir.path(), "a2.vault"));
        let after = current_unlock(&reg, "v").unwrap();
        assert_ne!(before, after);
        cs.expire_stale(|vid| current_unlock(&reg, vid));
        assert_eq!(cs.get(&id).unwrap().status, store::Status::Expired);
    }
}
