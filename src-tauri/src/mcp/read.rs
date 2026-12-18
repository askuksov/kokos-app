//! Read tools of the MCP channel. Pure over a vault connection: the caller
//! (`mcp::dispatch`) resolves the vault, applies the AI-access gate and holds
//! the session lock; nothing here sees an `AppHandle`.

use kokos_core::mcp_view::{self, Pseudonymizer, VaultFlags};
use kokos_nmh::mcp_wire::codes as mcp_codes;
use kokos_nmh::protocol::codes;
use rusqlite::Connection;
use serde_json::{json, Value};

/// `(code, message)` of a tool error.
pub type ToolError = (&'static str, String);
pub type ToolResult = Result<Value, ToolError>;

pub const DEFAULT_PAGE: u32 = 100;
pub const MAX_PAGE: u32 = 200;
pub const MAX_SEARCH_HITS: usize = 200;
/// A page stops growing past this many serialized bytes (well under the
/// 1 MiB frame), and its cursor points at the first entry left out.
pub const PAGE_BYTE_BUDGET: usize = 768 * 1024;

pub fn bad(msg: impl Into<String>) -> ToolError {
    (codes::BAD_REQUEST, msg.into())
}

fn internal<E>(_: E) -> ToolError {
    (codes::INTERNAL, "failed to read the vault".into())
}

pub fn str_arg<'a>(p: &'a Value, key: &str) -> Result<&'a str, ToolError> {
    p.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| bad(format!("{key} is required")))
}

pub fn opt_str<'a>(p: &'a Value, key: &str) -> Result<Option<&'a str>, ToolError> {
    match p.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s)),
        Some(_) => Err(bad(format!("{key} must be a non-empty string"))),
    }
}

/// What the gate knows about a requested vault.
#[derive(Debug, Clone, Copy)]
pub enum VaultState {
    Missing,
    Locked,
    Open(VaultFlags),
}

/// The AI-access gate. A vault the user did not opt in answers exactly like
/// one that does not exist, so its presence is not revealed.
pub fn gate(state: VaultState) -> Result<VaultFlags, ToolError> {
    match state {
        VaultState::Missing => Err(not_found()),
        VaultState::Locked => Err((codes::LOCKED, "vault is locked".into())),
        VaultState::Open(f) if !f.enabled => Err(not_found()),
        VaultState::Open(f) => Ok(f),
    }
}

fn not_found() -> ToolError {
    (mcp_codes::VAULT_NOT_FOUND, "no such vault, or it is not available to AI".into())
}

pub fn live_entry_count(conn: &Connection) -> Result<i64, ToolError> {
    conn.query_row("SELECT COUNT(*) FROM entries WHERE is_deleted = 0", [], |r| r.get(0)).map_err(internal)
}

pub fn list_folders(conn: &Connection) -> ToolResult {
    fn walk(n: &kokos_core::folders::FolderNode, parent: Option<&str>, out: &mut Vec<Value>) -> i64 {
        let mut total = n.entry_count;
        let mut kids = Vec::new();
        for c in &n.children {
            total += walk(c, Some(&n.folder.id), &mut kids);
        }
        out.push(json!({
            "id": n.folder.id, "name": n.folder.name, "parent_id": parent,
            "direct": n.entry_count, "total": total,
        }));
        out.extend(kids);
        total
    }
    let tree = kokos_core::folders::list_tree(conn).map_err(internal)?;
    let mut out = Vec::new();
    for n in &tree {
        walk(n, None, &mut out);
    }
    Ok(Value::Array(out))
}

pub fn list_tags(conn: &Connection) -> ToolResult {
    let tags = kokos_core::tags::list(conn).map_err(internal)?;
    Ok(Value::Array(
        tags.into_iter()
            .filter(|t| t.name != kokos_core::tags::FAVORITE_TAG)
            .map(|t| json!({ "id": t.id, "name": t.name, "color": t.color, "count": t.usage }))
            .collect(),
    ))
}

fn has_attachments(conn: &Connection, id: &str) -> Result<bool, ToolError> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM attachments WHERE entry_id = ?1)", [id], |r| r.get(0))
        .map_err(internal)
}

/// One entry as the AI sees it, or `None` when missing or trashed.
pub fn entry_view(conn: &Connection, id: &str, flags: VaultFlags, p: &Pseudonymizer) -> Result<Option<Value>, ToolError> {
    let Some(e) = kokos_core::entries::get(conn, id).map_err(internal)? else {
        return Ok(None);
    };
    if e.is_deleted {
        return Ok(None);
    }
    let att = has_attachments(conn, id)?;
    let mut view = mcp_view::to_mcp_entry(&e, att, flags, p);
    view.has_passkey = kokos_core::passkey::store::has_passkey(conn, id).map_err(internal)?;
    Ok(Some(serde_json::to_value(view).map_err(internal)?))
}

pub fn get_entry(conn: &Connection, flags: VaultFlags, p: &Pseudonymizer, payload: &Value) -> ToolResult {
    let id = str_arg(payload, "entry_id")?;
    entry_view(conn, id, flags, p)?.ok_or((codes::ENTRY_NOT_FOUND, "no such entry".into()))
}

pub fn list_entries(conn: &Connection, flags: VaultFlags, p: &Pseudonymizer, payload: &Value) -> ToolResult {
    let folder = opt_str(payload, "folder_id")?;
    let tag = opt_str(payload, "tag_id")?;
    let unfiled = payload.get("unfiled").and_then(Value::as_bool).unwrap_or(false);
    let limit = match payload.get("limit") {
        None | Some(Value::Null) => DEFAULT_PAGE,
        Some(v) => v.as_u64().filter(|n| *n >= 1).ok_or_else(|| bad("limit must be a positive integer"))?.min(MAX_PAGE as u64)
            as u32,
    };
    let offset: u64 = match opt_str(payload, "cursor")? {
        None => 0,
        Some(c) => c.parse().map_err(|_| bad("invalid cursor"))?,
    };
    let mut sql = String::from("SELECT e.id FROM entries e WHERE e.is_deleted = 0");
    let mut args: Vec<String> = Vec::new();
    if let Some(f) = folder {
        args.push(f.to_string());
        sql.push_str(&format!(" AND e.folder_id = ?{}", args.len()));
    }
    if unfiled {
        sql.push_str(" AND (e.folder_id IS NULL OR e.folder_id = 'root')");
    }
    if let Some(t) = tag {
        args.push(t.to_string());
        sql.push_str(&format!(" AND EXISTS(SELECT 1 FROM entry_tags et WHERE et.entry_id = e.id AND et.tag_id = ?{})", args.len()));
    }
    sql.push_str(&format!(" ORDER BY e.title COLLATE NOCASE, e.id LIMIT {} OFFSET {offset}", limit as u64 + 1));
    let mut stmt = conn.prepare(&sql).map_err(internal)?;
    let mut ids: Vec<String> = stmt
        .query_map(rusqlite::params_from_iter(args.iter()), |r| r.get(0))
        .map_err(internal)?
        .collect::<rusqlite::Result<_>>()
        .map_err(internal)?;
    let mut more = ids.len() > limit as usize;
    ids.truncate(limit as usize);
    let mut entries = Vec::with_capacity(ids.len());
    let mut bytes = 0usize;
    let mut taken = 0u64;
    for id in &ids {
        if let Some(v) = entry_view(conn, id, flags, p)? {
            let size = serde_json::to_vec(&v).map(|b| b.len()).unwrap_or(0);
            if !entries.is_empty() && bytes + size > PAGE_BYTE_BUDGET {
                more = true;
                break;
            }
            bytes += size;
            entries.push(v);
        }
        taken += 1;
    }
    let next = more.then(|| (offset + taken).to_string());
    Ok(json!({ "entries": entries, "next_cursor": next }))
}

pub fn search_entries(conn: &Connection, flags: VaultFlags, p: &Pseudonymizer, payload: &Value) -> ToolResult {
    let q = str_arg(payload, "query")?;
    let ids = mcp_view::search(conn, q, flags).map_err(internal)?;
    let mut out = Vec::new();
    let mut bytes = 0usize;
    let mut truncated = ids.len() > MAX_SEARCH_HITS;
    // Same byte budget as `list_entries`: 200 hits with shared notes can
    // outgrow the frame, which would turn the whole answer into `too_large`.
    for id in ids.iter().take(MAX_SEARCH_HITS) {
        if let Some(v) = entry_view(conn, id, flags, p)? {
            let size = serde_json::to_vec(&v).map(|b| b.len()).unwrap_or(0);
            if !out.is_empty() && bytes + size > PAGE_BYTE_BUDGET {
                truncated = true;
                break;
            }
            bytes += size;
            out.push(v);
        }
    }
    Ok(json!({ "entries": out, "truncated": truncated }))
}

pub fn find_duplicates(conn: &Connection) -> ToolResult {
    serde_json::to_value(mcp_view::find_duplicates(conn).map_err(internal)?).map_err(internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kokos_core::db;
    use kokos_core::entries::{self, NewEntry, NewField};
    use kokos_nmh::protocol::Response;

    const ON: VaultFlags = VaultFlags { enabled: true, share_notes: true, share_logins: false };

    fn p() -> Pseudonymizer {
        Pseudonymizer::new([7; 32])
    }

    fn nf(tpl: Option<&str>, name: &str, value: &str, protected: bool, ft: &str) -> NewField {
        NewField { template_id: tpl.map(str::to_string), name: name.into(), value: Some(value.into()), is_protected: protected, field_type: ft.into() }
    }

    fn mk(conn: &Connection, ty: &str, title: &str, fields: Vec<NewField>) -> String {
        entries::create(conn, NewEntry { title: title.into(), folder_id: None, notes: Some("note body".into()), entry_type: ty.into(), fields }, db::now_unix())
            .unwrap()
            .id
    }

    fn as_response(r: ToolResult) -> String {
        let resp = match r {
            Ok(v) => Response::ok("1", v),
            Err((c, m)) => Response::err("1", c, &m),
        };
        serde_json::to_string(&resp).unwrap()
    }

    #[test]
    fn hidden_vault_answers_like_missing() {
        let hidden = gate(VaultState::Open(VaultFlags { enabled: false, share_notes: true, share_logins: true }));
        let missing = gate(VaultState::Missing);
        assert_eq!(as_response(hidden.map(|_| Value::Null)), as_response(missing.map(|_| Value::Null)));
        assert_eq!(gate(VaultState::Locked).unwrap_err().0, codes::LOCKED);
        assert!(gate(VaultState::Open(ON)).is_ok());
    }

    #[test]
    fn get_entry_trashed_is_not_found() {
        let c = db::create_fresh().unwrap();
        let id = mk(&c, "login", "a", vec![]);
        entries::soft_delete(&c, &id, db::now_unix()).unwrap();
        let err = get_entry(&c, ON, &p(), &json!({ "entry_id": id })).unwrap_err();
        assert_eq!(err.0, codes::ENTRY_NOT_FOUND);
    }

    #[test]
    fn list_entries_pages_under_max_frame() {
        let c = db::create_fresh().unwrap();
        let long_title = format!("{} שלום مرحبا 👨‍👩‍👧‍👦", "Ω".repeat(150));
        for i in 0..5000 {
            mk(
                &c,
                "login",
                &format!("{long_title} {i}"),
                vec![
                    nf(Some("tpl_username"), "Username", &format!("user{i}@example.com"), false, "text"),
                    nf(Some("tpl_password"), "Password", "pw", true, "secret"),
                    nf(Some("tpl_url"), "URL", &format!("https://site{i}.example.com/{}", "p".repeat(200)), false, "url"),
                ],
            );
        }
        let mut cursor: Option<String> = None;
        let mut seen = 0usize;
        let mut pages = 0;
        loop {
            let payload = json!({ "limit": 200, "cursor": cursor });
            let v = list_entries(&c, ON, &p(), &payload).unwrap();
            let bytes = serde_json::to_vec(&Response::ok("some-request-id", v.clone())).unwrap();
            assert!(bytes.len() < kokos_nmh::framing::MAX_FRAME, "page {pages} is {} bytes", bytes.len());
            seen += v["entries"].as_array().unwrap().len();
            pages += 1;
            match v["next_cursor"].as_str() {
                Some(n) => cursor = Some(n.to_string()),
                None => break,
            }
        }
        assert_eq!(seen, 5000);
        assert_eq!(pages, 25);
    }

    #[test]
    fn pages_stop_at_byte_budget_with_large_notes() {
        let c = db::create_fresh().unwrap();
        let note = "ж".repeat(kokos_core::mcp_view::MAX_TEXT_CHARS);
        for i in 0..300 {
            entries::create(&c, NewEntry { title: format!("e{i:03}"), folder_id: None, notes: Some(note.clone()), entry_type: "secure_note".into(), fields: vec![] }, db::now_unix()).unwrap();
        }
        let mut cursor: Option<String> = None;
        let mut seen = 0usize;
        loop {
            let v = list_entries(&c, ON, &p(), &json!({ "limit": 200, "cursor": cursor })).unwrap();
            let bytes = serde_json::to_vec(&Response::ok("id", v.clone())).unwrap();
            assert!(bytes.len() < kokos_nmh::framing::MAX_FRAME, "{} bytes", bytes.len());
            let n = v["entries"].as_array().unwrap().len();
            assert!(n > 0);
            seen += n;
            match v["next_cursor"].as_str() {
                Some(nc) => cursor = Some(nc.to_string()),
                None => break,
            }
        }
        assert_eq!(seen, 300);
    }

    #[test]
    fn search_stops_at_byte_budget_with_large_notes() {
        let c = db::create_fresh().unwrap();
        let note = "ж".repeat(kokos_core::mcp_view::MAX_TEXT_CHARS);
        for i in 0..MAX_SEARCH_HITS {
            entries::create(&c, NewEntry { title: format!("big{i:03}"), folder_id: None, notes: Some(note.clone()), entry_type: "secure_note".into(), fields: vec![] }, db::now_unix()).unwrap();
        }
        let v = search_entries(&c, ON, &p(), &json!({ "query": "big" })).unwrap();
        let bytes = serde_json::to_vec(&Response::ok("id", v.clone())).unwrap();
        assert!(bytes.len() < kokos_nmh::framing::MAX_FRAME, "{} bytes", bytes.len());
        let n = v["entries"].as_array().unwrap().len();
        assert!(n > 0 && n < MAX_SEARCH_HITS, "{n} hits");
        assert_eq!(v["truncated"], true);
    }

    #[test]
    fn list_entries_filters_unfiled_and_folder() {
        let c = db::create_fresh().unwrap();
        let f = kokos_core::folders::create(&c, "Work", None, db::now_unix()).unwrap();
        let a = mk(&c, "login", "a", vec![]);
        let b = mk(&c, "login", "b", vec![]);
        c.execute("UPDATE entries SET folder_id = ?1 WHERE id = ?2", [&f.id, &b]).unwrap();
        let un = list_entries(&c, ON, &p(), &json!({ "unfiled": true })).unwrap();
        let ids: Vec<&str> = un["entries"].as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec![a.as_str()]);
        let inf = list_entries(&c, ON, &p(), &json!({ "folder_id": f.id })).unwrap();
        assert_eq!(inf["entries"][0]["id"], b);
    }

    #[test]
    fn no_secret_in_any_read_response() {
        let c = db::create_fresh().unwrap();
        let secrets = ["login-secret-pw-1", "JBSWY3DPEHPK3PXP", "4111111111111111", "cvv-999", "wifi-secret-pass", "pin-24680"];
        let login = mk(
            &c,
            "login",
            "Login",
            vec![
                nf(Some("tpl_username"), "Username", "real-user", false, "text"),
                nf(Some("tpl_password"), "Password", secrets[0], true, "secret"),
                nf(None, "TOTP", secrets[1], false, "otp"),
                nf(Some("tpl_url"), "URL", "https://login.example.com", false, "url"),
            ],
        );
        mk(&c, "login", "Login dup", vec![
            nf(Some("tpl_username"), "Username", "real-user", false, "text"),
            nf(Some("tpl_password"), "Password", secrets[0], true, "secret"),
            nf(Some("tpl_url"), "URL", "https://login.example.com/x", false, "url"),
        ]);
        let card = mk(&c, "card", "Card", vec![nf(None, "Card number", secrets[2], false, "text"), nf(None, "CVV", secrets[3], true, "secret")]);
        let wifi = mk(&c, "wifi", "Wifi", vec![nf(None, "Network name (SSID)", "Net", false, "text"), nf(Some("tpl_password"), "Password", secrets[4], true, "secret")]);
        let note = mk(&c, "secure_note", "Note", vec![nf(None, "PIN", secrets[5], true, "text")]);
        let mut out = Vec::new();
        out.push(as_response(list_folders(&c)));
        out.push(as_response(list_tags(&c)));
        out.push(as_response(list_entries(&c, ON, &p(), &json!({}))));
        for id in [&login, &card, &wifi, &note] {
            out.push(as_response(get_entry(&c, ON, &p(), &json!({ "entry_id": id }))));
        }
        for q in ["login", "card", "4111", "Net", "e"] {
            out.push(as_response(search_entries(&c, ON, &p(), &json!({ "query": q }))));
        }
        out.push(as_response(find_duplicates(&c)));
        let all = out.join("\n");
        for s in secrets {
            assert!(!all.contains(s), "{s} leaked");
        }
        assert!(!all.contains("real-user"), "raw login leaked");
        assert!(all.contains("\"same_password\":true"), "duplicates still detected: {all}");
    }
}
