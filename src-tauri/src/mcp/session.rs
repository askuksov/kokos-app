//! Per-client state for the MCP channel, independent of any socket.
//!
//! A `kokos-mcp` sidecar process names itself with a random
//! `client_session` in its hello. Everything the AI should see as stable for
//! the life of that process -- the pseudonym key, the drafts it is building
//! -- is keyed by that id, so a dropped and re-dialled socket changes nothing.

use std::collections::HashMap;
use std::time::Instant;

use kokos_core::changeset::PublicOp;
use kokos_nmh::mcp_wire::{McpHello, McpHelloFrame};

/// Disconnected clients kept for a reconnect (oldest dropped first). An
/// idle sidecar's socket times out after a couple of minutes and re-dials on
/// its next call, so its state must outlive any idle period while the app
/// runs; the cap only bounds memory against many short-lived sidecars.
pub const MAX_IDLE_CLIENTS: usize = 32;

pub struct ClientSession {
    pub client_name: String,
    pub pseudo_key: [u8; 32],
    /// Live sockets for this client (a sidecar normally holds one).
    pub connected: u32,
    pub last_seen: Instant,
    /// Unsubmitted ops per vault id.
    pub drafts: HashMap<String, Vec<PublicOp>>,
}

#[derive(Default)]
pub struct Clients {
    map: HashMap<String, ClientSession>,
}

impl Clients {
    /// Registers one more live socket for `id`, minting its pseudonym key the
    /// first time the id is seen. Then trims idle clients other than `id`.
    pub fn connect(&mut self, id: &str, client_name: &str, now: Instant) -> &mut ClientSession {
        self.trim_idle(id);
        let s = self.map.entry(id.to_string()).or_insert_with(|| ClientSession {
            client_name: client_name.to_string(),
            pseudo_key: rand::random(),
            connected: 0,
            last_seen: now,
            drafts: HashMap::new(),
        });
        s.connected += 1;
        s.last_seen = now;
        s.client_name = client_name.to_string();
        s
    }

    /// Drops one live socket for `id`. When that was its last one, trims idle
    /// clients too, so many sidecars that were connected at once and then all
    /// leave cannot keep more than `MAX_IDLE_CLIENTS` idle records.
    pub fn disconnect(&mut self, id: &str, now: Instant) {
        let Some(s) = self.map.get_mut(id) else { return };
        s.connected = s.connected.saturating_sub(1);
        s.last_seen = now;
        if s.connected == 0 {
            self.trim_idle(id);
        }
    }

    /// Keeps at most `MAX_IDLE_CLIENTS` disconnected clients counting `keep`
    /// (the newest are kept), never touching `keep` or any connected one.
    fn trim_idle(&mut self, keep: &str) {
        let mut idle: Vec<(Instant, String)> = self
            .map
            .iter()
            .filter(|(k, s)| s.connected == 0 && k.as_str() != keep)
            .map(|(k, s)| (s.last_seen, k.clone()))
            .collect();
        if idle.len() < MAX_IDLE_CLIENTS {
            return;
        }
        idle.sort();
        for (_, k) in idle.iter().take(idle.len() + 1 - MAX_IDLE_CLIENTS) {
            self.map.remove(k);
        }
    }

    pub fn get(&self, id: &str) -> Option<&ClientSession> {
        self.map.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut ClientSession> {
        self.map.get_mut(id)
    }

    /// Names of clients with at least one live socket, sorted, deduplicated.
    pub fn connected_names(&self) -> Vec<String> {
        let mut v: Vec<String> =
            self.map.values().filter(|s| s.connected > 0).map(|s| s.client_name.clone()).collect();
        v.sort();
        v.dedup();
        v
    }

    /// Drops every client's draft for one vault (its AI access was revoked).
    pub fn drop_drafts_for(&mut self, vault_id: &str) {
        for s in self.map.values_mut() {
            s.drafts.remove(vault_id);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HelloError {
    /// Not an MCP hello at all (an extension hello, garbage, wrong shape).
    Malformed,
    BadToken,
    BadSession,
}

/// Friendlier label for clients whose `clientInfo.name` is an internal id.
pub fn display_name(raw: &str) -> String {
    let n = raw.trim();
    let lower = n.to_ascii_lowercase();
    let known = if lower.starts_with("local-agent-mode") || lower == "claude-ai" {
        Some("Claude Desktop")
    } else if lower == "claude-code" {
        Some("Claude Code")
    } else if lower.starts_with("cursor") {
        Some("Cursor")
    } else {
        None
    };
    known.map(str::to_string).unwrap_or_else(|| n.to_string())
}

/// Longest client name kept (it is shown in the UI and the audit log).
const MAX_CLIENT_NAME: usize = 64;

/// Validates the first frame on an MCP socket.
pub fn check_hello(bytes: &[u8], current_token: Option<&str>) -> Result<McpHello, HelloError> {
    let frame: McpHelloFrame = serde_json::from_slice(bytes).map_err(|_| HelloError::Malformed)?;
    let mut hello = frame.mcp_hello;
    if !crate::ipc_listener::token_matches(&hello.token, current_token) {
        return Err(HelloError::BadToken);
    }
    let s = &hello.client_session;
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(HelloError::BadSession);
    }
    let name: String = hello.client_name.chars().filter(|c| !c.is_control()).take(MAX_CLIENT_NAME).collect();
    hello.client_name = if name.trim().is_empty() { "MCP client".to_string() } else { display_name(&name) };
    hello.token.clear();
    Ok(hello)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const SID: &str = "00112233445566778899aabbccddeeff";

    fn hello(token: &str, session: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "mcp_hello": { "client_name": "Claude Desktop", "client_session": session, "host_version": "0.2.0", "token": token }
        }))
        .unwrap()
    }

    #[test]
    fn rejects_nmh_hello_on_mcp_channel() {
        let nmh = serde_json::to_vec(&serde_json::json!({
            "hello": { "browser": "chrome", "origin": "chrome-extension://x/", "host_version": "0.2.0", "token": "t" }
        }))
        .unwrap();
        assert_eq!(check_hello(&nmh, Some("t")).unwrap_err(), HelloError::Malformed);
    }

    #[test]
    fn rejects_bad_token() {
        assert_eq!(check_hello(&hello("wrong", SID), Some("right")).unwrap_err(), HelloError::BadToken);
        assert_eq!(check_hello(&hello("", SID), Some("right")).unwrap_err(), HelloError::BadToken);
        assert_eq!(check_hello(&hello("right", SID), None).unwrap_err(), HelloError::BadToken);
    }

    #[test]
    fn rejects_malformed_client_session() {
        for bad in ["", "abc", "00112233445566778899AABBCCDDEEFF", "00112233445566778899aabbccddeeffaa", "zz112233445566778899aabbccddeeff"] {
            assert_eq!(check_hello(&hello("t", bad), Some("t")).unwrap_err(), HelloError::BadSession, "{bad}");
        }
    }

    #[test]
    fn accepts_valid_hello_then_dispatches() {
        let h = check_hello(&hello("t", SID), Some("t")).unwrap();
        assert_eq!(h.client_session, SID);
        assert_eq!(h.client_name, "Claude Desktop");
        assert!(h.token.is_empty(), "the token is not kept after the check");
    }

    #[test]
    fn known_client_names_are_shown_friendly() {
        assert_eq!(display_name("local-agent-mode-kokos"), "Claude Desktop");
        assert_eq!(display_name("claude-ai"), "Claude Desktop");
        assert_eq!(display_name("claude-code"), "Claude Code");
        assert_eq!(display_name("cursor-vscode"), "Cursor");
        assert_eq!(display_name("My Agent"), "My Agent");
    }

    #[test]
    fn pseudo_key_stable_across_reconnect_same_session() {
        let mut c = Clients::default();
        let t0 = Instant::now();
        let k1 = c.connect(SID, "Claude", t0).pseudo_key;
        c.get_mut(SID).unwrap().drafts.insert("v".into(), Vec::new());
        c.disconnect(SID, t0);
        // Hours of idle (the socket times out after 2 minutes): same key, same drafts.
        let later = t0 + Duration::from_secs(6 * 3600);
        let k2 = c.connect(SID, "Claude", later).pseudo_key;
        assert_eq!(k1, k2);
        assert!(c.get(SID).unwrap().drafts.contains_key("v"));
    }

    #[test]
    fn cap_drops_oldest_disconnected_clients_only() {
        let mut c = Clients::default();
        let t0 = Instant::now();
        let id = |i: usize| format!("{i:032x}");
        c.connect(&id(0), "live", t0);
        for i in 1..=MAX_IDLE_CLIENTS + 5 {
            c.connect(&id(i), "x", t0 + Duration::from_secs(i as u64));
            c.disconnect(&id(i), t0 + Duration::from_secs(i as u64));
        }
        c.connect(&id(999), "new", t0 + Duration::from_secs(10_000));
        assert!(c.get(&id(0)).is_some(), "a connected client is never dropped");
        assert!(c.get(&id(1)).is_none(), "oldest idle client dropped");
        assert!(c.get(&id(MAX_IDLE_CLIENTS + 5)).is_some());
    }

    #[test]
    fn cap_holds_when_many_clients_disconnect_after_connecting_together() {
        let mut c = Clients::default();
        let t0 = Instant::now();
        let id = |i: usize| format!("{i:032x}");
        let n = MAX_IDLE_CLIENTS + 5;
        for i in 0..n {
            c.connect(&id(i), "x", t0);
        }
        for i in 0..n {
            c.disconnect(&id(i), t0 + Duration::from_secs(i as u64));
        }
        assert_eq!(c.map.len(), MAX_IDLE_CLIENTS);
        assert!(c.get(&id(0)).is_none(), "oldest idle client dropped");
        assert!(c.get(&id(n - 1)).is_some(), "the client that just left is kept");
    }

    #[test]
    fn different_sessions_get_different_keys() {
        let mut c = Clients::default();
        let now = Instant::now();
        let a = c.connect(SID, "A", now).pseudo_key;
        let b = c.connect("ffeeddccbbaa99887766554433221100", "B", now).pseudo_key;
        assert_ne!(a, b);
        assert_eq!(c.connected_names(), vec!["A".to_string(), "B".to_string()]);
    }

    #[test]
    fn settings_default_mcp_disabled() {
        assert!(!crate::settings::Settings::default().mcp_enabled);
    }
}
