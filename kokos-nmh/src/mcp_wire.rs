//! Wire contract between the `kokos-mcp` sidecar and the app's MCP channel.
//! Shares framing and the request/response envelope with the extension
//! channel (`protocol`); only the handshake and the error codes differ.

use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const MCP_PROTOCOL_VERSION: u32 = 1;

/// MCP-only error codes. The MCP channel also answers with the shared
/// `protocol::codes` (`bad_request`, `locked`, `too_large`, ...).
pub mod codes {
    /// Unknown vault id, OR a vault the user did not make available to AI.
    /// The two are deliberately indistinguishable.
    pub const VAULT_NOT_FOUND: &str = "vault_not_found";
    pub const PENDING_EXISTS: &str = "pending_exists";
    pub const CHANGESET_NOT_FOUND: &str = "changeset_not_found";
    pub const EXPIRED: &str = "expired";
    pub const INVALID_OP: &str = "invalid_op";
}

/// First frame the sidecar sends on the app socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpHello {
    /// `clientInfo.name` from the MCP `initialize` request. Informational
    /// only: shown in the UI and the audit log, never trusted.
    pub client_name: String,
    /// 32 lowercase hex chars, random per sidecar process. Lets the app keep
    /// pseudonyms and drafts stable across socket reconnects.
    pub client_session: String,
    pub host_version: String,
    /// Handshake token read from `mcp.token` (same Layer B as the extension
    /// channel). Absent on the wire reads as empty, which the app rejects.
    #[serde(default)]
    pub token: String,
}

/// Envelope keyed `mcp_hello` so an extension `Hello` frame can never be
/// mistaken for it (and vice versa).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpHelloFrame {
    pub mcp_hello: McpHello,
}

/// How long the sidecar waits for the app. Nothing here waits on a human
/// (review happens asynchronously), so only the compute-heavy tools get more.
pub fn timeout_for(action: &str) -> Duration {
    match action {
        "suggest_folder" | "find_duplicates" => Duration::from_secs(30),
        _ => Duration::from_secs(5),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_without_token_deserializes_empty() {
        let raw = r#"{"mcp_hello":{"client_name":"Claude","client_session":"00112233445566778899aabbccddeeff","host_version":"0.2.0"}}"#;
        let f: McpHelloFrame = serde_json::from_str(raw).expect("token is optional on the wire");
        assert_eq!(f.mcp_hello.token, "");
        assert_eq!(f.mcp_hello.client_name, "Claude");
    }

    #[test]
    fn timeouts_long_only_for_heavy_tools() {
        assert_eq!(timeout_for("suggest_folder"), Duration::from_secs(30));
        assert_eq!(timeout_for("find_duplicates"), Duration::from_secs(30));
        assert_eq!(timeout_for("list_entries"), Duration::from_secs(5));
        assert_eq!(timeout_for("submit_changeset"), Duration::from_secs(5));
    }
}
