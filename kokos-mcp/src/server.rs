//! MCP over stdio: newline-delimited JSON-RPC 2.0. Implements the small
//! subset a tools-only server needs: `initialize`, `ping`, `tools/list`,
//! `tools/call`; notifications are accepted and ignored.

use serde_json::{json, Value};

use crate::bridge::Bridge;
use crate::tools::{INSTRUCTIONS, TOOLS};

/// Protocol revisions this server speaks, newest first.
pub const SUPPORTED_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

pub struct Server {
    bridge: Bridge,
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

impl Server {
    pub fn new(bridge: Bridge) -> Self {
        Self { bridge }
    }

    /// Handles one line; `None` for notifications (nothing to send back).
    pub fn handle_line(&mut self, line: &str) -> Option<Value> {
        let msg: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return Some(error(Value::Null, -32700, "parse error")),
        };
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let Some(id) = id else {
            return None; // notification (e.g. notifications/initialized)
        };
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        Some(match method {
            "initialize" => {
                let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
                let version = SUPPORTED_VERSIONS.iter().find(|v| **v == asked).copied().unwrap_or(SUPPORTED_VERSIONS[0]);
                if let Some(name) = params.pointer("/clientInfo/name").and_then(Value::as_str) {
                    self.bridge.set_client_name(name.to_string());
                }
                result(
                    id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": { "name": "kokos", "version": kokos_nmh::HOST_VERSION },
                        "instructions": INSTRUCTIONS,
                    }),
                )
            }
            "ping" => result(id, json!({})),
            "tools/list" => result(
                id,
                json!({ "tools": TOOLS.iter().map(|t| json!({
                    "name": t.name, "description": t.description, "inputSchema": (t.input_schema)()
                })).collect::<Vec<_>>() }),
            ),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                if !TOOLS.iter().any(|t| t.name == name) {
                    return Some(error(id, -32602, "unknown tool"));
                }
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let (text, is_error) = match self.bridge.call(name, args) {
                    Ok(v) => (serde_json::to_string(&v).unwrap_or_default(), false),
                    Err(e) => (format!("{}: {}", e.code, e.message), true),
                };
                result(id, json!({ "content": [{ "type": "text", "text": text }], "isError": is_error }))
            }
            _ => error(id, -32601, "method not found"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Server {
        Server::new(Bridge::with_connector("t".into(), Box::new(|| Err(std::io::Error::other("down")))))
    }

    #[test]
    fn initialize_negotiates_a_supported_version() {
        let mut s = server();
        let r = s.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"Claude Desktop"}}}"#).unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
        let r = s.handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#).unwrap();
        assert_eq!(r["result"]["protocolVersion"], SUPPORTED_VERSIONS[0]);
        assert!(r["result"]["instructions"].as_str().unwrap().contains("list_vaults"));
    }

    #[test]
    fn notifications_get_no_reply() {
        assert!(server().handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none());
    }

    #[test]
    fn tools_list_and_unknown_tool() {
        let mut s = server();
        let r = s.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
        assert_eq!(r["result"]["tools"].as_array().unwrap().len(), TOOLS.len());
        let r = s.handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"empty_trash","arguments":{}}}"#).unwrap();
        assert_eq!(r["error"]["code"], -32602);
    }

    #[test]
    fn tool_call_with_app_down_is_a_tool_error_not_a_crash() {
        let r = server().handle_line(r#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"list_vaults","arguments":{}}}"#).unwrap();
        assert_eq!(r["result"]["isError"], true);
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("not running"));
    }

    #[test]
    fn garbage_line_is_a_parse_error() {
        assert_eq!(server().handle_line("{nope").unwrap()["error"]["code"], -32700);
    }
}
