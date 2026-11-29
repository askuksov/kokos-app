//! `kokos-mcp`: MCP server (stdio, JSON-RPC 2.0, one message per line) that
//! proxies tool calls to the running Kokos app over a local socket. It links
//! neither kokos-core nor tauri: this process can never read a vault.

mod bridge;
mod server;
mod tools;

use std::io::{BufRead, Write};

fn main() {
    let mut server = server::Server::new(bridge::Bridge::new("MCP client".into()));
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = server.handle_line(&line) {
            if writeln!(stdout, "{reply}").and_then(|_| stdout.flush()).is_err() {
                break;
            }
        }
    }
}
