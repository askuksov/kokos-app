//! The sidecar's half of the app socket: lazy connect, MCP hello, one
//! request/response per tool call, one reconnect on a broken connection.

use std::io;

use kokos_nmh::framing::{read_frame, write_frame};
use kokos_nmh::mcp_wire::{timeout_for, McpHello, McpHelloFrame};
use kokos_nmh::protocol::{codes, Request, Response, PROTOCOL_VERSION};
use kokos_nmh::transport::{self, Conn};
use serde_json::Value;

#[derive(Debug)]
pub struct ToolError {
    pub code: String,
    pub message: String,
}

type Connector = Box<dyn Fn() -> io::Result<Conn>>;

pub struct Bridge {
    client_name: String,
    client_session: String,
    connector: Connector,
    conn: Option<Conn>,
    next_id: u64,
    /// Tests shorten the per-action read timeout.
    #[cfg(test)]
    pub timeout_override: Option<std::time::Duration>,
}

const NOT_RUNNING: &str = "Kokos app is not running, or \"AI assistant (MCP)\" is turned off in its Settings.";

impl Bridge {
    pub fn new(client_name: String) -> Self {
        Self::with_connector(client_name, Box::new(|| transport::connect_to(&transport::MCP)))
    }

    pub fn with_connector(client_name: String, connector: Connector) -> Self {
        let bytes: [u8; 16] = rand::random();
        let client_session = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Self {
            client_name,
            client_session,
            connector,
            conn: None,
            next_id: 0,
            #[cfg(test)]
            timeout_override: None,
        }
    }

    #[cfg(test)]
    pub fn client_session(&self) -> &str {
        &self.client_session
    }

    pub fn set_client_name(&mut self, name: String) {
        if self.client_name != name {
            self.client_name = name;
            self.conn = None;
        }
    }

    fn connect(&self) -> io::Result<Conn> {
        let mut c = (self.connector)()?;
        let hello = McpHelloFrame {
            mcp_hello: McpHello {
                client_name: self.client_name.clone(),
                client_session: self.client_session.clone(),
                host_version: kokos_nmh::HOST_VERSION.to_string(),
                token: transport::read_token_for(&transport::MCP),
            },
        };
        let bytes = serde_json::to_vec(&hello).map_err(io::Error::other)?;
        c.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
        write_frame(&mut c, &bytes)?;
        Ok(c)
    }

    fn read_timeout(&self, action: &str) -> std::time::Duration {
        #[cfg(test)]
        if let Some(t) = self.timeout_override {
            return t;
        }
        timeout_for(action)
    }

    /// `Err((sent, e))`: `sent` is false when the app cannot have received
    /// the whole request (dial, hello, socket-option or request-write
    /// failure), so re-sending it cannot repeat an action. A failed
    /// `write_frame` counts as not sent: the app only dispatches a complete
    /// frame, and `write_all` erring means part of it never left this process.
    fn round_trip(&mut self, action: &str, bytes: &[u8]) -> Result<Response, (bool, io::Error)> {
        if self.conn.is_none() {
            self.conn = Some(self.connect().map_err(|e| (false, e))?);
        }
        let timeout = self.read_timeout(action);
        let c = self.conn.as_mut().expect("just connected");
        // macOS answers EINVAL here when the peer already closed the socket.
        c.set_read_timeout(Some(timeout)).map_err(|e| (false, e))?;
        write_frame(c, bytes).map_err(|e| (false, e))?;
        match read_frame(c).map_err(|e| (true, e))? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| (true, io::Error::other(e))),
            None => Err((true, io::Error::new(io::ErrorKind::UnexpectedEof, "app closed the connection"))),
        }
    }

    /// One tool call. Re-sent at most once, and only when the app provably
    /// did not act on it:
    /// - a reused connection turned out to be dead (app restarted, idle
    ///   timeout) before the request was fully written. A peer that already
    ///   closed fails the write itself, so the common stale-connection case
    ///   still reconnects;
    /// - the app answered `stale_stream`: it read the request on a stream
    ///   from before a listener restart and refused it without dispatching.
    ///
    /// Never once the request was delivered and the outcome is unknown
    /// (timeout, EOF instead of an answer), because the app does not
    /// deduplicate (a second `propose_changes` would append the same ops
    /// again). The app keys pseudonyms and drafts by `client_session`, so a
    /// reconnect is invisible to the AI.
    pub fn call(&mut self, action: &str, payload: Value) -> Result<Value, ToolError> {
        self.next_id += 1;
        let req = Request { id: self.next_id.to_string(), version: PROTOCOL_VERSION, action: action.into(), payload };
        let bytes = serde_json::to_vec(&req).map_err(|_| ToolError { code: "bad_request".into(), message: "unserializable arguments".into() })?;
        if bytes.len() > kokos_nmh::framing::MAX_FRAME {
            return Err(ToolError {
                code: "too_large".into(),
                message: "request is larger than 1 MiB; send fewer ops per call".into(),
            });
        }
        let reused = self.conn.is_some();
        let mut retried = false;
        let resp = loop {
            match self.round_trip(action, &bytes) {
                Ok(r) if is_stale_stream(&r) => {
                    self.conn = None;
                    if retried {
                        return Err(not_running());
                    }
                    retried = true;
                }
                Ok(r) => break r,
                Err((sent, e)) => {
                    self.conn = None;
                    if is_timeout(&e) {
                        return Err(timeout_error());
                    }
                    if retried || !reused || sent {
                        return Err(not_running());
                    }
                    retried = true;
                }
            }
        };
        if resp.ok {
            Ok(resp.payload.unwrap_or(Value::Null))
        } else {
            let e = resp.error.unwrap_or(kokos_nmh::protocol::ErrorObj { code: "internal".into(), message: "unknown error".into() });
            Err(ToolError { code: e.code, message: e.message })
        }
    }
}

/// The app refused the request WITHOUT dispatching it (see `serve_session` in
/// the app's `mcp` module), so re-sending it on a fresh connection cannot
/// repeat an action.
fn is_stale_stream(r: &Response) -> bool {
    !r.ok && r.error.as_ref().is_some_and(|e| e.code == codes::STALE_STREAM)
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

fn not_running() -> ToolError {
    ToolError { code: "app_not_running".into(), message: NOT_RUNNING.into() }
}

fn timeout_error() -> ToolError {
    ToolError {
        code: "timeout".into(),
        message: "Kokos did not answer in time. The request may still have been applied; check with a read tool before retrying.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_session_is_32_hex_and_stable() {
        let b = Bridge::new("Claude".into());
        let s = b.client_session().to_string();
        assert_eq!(s.len(), 32);
        assert!(s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        assert_eq!(b.client_session(), s);
        assert_ne!(Bridge::new("x".into()).client_session(), s);
    }

    #[test]
    fn unreachable_app_maps_to_friendly_error() {
        let mut b = Bridge::with_connector("Claude".into(), Box::new(|| Err(std::io::Error::other("no socket"))));
        let e = b.call("list_vaults", serde_json::json!({})).unwrap_err();
        assert_eq!(e.code, "app_not_running");
        assert!(e.message.contains("Kokos app is not running"), "{}", e.message);
    }

    #[cfg(unix)]
    mod socket {
        use super::super::*;
        use kokos_nmh::framing::{read_frame, write_frame};
        use std::os::unix::net::UnixStream;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        /// A connector handing out pre-made socket pairs; counts dials.
        fn connector(ends: Vec<UnixStream>) -> (Connector, Arc<Mutex<usize>>) {
            let pool = Arc::new(Mutex::new(ends));
            let dials = Arc::new(Mutex::new(0usize));
            let d = dials.clone();
            let c: Connector = Box::new(move || {
                *d.lock().unwrap() += 1;
                pool.lock().unwrap().pop().ok_or_else(|| std::io::Error::other("no more"))
            });
            (c, dials)
        }

        fn ok_reply(req: &[u8]) -> Vec<u8> {
            let r: Request = serde_json::from_slice(req).unwrap();
            serde_json::to_vec(&Response::ok(&r.id, serde_json::json!({ "ok": 1 }))).unwrap()
        }

        #[test]
        fn oversized_request_is_too_large_without_sending() {
            let (c, dials) = connector(vec![]);
            let mut b = Bridge::with_connector("t".into(), c);
            let big = "x".repeat(kokos_nmh::framing::MAX_FRAME + 10);
            let e = b.call("propose_changes", serde_json::json!({ "vault_id": "v", "ops": [big] })).unwrap_err();
            assert_eq!(e.code, "too_large");
            assert_eq!(*dials.lock().unwrap(), 0);
        }

        #[test]
        fn timeout_is_not_retried() {
            let (client, mut server) = UnixStream::pair().unwrap();
            let (c, dials) = connector(vec![client]);
            std::thread::spawn(move || {
                // Swallow hello + request, never answer.
                while let Ok(Some(_)) = read_frame(&mut server) {}
            });
            let mut b = Bridge::with_connector("t".into(), c);
            b.timeout_override = Some(Duration::from_millis(200));
            let e = b.call("propose_changes", serde_json::json!({})).unwrap_err();
            assert_eq!(e.code, "timeout");
            assert_eq!(*dials.lock().unwrap(), 1, "a request the app may have handled is never re-sent");
        }

        #[test]
        fn broken_reused_connection_is_retried_once() {
            let (c1, mut s1) = UnixStream::pair().unwrap();
            let (c2, mut s2) = UnixStream::pair().unwrap();
            // pop() takes from the end: first dial gets c1.
            let (c, dials) = connector(vec![c2, c1]);
            std::thread::spawn(move || {
                let _hello = read_frame(&mut s1).unwrap();
                let req = read_frame(&mut s1).unwrap().unwrap();
                write_frame(&mut s1, &ok_reply(&req)).unwrap();
                // Then the app goes away (restart / idle timeout).
            });
            std::thread::spawn(move || {
                let _hello = read_frame(&mut s2).unwrap();
                let req = read_frame(&mut s2).unwrap().unwrap();
                write_frame(&mut s2, &ok_reply(&req)).unwrap();
            });
            let mut b = Bridge::with_connector("t".into(), c);
            let first = b.call("list_vaults", serde_json::json!({}));
            assert!(first.is_ok(), "{:?}", first.err());
            std::thread::sleep(Duration::from_millis(50));
            let second = b.call("list_vaults", serde_json::json!({}));
            assert!(second.is_ok(), "{:?}", second.err());
            assert_eq!(*dials.lock().unwrap(), 2);
        }

        #[test]
        fn request_lost_after_delivery_is_not_retried() {
            let (c1, mut s1) = UnixStream::pair().unwrap();
            let (c2, _s2) = UnixStream::pair().unwrap();
            let (c, dials) = connector(vec![c2, c1]);
            std::thread::spawn(move || {
                let _hello = read_frame(&mut s1).unwrap();
                let req = read_frame(&mut s1).unwrap().unwrap();
                write_frame(&mut s1, &ok_reply(&req)).unwrap();
                // The second request arrives in full, then the app closes
                // without answering: it may already have applied it.
                let _req2 = read_frame(&mut s1).unwrap().unwrap();
            });
            let mut b = Bridge::with_connector("t".into(), c);
            assert!(b.call("propose_changes", serde_json::json!({})).is_ok());
            let e = b.call("propose_changes", serde_json::json!({})).unwrap_err();
            assert_eq!(e.code, "app_not_running");
            assert_eq!(*dials.lock().unwrap(), 1, "a delivered request is never re-sent");
        }

        #[test]
        fn stale_stream_answer_is_retried_once_on_a_fresh_connection() {
            let (c1, mut s1) = UnixStream::pair().unwrap();
            let (c2, mut s2) = UnixStream::pair().unwrap();
            let (c, dials) = connector(vec![c2, c1]);
            std::thread::spawn(move || {
                let _hello = read_frame(&mut s1).unwrap();
                let req = read_frame(&mut s1).unwrap().unwrap();
                write_frame(&mut s1, &ok_reply(&req)).unwrap();
                // The listener restarted: refuse the next request undispatched.
                let req2: Request = serde_json::from_slice(&read_frame(&mut s1).unwrap().unwrap()).unwrap();
                let stale = Response::err(&req2.id, codes::STALE_STREAM, "listener restarted");
                write_frame(&mut s1, &serde_json::to_vec(&stale).unwrap()).unwrap();
            });
            std::thread::spawn(move || {
                let _hello = read_frame(&mut s2).unwrap();
                let req = read_frame(&mut s2).unwrap().unwrap();
                write_frame(&mut s2, &ok_reply(&req)).unwrap();
            });
            let mut b = Bridge::with_connector("t".into(), c);
            assert!(b.call("propose_changes", serde_json::json!({})).is_ok());
            let second = b.call("propose_changes", serde_json::json!({}));
            assert!(second.is_ok(), "{:?}", second.err());
            assert_eq!(*dials.lock().unwrap(), 2);
        }

        #[test]
        fn a_second_stale_stream_answer_is_reported_as_not_running() {
            let (c1, s1) = UnixStream::pair().unwrap();
            let (c2, s2) = UnixStream::pair().unwrap();
            let (c, dials) = connector(vec![c2, c1]);
            for mut s in [s1, s2] {
                std::thread::spawn(move || {
                    let _hello = read_frame(&mut s).unwrap();
                    let req: Request = serde_json::from_slice(&read_frame(&mut s).unwrap().unwrap()).unwrap();
                    let stale = Response::err(&req.id, codes::STALE_STREAM, "listener restarted");
                    write_frame(&mut s, &serde_json::to_vec(&stale).unwrap()).unwrap();
                });
            }
            let mut b = Bridge::with_connector("t".into(), c);
            let e = b.call("propose_changes", serde_json::json!({})).unwrap_err();
            assert_eq!(e.code, "app_not_running");
            assert_eq!(*dials.lock().unwrap(), 2);
        }
    }
}
