//! The local-socket listener shared by every app channel (the browser
//! extension's native-messaging host, the AI assistant's MCP sidecar).
//!
//! Moved out of `nmh` verbatim so a second channel reuses the exact same
//! start/stop ordering, generation guard, token publication and peer checks
//! instead of a hand-copied listener. A channel supplies its endpoint names,
//! where its `ListenerCore` lives, and its session loop; everything else is
//! here, once. Doc comments below were written for the extension channel;
//! the invariants they describe hold for every channel.

use std::sync::Mutex;


#[cfg(any(unix, windows))]
use std::io::{Read, Write};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

/// Listener lifecycle state for one channel.
#[derive(Default)]
pub struct ListenerCore {
    /// User setting mirror: whether the listener should be (or is) running.
    pub enabled: Mutex<bool>,
    /// Whether the accept loop is currently up.
    pub running: Mutex<bool>,
    /// Bumped by every `start()` call, which captures the new value before
    /// spawning its accept-loop thread. That thread only clears `running` on
    /// exit if this counter still equals the value it captured — otherwise a
    /// stale loop from an earlier
    /// stop()->start() cycle, exiting late, could clobber a newer listener's
    /// `running = true` with a stale `false`.
    pub generation: Mutex<u64>,
    /// Current handshake token (Layer B), minted on each `start()`
    /// and mirrored to the `nmh.token` file the host reads — `0600` on unix,
    /// and on Windows protected only by the profile ACL it inherits (a real
    /// downgrade, argued in the Windows `start`'s doc comment). `None` when
    /// the listener is down. Compared against `Hello.token` at the handshake
    /// via `token_matches`; rotated every start, cleared by `stop()`.
    pub token: Mutex<Option<String>>,
    /// Whether the last `start()` found its endpoint name held by somebody
    /// else, so Settings can say why the listener is down. Only a Windows pipe
    /// name can be held; unix unlinks whatever sits at its path.
    pub name_taken: Mutex<bool>,
    /// The live Windows listener, shared between `start`'s accept thread and
    /// `stop()`. `None` while the listener is down.
    ///
    /// Windows-only, and deliberately WITHOUT a unix twin -- this is not a
    /// cfg-pairing omission. On unix `stop()` wakes a thread parked in
    /// `accept()` by dialing the socket PATH (`UnixStream::connect`), and a
    /// path is a global name it can rederive from `transport::socket_dir()`
    /// without holding anything. A named pipe's shutdown signal is an event
    /// OWNED BY the `PipeListener` object (`PipeListener::shutdown`), so
    /// `stop()` can only reach it through a live reference -- hence a slot,
    /// and hence an `Arc`: the accept thread and `stop()` genuinely co-own it,
    /// and `shutdown()` is explicitly documented as safe to call from another
    /// thread while the owner is parked in the kernel.
    ///
    /// Generation discipline (same rule as `running`, see `generation`): the
    /// slot is written ONLY by `start`, after its bind succeeded and after
    /// `publish_start_state` bumped the counter, and cleared ONLY by `stop()`
    /// -- never by an accept loop on its own exit. A stale loop exiting late
    /// must not be able to drop a NEWER listener out of this slot, which is
    /// exactly what "the exiting thread clears it" would do.
    ///
    /// Clearing the slot also matters for more than tidiness: the listener's
    /// idle pipe instance is closed when the last `Arc` drops, and while ANY
    /// instance of the name survives, `FILE_FLAG_FIRST_PIPE_INSTANCE` makes a
    /// fresh `bind()` fail with `AddrInUse` (see `create_instance`'s doc
    /// comment in `kokos-nmh`). Holding a dead listener here would therefore
    /// break the next `start()`, not merely leak.
    #[cfg(windows)]
    pub listener: Mutex<Option<std::sync::Arc<kokos_nmh::transport::PipeListener>>>,
}

/// One local channel served by this listener.
pub trait Channel: 'static {
    /// Socket / token / pipe names for this channel.
    const ENDPOINT: kokos_nmh::transport::Endpoint;
    /// Where this channel's `ListenerCore` lives in `AppState`.
    fn core(app: &tauri::AppHandle) -> &ListenerCore;
    /// Audits a Layer A refusal (`detail` is a fixed, non-user string).
    fn peer_denied(app: &tauri::AppHandle, detail: &str);
    /// The handshake + request loop for one accepted, peer-checked stream.
    #[cfg(any(unix, windows))]
    fn serve_session<S: Read + Write>(app: tauri::AppHandle, stream: &mut S);
}

/// Whether the channel's listener should be (or is) running. A poisoned
/// mutex reads as `false` (fail closed).
pub fn is_enabled<C: Channel>(app: &tauri::AppHandle) -> bool {
    match C::core(app).enabled.lock() {
        Ok(e) => *e,
        Err(_) => false,
    }
}

/// The channel's current handshake token; `None` when down or poisoned.
pub fn current_token<C: Channel>(app: &tauri::AppHandle) -> Option<String> {
    match C::core(app).token.lock() {
        Ok(t) => t.clone(),
        Err(_) => None,
    }
}

/// Whether the last `start()` failed because the endpoint name is taken.
pub fn name_taken<C: Channel>(app: &tauri::AppHandle) -> bool {
    C::core(app).name_taken.lock().map(|t| *t).unwrap_or(false)
}

#[cfg(any(unix, windows))]
fn set_name_taken<C: Channel>(app: &tauri::AppHandle, taken: bool) {
    if let Ok(mut t) = C::core(app).name_taken.lock() {
        *t = taken;
    }
}

/// Whether the accept loop is up.
pub fn is_running<C: Channel>(app: &tauri::AppHandle) -> bool {
    C::core(app).running.lock().map(|r| *r).unwrap_or(false)
}


/// True when the accept loop that captured `my_generation` at start-up
/// should still clear `running` on its own exit — i.e. no later `start()`
/// call has bumped `NmhState.generation` since. Kept as a pure function,
/// separate from the mutex plumbing around it, so the comparison itself is
/// directly testable without a real listener thread. Only ever called from `clear_running_if_current_in` — the tail every
/// platform's accept loop ends with — plus this file's own tests, so it is
/// cfg-gated the same way `is_hello_frame` and `truncate_id` further down this
/// file are.
#[cfg(any(unix, windows, test))]
pub(crate) fn is_current_generation(current: u64, my_generation: u64) -> bool {
    current == my_generation
}


/// True when the socket peer's effective uid is our own (Layer A).
/// Fail-closed: `None` — meaning the `getpeereid` syscall itself failed — is
/// NOT self. The `0600` socket already blocks OTHER users from connecting at
/// all; this additionally rejects a same-path peer whose euid differs from
/// ours, the only realistic instance of which is a `root` process that bypassed
/// the file permissions. Such a process already owns the machine, so this is
/// defense-in-depth, not a gap-closer (docs/THREAT-MODEL.md). Kept as a pure
/// function, separate from the `getpeereid` syscall wrapper, so the decision is
/// directly testable without a real socket. Gated `any(unix, test)` — its only
/// non-test caller is `serve` (`#[cfg(unix)]`), same as `is_hello_frame` below.
#[cfg(any(unix, test))]
pub(crate) fn peer_is_self(peer: Option<u32>, me: u32) -> bool {
    peer == Some(me)
}


/// True when the token a peer presented in `Hello` matches the app's current
/// handshake token (Layer B). Fail-closed on BOTH sides: an empty
/// presented token, or a `None`/empty current token (the listener minted
/// none), never matches — a missing token must never authenticate. Plain byte
/// comparison is deliberate, NOT an oversight: the token file is `0600`, so a
/// same-user attacker can read the token outright, making a timing side channel
/// across this compare moot — a constant-time compare would defend nothing here
/// (docs/THREAT-MODEL.md).
///
/// Pure, and — unlike `peer_is_self` above, which decides a unix syscall's
/// answer and stays unix-gated — gated for BOTH real transports: Layer B is
/// platform-independent, and `serve_session` runs this identical check on the
/// unix socket and on the Windows named pipe. The Windows token file is NOT
/// `0600` (Windows has no such mode; see `start`'s Windows arm for what it is
/// instead), which changes who can read the token, not what this comparison
/// does with it.
#[cfg(any(unix, windows, test))]
pub(crate) fn token_matches(presented: &str, current: Option<&str>) -> bool {
    match current {
        Some(cur) if !cur.is_empty() => presented == cur,
        _ => false,
    }
}


/// Peer-credential wrapper (Layer A): the effective uid of the
/// process on the other end of `fd`, or `None` if the syscall fails. Kept
/// apart from the pure `peer_is_self` decision above so that decision is
/// testable without a real socket; this wrapper itself is exercised by a
/// `UnixStream::pair()` test below. `#[cfg(unix)]` — the whole native-messaging
/// listener is unix-only, and its only caller (`serve`) is too.
///
/// The syscall differs per platform and there is no portable spelling:
/// `getpeereid(3)` is a BSD/macOS interface absent from glibc, while Linux
/// exposes the same information through the `SO_PEERCRED` socket option. Both
/// arms return the peer's *effective* uid, which is all `peer_is_self` needs,
/// so the split stops at this function.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
pub(crate) fn peer_uid(fd: std::os::unix::io::RawFd) -> Option<u32> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: `fd` is a live, connected Unix-domain socket fd owned by the
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if rc == 0 {
        Some(uid as u32)
    } else {
        None
    }
}


/// Linux/Android counterpart of the wrapper above — see its docs. `SO_PEERCRED`
/// fills a `struct ucred` (pid/uid/gid) captured at `connect(2)` time; only the
/// uid is used here.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn peer_uid(fd: std::os::unix::io::RawFd) -> Option<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `fd` is a live, connected Unix-domain socket fd owned by the
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Some(cred.uid as u32)
    } else {
        None
    }
}


/// Windows counterpart of the `peer_uid` + `peer_is_self` pair above
/// (Layer A) — and the honest version of it, which is smaller than
/// the unix one. Read this together with the residual it documents.
///
/// **What actually holds the line on Windows is the pipe's DACL, not this
/// function.** `PipeListener::bind` creates every instance with a protected,
/// single-ACE descriptor — `O:<our SID>D:P(A;;GA;;;<our SID>)`, no SYSTEM, no
/// Administrators, no Everyone — plus `PIPE_REJECT_REMOTE_CLIENTS`, and it
/// fails rather than falling back to a weaker one (see
/// `user_only_security_descriptor` in `kokos-nmh`). That is the structural
/// equivalent of the `0600` socket, and it is enforced by the kernel on every
/// `CreateFileW`, before a single byte of ours runs. What a file path gets for
/// free — nobody else can stand in our `0700` directory — takes two pieces
/// here, because pipe names are machine-wide and any account may create ours
/// first. `FILE_FLAG_FIRST_PIPE_INSTANCE` keeps the app from silently joining
/// such a pipe, and the clients check that the pipe they opened is owned by
/// their own user before sending anything (`connect_owned_by` in `kokos-nmh`).
/// What remains is denial of service: the listener does not start.
///
/// **What this function adds** is the fail-closed shape the unix gate has:
/// there, a failed `getpeereid` is NOT self (`peer_is_self(None, _) == false`)
/// — "could not identify the peer" must never read as "peer is fine".
/// `GetNamedPipeClientProcessId` is the one peer question answerable here
/// without new FFI, and it is answerable ONLY on a genuine server end of a
/// connected pipe, so a stream that cannot name its client is not one we
/// accepted from our own listener in a healthy state. Refuse it, exactly as
/// the unix side refuses a `None` uid.
///
/// **What it deliberately does NOT do**, so nobody mistakes it for more than
/// it is: it does not compare the client's user. The unix euid check exists to
/// catch a peer that bypassed the file mode — realistically `root`. The
/// Windows twin of that peer is a SYSTEM/administrator process that opened the
/// pipe by impersonating us or by rewriting its DACL, and catching it needs
/// the client's TOKEN, not its PID: `OpenProcess` + `OpenProcessToken` +
/// `GetTokenInformation(TokenUser)`, or better `ImpersonateNamedPipeClient` on
/// the thread token (a PID is reusable and names a process, not a user — the
/// caveat `client_process_id`'s own doc comment states). Every one of those
/// entry points lives behind `windows-sys` features (`Win32_System_Threading`,
/// `Win32_Security`) that THIS crate does not declare; `kokos-nmh` does, which
/// is also where the pipe's FFI discipline already lives. So the check belongs
/// in `transport::named_pipe` as a `client_is_same_user()` next to
/// `client_process_id`, not smuggled in here on features that only resolve
/// through cross-crate unification.
///
/// The residual is therefore: on Windows an already-elevated process can reach
/// this listener where on unix `root` would be caught by Layer A. Both start
/// from "the attacker already owns the machine" (docs/THREAT-MODEL.md), and on
/// both platforms Layer B still applies — but this is one notch weaker than
/// unix, not equal to it, and it is written down here rather than papered over.
#[cfg(windows)]
pub(crate) fn peer_is_identifiable(stream: &kokos_nmh::transport::Conn) -> bool {
    stream.client_process_id().is_ok()
}


/// Longer than the host's own 90 s confirm-wait timeout
/// (`transport::timeout_for`), so the app never times out a request the host
/// is still legitimately waiting on a human to answer. Applies to both
/// directions: a read timeout alone still lets a wedged peer block a write
/// forever.
///
/// Both transports honour it for real: `UnixStream` maps it onto
/// `SO_RCVTIMEO`/`SO_SNDTIMEO`, and `PipeStream` onto overlapped I/O with a
/// `WaitForSingleObject` deadline plus a `CancelIo`-and-reap — a named pipe
/// has no socket timeout option at all, which is precisely why that module is
/// written the way it is (see `kokos-nmh`'s `named_pipe` module doc).
#[cfg(any(unix, windows))]
pub(crate) const CONN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);


/// Mints this listener generation's Layer B handshake token: two
/// v4 UUIDs, ~244 bits from the OS CSPRNG, reusing the `uuid` dep the app
/// already carries rather than introducing a second RNG. Shared by both
/// transports so the token's entropy and shape can never drift between
/// platforms — only WHERE the file lands, and what protects it there, is
/// platform business (see each `start` arm).
#[cfg(any(unix, windows))]
pub(crate) fn mint_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}


/// Publishes a freshly bound listener's state and returns the generation its
/// accept thread must capture — or `None`, meaning "do not start at all".
///
/// The ORDER is load-bearing, identical on every transport, and is the reason
/// this is one function rather than one copy per platform:
///
/// 1. `generation` is bumped FIRST and its new value captured, so the accept
///    thread that is about to be spawned can tell, on its own exit, whether it
///    is still the current listener.
///    Poisoned -> we cannot safely bump, let alone later compare, a generation
///    counter; fail closed by refusing to start rather than risk two loops
///    both believing they are current.
/// 2. `enabled` then `running`, so a caller reading `nmh_status()` right after
///    `start()` already sees the listener as up.
/// 3. `token` LAST, but still BEFORE the accept thread exists — so every peer
///    this listener ever serves is checked against a token that is already
/// present, never against a spurious `None` (Layer B).
///
/// Every failure path is a poisoned mutex and every one returns `None`: this
/// runs inside tauri's `setup()`, where a panic kills app startup, and a
/// listener whose token can never be matched is worse than no listener.
/// Callers must treat `None` as "do not spawn, and undo whatever was already
/// published" — see each `start` arm.
#[cfg(any(unix, windows))]
fn publish_start_state<C: Channel>(app: &tauri::AppHandle, token: String) -> Option<u64> {
    let core = C::core(app);
    let my_generation = match core.generation.lock() {
        Ok(mut g) => {
            *g += 1;
            *g
        }
        Err(_) => return None,
    };
    match core.enabled.lock() {
        Ok(mut enabled) => *enabled = true,
        Err(_) => return None,
    }
    match core.running.lock() {
        Ok(mut running) => *running = true,
        Err(_) => return None,
    }
    match core.token.lock() {
        Ok(mut t) => *t = Some(token),
        Err(_) => return None,
    }
    Some(my_generation)
}


/// The tail every accept loop ends with: only clear `running` if THIS loop's
/// generation is still the current one. A
/// stale loop from an earlier stop()->start() cycle — on unix, one still
/// blocked in `accept()` on a since-unlinked path; on Windows, one whose
/// `PipeListener` was shut down while a newer one is already bound — exiting
/// late must not clobber a newer listener's `running = true`. `stop()` already
/// writes `running = false` directly for the prompt-feedback case; this arm
/// only matters for a loop's own natural exit.
///
/// The `generation` guard is held across the `running` write on purpose:
/// released in between, a `start()` could bump the counter and publish
/// `running = true` after this loop's check passed, and the stale `false`
/// would then land on top of it. `publish_start_state` takes the two locks
/// one after the other, never nested, so this nesting cannot deadlock.
#[cfg(any(unix, windows))]
fn clear_running_if_current<C: Channel>(app: &tauri::AppHandle, my_generation: u64) {
    clear_running_if_current_in(C::core(app), my_generation);
}

/// The lock work of `clear_running_if_current`, on a bare `ListenerCore` so
/// it is testable without a live `AppHandle`.
#[cfg(any(unix, windows, test))]
fn clear_running_if_current_in(core: &ListenerCore, my_generation: u64) {
    let Ok(generation) = core.generation.lock() else {
        return;
    };
    if is_current_generation(*generation, my_generation) {
        if let Ok(mut running) = core.running.lock() {
            *running = false;
        }
    }
    drop(generation);
}


/// The in-memory half of `stop()` — identical on every transport, and ordered
/// the way both `stop` arms depend on:
///
/// 1. `enabled = false` FIRST, so an accept loop's post-accept check already
///    sees false by the time the transport-specific wake-up lands, and a
///    connection already inside `serve_session`'s loop dies at its next check.
/// 2. `running = false` written DIRECTLY rather than left to the accept loop's
///    own (generation-guarded) exit — that loop may stay parked for a while
///    after this returns, and a caller reading `nmh_status()` right after
///    `stop()` must see the listener as down immediately.
/// 3. `token = None`, so a connection that races past the `enabled` check
///    still fails the Layer B gate (a `None` current token never matches).
///    The token FILE is removed by the caller, AFTER its wake-up step.
///
/// Every write is best-effort on a poisoned mutex: `stop()` is reachable from
/// a tauri command (`nmh_set_enabled`) and must never panic, and a poisoned
/// lock here already means another thread died holding it.
#[cfg(any(unix, windows))]
fn clear_stop_state<C: Channel>(app: &tauri::AppHandle) {
    set_name_taken::<C>(app, false);
    if let Ok(mut enabled) = C::core(app).enabled.lock() {
        *enabled = false;
    }
    if let Ok(mut running) = C::core(app).running.lock() {
        *running = false;
    }
    if let Ok(mut t) = C::core(app).token.lock() {
        *t = None;
    }
}


/// Binds the native-messaging socket and starts accepting connections. Every
/// failure here must return quietly (never unwrap/panic): this runs inside
/// `setup()`, and a panic there kills app startup. A poisoned mutex is
/// treated as "can't decide" — same discipline as the auto-lock watcher —
/// not a reason to crash.
#[cfg(unix)]
pub fn start<C: Channel>(app: tauri::AppHandle) {
    debug_assert_eq!(
        app.config().identifier,
        kokos_nmh::transport::HOST_NAME,
        "tauri.conf.json identifier and transport::HOST_NAME must match or the socket path splits"
    );

    let Some(dir) = kokos_nmh::transport::socket_dir() else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    if std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).is_err() {
        return;
    }

    let token = mint_token();
    let token_path = dir.join(C::ENDPOINT.token_file);
    if std::fs::write(&token_path, &token).is_err() {
        return;
    }
    if std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).is_err() {
        return;
    }

    let path = dir.join(C::ENDPOINT.socket_file);
    let _ = std::fs::remove_file(&path);

    let Ok(listener) = UnixListener::bind(&path) else {
        return;
    };
    if std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).is_err() {
        return;
    }

    let Some(my_generation) = publish_start_state::<C>(&app, token) else {
        return;
    };

    let handle = app.clone();
    let spawned = std::thread::Builder::new().spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    if !is_enabled::<C>(&handle) {
                        drop(stream);
                        break;
                    }
                    spawn_worker::<C>(&handle, stream);
                }
                Err(_) => break,
            }
        }
        clear_running_if_current::<C>(&handle, my_generation);
    });
    if spawned.is_err() {
        // The closure, and the listener it owned, are already dropped.
        // Undo the publication so nothing reports a listener that never ran.
        stop::<C>(&app);
    }
}

/// Serves one accepted stream on its own thread. A thread the OS refuses to
/// create drops the stream (the peer sees EOF) instead of panicking, which
/// would unwind the accept loop past its `clear_running_if_current` tail and
/// leave the listener reported as running with nothing accepting.
#[cfg(unix)]
fn spawn_worker<C: Channel>(app: &tauri::AppHandle, stream: UnixStream) {
    let app = app.clone();
    let _ = std::thread::Builder::new().spawn(move || serve::<C>(app, stream));
}

#[cfg(windows)]
fn spawn_worker<C: Channel>(app: &tauri::AppHandle, stream: kokos_nmh::transport::Conn) {
    let app = app.clone();
    let _ = std::thread::Builder::new().spawn(move || serve::<C>(app, stream));
}

/// Windows twin of `start` above: the same state machine over a named pipe.
/// Read the two side by side — every difference below is forced by the OS, and
/// each one is argued where it appears.
///
/// ## Token file: an honest downgrade, not an equivalent
///
/// The unix arm chmods the directory `0700` and the token `0600`. Windows has
/// no such mode and there is no equivalent call made here at all: the token
/// lands in `%APPDATA%\dev.kuksov.kokos\nmh.token` and inherits the ACL of
/// the user's roaming profile — which grants the user, SYSTEM, and the local
/// Administrators group. That is genuinely WEAKER than `0600`, which grants
/// exactly one uid, and it is worth naming rather than glossing: on unix root
/// has to bypass the mode to read the token; on Windows any administrator can
/// simply read it.
///
/// Tightening it to a single-ACE DACL is possible in principle
/// (`SetNamedSecurityInfoW` with a `D:P(A;;FA;;;<our SID>)` descriptor — the
/// file counterpart of what `PipeListener::bind` already does for the pipe),
/// and it is deliberately NOT done here, for the same reason the peer check is
/// not (see `peer_is_identifiable`): those entry points live behind
/// `windows-sys` features this crate does not declare, and quietly borrowing
/// them through cross-crate feature unification is not something a security
/// file should do. The place for it is `kokos-nmh`'s `transport` module,
/// beside the DACL code that already exists, as something like
/// `protect_token_file(&Path)`.
///
/// What the residual costs is bounded by what the token is FOR. Layer B
/// authenticates "a process that can read the app's config dir" — it stops an
/// unprivileged stranger, not the machine's owner. An administrator who reads
/// the token still has to get past the pipe's DACL to use it, and an
/// administrator is already inside the "the attacker owns the machine" case
/// both platforms concede (docs/THREAT-MODEL.md). One notch weaker than unix,
/// then; not a different threat model, and written down rather than assumed
/// away.
///
/// ## Bind before publish, and what an occupied name means
///
/// `PipeListener::bind` refuses an occupied name (`AddrInUse`) instead of
/// joining the existing pipe. That covers the app's half of pipe squatting;
/// the clients cover theirs with the owner check in `connect_owned_by` in
/// `kokos-nmh`. The refusal is recorded in `ListenerCore::name_taken` for
/// Settings to show, and the practical consequence is
/// worth knowing before somebody debugs it: a `stop()` immediately followed by
/// a `start()` fails to bind while ANY instance of the old pipe still exists,
/// most commonly a connection that is still being served. Unix gets to
/// `unlink` and rebind; we do not.
///
/// The user-visible shape of that, concretely: turn Browser integration off
/// and back on while an extension is connected, and this `start()` can return
/// having done nothing. `stop()` wakes the accept loop immediately, but a
/// `serve` thread parked in `read_frame` keeps its instance until the peer
/// speaks or `CONN_TIMEOUT` (120 s) expires, and even then the instance, and
/// with it the name, lives until the peer closes its own handle too: the
/// extension's host when the browser ends it or it idles out, the MCP sidecar
/// on its next call or when the AI app ends it. The state stays consistent — `enabled`/`running` are
/// left false and the token file removed, so `nmh_set_enabled`'s `!running`
/// guard lets a later toggle try again, and a retry succeeds once the last
/// handle to those instances is closed.
///
/// This function deliberately does NOT retry on its own. `start` runs inside
/// tauri's `setup()` and both `start` and `stop` run from a tauri command
/// (`nmh_set_enabled`), i.e. on threads that must not block, so a sleep-retry
/// loop here would stall the UI for exactly as long as the wedged peer chose
/// to stay silent. Retrying on a background thread is possible but is a real
/// design change, not a tweak: the generation bump, the `enabled`/`running`
/// publication and the listener slot would all have to move onto that thread
/// (see `publish_start_state` for why their ORDER is load-bearing), and a
/// retry that eventually gives up would still need somewhere to say so.
#[cfg(windows)]
pub fn start<C: Channel>(app: tauri::AppHandle) {
    debug_assert_eq!(
        app.config().identifier,
        kokos_nmh::transport::HOST_NAME,
        "tauri.conf.json identifier and transport::HOST_NAME must match or the token path splits"
    );
    set_name_taken::<C>(&app, false);

    let Some(dir) = kokos_nmh::transport::socket_dir() else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }

    let token = mint_token();
    let token_path = dir.join(C::ENDPOINT.token_file);
    if std::fs::write(&token_path, &token).is_err() {
        return;
    }

    let listener = match kokos_nmh::transport::PipeListener::bind_for(&C::ENDPOINT) {
        Ok(listener) => listener,
        Err(e) => {
            set_name_taken::<C>(&app, e.kind() == std::io::ErrorKind::AddrInUse);
            let _ = std::fs::remove_file(&token_path);
            return;
        }
    };
    let listener = std::sync::Arc::new(listener);

    let Some(my_generation) = publish_start_state::<C>(&app, token) else {
        let _ = listener.shutdown();
        let _ = std::fs::remove_file(&token_path);
        return;
    };

    match C::core(&app).listener.lock() {
        Ok(mut slot) => *slot = Some(std::sync::Arc::clone(&listener)),
        Err(_) => {
            let _ = listener.shutdown();
            clear_stop_state::<C>(&app);
            let _ = std::fs::remove_file(&token_path);
            return;
        }
    }

    let handle = app.clone();
    let accepting = std::sync::Arc::clone(&listener);
    drop(listener);
    let spawned = std::thread::Builder::new().spawn(move || {
        loop {
            match accepting.accept() {
                Ok(stream) => {
                    if !is_enabled::<C>(&handle) {
                        drop(stream);
                        break;
                    }
                    spawn_worker::<C>(&handle, stream);
                }
                Err(_) => break,
            }
        }
        clear_running_if_current::<C>(&handle, my_generation);
    });
    if spawned.is_err() {
        // Same rollback as the unix arm; `stop` also takes the listener out
        // of the slot, which is now its last reference.
        stop::<C>(&app);
    }
}

#[cfg(not(any(unix, windows)))]
pub fn start<C: Channel>(_app: tauri::AppHandle) {
}

/// Best-effort tear-down: `nmh_set_enabled` is the intended caller.
///
/// Ordering matters and must not be "tidied" back: (1) `enabled` is flipped
/// false FIRST (inside `clear_stop_state`), so the accept loop's post-accept
/// check (see `start`) already sees false by the time the wake-up connection
/// below lands; (2) the wake-up connect happens WHILE the socket file still
/// exists — connecting to a path that has already been unlinked is an
/// immediate ENOENT no-op, which would leave a blocked `accept()` with no way
/// to wake up, leaking the thread forever; (3) only THEN is the socket file
/// removed. Swapping (2) and (3) silently reintroduces the "stop() can never
/// actually terminate the accept loop" defect this ordering exists to fix.
#[cfg(unix)]
pub fn stop<C: Channel>(app: &tauri::AppHandle) {
    clear_stop_state::<C>(app);

    let Some(dir) = kokos_nmh::transport::socket_dir() else {
        return;
    };
    let path = dir.join(C::ENDPOINT.socket_file);

    let _ = UnixStream::connect(&path);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(dir.join(C::ENDPOINT.token_file));
}

/// Windows twin of `stop` above: the same three steps in the same order, with
/// the middle one done properly instead of by trick.
///
/// 1. `clear_stop_state` — `enabled` false first, then `running`, then the
///    in-memory token, exactly as on unix.
/// 2. Wake the accept loop. Unix has to fake a client (`UnixStream::connect`
///    to its own socket) because there is no other way to unblock `accept(2)`,
///    which is why the unix arm carries that brittle "connect BEFORE unlink"
///    ordering note. `PipeListener::shutdown()` is a real, idempotent signal:
///    it makes the parked `accept` return `ConnectionAborted`, and every later
///    one too, with no bogus connection to filter out. So there is no ordering
///    hazard to preserve here — but the `enabled` check in the accept loop
///    stays anyway, because a genuine client can still arrive in the window
///    between step 1 and this step.
/// 3. Remove the token file. There is no socket file to remove: the channel is
///    a kernel object and it ceases to exist when its last instance handle
///    closes — which dropping the `Arc` taken out of the slot below begins,
///    and the accept thread finishes when it drops its own.
///
/// Dropping the listener out of the slot is not tidiness. While any instance
/// of the pipe name survives, the next `start()` cannot bind it
/// (`FILE_FLAG_FIRST_PIPE_INSTANCE`, see `NmhState::listener`), so a `stop()`
/// that merely signalled and kept the handle would break the following
/// `start()`.
#[cfg(windows)]
pub fn stop<C: Channel>(app: &tauri::AppHandle) {
    clear_stop_state::<C>(app);

    let listener = match C::core(app).listener.lock() {
        Ok(mut slot) => slot.take(),
        Err(_) => None,
    };
    if let Some(listener) = listener {
        let _ = listener.shutdown();
        drop(listener);
    }

    let Some(dir) = kokos_nmh::transport::socket_dir() else {
        return;
    };
    let _ = std::fs::remove_file(dir.join(C::ENDPOINT.token_file));
}

#[cfg(not(any(unix, windows)))]
pub fn stop<C: Channel>(_app: &tauri::AppHandle) {
}

/// Unix connection entry point: Layer A, the two timeouts, then the shared
/// session. Everything transport-specific about serving a connection lives in
/// these few lines; the protocol itself is in `serve_session`.
#[cfg(unix)]
fn serve<C: Channel>(app: tauri::AppHandle, mut stream: UnixStream) {
    // SAFETY: `geteuid` takes no arguments, has no preconditions, and cannot
    let me = unsafe { libc::geteuid() } as u32;
    if !peer_is_self(peer_uid(stream.as_raw_fd()), me) {
        C::peer_denied(&app, "peer_uid_mismatch");
        return;
    }

    if stream.set_read_timeout(Some(CONN_TIMEOUT)).is_err() {
        return;
    }
    if stream.set_write_timeout(Some(CONN_TIMEOUT)).is_err() {
        return;
    }

    C::serve_session(app, &mut stream);
}

/// Windows connection entry point — the same three steps as the unix `serve`
/// above, in the same order, so the two can be diffed line by line.
///
/// Step one is where they genuinely differ, and `peer_is_identifiable`'s doc
/// comment is where that difference is argued: the pipe's DACL is what
/// actually keeps other users out, and the PID query here supplies only the
/// fail-closed "if I cannot identify the peer at all, I refuse" half of the
/// unix check — not its identity comparison. The audit detail is deliberately
/// `peer_pid_unavailable` rather than the unix `peer_uid_mismatch`: a log
/// reader must be able to tell which question was actually asked. The dedupe
/// KEY stays `"peercred"`, so a peer that reconnects in a loop cannot flood
/// the audit log (see `audit_denial`).
///
/// The timeouts are real here too, not decorative — `PipeStream` implements
/// them with overlapped I/O rather than storing them and hoping (see
/// `CONN_TIMEOUT`).
#[cfg(windows)]
fn serve<C: Channel>(app: tauri::AppHandle, mut stream: kokos_nmh::transport::Conn) {
    if !peer_is_identifiable(&stream) {
        C::peer_denied(&app, "peer_pid_unavailable");
        return;
    }

    if stream.set_read_timeout(Some(CONN_TIMEOUT)).is_err() {
        return;
    }
    if stream.set_write_timeout(Some(CONN_TIMEOUT)).is_err() {
        return;
    }

    C::serve_session(app, &mut stream);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_guard_is_per_channel() {
        // Two channels each own a ListenerCore: a restart of one (generation
        // bump) must never make the other's accept loop look stale.
        let nmh = ListenerCore::default();
        let mcp = ListenerCore::default();
        let mcp_loop_gen = {
            let mut g = mcp.generation.lock().unwrap();
            *g += 1;
            *g
        };
        for _ in 0..3 {
            *nmh.generation.lock().unwrap() += 1;
        }
        assert!(is_current_generation(*mcp.generation.lock().unwrap(), mcp_loop_gen));
        assert!(!is_current_generation(*nmh.generation.lock().unwrap(), 1));
    }

    #[test]
    fn only_the_current_loop_clears_running() {
        let core = ListenerCore::default();
        *core.generation.lock().unwrap() = 2;
        *core.running.lock().unwrap() = true;
        clear_running_if_current_in(&core, 1);
        assert!(*core.running.lock().unwrap(), "a stale loop must not clear a newer listener");
        clear_running_if_current_in(&core, 2);
        assert!(!*core.running.lock().unwrap());
        assert!(core.generation.try_lock().is_ok(), "the generation guard is released");
    }
}
