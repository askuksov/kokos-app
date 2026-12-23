//! Passkeys for the browser extension: `passkey_create` and `passkey_get`,
//! plus `passkey_cancel`, which takes one of them back, `passkey_list` for the
//! passkeys offered in the page's username field (conditional UI), and
//! `passkey_signal` for the WebAuthn Signal API.
//!
//! The page origin is `payload.origin`, which the extension background sets
//! from the browser's `sender.origin`; the page never chooses it. Everything
//! that binds a signature to a site is checked here and in
//! `kokos_core::passkey`: the rpId must belong to that origin,
//! `clientDataJSON` is built from it, and cross-origin frames are refused.
//!
//! Nothing is signed without the human: every registration shows the passkey
//! prompt (`nmh-passkey-request`) and waits for its answer, and so does every
//! sign-in unless the extension's confirmation mode covers it (a site
//! remembered for this session or for good, or "trust the extension"), as for
//! `get_secret`. Even then the user picked Kokos in the page, and Touch ID or
//! the vault password is still asked where the site requires verification.
//! A sign-in with no matching passkey answers `no_credential` at once, with
//! no prompt, so the extension can hand the request to the browser's own
//! WebAuthn. `passkey_probe` answers the same question without signing
//! anything, so the extension can decide what to offer before it asks.
//!
//! Algorithms: ES256 and EdDSA (Ed25519); a new passkey takes the first of
//! them in the site's `pubKeyCredParams`. The PRF extension (`prf`) is
//! answered from a secret every new passkey gets; passkeys made before it, or
//! imported without one, answer with no PRF results. One secret serves every
//! request, so PRF results are given only with user verification: a request
//! with PRF inputs is handled as `userVerification: "required"` whatever the
//! site asked, and a click alone never yields them.
//!
//! User verification (the UV flag): Touch ID or Windows Hello when the vault
//! has it turned on (asked once the prompt is approved), else the vault
//! password typed in the prompt when the site requires verification. A click
//! alone is user presence only, UV = 0. Once the password was typed, the vault
//! counts as verified for that site and extension for the confirmation
//! session's length (`nmh_session_minutes`, `Grants::verify_if`): later
//! requests from them that require verification do not ask it again until
//! then, or until a lock, a settings change or a new master password ends it.
//! They still show the prompt: a remembered site skips it only without
//! verification or with Touch ID / Windows Hello.

use std::collections::{HashMap, VecDeque};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use kokos_core::passkey::{self as pk, store, Caller, PasskeyError};
use kokos_nmh::protocol::{codes, Request, Response};
use serde_json::{json, Value};
use tauri::{Emitter, Manager};
use zeroize::Zeroizing;

use super::handlers::{self, Access, VaultChoice, VaultState};

/// No passkey for this site in any unlocked vault: the extension falls back.
pub const NO_CREDENTIAL: &str = "no_credential";
/// A request Kokos does not serve (no ES256 or EdDSA, a security key asked for, a
/// cross-origin frame, verification it cannot do): the extension falls back.
pub const NOT_SUPPORTED: &str = "not_supported";
/// `excludeCredentials` names a passkey this vault already holds.
pub const INVALID_STATE: &str = "invalid_state";
/// The rpId does not belong to the origin, or the origin is not https.
pub const RP_ID_INVALID: &str = "rp_id_invalid";
/// The extension took the request back (`passkey_cancel`).
pub const CANCELLED: &str = "cancelled";

/// Shows the passkey prompt in the WebView.
pub const EV_REQUEST: &str = "nmh-passkey-request";
/// Closes it: the wait for its answer is over, or every prompt was cancelled
/// (`req_id: null`).
pub const EV_CANCEL: &str = "nmh-passkey-cancel";

/// How long the prompt waits for the human. The relay waits 90 s in all,
/// which leaves room for Touch ID and the save after the answer.
const PROMPT_TIMEOUT_SECS: u64 = 60;
/// The relay gives up after 90 s. Past this point since the request came in,
/// nothing is signed or stored: the page has (or is about to have) its
/// timeout, so a passkey made now would never reach the site.
/// The extension's own `deadline_ms` can only bring it forward: a request that
/// waited behind another one on its connection has less time left.
const SIGN_DEADLINE: Duration = Duration::from_secs(85);
/// With less time than this left, the prompt is not shown at all.
const MIN_PROMPT: Duration = Duration::from_secs(5);

/// Most cancelled ids remembered (see `Prompts::cancel`).
const MAX_CANCELLED: usize = 64;
/// Longest `cancel_id` read; the extension sends a UUID.
const MAX_CANCEL_ID_LEN: usize = 64;

/// Most logins or passkeys offered in one prompt.
const MAX_SHOWN: usize = 50;

/// The prompt's answer. `password_verified` is never taken from the WebView:
/// only `commands::nmh_passkey_reply` sets it, after checking the password
/// against `vault_id` itself.
#[derive(Debug, Default)]
pub struct Answer {
    pub allowed: bool,
    pub vault_id: Option<String>,
    /// `passkey_create`: the login to add the passkey to (`None` = a new
    /// login). `passkey_get`: the passkey to sign with.
    pub choice: Option<String>,
    pub password_verified: bool,
    /// "Remember this site" was ticked (sign-ins only); the confirmation mode
    /// decides what it means (`handlers::record_read_grant`).
    pub remember: bool,
    /// The extension took the request back: not a denial by the user.
    pub cancelled: bool,
}

struct Pending {
    tx: mpsc::Sender<Answer>,
    cancel_id: Option<String>,
}

#[derive(Default)]
struct PromptsInner {
    pending: HashMap<String, Pending>,
    /// The latest cancelled ids, oldest first.
    cancelled: VecDeque<String>,
    /// Goes up with every `cancel_all`: a request approved before a lock or
    /// before the integration was turned off must not sign after it.
    epoch: u64,
    /// The window came from the tray for a prompt and goes back there once no
    /// prompt is open.
    from_tray: bool,
    /// Per rpId, when its recent Signal API calls changed a vault.
    signal_changes: HashMap<String, VecDeque<Instant>>,
}

/// Most Signal API calls that change a vault, per rpId, per
/// `SIGNAL_WINDOW`, across every connection and tab: a real site sends a few
/// after a sign-in or a settings change; a page flipping its passkeys between
/// hidden and shown would otherwise fill the activity log.
const SIGNAL_CHANGES: usize = 20;
const SIGNAL_WINDOW: Duration = Duration::from_secs(3600);
/// Most rpIds tracked; the oldest goes first.
const MAX_SIGNAL_SITES: usize = 256;

/// Pending passkey prompts, each answered once (see `grants::Registry`, the
/// same pattern for the other confirmations). The mutex is a leaf: nothing
/// else is locked while it is held.
#[derive(Default)]
pub struct Prompts {
    inner: Mutex<PromptsInner>,
}

impl Prompts {
    fn open(&self, cancel_id: Option<&str>) -> (String, mpsc::Receiver<Answer>) {
        let id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = mpsc::channel();
        if let Ok(mut p) = self.inner.lock() {
            p.pending.insert(id.clone(), Pending { tx, cancel_id: cancel_id.map(String::from) });
        }
        (id, rx)
    }

    pub fn is_pending(&self, req_id: &str) -> bool {
        self.inner.lock().map(|p| p.pending.contains_key(req_id)).unwrap_or(false)
    }

    /// Takes back the request the extension named `cancel_id`. The id is
    /// remembered too: the request may still wait behind another one on its
    /// connection, or be past its prompt (Touch ID), so it is checked again
    /// with `is_cancelled` before the prompt and before anything is signed.
    fn cancel(&self, cancel_id: &str) {
        let Ok(mut p) = self.inner.lock() else { return };
        if !p.cancelled.iter().any(|c| c == cancel_id) {
            if p.cancelled.len() >= MAX_CANCELLED {
                p.cancelled.pop_front();
            }
            p.cancelled.push_back(cancel_id.to_string());
        }
        p.pending.retain(|_, w| {
            let hit = w.cancel_id.as_deref() == Some(cancel_id);
            if hit {
                let _ = w.tx.send(Answer { cancelled: true, ..Default::default() });
            }
            !hit
        });
    }

    fn is_cancelled(&self, cancel_id: Option<&str>) -> bool {
        let Some(id) = cancel_id else { return false };
        // A poisoned registry cannot tell: treated as cancelled, nothing signs.
        self.inner.lock().map_or(true, |p| p.cancelled.iter().any(|c| c == id))
    }

    /// Whether `rp_id` may still change a vault through the Signal API now.
    fn signal_allowed(&self, rp_id: &str, now: Instant) -> bool {
        let Ok(mut p) = self.inner.lock() else { return false };
        p.signal_changes.retain(|_, times| {
            times.retain(|t| now.saturating_duration_since(*t) < SIGNAL_WINDOW);
            !times.is_empty()
        });
        p.signal_changes.get(rp_id).is_none_or(|t| t.len() < SIGNAL_CHANGES)
    }

    /// Counts one Signal API call that changed a vault for `rp_id`.
    fn note_signal_change(&self, rp_id: &str, now: Instant) {
        let Ok(mut p) = self.inner.lock() else { return };
        if !p.signal_changes.contains_key(rp_id) && p.signal_changes.len() >= MAX_SIGNAL_SITES {
            let oldest = p
                .signal_changes
                .iter()
                .min_by_key(|(_, t)| t.back().copied())
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                p.signal_changes.remove(&k);
            }
        }
        p.signal_changes.entry(rp_id.to_string()).or_default().push_back(now);
    }

    fn epoch(&self) -> Option<u64> {
        self.inner.lock().ok().map(|p| p.epoch)
    }

    fn set_from_tray(&self) {
        if let Ok(mut p) = self.inner.lock() {
            p.from_tray = true;
        }
    }

    /// Whether the window goes back to the tray now; true once per
    /// `set_from_tray`, and only while no prompt is open.
    fn take_from_tray(&self) -> bool {
        self.inner.lock().is_ok_and(|mut p| p.pending.is_empty() && std::mem::take(&mut p.from_tray))
    }

    /// Answers a pending prompt; an unknown or already answered id is a no-op.
    pub fn reply(&self, req_id: &str, answer: Answer) -> bool {
        let waiting = self.inner.lock().ok().and_then(|mut p| p.pending.remove(req_id));
        match waiting {
            Some(w) => {
                let _ = w.tx.send(answer);
                true
            }
            None => false,
        }
    }

    fn forget(&self, req_id: &str) {
        if let Ok(mut p) = self.inner.lock() {
            p.pending.remove(req_id);
        }
    }

    /// Denies every pending prompt (lock, close, integration turned off), and
    /// every request already approved but not signed yet (`Limits::check`).
    pub fn cancel_all(&self) {
        let drained: Vec<mpsc::Sender<Answer>> = self
            .inner
            .lock()
            .map(|mut p| {
                p.epoch += 1;
                p.pending.drain().map(|(_, w)| w.tx).collect()
            })
            .unwrap_or_default();
        for tx in drained {
            let _ = tx.send(Answer::default());
        }
    }
}

type Fail = (&'static str, String);

fn fail(code: &'static str, msg: &str) -> Fail {
    (code, msg.to_string())
}

/// A failure once the user has approved the request. The codes that send the
/// request to the browser's own WebAuthn (the vault locked meanwhile, the
/// passkey deleted) would open a second dialog for something already approved:
/// the request ends instead.
fn after_approval((code, msg): Fail) -> Fail {
    match code {
        codes::LOCKED | codes::NO_VAULT | NO_CREDENTIAL => (codes::INTERNAL, msg),
        _ => (code, msg),
    }
}

/// The id a later `passkey_cancel` names this request by.
fn cancel_id(p: &Value) -> Option<&str> {
    str_of(p, "cancel_id").filter(|c| !c.is_empty() && c.len() <= MAX_CANCEL_ID_LEN)
}

/// How long a request read at `now_ms` may take: `SIGN_DEADLINE`, or what is
/// left of the extension's `deadline_ms` (unix milliseconds, same clock).
fn time_left(p: &Value, now_ms: u64) -> Duration {
    match p.get("deadline_ms").and_then(Value::as_u64) {
        Some(d) => Duration::from_millis(d.saturating_sub(now_ms)).min(SIGN_DEADLINE),
        None => SIGN_DEADLINE,
    }
}

/// Until when one request may be signed, and what takes it back.
struct Limits<'a> {
    deadline: Instant,
    cancel_id: Option<&'a str>,
    epoch: Option<u64>,
    /// `Grants::generation` when the request came in.
    grant_generation: u64,
}

impl<'a> Limits<'a> {
    fn of(app: &tauri::AppHandle, p: &'a Value) -> Self {
        Limits {
            deadline: Instant::now() + time_left(p, now_ms()),
            cancel_id: cancel_id(p),
            epoch: app.state::<crate::state::AppState>().nmh.passkeys.epoch(),
            grant_generation: app.state::<crate::state::AppState>().nmh.grants.generation(),
        }
    }

    /// Checked after the user is verified, with the vault in hand, right
    /// before anything is signed or stored.
    fn check(&self, app: &tauri::AppHandle) -> Result<(), Fail> {
        let st = app.state::<crate::state::AppState>();
        if st.nmh.passkeys.is_cancelled(self.cancel_id) {
            return Err(fail(CANCELLED, "the page gave the request up"));
        }
        // Turning the integration off clears `enabled` first and moves the epoch
        // after that; both are checked, so there is no gap between the two.
        if !crate::ipc_listener::is_enabled::<super::Nmh>(app)
            || self.epoch.is_none()
            || st.nmh.passkeys.epoch() != self.epoch
        {
            return Err(fail(codes::DENIED, "locked or turned off meanwhile"));
        }
        if Instant::now() > self.deadline {
            return Err(fail(codes::TIMEOUT, "the request took too long"));
        }
        Ok(())
    }
}

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn b64_of(v: &Value, key: &str) -> Option<Vec<u8>> {
    str_of(v, key).and_then(pk::from_b64u)
}

/// At most `max` bytes of `s`, cut on a character boundary.
fn clamp(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn name_of(v: &Value, key: &str) -> String {
    clamp(str_of(v, key).unwrap_or_default().trim(), store::MAX_NAME_LEN)
}

/// Credential ids of an `excludeCredentials` / `allowCredentials` list. An id
/// that is not base64url, or is too long to be ours, can match nothing and is
/// skipped; a list that is not an array of objects is a bad request. The whole
/// list is read (the frame size bounds it): a passkey past a cut-off would be
/// missed.
fn id_list(p: &Value, key: &str) -> Result<Vec<Vec<u8>>, Fail> {
    let Some(list) = p.get(key) else { return Ok(Vec::new()) };
    if list.is_null() {
        return Ok(Vec::new());
    }
    let arr = list.as_array().ok_or_else(|| fail(codes::BAD_REQUEST, &format!("{key} must be a list")))?;
    Ok(arr
        .iter()
        .filter_map(|c| b64_of(c, "id"))
        .filter(|id| !id.is_empty() && id.len() <= pk::MAX_CREDENTIAL_ID_LEN)
        .collect())
}

/// Most `prf.evalByCredential` entries read; a site lists one per passkey in
/// `allowCredentials`.
const MAX_PRF_BY_CREDENTIAL: usize = 256;

/// The PRF extension as a request asks for it. `requested` = the page sent
/// `prf` at all: the answer then carries a `prf` member, with results only
/// when there were inputs and the passkey has a PRF secret.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct PrfAsk {
    requested: bool,
    eval: Option<pk::PrfInputs>,
    by_credential: Vec<(Vec<u8>, pk::PrfInputs)>,
}

impl PrfAsk {
    /// The request asks for PRF results (not only whether PRF is enabled).
    fn wants_results(&self) -> bool {
        self.eval.is_some() || !self.by_credential.is_empty()
    }

    /// The inputs for the passkey `credential_id`: its own entry of
    /// `evalByCredential`, else `eval`.
    fn inputs_for(&self, credential_id: &[u8]) -> Option<&pk::PrfInputs> {
        self.by_credential
            .iter()
            .find(|(id, _)| id == credential_id)
            .map(|(_, i)| i)
            .or(self.eval.as_ref())
    }
}

/// PRF inputs Kokos does not take (too long, too many, malformed): the
/// browser's own WebAuthn answers instead, with the spec's error if any. The
/// request is never refused for them before Kokos knows it holds a passkey.
fn bad_prf() -> Fail {
    fail(NOT_SUPPORTED, "prf inputs must be base64url, at most 4096 bytes")
}

/// `{ first, second? }`, base64url.
fn prf_inputs(v: &Value) -> Result<pk::PrfInputs, Fail> {
    let one = |key: &str| -> Result<Option<Vec<u8>>, Fail> {
        match v.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => pk::from_b64u(s)
                .filter(|b| b.len() <= pk::MAX_PRF_INPUT_LEN)
                .map(Some)
                .ok_or_else(bad_prf),
            Some(_) => Err(bad_prf()),
        }
    };
    Ok(pk::PrfInputs { first: one("first")?.ok_or_else(bad_prf)?, second: one("second")? })
}

/// `payload.prf`: `{ eval?, evalByCredential? }` (the extension sends the
/// latter for sign-ins only, keyed by base64url credential id).
fn prf_ask(p: &Value) -> Result<PrfAsk, Fail> {
    let prf = match p.get("prf") {
        None | Some(Value::Null) => return Ok(PrfAsk::default()),
        Some(v) if v.is_object() => v,
        Some(_) => return Err(bad_prf()),
    };
    let eval = match prf.get("eval") {
        None | Some(Value::Null) => None,
        Some(v) => Some(prf_inputs(v)?),
    };
    let mut by_credential = Vec::new();
    match prf.get("evalByCredential") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            if map.len() > MAX_PRF_BY_CREDENTIAL {
                return Err(bad_prf());
            }
            for (id, v) in map {
                let id = pk::from_b64u(id).filter(|i| !i.is_empty()).ok_or_else(bad_prf)?;
                by_credential.push((id, prf_inputs(v)?));
            }
        }
        Some(_) => return Err(bad_prf()),
    }
    Ok(PrfAsk { requested: true, eval, by_credential })
}

/// The `prf` member of an answer: `{ enabled?, results? }`, or `None` when
/// the page did not ask.
fn prf_output(ask: &PrfAsk, enabled: Option<bool>, results: Option<&pk::PrfResults>) -> Option<Value> {
    if !ask.requested {
        return None;
    }
    let mut out = serde_json::Map::new();
    if let Some(e) = enabled {
        out.insert("enabled".into(), json!(e));
    }
    if let Some(r) = results {
        let mut res = serde_json::Map::new();
        res.insert("first".into(), json!(pk::b64u(r.first.as_slice())));
        if let Some(s) = &r.second {
            res.insert("second".into(), json!(pk::b64u(s.as_slice())));
        }
        out.insert("results".into(), Value::Object(res));
    }
    Some(Value::Object(out))
}

/// The trusted origin and the checked, normalized rpId.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    origin: String,
    rp_id: String,
}

fn rp_error(e: PasskeyError) -> Fail {
    match e {
        PasskeyError::CrossOrigin => fail(NOT_SUPPORTED, "cross-origin frames are not supported"),
        PasskeyError::BadChallenge => fail(codes::BAD_REQUEST, "challenge is empty or too long"),
        PasskeyError::BadKey => fail(codes::INTERNAL, "stored passkey is damaged"),
        PasskeyError::BadOrigin => fail(RP_ID_INVALID, "bad origin"),
        PasskeyError::InsecureOrigin => fail(RP_ID_INVALID, "origin is not https"),
        PasskeyError::NotSuffix => fail(RP_ID_INVALID, "rpId does not belong to the origin"),
        PasskeyError::PublicSuffix => fail(RP_ID_INVALID, "rpId is a public suffix"),
    }
}

fn site(p: &Value, rp_id: Option<&str>) -> Result<Site, Fail> {
    let origin = str_of(p, "origin").ok_or_else(|| fail(codes::BAD_REQUEST, "origin missing"))?;
    if p.get("crossOrigin").and_then(Value::as_bool).unwrap_or(false) {
        return Err(rp_error(PasskeyError::CrossOrigin));
    }
    let rp_id = match rp_id.filter(|r| !r.is_empty()) {
        Some(r) => r.to_string(),
        None => pk::default_rp_id(origin).map_err(rp_error)?,
    };
    let rp_id = pk::check_rp_id(origin, &rp_id).map_err(rp_error)?;
    Ok(Site { origin: origin.to_string(), rp_id })
}

/// The site's `userVerification`. Unknown values count as the default,
/// "preferred", as the spec asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UvPolicy {
    Required,
    Preferred,
    Discouraged,
}

fn uv_policy(v: Option<&str>) -> UvPolicy {
    match v {
        Some("required") => UvPolicy::Required,
        Some("discouraged") => UvPolicy::Discouraged,
        _ => UvPolicy::Preferred,
    }
}

/// How a vault verifies the user for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum UvMode {
    /// A click only: UV = 0.
    None,
    /// Touch ID / Windows Hello after the click: UV = 1.
    Gate,
    /// The vault password typed in the prompt: UV = 1.
    Password,
    /// The vault password was typed in a passkey prompt recently (the
    /// verification window is open): UV = 1 without asking again.
    Recent,
    /// Verification is required and this vault cannot do it (it needs a key
    /// file, which the prompt does not take, and has no OS gate).
    Unavailable,
}

/// A vault with Touch ID / Windows Hello uses it whenever the site does not
/// discourage verification; without it, the password is asked only when the
/// site requires verification.
fn uv_mode(policy: UvPolicy, gate: bool, needs_keyfile: bool) -> UvMode {
    match policy {
        UvPolicy::Discouraged => UvMode::None,
        _ if gate => UvMode::Gate,
        UvPolicy::Preferred => UvMode::None,
        UvPolicy::Required if needs_keyfile => UvMode::Unavailable,
        UvPolicy::Required => UvMode::Password,
    }
}

struct CreateArgs {
    site: Site,
    rp_name: String,
    user_handle: Vec<u8>,
    user_name: String,
    user_display_name: String,
    challenge: Vec<u8>,
    exclude: Vec<Vec<u8>>,
    uv: UvPolicy,
    /// COSE algorithm of the new key (`pk::pick_alg`).
    alg: i64,
    prf: PrfAsk,
}

fn create_args(p: &Value) -> Result<CreateArgs, Fail> {
    let rp = p.get("rp").cloned().unwrap_or(Value::Null);
    let site = site(p, str_of(&rp, "id"))?;
    let challenge = b64_of(p, "challenge").ok_or_else(|| fail(codes::BAD_REQUEST, "challenge missing"))?;
    let user = p.get("user").cloned().unwrap_or(Value::Null);
    let user_handle = b64_of(&user, "id")
        .filter(|h| !h.is_empty() && h.len() <= store::MAX_USER_HANDLE_LEN)
        .ok_or_else(|| fail(codes::BAD_REQUEST, "user.id missing or too long"))?;

    // In the site's order of preference; an empty list means the spec's
    // default (ES256 and RS256).
    let params = p.get("pubKeyCredParams").and_then(Value::as_array).cloned().unwrap_or_default();
    let offered: Vec<i64> = params
        .iter()
        .filter(|c| str_of(c, "type").is_none_or(|t| t == "public-key"))
        .filter_map(|c| c.get("alg").and_then(Value::as_i64))
        .collect();
    // Only entries of another type: nothing Kokos can make.
    let alg = if offered.is_empty() && !params.is_empty() { None } else { pk::pick_alg(&offered) };
    let alg = alg.ok_or_else(|| fail(NOT_SUPPORTED, "neither ES256 nor EdDSA is offered"))?;
    let prf = prf_ask(p)?;
    if !prf.by_credential.is_empty() {
        return Err(fail(codes::BAD_REQUEST, "evalByCredential is for sign-ins only"));
    }
    let sel = p.get("authenticatorSelection").cloned().unwrap_or(Value::Null);
    if str_of(&sel, "authenticatorAttachment") == Some("cross-platform") {
        return Err(fail(NOT_SUPPORTED, "the site asks for a security key"));
    }
    let rp_name = match name_of(&rp, "name") {
        n if n.is_empty() => site.rp_id.clone(),
        n => n,
    };
    // PRF results need the user verified (see the module doc).
    let uv = if prf.wants_results() { UvPolicy::Required } else { uv_policy(str_of(&sel, "userVerification")) };
    Ok(CreateArgs {
        rp_name,
        user_handle,
        user_name: name_of(&user, "name"),
        user_display_name: name_of(&user, "displayName"),
        challenge,
        exclude: id_list(p, "excludeCredentials")?,
        uv,
        site,
        alg,
        prf,
    })
}

struct GetArgs {
    site: Site,
    challenge: Vec<u8>,
    allow: Vec<Vec<u8>>,
    uv: UvPolicy,
    /// The passkey the user already picked in the page (conditional UI).
    passkey_id: Option<String>,
    prf: PrfAsk,
}

/// Longest passkey id read; Kokos makes UUIDs.
const MAX_PASSKEY_ID_LEN: usize = 64;

fn get_args(p: &Value) -> Result<GetArgs, Fail> {
    let challenge = b64_of(p, "challenge").ok_or_else(|| fail(codes::BAD_REQUEST, "challenge missing"))?;
    let prf = prf_ask(p)?;
    let mut args = lookup_args(p, challenge)?;
    // PRF results need the user verified (see the module doc).
    if prf.wants_results() {
        args.uv = UvPolicy::Required;
    }
    Ok(GetArgs { prf, ..args })
}

/// `get_args` without a challenge, for `passkey_probe`.
fn lookup_args(p: &Value, challenge: Vec<u8>) -> Result<GetArgs, Fail> {
    let site = site(p, str_of(p, "rpId"))?;
    let allow = id_list(p, "allowCredentials")?;
    // A non-empty allow list none of whose ids could be ours matches nothing.
    let listed = p.get("allowCredentials").and_then(Value::as_array).is_some_and(|a| !a.is_empty());
    if listed && allow.is_empty() {
        return Err(fail(NO_CREDENTIAL, "no passkey for this site"));
    }
    let passkey_id = match p.get("passkeyId") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) if !id.is_empty() && id.len() <= MAX_PASSKEY_ID_LEN => Some(id.clone()),
        Some(_) => return Err(fail(codes::BAD_REQUEST, "passkeyId must be a passkey id")),
    };
    Ok(GetArgs {
        site,
        challenge,
        allow,
        uv: uv_policy(str_of(p, "userVerification")),
        passkey_id,
        prf: PrfAsk::default(),
    })
}

/// One open vault as the prompt offers it.
#[derive(Debug, Clone, serde::Serialize)]
struct VaultView {
    id: String,
    locked: bool,
    uv: UvMode,
}

/// Every open vault (plus the tabs restored locked) with how it would verify
/// the user. `Err` when none can be read: `locked` (or `no_vault`).
/// `scope`: the extension origin and the site (eTLD+1) of a request that can
/// use a verification window; `None` for lookups that sign nothing.
fn vault_views(app: &tauri::AppHandle, policy: UvPolicy, scope: Option<(&str, &str)>) -> Result<Vec<VaultView>, Fail> {
    let st = app.state::<crate::state::AppState>();
    let (states, keyfile): (Vec<(String, VaultState)>, Vec<bool>) = {
        let mut reg = st.sessions.lock().map_err(|_| fail(codes::LOCKED, "vault session is unavailable"))?;
        let states = handlers::vault_states(&mut reg);
        let keyfile = states
            .iter()
            .map(|(id, _)| {
                reg.get(id).and_then(|s| s.vault.as_ref()).is_some_and(|v| v.header.requires_keyfile())
            })
            .collect();
        (states, keyfile)
    };
    let choices = handlers::save_choices(&states);
    let restored = st.restored_locked.lock().map(|g| g.clone()).unwrap_or_default();
    let choices = handlers::with_restored_locked(choices, &restored);
    if choices.is_empty() {
        return Err(fail(codes::NO_VAULT, "no vault is open"));
    }
    let gate_here = crate::gated_unlock::is_available();
    let now = Instant::now();
    let views: Vec<VaultView> = choices
        .into_iter()
        .map(|VaultChoice { id, locked }| {
            // A vault out on loan is busy, not readable: offer it as locked.
            let readable = !locked && states.iter().any(|(sid, s)| sid == &id && *s == VaultState::Open);
            let needs_keyfile = states.iter().zip(&keyfile).any(|((sid, _), k)| sid == &id && *k);
            let uv = if readable {
                match uv_mode(policy, gate_here && crate::gated_unlock::has(&id), needs_keyfile) {
                    // Only a window that outlasts the prompt: one that ends
                    // while the user looks at a prompt without a password
                    // field would deny the request after the click.
                    UvMode::Password
                        if scope.is_some_and(|(origin, domain)| {
                            st.nmh.grants.is_verified(&id, origin, domain, now + Duration::from_secs(PROMPT_TIMEOUT_SECS))
                        }) =>
                    {
                        UvMode::Recent
                    }
                    mode => mode,
                }
            } else {
                UvMode::Unavailable
            };
            VaultView { id, locked: !readable, uv }
        })
        .collect();
    if views.iter().all(|v| v.locked) {
        return Err(fail(codes::LOCKED, "vault is locked"));
    }
    if views.iter().all(|v| v.locked || v.uv == UvMode::Unavailable) {
        return Err(fail(NOT_SUPPORTED, "user verification is not available"));
    }
    Ok(views)
}

/// The first vault the prompt preselects: readable and able to verify.
fn default_vault(views: &[VaultView]) -> Option<&VaultView> {
    views.iter().find(|v| !v.locked && v.uv != UvMode::Unavailable)
}

/// The vault an approved answer names, if the prompt offered it as usable.
fn picked_vault<'a>(views: &'a [VaultView], answer: &Answer) -> Option<&'a VaultView> {
    let id = answer.vault_id.as_deref()?;
    views.iter().find(|v| v.id == id && !v.locked && v.uv != UvMode::Unavailable)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Shows the prompt and waits for the human. A window that was in the tray
/// goes back there afterwards. Any failure to show it is a denial; a request
/// taken back, or with no time left, is an error.
fn ask(app: &tauri::AppHandle, limits: &Limits, mut prompt: Value) -> Result<Answer, Fail> {
    let st = app.state::<crate::state::AppState>();
    let wait = limits
        .deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(PROMPT_TIMEOUT_SECS));
    if wait < MIN_PROMPT {
        return Err(fail(codes::TIMEOUT, "the request waited too long"));
    }
    // Opened before the check: a cancel that comes in between finds it.
    let (req_id, rx) = st.nmh.passkeys.open(limits.cancel_id);
    if st.nmh.passkeys.is_cancelled(limits.cancel_id) {
        st.nmh.passkeys.forget(&req_id);
        return Err(fail(CANCELLED, "the page gave the request up"));
    }
    prompt["req_id"] = json!(req_id);
    prompt["timeout_secs"] = json!(wait.as_secs());
    prompt["expires_at_ms"] = json!(now_ms() + wait.as_millis() as u64);
    let Some(w) = app.get_webview_window("main") else {
        st.nmh.passkeys.forget(&req_id);
        return Ok(Answer::default());
    };
    if app.emit(EV_REQUEST, prompt).is_err() {
        st.nmh.passkeys.forget(&req_id);
        return Ok(Answer::default());
    }
    if crate::tray::is_main_hidden(app) {
        st.nmh.passkeys.set_from_tray();
    }
    let _ = w.show();
    let _ = w.set_focus();
    let _ = w.request_user_attention(Some(tauri::UserAttentionType::Informational));

    let answer = match rx.recv_timeout(wait) {
        Ok(a) => a,
        Err(_) => {
            st.nmh.passkeys.forget(&req_id);
            Answer::default()
        }
    };
    // Whatever ended the wait: a prompt denied by a lock before the window got
    // it would otherwise open with nobody waiting for its answer.
    let _ = app.emit(EV_CANCEL, json!({ "req_id": req_id }));
    // Decided on the main thread, when the hide runs: a newer prompt that took
    // this one's place keeps the window, and hands it back when it ends.
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        let st = handle.state::<crate::state::AppState>();
        if st.nmh.passkeys.take_from_tray() && crate::tray::can_hide_to_tray(&handle) {
            crate::tray::hide_window(&handle);
        }
    });
    if answer.cancelled {
        return Err(fail(CANCELLED, "the page gave the request up"));
    }
    Ok(answer)
}

/// `passkey_cancel { cancel_id }`: the page no longer waits for the request
/// sent with this `cancel_id`. Comes on a connection of its own, since the
/// request's one is busy waiting for the answer. Can only stop a request.
pub fn cancel(app: &tauri::AppHandle, req: &Request) -> Response {
    let Some(id) = cancel_id(&req.payload) else {
        return Response::err(&req.id, codes::BAD_REQUEST, "cancel_id missing or too long");
    };
    app.state::<crate::state::AppState>().nmh.passkeys.cancel(id);
    Response::ok(&req.id, json!({}))
}

/// Whether the user is verified for `view`'s vault after an approved prompt:
/// `Some(uv)`, or `None` when verification failed or was cancelled.
/// `still_verified`: the vault's verification window is open now (checked
/// again after the prompt, which may have outlasted it).
fn verify_user(view: &VaultView, answer: &Answer, still_verified: bool) -> Option<bool> {
    match view.uv {
        UvMode::None => Some(false),
        UvMode::Password => answer.password_verified.then_some(true),
        UvMode::Recent => still_verified.then_some(true),
        // The OS shows its own sheet; reading the gated copy is the check.
        UvMode::Gate => crate::gated_unlock::unlock(&view.id).ok().map(|pw| {
            drop(Zeroizing::new(pw));
            true
        }),
        UvMode::Unavailable => None,
    }
}

fn denied(app: &tauri::AppHandle, req: &Request, vault_id: Option<&str>, rp_id: &str) -> Response {
    let detail = format!("{}@{rp_id}", req.action);
    super::audit_denial(app, vault_id, &format!("confirm:{detail}"), &detail);
    Response::err(&req.id, codes::DENIED, "the passkey request was not approved")
}

/// Whether the verification window of `vault_id` for this extension and site
/// is open now.
fn recently_verified(app: &tauri::AppHandle, vault_id: &str, ext_origin: &str, domain: &str) -> bool {
    app.state::<crate::state::AppState>().nmh.grants.is_verified(vault_id, ext_origin, domain, Instant::now())
}

/// After a request signed with the vault password typed in its prompt: the
/// vault counts as verified for the session length, unless a lock, a settings
/// change or a cancel came in meanwhile (`Limits::check`, and the grant
/// generation read when the request came in).
fn note_verified(app: &tauri::AppHandle, limits: &Limits, view: &VaultView, ext_origin: &str, domain: &str) {
    if view.uv != UvMode::Password || limits.check(app).is_err() {
        return;
    }
    let (_, minutes) = handlers::confirm_mode(app);
    let ttl = Duration::from_secs(u64::from(minutes) * 60);
    app.state::<crate::state::AppState>()
        .nmh
        .grants
        .verify_if(limits.grant_generation, &view.id, ext_origin, domain, ttl, Instant::now());
}

/// Borrows `vault_id`'s open vault for a write, runs `f`, and gives it back.
fn with_vault<T>(
    app: &tauri::AppHandle,
    vault_id: &str,
    f: impl FnOnce(&mut kokos_core::vault::OpenVault) -> Result<T, Fail>,
) -> Result<T, Fail> {
    let st = app.state::<crate::state::AppState>();
    let mut v = {
        let mut reg = st.sessions.lock().map_err(|_| fail(codes::INTERNAL, "vault session is unavailable"))?;
        let s = reg.get_mut(vault_id).ok_or_else(|| fail(codes::NO_VAULT, "no vault is open"))?;
        match handlers::classify_access(s) {
            Access::Open => {}
            Access::Locked => return Err(fail(codes::LOCKED, "vault is locked")),
            Access::NoVault => return Err(fail(codes::NO_VAULT, "no vault is open")),
        }
        s.begin_borrow().ok_or_else(|| fail(codes::LOCKED, "vault is locked"))?
    };
    let out = f(&mut v);
    match st.sessions.lock() {
        Ok(mut reg) => match reg.get_mut(vault_id) {
            Some(s) => s.end_borrow(v),
            None => return Err(fail(codes::INTERNAL, "vault session is unavailable")),
        },
        Err(_) => return Err(fail(codes::INTERNAL, "vault session is unavailable")),
    }
    out
}

/// A login the passkey may be added to.
#[derive(Debug, Clone, serde::Serialize)]
struct EntryOption {
    vault_id: String,
    id: String,
    title: String,
    username: Option<String>,
}

/// `passkey_create`: registers a new passkey with a login, after the prompt.
///
/// Answers `invalid_state` at once when an unlocked vault already holds one
/// of `excludeCredentials`. Otherwise the prompt offers the unlocked vaults
/// and, in each, the logins saved for this site plus "new login" (titled with
/// the site's name, the user name as Username, the origin as URL).
pub fn create(app: &tauri::AppHandle, req: &Request, ext_origin: &str) -> Response {
    match create_inner(app, req, ext_origin) {
        Ok(r) => r,
        Err((code, msg)) => Response::err(&req.id, code, &msg),
    }
}

fn create_inner(app: &tauri::AppHandle, req: &Request, ext_origin: &str) -> Result<Response, Fail> {
    let limits = Limits::of(app, &req.payload);
    let args = create_args(&req.payload)?;
    let domain = handlers::domain_for(Some(&args.site.origin), None);
    let views = vault_views(app, args.uv, Some((ext_origin, &domain)))?;
    let rp_id = args.site.rp_id.clone();

    let mut entries: Vec<EntryOption> = Vec::new();
    {
        let st = app.state::<crate::state::AppState>();
        let reg = st.sessions.lock().map_err(|_| fail(codes::LOCKED, "vault session is unavailable"))?;
        for view in views.iter().filter(|v| !v.locked) {
            let Some(v) = reg.get(&view.id).and_then(|s| s.vault.as_ref()) else { continue };
            if store::holds_any(&v.conn, &rp_id, &args.exclude).map_err(|_| fail(codes::INTERNAL, "failed to read the vault"))? {
                return Err(fail(INVALID_STATE, "this passkey is already saved"));
            }
            let logins = kokos_core::logins::for_url(&v.conn, &args.site.origin, MAX_SHOWN)
                .map_err(|_| fail(codes::INTERNAL, "failed to read the vault"))?;
            for h in logins {
                if entries.len() < MAX_SHOWN {
                    entries.push(EntryOption { vault_id: view.id.clone(), id: h.id, title: h.title, username: h.username });
                }
            }
        }
    }
    let default = default_vault(&views).ok_or_else(|| fail(NOT_SUPPORTED, "user verification is not available"))?;
    // Preselect the login whose username is the one being registered.
    let default_entry = entries
        .iter()
        .find(|e| {
            !args.user_name.is_empty()
                && e.vault_id == default.id
                && e.username.as_deref().is_some_and(|u| u.eq_ignore_ascii_case(&args.user_name))
        })
        .map(|e| e.id.clone());

    let answer = ask(
        app,
        &limits,
        json!({
            "kind": "create",
            "rp_id": rp_id,
            "rp_name": args.rp_name,
            "user_name": args.user_name,
            "user_display_name": args.user_display_name,
            "vaults": views,
            "default_vault": default.id,
            "entries": entries,
            "default_entry": default_entry,
        }),
    )?;
    let Some(view) = answer.allowed.then(|| picked_vault(&views, &answer)).flatten() else {
        return Ok(denied(app, req, Some(&default.id), &rp_id));
    };
    if let Some(id) = answer.choice.as_deref() {
        if !entries.iter().any(|e| e.id == id && e.vault_id == view.id) {
            return Ok(denied(app, req, Some(&view.id), &rp_id));
        }
    }
    let Some(uv) = verify_user(view, &answer, recently_verified(app, &view.id, ext_origin, &domain)) else {
        return Ok(denied(app, req, Some(&view.id), &rp_id));
    };

    let caller = Caller { origin: &args.site.origin, cross_origin: false };
    let reg = pk::make_credential(caller, &rp_id, &args.challenge, args.alg, uv).map_err(rp_error)?;
    // Results at creation, when the page asked for them (WebAuthn level 3),
    // and only for a verified user.
    let prf_results = args.prf.eval.as_ref().filter(|_| uv).map(|i| pk::prf_results(&reg.prf_secret, i));
    let now = kokos_core::db::now_unix();
    let new_key = store::NewPasskey {
        credential_id: reg.credential_id.clone(),
        rp_id: rp_id.clone(),
        rp_name: Some(args.rp_name.clone()),
        user_handle: Some(args.user_handle.clone()),
        user_name: Some(args.user_name.clone()).filter(|n| !n.is_empty()),
        user_display_name: Some(args.user_display_name.clone()).filter(|n| !n.is_empty()),
        algorithm: reg.algorithm,
        private_key: Zeroizing::new(reg.private_key.to_vec()),
        prf_secret: Some(Zeroizing::new(reg.prf_secret.to_vec())),
        discoverable: true,
        created_at: None,
        hidden_at: None,
    };
    let choice = answer.choice.clone();
    with_vault(app, &view.id, |v| {
        limits.check(app)?;
        kokos_core::vault::save_or_restore(v, |v| {
            let entry_id = match &choice {
                Some(id) => id.clone(),
                None => {
                    let title = clamp(&args.rp_name, 256);
                    // Only what the site gave: no empty Password field that
                    // would show as a masked secret. Edit adds one later.
                    let fields = handlers::new_login_fields(&args.site.origin, &args.user_name, "")
                        .into_iter()
                        .filter(|f| f.value.as_deref().is_some_and(|v| !v.is_empty()))
                        .collect();
                    let entry = kokos_core::entries::NewEntry {
                        title,
                        folder_id: None,
                        notes: None,
                        entry_type: "login".into(),
                        fields,
                    };
                    kokos_core::entries::create(&v.conn, entry, now)?.id
                }
            };
            // A new registration for the same account replaces the old one,
            // as an authenticator does (same rpId and user handle).
            store::delete_same_account(&v.conn, &rp_id, &args.user_handle)?;
            store::insert(&v.conn, &entry_id, &new_key, now)?
                .ok_or(kokos_core::VaultError::PasskeyInvalid)
        })
        .map_err(|_| fail(codes::INTERNAL, "failed to save the passkey"))
    })
    .map_err(after_approval)?;

    note_verified(app, &limits, view, ext_origin, &domain);
    handlers::audit_event_in(app, &view.id, "passkey_created", Some(&rp_id));
    let _ = app.emit("vault-changed", json!({ "vault_id": view.id }));
    let mut out = json!({
        "credentialId": pk::b64u(&reg.credential_id),
        "clientDataJSON": pk::b64u(reg.client_data_json.as_bytes()),
        "attestationObject": pk::b64u(&reg.attestation_object),
        "authenticatorData": pk::b64u(&reg.authenticator_data),
        "publicKey": pk::b64u(&reg.public_key),
        "publicKeyAlgorithm": reg.algorithm,
        "transports": ["hybrid", "internal"],
        "userVerified": uv,
    });
    if let Some(prf) = prf_output(&args.prf, Some(true), prf_results.as_ref()) {
        out["prf"] = prf;
    }
    Ok(Response::ok(&req.id, out))
}

/// A passkey the prompt offers for a sign-in.
#[derive(Debug, Clone, serde::Serialize)]
struct PasskeyOption {
    vault_id: String,
    id: String,
    user_name: Option<String>,
    user_display_name: Option<String>,
    entry_title: String,
    last_used_at: Option<i64>,
}

/// `passkey_get`: signs the site's challenge with a stored passkey, after the
/// prompt. No matching passkey in any unlocked vault answers `no_credential`
/// without a prompt.
pub fn get(app: &tauri::AppHandle, req: &Request, ext_origin: &str) -> Response {
    match get_inner(app, req, ext_origin) {
        Ok(r) => r,
        Err((code, msg)) => Response::err(&req.id, code, &msg),
    }
}

/// `passkey_probe { origin, rpId?, allowCredentials?, userVerification?,
/// purpose }`: whether an unlocked vault could answer, with no prompt and no
/// signature. `purpose: "create"` only checks that a vault can take a new
/// passkey; otherwise it answers `no_credential` when no passkey matches.
/// `locked`, `no_vault` and `not_supported` mean the same as for the real
/// request.
pub fn probe(app: &tauri::AppHandle, req: &Request) -> Response {
    let run = || -> Result<Response, Fail> {
        let p = &req.payload;
        if str_of(p, "purpose") == Some("create") {
            let site = site(p, str_of(p, "rpId"))?;
            vault_views(app, uv_policy(str_of(p, "userVerification")), None)?;
            return Ok(Response::ok(&req.id, json!({ "rpId": site.rp_id })));
        }
        let args = lookup_args(p, Vec::new())?;
        let views = vault_views(app, args.uv, None)?;
        if matching_passkeys(app, &views, &args)?.is_empty() {
            return Err(fail(NO_CREDENTIAL, "no passkey for this site"));
        }
        Ok(Response::ok(&req.id, json!({ "rpId": args.site.rp_id })))
    };
    run().unwrap_or_else(|(code, msg)| Response::err(&req.id, code, &msg))
}

/// `passkey_list { origin, rpId?, allowCredentials?, userVerification? }`:
/// the passkeys Kokos could sign in with on this site, by name only (no key,
/// no credential id), for the page's username field (conditional UI). No
/// prompt: the user picks one there, and `passkey_get` with its `passkeyId`
/// then asks as usual. `locked` and `no_vault` mean the same as for
/// `passkey_probe`; an empty list is not an error.
pub fn list(app: &tauri::AppHandle, req: &Request) -> Response {
    let run = || -> Result<Response, Fail> {
        let args = lookup_args(&req.payload, Vec::new())?;
        let views = vault_views(app, args.uv, None)?;
        let found = matching_passkeys(app, &views, &args)?;
        let passkeys: Vec<Value> = found
            .into_iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "userName": p.user_name,
                    "userDisplayName": p.user_display_name,
                    "title": p.entry_title,
                })
            })
            .collect();
        Ok(Response::ok(&req.id, json!({ "rpId": args.site.rp_id, "passkeys": passkeys })))
    };
    run().unwrap_or_else(|(code, msg)| Response::err(&req.id, code, &msg))
}

/// Most credential ids read from one `signalAllAcceptedCredentials`.
const MAX_ACCEPTED: usize = 1000;

/// What a site told Kokos through the WebAuthn Signal API.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Signal {
    /// `signalUnknownCredential`: hide this passkey.
    Unknown { credential_id: Vec<u8> },
    /// `signalAllAcceptedCredentials`: the account's passkeys the site still
    /// knows; the others are hidden, listed hidden ones come back.
    Accepted { user_handle: Vec<u8>, accepted: Vec<Vec<u8>> },
    /// `signalCurrentUserDetails`: the account's names.
    Details { user_handle: Vec<u8>, name: String, display_name: String },
}

fn user_handle_of(p: &Value) -> Result<Vec<u8>, Fail> {
    b64_of(p, "userId")
        .filter(|h| !h.is_empty() && h.len() <= store::MAX_USER_HANDLE_LEN)
        .ok_or_else(|| fail(codes::BAD_REQUEST, "userId missing or too long"))
}

fn signal_of(p: &Value) -> Result<Signal, Fail> {
    match str_of(p, "kind") {
        Some("unknown") => {
            let credential_id = b64_of(p, "credentialId")
                .filter(|c| !c.is_empty() && c.len() <= pk::MAX_CREDENTIAL_ID_LEN)
                .ok_or_else(|| fail(codes::BAD_REQUEST, "credentialId missing or too long"))?;
            Ok(Signal::Unknown { credential_id })
        }
        Some("accepted") => {
            let user_handle = user_handle_of(p)?;
            let list = p
                .get("allAcceptedCredentialIds")
                .and_then(Value::as_array)
                .ok_or_else(|| fail(codes::BAD_REQUEST, "allAcceptedCredentialIds must be a list"))?;
            if list.len() > MAX_ACCEPTED {
                return Err(fail(codes::BAD_REQUEST, "too many credential ids"));
            }
            // An id that does not decode cannot be one of ours; it is not
            // dropped silently, though: the whole signal is refused, so a
            // malformed list never hides a passkey the site meant to keep.
            let accepted = list
                .iter()
                .map(|v| v.as_str().and_then(pk::from_b64u))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| fail(codes::BAD_REQUEST, "a credential id is not base64url"))?;
            Ok(Signal::Accepted { user_handle, accepted })
        }
        Some("details") => {
            let user_handle = user_handle_of(p)?;
            Ok(Signal::Details {
                user_handle,
                name: name_of(p, "name"),
                display_name: name_of(p, "displayName"),
            })
        }
        _ => Err(fail(codes::BAD_REQUEST, "unknown signal")),
    }
}

/// `passkey_signal { origin, rpId, kind, … }`: the WebAuthn Signal API. The
/// site can only speak for its own rpId (checked against the browser-set
/// origin like every other passkey request), and it can only hide, bring
/// back, or rename its own passkeys: nothing is deleted, nothing signed. No
/// prompt, as with the browser's own passkey manager; each change is in the
/// activity log. Vaults that are locked are left alone. Answers `{ changed }`.
pub fn signal(app: &tauri::AppHandle, req: &Request) -> Response {
    let run = || -> Result<Response, Fail> {
        let p = &req.payload;
        let site = site(p, str_of(p, "rpId"))?;
        let sig = signal_of(p)?;
        let rp_id = site.rp_id;
        let prompts = &app.state::<crate::state::AppState>().nmh.passkeys;
        if !prompts.signal_allowed(&rp_id, Instant::now()) {
            return Err(fail(codes::DENIED, "too many passkey changes from this site"));
        }
        let ids: Vec<String> = {
            let st = app.state::<crate::state::AppState>();
            let mut reg = st.sessions.lock().map_err(|_| fail(codes::LOCKED, "vault session is unavailable"))?;
            handlers::vault_states(&mut reg)
                .into_iter()
                .filter(|(_, s)| *s == VaultState::Open)
                .map(|(id, _)| id)
                .collect()
        };
        if ids.is_empty() {
            return Err(fail(codes::LOCKED, "vault is locked"));
        }
        let mut changed = false;
        for id in ids {
            let now = kokos_core::db::now_unix();
            // Most signals change nothing; a vault is saved only when one did.
            // A failed save leaves the change in memory, saved with the next
            // write: hiding and renaming are safe to keep.
            let out = with_vault(app, &id, |v| {
                let out = match &sig {
                    Signal::Unknown { credential_id } => store::hide_unknown(&v.conn, &rp_id, credential_id, now),
                    Signal::Accepted { user_handle, accepted } => {
                        store::sync_accepted(&v.conn, &rp_id, user_handle, accepted, now)
                    }
                    Signal::Details { user_handle, name, display_name } => {
                        store::update_user_details(&v.conn, &rp_id, user_handle, name, display_name)
                    }
                }
                .map_err(|_| fail(codes::INTERNAL, "failed to update the vault"))?;
                if out.changed() {
                    kokos_core::vault::save(v).map_err(|_| fail(codes::INTERNAL, "failed to save the vault"))?;
                }
                Ok(out)
            });
            // Best effort, vault by vault: one that is locked, busy or fails
            // to save does not keep the signal from the others.
            let Ok(out) = out else { continue };
            // One row per kind of change, however many passkeys it touched.
            for (n, event) in [(out.hidden, "passkey_hidden"), (out.restored, "passkey_restored"), (out.renamed, "passkey_renamed")] {
                if n > 0 {
                    handlers::audit_event_in(app, &id, event, Some(&rp_id));
                }
            }
            if out.changed() {
                changed = true;
                let _ = app.emit("vault-changed", json!({ "vault_id": id }));
            }
        }
        if changed {
            prompts.note_signal_change(&rp_id, Instant::now());
        }
        Ok(Response::ok(&req.id, json!({ "changed": changed })))
    };
    run().unwrap_or_else(|(code, msg)| Response::err(&req.id, code, &msg))
}

/// The passkeys for `args` in the vaults that can verify the user, at most
/// `MAX_SHOWN`, in vault order.
fn matching_passkeys(app: &tauri::AppHandle, views: &[VaultView], args: &GetArgs) -> Result<Vec<PasskeyOption>, Fail> {
    let rp_id = &args.site.rp_id;
    let mut found: Vec<PasskeyOption> = Vec::new();
    {
        let st = app.state::<crate::state::AppState>();
        let reg = st.sessions.lock().map_err(|_| fail(codes::LOCKED, "vault session is unavailable"))?;
        for view in views.iter().filter(|v| !v.locked && v.uv != UvMode::Unavailable) {
            let Some(v) = reg.get(&view.id).and_then(|s| s.vault.as_ref()) else { continue };
            let read = |e| fail(codes::INTERNAL, &format!("failed to read the vault: {e}"));
            for m in store::matching(&v.conn, rp_id, &args.allow).map_err(read)? {
                if found.len() >= MAX_SHOWN {
                    break;
                }
                if args.passkey_id.as_deref().is_some_and(|id| id != m.id) {
                    continue;
                }
                let entry_title: String = v
                    .conn
                    .query_row("SELECT title FROM entries WHERE id = ?1", [&m.entry_id], |r| r.get(0))
                    .unwrap_or_default();
                found.push(PasskeyOption {
                    vault_id: view.id.clone(),
                    id: m.id,
                    user_name: m.user_name,
                    user_display_name: m.user_display_name,
                    entry_title,
                    last_used_at: m.last_used_at,
                });
            }
        }
    }
    Ok(found)
}

/// The answer a grant gives without a prompt: only when exactly one passkey
/// matches (or the user picked it in the page) and its vault verifies the user
/// without the prompt (UV none, or Touch ID / Windows Hello afterwards). A
/// site that requires verification from a vault without either still gets the
/// prompt, which asks for the vault password. User presence is then the
/// user's trusted click in the page: on the "Kokos / another device" card or
/// on a passkey in the account field's list; the extension sends no
/// `passkey_get` without one, and a page cannot reach the app any other way.
fn granted_pick(
    app: &tauri::AppHandle,
    views: &[VaultView],
    found: &[PasskeyOption],
    ext_origin: &str,
    domain: &str,
) -> Option<Answer> {
    let [only] = found else { return None };
    let view = views.iter().find(|v| v.id == only.vault_id && !v.locked)?;
    // Not `Recent`: a password typed earlier lets the user skip typing it
    // again, never the prompt itself.
    if !matches!(view.uv, UvMode::None | UvMode::Gate) {
        return None;
    }
    handlers::read_granted(app, "passkey_get", &view.id, ext_origin, domain).then(|| Answer {
        allowed: true,
        vault_id: Some(view.id.clone()),
        choice: Some(only.id.clone()),
        ..Default::default()
    })
}

fn get_inner(app: &tauri::AppHandle, req: &Request, ext_origin: &str) -> Result<Response, Fail> {
    let limits = Limits::of(app, &req.payload);
    let args = get_args(&req.payload)?;
    // The grant is the site's, as for `get_secret`: one permission covers its
    // passwords and its passkeys. So is a verification window.
    let domain = handlers::domain_for(Some(&args.site.origin), None);
    let views = vault_views(app, args.uv, Some((ext_origin, &domain)))?;
    let rp_id = args.site.rp_id.clone();
    let found = matching_passkeys(app, &views, &args)?;
    let Some(first) = found.first() else {
        return Err(fail(NO_CREDENTIAL, "no passkey for this site"));
    };
    let default_vault = first.vault_id.clone();

    let (answer, prompted) = match granted_pick(app, &views, &found, ext_origin, &domain) {
        Some(answer) => (answer, false),
        None => {
            let (mode, minutes) = handlers::confirm_mode(app);
            let answer = ask(
                app,
                &limits,
                json!({
                    "kind": "get",
                    "rp_id": rp_id,
                    "vaults": views,
                    "default_vault": default_vault,
                    "passkeys": found,
                    "mode": mode,
                    "session_minutes": minutes,
                    "domain": domain,
                }),
            )?;
            (answer, true)
        }
    };
    let picked = answer
        .allowed
        .then(|| picked_vault(&views, &answer))
        .flatten()
        .zip(answer.choice.as_deref())
        .filter(|(view, id)| found.iter().any(|p| p.id == *id && p.vault_id == view.id));
    let Some((view, passkey_id)) = picked else {
        return Ok(denied(app, req, Some(&default_vault), &rp_id));
    };
    let Some(uv) = verify_user(view, &answer, recently_verified(app, &view.id, ext_origin, &domain)) else {
        return Ok(denied(app, req, Some(&view.id), &rp_id));
    };
    let caller = Caller { origin: &args.site.origin, cross_origin: false };
    let (assertion, meta, prf_results) = with_vault(app, &view.id, |v| {
        limits.check(app)?;
        let unreadable = |_| fail(codes::INTERNAL, "failed to read the vault");
        let meta = store::get(&v.conn, passkey_id)
            .map_err(unreadable)?
            // Hidden by the site while the prompt was open: not used.
            .filter(|m| m.rp_id == rp_id && m.hidden_at.is_none())
            .ok_or_else(|| fail(NO_CREDENTIAL, "the passkey is gone"))?;
        let key = store::private_key(&v.conn, passkey_id)
            .map_err(unreadable)?
            .ok_or_else(|| fail(NO_CREDENTIAL, "the passkey is gone"))?;
        let assertion =
            pk::get_assertion(caller, &rp_id, &args.challenge, meta.algorithm, &key, uv).map_err(rp_error)?;
        // A passkey without a PRF secret answers with no results, and so does
        // any sign-in without user verification (never reached: PRF inputs
        // make it required).
        let prf_results = match args.prf.inputs_for(&meta.credential_id).filter(|_| uv) {
            Some(inputs) => store::prf_secret(&v.conn, passkey_id)
                .map_err(unreadable)?
                .map(|secret| pk::prf_results(&secret, inputs)),
            None => None,
        };
        // The sign-in date is a convenience: a failed save does not undo it.
        let now = kokos_core::db::now_unix();
        let _ = kokos_core::vault::save_or_restore(v, |v| store::touch(&v.conn, passkey_id, now));
        Ok((assertion, meta, prf_results))
    })
    .map_err(after_approval)?;

    // Approved, verified and signed: the site's grant starts now, as after a
    // confirmed `get_secret`, unless a lock, a settings change or a cancel
    // came in meanwhile (they clear grants; one minted after them would
    // outlive them).
    if prompted && limits.check(app).is_ok() {
        handlers::record_read_grant(app, limits.grant_generation, "passkey_get", &view.id, ext_origin, &domain, answer.remember);
    }
    note_verified(app, &limits, view, ext_origin, &domain);
    handlers::audit_event_in(app, &view.id, "passkey_used", Some(&rp_id));
    let _ = app.emit("vault-changed", json!({ "vault_id": view.id }));
    let mut out = json!({
        "credentialId": pk::b64u(&meta.credential_id),
        "clientDataJSON": pk::b64u(assertion.client_data_json.as_bytes()),
        "authenticatorData": pk::b64u(&assertion.authenticator_data),
        "signature": pk::b64u(&assertion.signature),
        "userHandle": meta.user_handle.as_deref().map(pk::b64u),
        "userVerified": uv,
    });
    if let Some(prf) = prf_output(&args.prf, None, prf_results.as_ref()) {
        out["prf"] = prf;
    }
    Ok(Response::ok(&req.id, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(o: &str) -> Value {
        json!({ "origin": o })
    }

    #[test]
    fn site_defaults_the_rp_id_to_the_host_and_normalizes_it() {
        let s = site(&origin("https://Login.Example.com"), None).unwrap();
        assert_eq!(s.rp_id, "login.example.com");
        let s = site(&origin("https://login.example.com"), Some("Example.COM")).unwrap();
        assert_eq!(s.rp_id, "example.com");
        assert_eq!(site(&origin("https://login.example.com"), Some("")).unwrap().rp_id, "login.example.com");
    }

    #[test]
    fn site_refuses_foreign_insecure_and_cross_origin_requests() {
        assert_eq!(site(&json!({}), None).unwrap_err().0, codes::BAD_REQUEST);
        assert_eq!(site(&origin("https://example.com"), Some("evil.com")).unwrap_err().0, RP_ID_INVALID);
        assert_eq!(site(&origin("http://example.com"), None).unwrap_err().0, RP_ID_INVALID);
        assert_eq!(site(&origin("https://a.github.io"), Some("github.io")).unwrap_err().0, RP_ID_INVALID);
        let cross = json!({ "origin": "https://example.com", "crossOrigin": true });
        assert_eq!(site(&cross, None).unwrap_err().0, NOT_SUPPORTED);
    }

    fn create_payload() -> Value {
        json!({
            "origin": "https://example.com",
            "rp": { "id": "example.com", "name": "Example" },
            "user": { "id": "AQID", "name": "quokka@example.com", "displayName": "Quokka" },
            "challenge": "MDEyMzQ1Njc4OWFiY2RlZg",
            "pubKeyCredParams": [{ "type": "public-key", "alg": -8 }, { "type": "public-key", "alg": -7 }],
            "excludeCredentials": [{ "type": "public-key", "id": "AAEC" }, { "id": "+++" }],
            "authenticatorSelection": { "userVerification": "required" }
        })
    }

    #[test]
    fn create_args_reads_a_full_request() {
        let a = create_args(&create_payload()).unwrap();
        assert_eq!(a.site.rp_id, "example.com");
        assert_eq!(a.rp_name, "Example");
        assert_eq!(a.user_handle, vec![1, 2, 3]);
        assert_eq!((a.user_name.as_str(), a.user_display_name.as_str()), ("quokka@example.com", "Quokka"));
        assert_eq!(a.challenge, b"0123456789abcdef");
        assert_eq!(a.exclude, vec![vec![0, 1, 2]], "an id that is not base64url is skipped");
        assert_eq!(a.uv, UvPolicy::Required);
        assert_eq!(a.alg, pk::COSE_EDDSA, "the site's first choice");
        assert_eq!(a.prf, PrfAsk::default(), "no prf asked");
    }

    #[test]
    fn create_args_picks_the_algorithm_in_the_sites_order() {
        let alg = |params: Value| {
            let mut p = create_payload();
            p["pubKeyCredParams"] = params;
            create_args(&p).map(|a| a.alg).map_err(|e| e.0)
        };
        assert_eq!(alg(json!([{ "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -8 }])), Ok(pk::COSE_ES256));
        assert_eq!(alg(json!([{ "type": "public-key", "alg": -257 }, { "type": "public-key", "alg": -8 }])), Ok(pk::COSE_EDDSA));
        assert_eq!(alg(json!([{ "type": "other", "alg": -8 }, { "type": "public-key", "alg": -7 }])), Ok(pk::COSE_ES256));
        assert_eq!(alg(json!([{ "type": "other", "alg": -7 }])), Err(NOT_SUPPORTED));
    }

    #[test]
    fn prf_inputs_are_read_and_checked() {
        let mut p = create_payload();
        p["prf"] = json!({});
        p["authenticatorSelection"] = json!({ "userVerification": "discouraged" });
        let a = create_args(&p).unwrap();
        assert!(a.prf.requested && a.prf.eval.is_none(), "prf: {{}} asks whether PRF is enabled");
        assert_eq!(a.uv, UvPolicy::Discouraged, "no inputs: the site's own policy");
        p["prf"] = json!({ "eval": { "first": "AQID", "second": "BAUG" } });
        let a = create_args(&p).unwrap();
        assert_eq!(a.prf.eval, Some(pk::PrfInputs { first: vec![1, 2, 3], second: Some(vec![4, 5, 6]) }));
        assert_eq!(a.uv, UvPolicy::Required, "PRF results need the user verified");
        p["prf"] = json!({ "evalByCredential": { "AAEC": { "first": "AQID" } } });
        assert_eq!(create_args(&p).err().unwrap().0, codes::BAD_REQUEST, "evalByCredential is for sign-ins");
        p["prf"] = json!({ "eval": { "first": pk::b64u(&vec![0u8; pk::MAX_PRF_INPUT_LEN + 1]) } });
        assert_eq!(create_args(&p).err().unwrap().0, NOT_SUPPORTED, "the browser takes it");

        let base = json!({ "origin": "https://example.com", "challenge": "AQID" });
        let get = |prf: Value| {
            let mut p = base.clone();
            p["prf"] = prf;
            get_args(&p).map(|a| a.prf).map_err(|e| e.0)
        };
        let mut p = base.clone();
        p["userVerification"] = json!("discouraged");
        p["prf"] = json!({ "evalByCredential": { "AAEC": { "first": "BAUG" } } });
        assert_eq!(get_args(&p).unwrap().uv, UvPolicy::Required, "PRF results need the user verified");
        p["prf"] = json!({});
        assert_eq!(get_args(&p).unwrap().uv, UvPolicy::Discouraged);
        let ask = get(json!({ "eval": { "first": "AQID" }, "evalByCredential": { "AAEC": { "first": "BAUG" } } })).unwrap();
        assert_eq!(ask.inputs_for(&[0, 1, 2]).unwrap().first, vec![4, 5, 6], "the passkey's own inputs first");
        assert_eq!(ask.inputs_for(&[9]).unwrap().first, vec![1, 2, 3], "else eval");
        assert_eq!(get(json!(null)).unwrap(), PrfAsk::default());
        let too_long = pk::b64u(&vec![0u8; pk::MAX_PRF_INPUT_LEN + 1]);
        for bad in [
            json!("x"),
            json!({ "eval": {} }),
            json!({ "eval": { "first": "!!" } }),
            json!({ "eval": { "first": too_long } }),
            json!({ "eval": { "first": "AQID", "second": 7 } }),
            json!({ "evalByCredential": { "!!": { "first": "AQID" } } }),
            json!({ "evalByCredential": [] }),
        ] {
            assert_eq!(get(bad.clone()), Err(NOT_SUPPORTED), "{bad}");
        }
    }

    #[test]
    fn prf_output_says_only_what_was_asked() {
        let none = PrfAsk::default();
        assert_eq!(prf_output(&none, Some(true), None), None, "not asked: no prf member");
        let asked = PrfAsk { requested: true, ..Default::default() };
        assert_eq!(prf_output(&asked, Some(true), None), Some(json!({ "enabled": true })));
        assert_eq!(prf_output(&asked, None, None), Some(json!({})), "a passkey without PRF");
        let r = pk::prf_results(&[7u8; 32], &pk::PrfInputs { first: vec![1], second: Some(vec![2]) });
        let out = prf_output(&asked, None, Some(&r)).unwrap();
        assert_eq!(out["results"]["first"], json!(pk::b64u(r.first.as_slice())));
        assert_eq!(out["results"]["second"], json!(pk::b64u(r.second.as_ref().unwrap().as_slice())));
    }

    #[test]
    fn create_args_falls_back_when_kokos_cannot_serve() {
        let mut p = create_payload();
        p["pubKeyCredParams"] = json!([{ "type": "public-key", "alg": -257 }]);
        assert_eq!(create_args(&p).err().unwrap().0, NOT_SUPPORTED, "RS256 only");
        let mut p = create_payload();
        p["pubKeyCredParams"] = json!([]);
        assert!(create_args(&p).is_ok(), "an empty list includes ES256");
        let mut p = create_payload();
        p["authenticatorSelection"] = json!({ "authenticatorAttachment": "cross-platform" });
        assert_eq!(create_args(&p).err().unwrap().0, NOT_SUPPORTED);
    }

    #[test]
    fn create_args_needs_a_challenge_and_a_short_user_id() {
        let mut p = create_payload();
        p["challenge"] = json!(null);
        assert_eq!(create_args(&p).err().unwrap().0, codes::BAD_REQUEST);
        let mut p = create_payload();
        p["user"]["id"] = json!(pk::b64u(&[7u8; 65]));
        assert_eq!(create_args(&p).err().unwrap().0, codes::BAD_REQUEST);
        let mut p = create_payload();
        p["rp"] = json!({ "id": "example.com" });
        assert_eq!(create_args(&p).unwrap().rp_name, "example.com", "no name: the rpId is shown");
        let mut p = create_payload();
        p["user"]["name"] = json!("x".repeat(5000));
        assert_eq!(create_args(&p).unwrap().user_name.len(), store::MAX_NAME_LEN);
    }

    #[test]
    fn get_args_reads_the_allow_list() {
        let p = json!({
            "origin": "https://example.com",
            "challenge": "AQID",
            "allowCredentials": [{ "type": "public-key", "id": "AAEC" }],
            "userVerification": "discouraged"
        });
        let a = get_args(&p).unwrap();
        assert_eq!((a.site.rp_id.as_str(), a.allow.clone(), a.uv), ("example.com", vec![vec![0, 1, 2]], UvPolicy::Discouraged));
        let none_ours = json!({ "origin": "https://example.com", "challenge": "AQID", "allowCredentials": [{ "id": "!!" }] });
        assert_eq!(get_args(&none_ours).err().unwrap().0, NO_CREDENTIAL);
        let ids: Vec<Value> = (0..200u8).map(|i| json!({ "id": pk::b64u(&[i, 1]) })).collect();
        let long = json!({ "origin": "https://example.com", "challenge": "AQID", "allowCredentials": ids });
        assert_eq!(get_args(&long).unwrap().allow.len(), 200, "the whole list is read");
        let bad = json!({ "origin": "https://example.com", "challenge": "AQID", "allowCredentials": "x" });
        assert_eq!(get_args(&bad).err().unwrap().0, codes::BAD_REQUEST);
    }

    #[test]
    fn get_args_reads_the_picked_passkey() {
        let base = json!({ "origin": "https://example.com", "challenge": "AQID" });
        assert_eq!(get_args(&base).unwrap().passkey_id, None);
        let mut p = base.clone();
        p["passkeyId"] = json!("pk-1");
        assert_eq!(get_args(&p).unwrap().passkey_id.as_deref(), Some("pk-1"));
        p["passkeyId"] = json!(null);
        assert_eq!(get_args(&p).unwrap().passkey_id, None);
        for bad in [json!(""), json!(7), json!("x".repeat(MAX_PASSKEY_ID_LEN + 1))] {
            p["passkeyId"] = bad;
            assert_eq!(get_args(&p).err().unwrap().0, codes::BAD_REQUEST);
        }
    }

    #[test]
    fn signal_changes_are_budgeted_per_site() {
        let p = Prompts::default();
        let t0 = Instant::now();
        for _ in 0..SIGNAL_CHANGES {
            assert!(p.signal_allowed("example.com", t0));
            p.note_signal_change("example.com", t0);
        }
        assert!(!p.signal_allowed("example.com", t0));
        assert!(p.signal_allowed("other.example", t0), "another site has its own budget");
        assert!(p.signal_allowed("example.com", t0 + SIGNAL_WINDOW), "the window passes");
    }

    #[test]
    fn the_signal_budget_forgets_the_oldest_site_first() {
        let p = Prompts::default();
        let t0 = Instant::now();
        for i in 0..MAX_SIGNAL_SITES {
            p.note_signal_change(&format!("s{i}.example"), t0 + Duration::from_millis(i as u64));
        }
        p.note_signal_change("new.example", t0 + Duration::from_secs(1));
        let sites = p.inner.lock().unwrap().signal_changes.len();
        assert_eq!(sites, MAX_SIGNAL_SITES);
        assert!(!p.inner.lock().unwrap().signal_changes.contains_key("s0.example"));
    }

    #[test]
    fn signal_of_reads_the_three_signals() {
        let s = signal_of(&json!({ "kind": "unknown", "credentialId": "AAEC" })).unwrap();
        assert_eq!(s, Signal::Unknown { credential_id: vec![0, 1, 2] });
        let s = signal_of(&json!({ "kind": "accepted", "userId": "AQID", "allAcceptedCredentialIds": ["AAEC", "BA"] })).unwrap();
        assert_eq!(s, Signal::Accepted { user_handle: vec![1, 2, 3], accepted: vec![vec![0, 1, 2], vec![4]] });
        let s = signal_of(&json!({ "kind": "accepted", "userId": "AQID", "allAcceptedCredentialIds": [] })).unwrap();
        assert_eq!(s, Signal::Accepted { user_handle: vec![1, 2, 3], accepted: vec![] });
        let s = signal_of(&json!({ "kind": "details", "userId": "AQID", "name": " q@example.com ", "displayName": "Q" })).unwrap();
        assert_eq!(s, Signal::Details { user_handle: vec![1, 2, 3], name: "q@example.com".into(), display_name: "Q".into() });
    }

    #[test]
    fn signal_of_refuses_malformed_signals() {
        let bad = [
            json!({ "kind": "erase" }),
            json!({ "kind": "unknown" }),
            json!({ "kind": "unknown", "credentialId": "" }),
            json!({ "kind": "accepted", "allAcceptedCredentialIds": [] }),
            json!({ "kind": "accepted", "userId": "AQID" }),
            json!({ "kind": "accepted", "userId": "AQID", "allAcceptedCredentialIds": ["AAEC", "+/"] }),
            json!({ "kind": "accepted", "userId": "AQID", "allAcceptedCredentialIds": [7] }),
            json!({ "kind": "details", "userId": pk::b64u(&[0u8; 65]) }),
        ];
        for p in bad {
            assert_eq!(signal_of(&p).err().unwrap().0, codes::BAD_REQUEST, "{p}");
        }
        let ids: Vec<Value> = (0..=MAX_ACCEPTED).map(|i| json!(pk::b64u(&(i as u32).to_be_bytes()))).collect();
        let long = json!({ "kind": "accepted", "userId": "AQID", "allAcceptedCredentialIds": ids });
        assert_eq!(signal_of(&long).err().unwrap().0, codes::BAD_REQUEST);
    }

    #[test]
    fn uv_mode_follows_policy_gate_and_key_file() {
        use UvMode::*;
        use UvPolicy::*;
        assert_eq!(uv_mode(Discouraged, true, false), None);
        assert_eq!(uv_mode(Preferred, true, false), Gate);
        assert_eq!(uv_mode(Preferred, false, false), None);
        assert_eq!(uv_mode(Required, true, true), Gate);
        assert_eq!(uv_mode(Required, false, false), Password);
        assert_eq!(uv_mode(Required, false, true), Unavailable);
        assert_eq!(uv_policy(Some("bogus")), Preferred);
        assert_eq!(uv_policy(Option::None), Preferred);
    }

    #[test]
    fn verify_user_never_takes_the_password_on_trust() {
        let view = |uv| VaultView { id: "v".into(), locked: false, uv };
        let unverified = Answer { allowed: true, ..Default::default() };
        let verified = Answer { allowed: true, password_verified: true, ..Default::default() };
        assert_eq!(verify_user(&view(UvMode::None), &unverified, false), Some(false));
        assert_eq!(verify_user(&view(UvMode::Password), &unverified, false), None);
        assert_eq!(verify_user(&view(UvMode::Password), &unverified, true), None, "the window never stands in for a password asked");
        assert_eq!(verify_user(&view(UvMode::Password), &verified, false), Some(true));
        assert_eq!(verify_user(&view(UvMode::Unavailable), &verified, true), None);
        // A recent verification counts only while its window is still open.
        assert_eq!(verify_user(&view(UvMode::Recent), &unverified, true), Some(true));
        assert_eq!(verify_user(&view(UvMode::Recent), &verified, false), None);
    }

    #[test]
    fn a_pick_must_be_an_offered_usable_vault() {
        let views = vec![
            VaultView { id: "a".into(), locked: false, uv: UvMode::None },
            VaultView { id: "b".into(), locked: true, uv: UvMode::Unavailable },
            VaultView { id: "c".into(), locked: false, uv: UvMode::Unavailable },
        ];
        let pick = |id: &str| Answer { allowed: true, vault_id: Some(id.into()), ..Default::default() };
        assert_eq!(picked_vault(&views, &pick("a")).map(|v| v.id.as_str()), Some("a"));
        assert!(picked_vault(&views, &pick("b")).is_none());
        assert!(picked_vault(&views, &pick("c")).is_none());
        assert!(picked_vault(&views, &pick("zzz")).is_none());
        assert!(picked_vault(&views, &Answer { allowed: true, ..Default::default() }).is_none());
        assert_eq!(default_vault(&views).map(|v| v.id.as_str()), Some("a"));
    }

    #[test]
    fn prompts_answer_once_and_cancel_all_denies() {
        let p = Prompts::default();
        let (id, rx) = p.open(None);
        assert!(p.is_pending(&id));
        assert!(p.reply(&id, Answer { allowed: true, ..Default::default() }));
        assert!(!p.reply(&id, Answer::default()), "a second answer is a no-op");
        assert!(rx.recv().unwrap().allowed);
        let (_, rx) = p.open(None);
        p.cancel_all();
        let a = rx.recv().unwrap();
        assert!(!a.allowed && !a.cancelled);
    }

    #[test]
    fn cancel_ends_its_own_prompt_only_and_is_remembered() {
        let p = Prompts::default();
        let (a, rx_a) = p.open(Some("a"));
        let (b, rx_b) = p.open(Some("b"));
        let (none, _rx) = p.open(None);
        p.cancel("a");
        let got = rx_a.recv().unwrap();
        assert!(got.cancelled && !got.allowed);
        assert!(!p.is_pending(&a) && p.is_pending(&b) && p.is_pending(&none));
        assert!(!p.reply(&a, Answer { allowed: true, ..Default::default() }), "a late approval is a no-op");
        assert!(rx_b.try_recv().is_err());
        // Cancelled while queued or after the approval: still known.
        assert!(p.is_cancelled(Some("a")));
        assert!(!p.is_cancelled(Some("b")) && !p.is_cancelled(None));
        for i in 0..MAX_CANCELLED {
            p.cancel(&format!("x{i}"));
        }
        assert!(!p.is_cancelled(Some("a")), "only the latest ids are kept");
        assert_eq!(p.inner.lock().unwrap().cancelled.len(), MAX_CANCELLED);
    }

    #[test]
    fn cancel_all_also_ends_requests_already_approved() {
        let p = Prompts::default();
        let before = p.epoch();
        let (id, _rx) = p.open(None);
        assert!(p.reply(&id, Answer { allowed: true, ..Default::default() }));
        assert_eq!(p.epoch(), before, "an answer changes nothing");
        p.cancel_all();
        assert_ne!(p.epoch(), before);
    }

    #[test]
    fn the_window_goes_back_to_the_tray_after_the_last_prompt() {
        let p = Prompts::default();
        assert!(!p.take_from_tray());
        let (a, _ra) = p.open(None);
        p.set_from_tray();
        let (b, _rb) = p.open(None);
        p.forget(&a);
        assert!(!p.take_from_tray(), "the newer prompt is still open");
        p.forget(&b);
        assert!(p.take_from_tray());
        assert!(!p.take_from_tray(), "once");
    }

    #[test]
    fn the_extension_deadline_only_shortens_the_wait() {
        let now = 1_000_000;
        assert_eq!(time_left(&json!({}), now), SIGN_DEADLINE);
        assert_eq!(time_left(&json!({ "deadline_ms": now + 20_000 }), now), Duration::from_secs(20));
        assert_eq!(time_left(&json!({ "deadline_ms": now + 999_000 }), now), SIGN_DEADLINE);
        assert_eq!(time_left(&json!({ "deadline_ms": now - 1 }), now), Duration::ZERO);
        assert_eq!(time_left(&json!({ "deadline_ms": "soon" }), now), SIGN_DEADLINE);
    }

    #[test]
    fn cancel_id_must_be_present_and_short() {
        assert_eq!(cancel_id(&json!({ "cancel_id": "abc" })), Some("abc"));
        for bad in [json!({}), json!({ "cancel_id": "" }), json!({ "cancel_id": 5 }), json!({ "cancel_id": "x".repeat(65) })] {
            assert_eq!(cancel_id(&bad), None);
        }
    }

    #[test]
    fn an_approved_request_never_falls_back_to_the_browser() {
        for code in [codes::LOCKED, codes::NO_VAULT, NO_CREDENTIAL] {
            assert_eq!(after_approval(fail(code, "x")).0, codes::INTERNAL);
        }
        assert_eq!(after_approval(fail(codes::INTERNAL, "x")).0, codes::INTERNAL);
        assert_eq!(after_approval(fail(RP_ID_INVALID, "x")).0, RP_ID_INVALID);
    }

    #[test]
    fn clamp_cuts_on_a_char_boundary() {
        assert_eq!(clamp("ab", 5), "ab");
        assert_eq!(clamp("жжж", 5), "жж");
    }
}
