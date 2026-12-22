//! What an external AI assistant (MCP client) may see of a vault.
//!
//! Everything that leaves the app over the MCP channel is built here, so the
//! secret filter lives in exactly one place. A field value is dropped when it
//! is protected, a `secret`/`otp` field, or belongs to a card entry (the app
//! itself stores the card number as plain text). Logins and emails are
//! replaced by stable pseudonyms; URLs are reduced to their host.

use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::entries::{self, Entry, Field};
use crate::error::Result;
use crate::url_match::host_of;

const META_ENABLED: &str = "mcp_enabled";
const META_SHARE_NOTES: &str = "mcp_share_notes";
const META_SHARE_LOGINS: &str = "mcp_share_logins";

/// Per-vault AI access switches, stored in the vault's `metadata` table.
/// Absent keys read as `false`: a vault is invisible to AI until the user
/// opts it in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFlags {
    pub enabled: bool,
    pub share_notes: bool,
    /// Send usernames and emails as they are instead of `acct-…` pseudonyms.
    #[serde(default)]
    pub share_logins: bool,
}

pub fn read_flags(conn: &Connection) -> Result<VaultFlags> {
    let on = |k: &str| -> Result<bool> { Ok(crate::db::get_meta(conn, k)?.as_deref() == Some("1")) };
    Ok(VaultFlags {
        enabled: on(META_ENABLED)?,
        share_notes: on(META_SHARE_NOTES)?,
        share_logins: on(META_SHARE_LOGINS)?,
    })
}

/// All three switches or none: a failed write must not leave, say, access
/// enabled with a stale sharing switch.
pub fn write_flags(conn: &Connection, flags: VaultFlags) -> Result<()> {
    let v = |b: bool| if b { "1" } else { "0" };
    let tx = conn.unchecked_transaction()?;
    crate::db::set_meta(&tx, META_ENABLED, v(flags.enabled))?;
    crate::db::set_meta(&tx, META_SHARE_NOTES, v(flags.share_notes))?;
    crate::db::set_meta(&tx, META_SHARE_LOGINS, v(flags.share_logins))?;
    tx.commit()?;
    Ok(())
}

/// Replaces logins and emails with stable tokens: the same value under the
/// same key always maps to the same token (so the AI can still spot
/// duplicates), and tokens from different keys do not correlate.
pub struct Pseudonymizer {
    key: [u8; 32],
}

impl Pseudonymizer {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    fn hex10(&self, domain: &str, value: &str) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.key).expect("HMAC takes any key length");
        mac.update(domain.as_bytes());
        mac.update(value.as_bytes());
        let digest = mac.finalize().into_bytes();
        digest.iter().take(5).map(|b| format!("{b:02x}")).collect()
    }

    fn token(&self, normalized: &str) -> String {
        format!("acct-{}", self.hex10("", normalized))
    }

    /// Opaque id for a vault, so its file path (user name, folder layout)
    /// never reaches the AI. Domain-separated from login tokens.
    pub fn vault_id(&self, path: &str) -> String {
        format!("vault-{}", self.hex10("vault:", path))
    }

    pub fn login(&self, v: &str) -> String {
        self.token(&normalize(v))
    }

    /// `acct-<token>@<domain>`: the local part is replaced, the domain kept
    /// (it tells work from personal accounts). No `@` -> same as `login`.
    pub fn email(&self, v: &str) -> String {
        let n = normalize(v);
        match n.rsplit_once('@') {
            Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {
                format!("{}@{domain}", self.token(&n))
            }
            _ => self.token(&n),
        }
    }

    /// A username field may hold an email; keep the domain when it does.
    fn account(&self, v: &str) -> String {
        if v.contains('@') {
            self.email(v)
        } else {
            self.login(v)
        }
    }
}

fn normalize(v: &str) -> String {
    v.trim().to_lowercase()
}

/// The host alone: scheme, userinfo, port, path, query and fragment are all
/// dropped (paths carry invite codes and sign-in tokens as often as queries
/// do). Anything `host_of` cannot read becomes an empty string -- never the
/// raw value. A name stored in its own script is shown that way, not as the
/// punycode `host_of` compares by.
pub fn strip_url(raw: &str) -> String {
    let host = host_of(raw.trim()).filter(|h| plausible_host(h)).unwrap_or_default();
    // Whether the name itself was written in its own script; the path does not count.
    let authority = raw.trim().split_once("://").map_or(raw.trim(), |(_, rest)| rest);
    let authority = authority.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let written = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if written.is_ascii() {
        return host;
    }
    match idna::domain_to_unicode(&host) {
        (name, Ok(())) => name,
        _ => host,
    }
}

/// A host worth sending: a dotted name, `localhost`, or an IP literal, made
/// only of hostname characters. Keeps a token or licence key typed into a
/// URL field (which `host_of` would read as a bare host) from passing.
fn plausible_host(h: &str) -> bool {
    if h.starts_with('[') && h.ends_with(']') {
        return h[1..h.len() - 1].chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.');
    }
    let chars_ok = h.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '.');
    chars_ok && (h == "localhost" || (h.contains('.') && !h.starts_with('.') && !h.contains("..")))
}

#[derive(Debug, Clone, Serialize)]
pub struct McpTag {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpField {
    pub name: String,
    pub field_type: String,
    /// Only ever filled through `field_value`; `None` for every secret.
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpEntry {
    pub id: String,
    pub title: String,
    pub entry_type: String,
    pub folder_id: Option<String>,
    pub tags: Vec<McpTag>,
    pub is_favorite: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub urls: Vec<String>,
    pub login: Option<String>,
    pub notes: Option<String>,
    pub fields: Vec<McpField>,
    pub has_attachments: bool,
    /// The entry holds a passkey. Only this flag: no rpId, user, credential
    /// id or key ever leaves through this channel. `to_mcp_entry` leaves it
    /// false; the caller, which has the connection, sets it.
    pub has_passkey: bool,
    /// A note, login, URL or field value was longer than `MAX_TEXT_CHARS`
    /// and was cut.
    pub truncated: bool,
}

/// Longest note, login, URL or field value sent per entry; longer text is
/// cut and the entry flagged `truncated`, so one huge note cannot break
/// paging. Search matches only this visible prefix.
pub const MAX_TEXT_CHARS: usize = 4000;

fn cap(v: String, truncated: &mut bool) -> String {
    if v.chars().count() > MAX_TEXT_CHARS {
        *truncated = true;
        v.chars().take(MAX_TEXT_CHARS).collect()
    } else {
        v
    }
}

const TPL_USERNAME: &str = "tpl_username";
/// Default Wi-Fi fields (see `entries::default_fields`) sent without sharing.
const WIFI_PUBLIC_FIELDS: [&str; 2] = ["Network name (SSID)", "Security"];
const TPL_URL: &str = "tpl_url";
/// Default SSH key fields that are key material (see `allowed_value`).
const SSH_KEY_FIELDS: [&str; 4] =
    [entries::SSH_PRIVATE_KEY, entries::SSH_PUBLIC_KEY, entries::SSH_FINGERPRINT, entries::SSH_PASSPHRASE];

/// Whether a field's value may leave the app at all (before any transform).
pub fn allowed_value(entry_type: &str, f: &Field, share_notes: bool) -> bool {
    if f.is_protected || f.field_type == "secret" || f.field_type == "otp" || entry_type == "card" {
        return false;
    }
    // The entry's own login and website are what sorting is about; any
    // other url-typed field (webhooks, reset links, ...) is a custom value
    // and follows the sharing switch like the rest.
    let tpl = f.template_id.as_deref();
    if tpl == Some(TPL_USERNAME) || tpl == Some(TPL_URL) {
        return true;
    }
    // Wi-Fi's SSID and security mode are what the entry IS; needed to sort
    // it. Any other Wi-Fi field (router admin, notes) follows the switch.
    if entry_type == "wifi" && f.template_id.is_none() && WIFI_PUBLIC_FIELDS.contains(&f.name.as_str()) {
        return true;
    }
    // An SSH key is sorted by its host. The key material itself never
    // leaves, not even the public half or its fingerprint, whatever the
    // switch says; other fields (comment, custom ones) follow it.
    if entry_type == "ssh_key" && f.template_id.is_none() {
        let name = f.name.as_str();
        if name == entries::SSH_HOST {
            return true;
        }
        // (`field_value` sends only its host part; see `ssh_host`.)
        if SSH_KEY_FIELDS.contains(&name) {
            return false;
        }
    }
    share_notes
}

/// The host of an SSH destination as typed in a key's Host field
/// (`user@host`, `ssh://user@host:2222`, `host`, an alias): the account is
/// left out, it is a login. `None` when no plausible host remains.
fn ssh_host(v: &str) -> Option<String> {
    let v = v.strip_prefix("ssh://").unwrap_or(v);
    let host = v.rsplit('@').next().unwrap_or(v).trim();
    let host = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None if host.matches(':').count() == 1 => host.split(':').next().unwrap_or(host),
        None => host,
    };
    let host = host.trim_end_matches('/');
    let plausible = !host.is_empty()
        && host.len() <= 253
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '*' | '?'));
    plausible.then(|| host.to_ascii_lowercase())
}

/// The value as sent: filtered by `allowed_value`, URLs stripped, accounts
/// and emails pseudonymized. Empty values are `None`.
pub fn field_value(entry_type: &str, f: &Field, flags: VaultFlags, p: &Pseudonymizer) -> Option<String> {
    if !allowed_value(entry_type, f, flags.share_notes) {
        return None;
    }
    let v = f.value.as_deref().map(str::trim).filter(|v| !v.is_empty())?;
    let out = if entry_type == "ssh_key"
        && f.template_id.is_none()
        && f.field_type != "url"
        && f.name == entries::SSH_HOST
    {
        ssh_host(v)?
    } else if f.field_type == "url" || f.template_id.as_deref() == Some(TPL_URL) {
        strip_url(v)
    } else if f.field_type == "email" || f.template_id.as_deref() == Some(TPL_USERNAME) {
        if flags.share_logins {
            v.to_string()
        } else if f.field_type == "email" {
            p.email(v)
        } else {
            p.account(v)
        }
    } else {
        v.to_string()
    };
    Some(out).filter(|s| !s.is_empty())
}

pub fn to_mcp_entry(e: &Entry, has_attachments: bool, flags: VaultFlags, p: &Pseudonymizer) -> McpEntry {
    let et = e.entry_type.as_str();
    let mut truncated = false;
    // The entry's username field first, else an email field -- both through
    // the same filter as every other value (a custom email field therefore
    // counts only when sharing is on).
    let login = e
        .fields
        .iter()
        .filter(|f| f.template_id.as_deref() == Some(TPL_USERNAME))
        .chain(e.fields.iter().filter(|f| f.field_type == "email"))
        .find_map(|f| field_value(et, f, flags, p))
        .map(|v| cap(v, &mut truncated));
    let urls = e
        .fields
        .iter()
        .filter(|f| f.field_type == "url" || f.template_id.as_deref() == Some(TPL_URL))
        .filter_map(|f| field_value(et, f, flags, p))
        .map(|v| cap(v, &mut truncated))
        .collect();
    // Card entries send no free text at all: a PIN in a card's notes is
    // card data, whatever the sharing switch says.
    let notes = if flags.share_notes && et != "card" { e.notes.clone().filter(|n| !n.trim().is_empty()) } else { None }
        .map(|n| cap(n, &mut truncated));
    let fields = e
        .fields
        .iter()
        .map(|f| McpField {
            name: f.name.clone(),
            field_type: f.field_type.clone(),
            value: field_value(et, f, flags, p).map(|v| cap(v, &mut truncated)),
        })
        .collect();
    McpEntry {
        id: e.id.clone(),
        title: e.title.clone(),
        entry_type: e.entry_type.clone(),
        folder_id: e.folder_id.clone(),
        tags: e.tags.iter().map(|t| McpTag { id: t.id.clone(), name: t.name.clone() }).collect(),
        is_favorite: e.is_favorite,
        created_at: e.created_at,
        updated_at: e.updated_at,
        urls,
        login,
        notes,
        fields,
        has_attachments,
        has_passkey: false,
        truncated,
    }
}

/// Every live (not trashed) entry, title order. Shared by search and
/// duplicate detection; the MCP channel never sees trashed entries.
fn live_entries(conn: &Connection) -> Result<Vec<Entry>> {
    let mut stmt = conn.prepare("SELECT id FROM entries WHERE is_deleted = 0 ORDER BY title COLLATE NOCASE, id")?;
    let ids: Vec<String> = stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(e) = crate::entries::get(conn, &id)? {
            out.push(e);
        }
    }
    Ok(out)
}

/// Search for AI clients. Matches only text the AI could already see:
/// title and URL host always; with `share_notes`, also notes and the
/// (already filtered and pseudonymized) field values, each cut to the
/// `MAX_TEXT_CHARS` prefix the entry view shows. Raw logins, secrets and
/// card data are never searched, so a query cannot probe for them.
pub fn search(conn: &Connection, query: &str, flags: VaultFlags) -> Result<Vec<String>> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    // Pseudonyms are not searchable by raw value; a throwaway key is enough
    // to run the same transform `to_mcp_entry` applies.
    let p = Pseudonymizer::new([0u8; 32]);
    // Same cut as `to_mcp_entry`, so a match can never come from text past
    // what the entry view shows.
    let visible = |v: String| cap(v, &mut false).to_lowercase();
    let mut out = Vec::new();
    for e in live_entries(conn)? {
        let et = e.entry_type.as_str();
        let mut hay: Vec<String> = vec![e.title.to_lowercase()];
        for f in &e.fields {
            if f.field_type == "url" || f.template_id.as_deref() == Some(TPL_URL) {
                // `field_value` already reduced it to the host.
                if let Some(h) = field_value(et, f, flags, &p) {
                    hay.push(visible(h));
                }
            } else if f.field_type == "email" || f.template_id.as_deref() == Some(TPL_USERNAME) {
                // Logins are searchable only when the user shows them as is.
                if flags.share_logins {
                    if let Some(v) = field_value(et, f, flags, &p) {
                        hay.push(visible(v));
                    }
                }
            } else if flags.share_notes {
                if let Some(v) = field_value(et, f, flags, &p) {
                    hay.push(visible(v));
                }
            }
        }
        if flags.share_notes && et != "card" {
            if let Some(n) = &e.notes {
                hay.push(visible(n.clone()));
            }
        }
        if hay.iter().any(|h| h.contains(&q)) {
            out.push(e.id);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateGroup {
    pub entry_ids: Vec<String>,
    pub host: String,
    /// All members store the same password. Compared inside the app; the
    /// passwords themselves never leave it.
    pub same_password: bool,
}

/// Groups of two or more live login entries with the same URL host and the
/// same (normalized) username. An entry without a visible username is never
/// grouped: two unknown identities are not evidence of a duplicate.
pub fn find_duplicates(conn: &Connection) -> Result<Vec<DuplicateGroup>> {
    use std::collections::BTreeMap;
    struct Member {
        id: String,
        password: Option<String>,
    }
    // Keyed by the ASCII host, so one site written in two scripts is one group;
    // the name shown is the first member's.
    let mut groups: BTreeMap<(String, String), (String, Vec<Member>)> = BTreeMap::new();
    for e in live_entries(conn)? {
        if e.entry_type != "login" {
            continue;
        }
        // Only the entry's own website and username, unprotected, exactly as
        // `to_mcp_entry` would expose them: the returned host must never come
        // from a field the AI is not allowed to see.
        let host = e
            .fields
            .iter()
            .filter(|f| f.template_id.as_deref() == Some(TPL_URL) && allowed_value(&e.entry_type, f, false))
            .find_map(|f| f.value.as_deref().filter(|v| !strip_url(v).is_empty()));
        let Some(url) = host else { continue };
        let (host, shown) = (host_of(url.trim()).unwrap_or_default(), strip_url(url));
        let login = e
            .fields
            .iter()
            .find(|f| f.template_id.as_deref() == Some(TPL_USERNAME) && allowed_value(&e.entry_type, f, false))
            .and_then(|f| f.value.as_deref())
            .map(normalize)
            .filter(|l| !l.is_empty());
        let Some(login) = login else { continue };
        // `entries::get` masks protected values, so read the raw secret here;
        // it is only compared, never returned.
        let password: Option<String> = conn
            .query_row(
                "SELECT value FROM entry_fields WHERE entry_id = ?1 AND field_type = 'secret'
                 ORDER BY sort_order LIMIT 1",
                [&e.id],
                |r| r.get(0),
            )
            .optional()?
            .flatten()
            .filter(|v: &String| !v.is_empty());
        groups.entry((host, login)).or_insert_with(|| (shown, Vec::new())).1.push(Member { id: e.id, password });
    }
    Ok(groups
        .into_iter()
        .filter(|(_, (_, m))| m.len() >= 2)
        .map(|(_, (host, m))| {
            let first = m[0].password.as_deref();
            let same_password = first.is_some() && m.iter().all(|x| x.password.as_deref() == first);
            DuplicateGroup { entry_ids: m.into_iter().map(|x| x.id).collect(), host, same_password }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use crate::entries::{self, NewEntry, NewField};
    use rusqlite::Connection;

    fn key(b: u8) -> Pseudonymizer {
        Pseudonymizer::new([b; 32])
    }

    fn nf(tpl: Option<&str>, name: &str, value: &str, protected: bool, ft: &str) -> NewField {
        NewField {
            template_id: tpl.map(str::to_string),
            name: name.into(),
            value: Some(value.into()),
            is_protected: protected,
            field_type: ft.into(),
        }
    }

    fn mk(conn: &Connection, entry_type: &str, title: &str, notes: Option<&str>, fields: Vec<NewField>) -> entries::Entry {
        entries::create(
            conn,
            NewEntry { title: title.into(), folder_id: None, notes: notes.map(str::to_string), entry_type: entry_type.into(), fields },
            db::now_unix(),
        )
        .unwrap()
    }

    fn login(conn: &Connection, title: &str, user: &str, pw: &str, url: &str) -> entries::Entry {
        mk(
            conn,
            "login",
            title,
            Some("my recovery phrase lives here"),
            vec![
                nf(Some("tpl_username"), "Username", user, false, "text"),
                nf(Some("tpl_password"), "Password", pw, true, "secret"),
                nf(Some("tpl_url"), "URL", url, false, "url"),
            ],
        )
    }

    const SHARE: VaultFlags = VaultFlags { enabled: true, share_notes: true, share_logins: false };
    const NO_SHARE: VaultFlags = VaultFlags { enabled: true, share_notes: false, share_logins: false };

    #[test]
    fn meta_roundtrip_and_absent_is_none() {
        let conn = db::create_fresh().unwrap();
        assert_eq!(db::get_meta(&conn, "mcp_test_key").unwrap(), None);
        db::set_meta(&conn, "mcp_test_key", "a").unwrap();
        db::set_meta(&conn, "mcp_test_key", "b").unwrap();
        assert_eq!(db::get_meta(&conn, "mcp_test_key").unwrap().as_deref(), Some("b"));
    }

    #[test]
    fn flags_default_false() {
        let conn = db::create_fresh().unwrap();
        assert_eq!(read_flags(&conn).unwrap(), VaultFlags { enabled: false, share_notes: false, share_logins: false });
    }

    #[test]
    fn flags_roundtrip() {
        let conn = db::create_fresh().unwrap();
        let f = VaultFlags { enabled: true, share_notes: false, share_logins: true };
        write_flags(&conn, f).unwrap();
        assert_eq!(read_flags(&conn).unwrap(), f);
        assert_eq!(db::get_meta(&conn, "mcp_share_logins").unwrap().as_deref(), Some("1"));
        assert_eq!(db::get_meta(&conn, "mcp_enabled").unwrap().as_deref(), Some("1"));
        assert_eq!(db::get_meta(&conn, "mcp_share_notes").unwrap().as_deref(), Some("0"));
    }

    #[test]
    fn write_flags_is_all_or_nothing() {
        let conn = db::create_fresh().unwrap();
        write_flags(&conn, VaultFlags { enabled: false, share_notes: false, share_logins: false }).unwrap();
        conn.execute_batch(
            "CREATE TEMP TRIGGER boom BEFORE UPDATE ON metadata WHEN NEW.key = 'mcp_share_logins'
             BEGIN SELECT RAISE(ABORT, 'boom'); END;",
        )
        .unwrap();
        assert!(write_flags(&conn, VaultFlags { enabled: true, share_notes: true, share_logins: true }).is_err());
        assert_eq!(read_flags(&conn).unwrap(), VaultFlags::default(), "no switch may change on a failed write");
    }

    #[test]
    fn pseudonym_stable_same_key() {
        assert_eq!(key(1).login("alice"), key(1).login("alice"));
        assert!(key(1).login("alice").starts_with("acct-"));
        assert_eq!(key(1).login("alice").len(), 15);
        assert_ne!(key(1).login("alice"), key(1).login("bob"));
    }

    #[test]
    fn vault_id_is_opaque_and_stable_per_key() {
        let path = "/Users/someone/Documents/Test.kokos";
        let a = key(1).vault_id(path);
        assert_eq!(a, key(1).vault_id(path));
        assert!(a.starts_with("vault-") && a.len() == 16, "{a}");
        assert!(!a.contains("someone") && !a.contains("Test"));
        assert_ne!(a, key(2).vault_id(path));
        assert_ne!(a, key(1).vault_id("/Users/someone/Documents/Other.kokos"));
    }

    #[test]
    fn pseudonym_differs_other_key() {
        assert_ne!(key(1).login("alice"), key(2).login("alice"));
    }

    #[test]
    fn pseudonym_normalizes_case_and_space() {
        assert_eq!(key(1).email(" Bob@X.com "), key(1).email("bob@x.com"));
    }

    #[test]
    fn email_keeps_domain() {
        let e = key(1).email("someone@gmail.com");
        assert!(e.ends_with("@gmail.com"), "{e}");
        assert!(e.starts_with("acct-"), "{e}");
        assert_eq!(e.split('@').next().unwrap().len(), 15);
        assert!(!e.contains("someone"));
        // No `@` -> plain login pseudonym.
        assert_eq!(key(1).email("plainuser"), key(1).login("plainuser"));
    }

    #[test]
    fn strip_url_keeps_only_the_host() {
        assert_eq!(strip_url("https://a.com/reset?t=abc#x"), "a.com");
        assert_eq!(strip_url("HTTPS://User:pw@Shop.Example.com:8443/a/b?q=1"), "shop.example.com");
        assert_eq!(strip_url("example.org/login"), "example.org");
        assert_eq!(strip_url("https://chat.example.com/invite/AbC123xyz"), "chat.example.com");
    }

    #[test]
    fn strip_url_garbage_is_empty() {
        assert_eq!(strip_url("not a url at all"), "");
        assert_eq!(strip_url("javascript:alert(1)"), "");
        assert_eq!(strip_url(""), "");
    }

    #[test]
    fn passkeys_never_reach_the_ai() {
        let conn = db::create_fresh().unwrap();
        let e = login(&conn, "Example", "quokka", "pw", "https://example.com");
        crate::passkey::store::insert(
            &conn,
            &e.id,
            &crate::passkey::store::NewPasskey {
                credential_id: b"CRED-ID-MARKER".to_vec(),
                rp_id: "rp-marker.example".into(),
                rp_name: Some("RP-NAME-MARKER".into()),
                user_handle: Some(b"HANDLE-MARKER".to_vec()),
                user_name: Some("USER-MARKER".into()),
                user_display_name: Some("DISPLAY-MARKER".into()),
                algorithm: crate::passkey::COSE_ES256,
                private_key: crate::passkey::new_es256().0,
                prf_secret: None,
                discoverable: true,
                created_at: None,
                hidden_at: None,
            },
            1,
        )
        .unwrap();
        let e = entries::get(&conn, &e.id).unwrap().unwrap();
        let all = VaultFlags { enabled: true, share_notes: true, share_logins: true };
        let dto = to_mcp_entry(&e, false, all, &key(1));
        assert!(!dto.has_passkey, "only the caller sets the flag");
        let json = serde_json::to_string(&dto).unwrap();
        for marker in ["MARKER", "rp-marker", "CRED", "HANDLE"] {
            assert!(!json.contains(marker), "{marker} leaked: {json}");
        }
        assert!(json.contains("\"has_passkey\":false"));
    }

    #[test]
    fn custom_url_field_needs_share_notes() {
        let conn = db::create_fresh().unwrap();
        let e = mk(&conn, "secure_note", "Hooks", None, vec![nf(None, "Webhook", "https://hooks.example.com/services/T1/B2/SECRET", false, "url")]);
        let off = serde_json::to_string(&to_mcp_entry(&e, false, NO_SHARE, &key(1))).unwrap();
        assert!(!off.contains("hooks.example.com"), "{off}");
        let on = to_mcp_entry(&e, false, SHARE, &key(1));
        assert_eq!(on.urls, vec!["hooks.example.com".to_string()]);
        let json = serde_json::to_string(&on).unwrap();
        assert!(!json.contains("SECRET"), "{json}");
    }

    #[test]
    fn strip_url_rejects_token_like_hosts() {
        assert_eq!(strip_url("ghp_abc123def456"), "");
        assert_eq!(strip_url("ABCD-EFGH-1234"), "");
        assert_eq!(strip_url("https://u:12/ss@h/"), "", "userinfo-looking junk must not pass through");
        assert_eq!(strip_url("http://localhost:3000/x"), "localhost");
        assert_eq!(strip_url("http://192.168.1.1/admin?x=1"), "192.168.1.1");
        assert_eq!(strip_url("https://[::1]:8080/a"), "[::1]");
        assert_eq!(strip_url("https://пример.рф/вход"), "пример.рф");
        assert_eq!(strip_url("https://xn--bcher-kva.de/ü"), "xn--bcher-kva.de", "the path does not decide the script");
        assert_eq!(strip_url("https://ü@xn--bcher-kva.de/a"), "xn--bcher-kva.de", "nor does the userinfo");
    }

    #[test]
    fn long_notes_are_capped_and_flagged() {
        let conn = db::create_fresh().unwrap();
        let big = "ж".repeat(MAX_TEXT_CHARS * 3);
        let e = mk(&conn, "secure_note", "Big", Some(&big), vec![nf(None, "Body", &big, false, "text")]);
        let dto = to_mcp_entry(&e, false, SHARE, &key(1));
        assert!(dto.truncated);
        assert_eq!(dto.notes.as_ref().unwrap().chars().count(), MAX_TEXT_CHARS);
        assert_eq!(dto.fields[0].value.as_ref().unwrap().chars().count(), MAX_TEXT_CHARS);
        let small = mk(&conn, "secure_note", "Small", Some("hi"), vec![]);
        assert!(!to_mcp_entry(&small, false, SHARE, &key(1)).truncated);
    }

    #[test]
    fn logins_shown_as_is_when_shared() {
        let conn = db::create_fresh().unwrap();
        let e = login(&conn, "Zoho", "askuksov", "pw-zoho-77", "https://accounts.zoho.eu");
        let mail = mk(&conn, "login", "Mail", None, vec![nf(None, "Email", "Hello@MarkFlow.fyi", false, "email")]);
        let show = VaultFlags { enabled: true, share_notes: false, share_logins: true };
        let dto = to_mcp_entry(&e, false, show, &key(1));
        assert_eq!(dto.login.as_deref(), Some("askuksov"));
        let json = serde_json::to_string(&dto).unwrap();
        assert!(!json.contains("pw-zoho-77"), "{json}");
        assert!(!json.contains("acct-"), "{json}");
        // A custom email field needs the notes switch too.
        assert_eq!(to_mcp_entry(&mail, false, show, &key(1)).login, None);
        let show_all = VaultFlags { enabled: true, share_notes: true, share_logins: true };
        assert_eq!(to_mcp_entry(&mail, false, show_all, &key(1)).login.as_deref(), Some("Hello@MarkFlow.fyi"));
        // Off: still pseudonyms.
        assert!(to_mcp_entry(&e, false, NO_SHARE, &key(1)).login.unwrap().starts_with("acct-"));
        // Searchable by login only when shown.
        assert!(search(&conn, "askuksov", NO_SHARE).unwrap().is_empty());
        assert_eq!(search(&conn, "askuksov", show).unwrap(), vec![e.id.clone()]);
    }

    #[test]
    fn card_notes_never_sent_even_when_shared() {
        let conn = db::create_fresh().unwrap();
        let e = mk(&conn, "card", "Visa", Some("PIN 4821"), vec![]);
        assert_eq!(to_mcp_entry(&e, false, SHARE, &key(1)).notes, None);
        assert!(search(&conn, "4821", SHARE).unwrap().is_empty());
    }

    #[test]
    fn wifi_custom_fields_follow_the_share_switch() {
        let conn = db::create_fresh().unwrap();
        let e = mk(
            &conn,
            "wifi",
            "Home",
            None,
            vec![
                nf(None, "Network name (SSID)", "MyHomeNet", false, "text"),
                nf(None, "Security", "WPA2", false, "text"),
                nf(None, "Router admin", "admin:hunter22", false, "text"),
            ],
        );
        let off = serde_json::to_string(&to_mcp_entry(&e, false, NO_SHARE, &key(1))).unwrap();
        assert!(off.contains("MyHomeNet") && off.contains("WPA2"), "{off}");
        assert!(!off.contains("hunter22"), "{off}");
        let on = serde_json::to_string(&to_mcp_entry(&e, false, SHARE, &key(1))).unwrap();
        assert!(on.contains("hunter22"), "{on}");
    }

    #[test]
    fn custom_email_field_is_not_a_login_unless_shared() {
        let conn = db::create_fresh().unwrap();
        let e = mk(&conn, "secure_note", "Recovery", None, vec![nf(None, "Backup email", "me@private.example", false, "email")]);
        assert_eq!(to_mcp_entry(&e, false, NO_SHARE, &key(1)).login, None);
        assert!(to_mcp_entry(&e, false, SHARE, &key(1)).login.is_some());
    }

    #[test]
    fn duplicates_use_only_the_entry_url_and_login() {
        let conn = db::create_fresh().unwrap();
        for t in ["A", "B"] {
            mk(
                &conn,
                "login",
                t,
                None,
                vec![
                    nf(Some("tpl_username"), "Username", "u", true, "text"),
                    nf(None, "Webhook", "https://hooks.private.example/x", false, "url"),
                    nf(Some("tpl_url"), "URL", "https://secret-host.example", true, "url"),
                ],
            );
        }
        let json = serde_json::to_string(&find_duplicates(&conn).unwrap()).unwrap();
        assert!(!json.contains("hooks.private.example"), "{json}");
        assert!(!json.contains("secret-host.example"), "{json}");
    }

    #[test]
    fn secret_and_otp_values_never_present() {
        let conn = db::create_fresh().unwrap();
        let e = mk(
            &conn,
            "login",
            "GitHub",
            None,
            vec![
                nf(Some("tpl_username"), "Username", "alice", false, "text"),
                nf(Some("tpl_password"), "Password", "hunter2-very-secret", true, "secret"),
                nf(None, "TOTP", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", false, "otp"),
            ],
        );
        let json = serde_json::to_string(&to_mcp_entry(&e, false, SHARE, &key(1))).unwrap();
        assert!(!json.contains("hunter2-very-secret"), "{json}");
        assert!(!json.contains("JBSWY3DPEHPK3PXP"), "{json}");
        // Names and types stay visible so the AI can tell "has TOTP".
        assert!(json.contains("\"TOTP\""), "{json}");
        assert!(json.contains("\"otp\""), "{json}");
    }

    #[test]
    fn protected_text_value_never_present() {
        let conn = db::create_fresh().unwrap();
        let e = mk(&conn, "secure_note", "Bank", None, vec![nf(None, "PIN", "73914", true, "text")]);
        let json = serde_json::to_string(&to_mcp_entry(&e, false, SHARE, &key(1))).unwrap();
        assert!(!json.contains("73914"), "{json}");
    }

    #[test]
    fn card_entry_has_no_values_even_with_share_notes() {
        let conn = db::create_fresh().unwrap();
        let e = mk(
            &conn,
            "card",
            "Visa",
            None,
            vec![
                nf(None, "Cardholder name", "JOHN Q PUBLIC", false, "text"),
                nf(None, "Card number", "4111111111111111", false, "text"),
                nf(None, "Expiry (MM/YY)", "12/29", false, "text"),
                nf(None, "Security code (CVV)", "123", true, "secret"),
            ],
        );
        let json = serde_json::to_string(&to_mcp_entry(&e, false, SHARE, &key(1))).unwrap();
        for v in ["4111111111111111", "JOHN Q PUBLIC", "12/29", "\"123\""] {
            assert!(!json.contains(v), "{v} leaked: {json}");
        }
    }

    #[test]
    fn notes_only_when_shared() {
        let conn = db::create_fresh().unwrap();
        let e = login(&conn, "Site", "u", "p", "https://s.com");
        assert_eq!(to_mcp_entry(&e, false, NO_SHARE, &key(1)).notes, None);
        assert_eq!(to_mcp_entry(&e, false, SHARE, &key(1)).notes.as_deref(), Some("my recovery phrase lives here"));
        // A secure note's body is a custom field: same toggle.
        let n = mk(&conn, "secure_note", "Note", None, vec![nf(None, "Note", "body text", false, "text")]);
        let off = serde_json::to_string(&to_mcp_entry(&n, false, NO_SHARE, &key(1))).unwrap();
        assert!(!off.contains("body text"), "{off}");
        let on = serde_json::to_string(&to_mcp_entry(&n, false, SHARE, &key(1))).unwrap();
        assert!(on.contains("body text"), "{on}");
    }

    #[test]
    fn ssh_key_sends_its_host_and_never_key_material() {
        let conn = db::create_fresh().unwrap();
        let e = mk(
            &conn,
            "ssh_key",
            "Deploy key",
            None,
            vec![
                nf(None, "Private key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n-----END", true, "text"),
                nf(None, "Public key", "ssh-ed25519 AAAAC3Nza-public-half", false, "text"),
                nf(None, "Fingerprint", "SHA256:fingerprint-value", false, "text"),
                nf(None, "Passphrase", "key-passphrase-1", true, "secret"),
                nf(None, "Host", "build.example.net", false, "text"),
                nf(None, "Comment", "ci@example.net", false, "text"),
            ],
        );
        for flags in [NO_SHARE, SHARE] {
            let json = serde_json::to_string(&to_mcp_entry(&e, false, flags, &key(1))).unwrap();
            assert!(json.contains("build.example.net"), "{json}");
            for secret in ["BEGIN OPENSSH", "AAAAC3Nza-public-half", "SHA256:fingerprint-value", "key-passphrase-1"] {
                assert!(!json.contains(secret), "{secret} leaked: {json}");
            }
        }
        let off = serde_json::to_string(&to_mcp_entry(&e, false, NO_SHARE, &key(1))).unwrap();
        assert!(!off.contains("ci@example.net"), "the comment follows the switch: {off}");

        // The account in a destination is a login: only the host goes out.
        let d = mk(&conn, "ssh_key", "Bastion", None, vec![nf(None, "Host", "deploy@Bastion.Example.net", false, "text")]);
        let json = serde_json::to_string(&to_mcp_entry(&d, false, NO_SHARE, &key(1))).unwrap();
        assert!(json.contains("bastion.example.net") && !json.contains("deploy"), "{json}");

        // A URL-typed field named Host stays on the URL path: host only.
        let u = mk(&conn, "ssh_key", "Portal", None, vec![nf(None, "Host", "https://portal.example.net/?invite=abc", false, "url")]);
        let json = serde_json::to_string(&to_mcp_entry(&u, false, NO_SHARE, &key(1))).unwrap();
        assert!(json.contains("portal.example.net") && !json.contains("invite"), "{json}");
        let on = serde_json::to_string(&to_mcp_entry(&e, false, SHARE, &key(1))).unwrap();
        assert!(on.contains("ci@example.net"), "{on}");
    }

    #[test]
    fn wifi_ssid_sent() {
        let conn = db::create_fresh().unwrap();
        let e = mk(
            &conn,
            "wifi",
            "Home",
            None,
            vec![
                nf(None, "Network name (SSID)", "MyHomeNet", false, "text"),
                nf(Some("tpl_password"), "Password", "wifi-pass-123", true, "secret"),
            ],
        );
        let json = serde_json::to_string(&to_mcp_entry(&e, false, NO_SHARE, &key(1))).unwrap();
        assert!(json.contains("MyHomeNet"), "{json}");
        assert!(!json.contains("wifi-pass-123"), "{json}");
    }

    #[test]
    fn login_and_url_are_transformed() {
        let conn = db::create_fresh().unwrap();
        let e = login(&conn, "Mail", "Me@Example.org", "pw-xyz-1", "https://mail.example.org/inbox?session=s3cr3t");
        let dto = to_mcp_entry(&e, true, NO_SHARE, &key(1));
        assert_eq!(dto.login.as_deref(), Some(key(1).email("me@example.org").as_str()));
        assert_eq!(dto.urls, vec!["mail.example.org".to_string()]);
        assert!(dto.has_attachments);
        let json = serde_json::to_string(&dto).unwrap();
        assert!(!json.contains("s3cr3t") && !json.contains("Me@Example.org"), "{json}");
        assert!(!json.contains("inbox"), "the path must not be sent either: {json}");
    }

    #[test]
    fn no_secret_substring_in_serialized_dto() {
        use rand::{distributions::Alphanumeric, Rng};
        let mut rng = rand::thread_rng();
        let conn = db::create_fresh().unwrap();
        let mut secrets: Vec<String> = Vec::new();
        let rnd = |rng: &mut rand::rngs::ThreadRng| -> String {
            (0..12).map(|_| rng.sample(Alphanumeric) as char).collect::<String>()
        };
        for i in 0..50 {
            let ty = ["login", "card", "secure_note", "wifi"][i % 4];
            let s1 = format!("S{}", rnd(&mut rng));
            let s2 = format!("O{}", rnd(&mut rng));
            let s3 = format!("P{}", rnd(&mut rng));
            let s4 = format!("C{}", rnd(&mut rng));
            secrets.extend([s1.clone(), s2.clone(), s3.clone()]);
            let mut fields = vec![
                nf(None, "secret", &s1, true, "secret"),
                nf(None, "otp", &s2, false, "otp"),
                nf(None, "protected text", &s3, true, "text"),
            ];
            if ty == "card" {
                secrets.push(s4.clone());
                fields.push(nf(None, "Card number", &s4, false, "text"));
            }
            let e = mk(&conn, ty, &format!("e{i}"), Some("n"), fields);
            let json = serde_json::to_string(&to_mcp_entry(&e, false, SHARE, &key(9))).unwrap();
            for s in &secrets {
                assert!(!json.contains(s.as_str()), "secret {s} leaked in {json}");
            }
        }
    }

    #[test]
    fn search_matches_title_and_host() {
        let conn = db::create_fresh().unwrap();
        let a = login(&conn, "Work Mail", "u", "p", "https://mail.corp.example/inbox");
        let b = login(&conn, "Shop", "u", "p", "https://shop.example.net");
        assert_eq!(search(&conn, "work", NO_SHARE).unwrap(), vec![a.id.clone()]);
        assert_eq!(search(&conn, "EXAMPLE.NET", NO_SHARE).unwrap(), vec![b.id.clone()]);
        assert!(search(&conn, "   ", NO_SHARE).unwrap().is_empty());
    }

    #[test]
    fn search_does_not_match_url_paths() {
        let conn = db::create_fresh().unwrap();
        let e = login(&conn, "Chat", "u", "p", "https://chat.example.com/invite/zq81Kx?ref=abc");
        assert!(search(&conn, "zq81kx", SHARE).unwrap().is_empty());
        assert!(search(&conn, "invite", SHARE).unwrap().is_empty());
        assert_eq!(search(&conn, "chat.example", SHARE).unwrap(), vec![e.id]);
    }

    #[test]
    fn search_matches_only_the_visible_prefix() {
        let conn = db::create_fresh().unwrap();
        let tail = format!("{}hidden-marker", "x".repeat(MAX_TEXT_CHARS));
        let head = format!("seen-marker{}", "x".repeat(MAX_TEXT_CHARS));
        mk(&conn, "secure_note", "A", Some(&tail), vec![]);
        mk(&conn, "secure_note", "B", None, vec![nf(None, "Body", &tail, false, "text")]);
        let c = mk(&conn, "secure_note", "C", Some(&head), vec![]);
        assert!(search(&conn, "hidden-marker", SHARE).unwrap().is_empty());
        assert_eq!(search(&conn, "seen-marker", SHARE).unwrap(), vec![c.id]);
    }

    #[test]
    fn long_login_and_url_are_capped_too() {
        let conn = db::create_fresh().unwrap();
        let user = "u".repeat(MAX_TEXT_CHARS + 10);
        let host = format!("{}.example.com", "h".repeat(MAX_TEXT_CHARS));
        let e = login(&conn, "Long", &user, "p", &format!("https://{host}/"));
        let show = VaultFlags { enabled: true, share_notes: false, share_logins: true };
        let dto = to_mcp_entry(&e, false, show, &key(1));
        assert!(dto.truncated);
        assert_eq!(dto.login.as_ref().unwrap().chars().count(), MAX_TEXT_CHARS);
        assert_eq!(dto.urls[0].chars().count(), MAX_TEXT_CHARS);
    }

    #[test]
    fn search_ignores_password_value() {
        let conn = db::create_fresh().unwrap();
        login(&conn, "Site", "alice", "zebra-unique-pass", "https://s.com");
        assert!(search(&conn, "zebra-unique", SHARE).unwrap().is_empty());
        // Raw logins are never searchable either (only pseudonyms leave the app).
        assert!(search(&conn, "alice", SHARE).unwrap().is_empty());
    }

    #[test]
    fn search_ignores_notes_unless_shared() {
        let conn = db::create_fresh().unwrap();
        let e = login(&conn, "Site", "u", "p", "https://s.com");
        assert!(search(&conn, "recovery phrase", NO_SHARE).unwrap().is_empty());
        assert_eq!(search(&conn, "recovery phrase", SHARE).unwrap(), vec![e.id]);
    }

    #[test]
    fn search_ignores_card_number_even_shared() {
        let conn = db::create_fresh().unwrap();
        mk(&conn, "card", "Visa", None, vec![nf(None, "Card number", "4111111111111111", false, "text")]);
        assert!(search(&conn, "4111", SHARE).unwrap().is_empty());
    }

    #[test]
    fn search_excludes_trash() {
        let conn = db::create_fresh().unwrap();
        let e = login(&conn, "Gone", "u", "p", "https://gone.com");
        entries::soft_delete(&conn, &e.id, db::now_unix()).unwrap();
        assert!(search(&conn, "gone", NO_SHARE).unwrap().is_empty());
    }

    #[test]
    fn duplicates_group_by_host_and_login() {
        let conn = db::create_fresh().unwrap();
        let a = login(&conn, "GH 1", "Alice", "p1", "https://github.com/login");
        let b = login(&conn, "GH 2", "alice ", "p2", "https://GitHub.com/");
        login(&conn, "GH other", "bob", "p1", "https://github.com");
        login(&conn, "Other host", "alice", "p1", "https://gitlab.com");
        let groups = find_duplicates(&conn).unwrap();
        assert_eq!(groups.len(), 1, "{groups:?}");
        let mut ids = groups[0].entry_ids.clone();
        ids.sort();
        let mut want = vec![a.id, b.id];
        want.sort();
        assert_eq!(ids, want);
        assert_eq!(groups[0].host, "github.com");
        assert!(!groups[0].same_password);
    }

    #[test]
    fn duplicates_need_a_visible_username() {
        let conn = db::create_fresh().unwrap();
        mk(&conn, "login", "No user", None, vec![nf(Some("tpl_url"), "URL", "https://x.com", false, "url")]);
        login(&conn, "Hidden user", "someone", "p", "https://x.com");
        conn.execute("UPDATE entry_fields SET is_protected = 1 WHERE template_id = 'tpl_username'", []).unwrap();
        login(&conn, "Empty 1", "", "p", "https://x.com");
        login(&conn, "Empty 2", "  ", "p", "https://x.com");
        assert!(find_duplicates(&conn).unwrap().is_empty());
    }

    #[test]
    fn duplicates_ignore_a_secret_typed_website_field() {
        let conn = db::create_fresh().unwrap();
        for t in ["A", "B"] {
            mk(
                &conn,
                "login",
                t,
                None,
                vec![
                    nf(Some("tpl_username"), "Username", "u", false, "text"),
                    nf(Some("tpl_url"), "URL", "https://hidden-host.example", false, "secret"),
                ],
            );
        }
        assert!(find_duplicates(&conn).unwrap().is_empty());
    }

    #[test]
    fn duplicates_same_password_flag() {
        let conn = db::create_fresh().unwrap();
        login(&conn, "A", "u", "same-pw", "https://x.com");
        login(&conn, "B", "u", "same-pw", "https://x.com/login");
        let groups = find_duplicates(&conn).unwrap();
        assert_eq!(groups.len(), 1);
        assert!(groups[0].same_password);
    }

    #[test]
    fn duplicates_skip_trash() {
        let conn = db::create_fresh().unwrap();
        login(&conn, "A", "u", "p", "https://x.com");
        let b = login(&conn, "B", "u", "p", "https://x.com");
        entries::soft_delete(&conn, &b.id, db::now_unix()).unwrap();
        assert!(find_duplicates(&conn).unwrap().is_empty());
    }

    #[test]
    fn duplicate_json_has_no_password() {
        let conn = db::create_fresh().unwrap();
        login(&conn, "A", "u", "dup-secret-77", "https://x.com");
        login(&conn, "B", "u", "dup-secret-77", "https://x.com");
        let json = serde_json::to_string(&find_duplicates(&conn).unwrap()).unwrap();
        assert!(!json.contains("dup-secret-77"), "{json}");
        assert!(!json.contains("\"u\""), "raw login must not appear: {json}");
    }

    #[test]
    fn ssh_host_keeps_only_the_host() {
        for (input, want) in [
            ("bastion.example.net", Some("bastion.example.net")),
            ("deploy@bastion.example.net", Some("bastion.example.net")),
            ("ssh://git@git.example.org:2222/", Some("git.example.org")),
            ("ops@10.0.0.7:22", Some("10.0.0.7")),
            ("admin@[2001:db8::1]:22", Some("2001:db8::1")),
            ("2001:db8::1", Some("2001:db8::1")),
            ("my-alias", Some("my-alias")),
            ("user@", None),
            ("two words", None),
        ] {
            assert_eq!(ssh_host(input).as_deref(), want, "{input}");
        }
    }
}
