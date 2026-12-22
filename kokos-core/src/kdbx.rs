//! One-time KeePass `.kdbx` import. The file is UNTRUSTED: every parse
//! failure maps to a typed `VaultError` token (never a panic), and the size is
//! capped before decryption. `open` lowers the `keepass` database into an owned
//! `KdbxTree` so the mapping/import code and its tests never touch `keepass`
//! types. Password-only; key-file DBs fail closed via `KdbxWrongPassword`.

use rusqlite::{params, Connection};

use crate::error::{Result, VaultError};
use crate::portable::{find_folder_by_name, ImportReport};

pub const MAX_KDBX_SIZE: usize = 50 * 1024 * 1024;

#[derive(Debug)]
pub struct KdbxTree {
    pub root: KdbxGroup,
}

#[derive(Debug)]
pub struct KdbxGroup {
    pub name: String,
    pub groups: Vec<KdbxGroup>,
    pub entries: Vec<KdbxEntry>,
}

pub struct KdbxEntry {
    pub title: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub totp_raw: Option<String>,
    /// KeePass field name `totp_raw` came from (e.g. "otp", "TOTP Seed").
    pub totp_key: Option<String>,
    pub custom: Vec<KdbxField>,
    pub binaries: Vec<KdbxBinary>,
    /// Attachments that cannot be imported: over `attachments::MAX_ATTACHMENT_SIZE`,
    /// or referring to nothing in the database; see `lower_binaries`.
    pub unread_binaries: usize,
    pub tags: Vec<String>,
}

impl std::fmt::Debug for KdbxEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdbxEntry")
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("url", &self.url)
            .field("notes", &self.notes.as_ref().map(|_| "<redacted>"))
            .field("totp_raw", &self.totp_raw.as_ref().map(|_| "<redacted>"))
            .field("custom", &self.custom)
            .field("binaries_count", &self.binaries.len())
            .field("unread_binaries", &self.unread_binaries)
            .field("tags", &self.tags)
            .finish()
    }
}

pub struct KdbxField {
    pub name: String,
    pub value: String,
    pub protected: bool,
}

impl std::fmt::Debug for KdbxField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdbxField")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .field("protected", &self.protected)
            .finish()
    }
}

/// An attached file. Its bytes may be secret (a key, a scan): wiped when
/// dropped, never printed.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct KdbxBinary {
    pub filename: String,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for KdbxBinary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdbxBinary")
            .field("filename", &self.filename)
            .field("size", &self.data.len())
            .finish()
    }
}

/// Most bytes one open may decompress: the payload and every gzip-compressed
/// KDBX3 attachment together. Each of them alone stays under it too.
const MAX_KDBX_INFLATE: u64 = 1024 * 1024 * 1024;

pub fn open(bytes: &[u8], password: &str) -> Result<KdbxTree> {
    open_with_inflate_limit(bytes, password, MAX_KDBX_INFLATE)
}

fn open_with_inflate_limit(bytes: &[u8], password: &str, inflate_limit: u64) -> Result<KdbxTree> {
    if bytes.len() > MAX_KDBX_SIZE {
        return Err(VaultError::KdbxTooLarge);
    }
    use keepass::{Database, DatabaseKey};
    let key = DatabaseKey::new().with_password(password);
    let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Database::parse_with_inflate_limit(bytes, key, inflate_limit)
    }));
    let db = match opened {
        Ok(Ok(db)) => db,
        Ok(Err(e)) => return Err(map_open_err(e)),
        Err(_) => return Err(VaultError::KdbxCorrupt),
    };
    let recycle = db.meta.recyclebin_uuid.filter(|u| !u.is_nil());
    Ok(KdbxTree {
        root: lower_group(&db.root, recycle.as_ref(), &Pool::new(&db)),
    })
}

fn map_open_err(e: keepass::error::DatabaseOpenError) -> VaultError {
    use keepass::error::{
        DatabaseIntegrityError, DatabaseKeyError, DatabaseOpenError as E, KdfConfigError,
    };
    match e {
        E::Key(DatabaseKeyError::IncorrectKey) => VaultError::KdbxWrongPassword,
        E::UnsupportedVersion => VaultError::KdbxUnsupported,
        E::DatabaseIntegrity(DatabaseIntegrityError::KdfSettings(
            KdfConfigError::KdfCostTooHigh,
        )) => VaultError::KdbxUnsupported,
        _ => VaultError::KdbxCorrupt,
    }
}

/// Most attachment bytes copied out of one database. Entries may all refer to
/// the same large file, and each gets its own copy: past this, the rest are
/// counted as not imported instead of filling memory.
const MAX_KDBX_ATTACHMENT_TOTAL: usize = 512 * 1024 * 1024;

/// The database's attachment pool, which entries refer to by `Ref`: the inner
/// header attachments (KDBX4, by position) or `Meta/Binaries` (KDBX3, by `ID`).
struct Pool<'a> {
    db: &'a keepass::Database,
    /// Bytes handed out so far, against `MAX_KDBX_ATTACHMENT_TOTAL`.
    copied: std::cell::Cell<usize>,
}

impl<'a> Pool<'a> {
    fn new(db: &'a keepass::Database) -> Self {
        Self { db, copied: std::cell::Cell::new(0) }
    }

    /// A copy of the file `identifier` refers to, when it exists, fits
    /// `attachments::MAX_ATTACHMENT_SIZE` and the total budget.
    fn copy(&self, identifier: &str) -> Option<Vec<u8>> {
        let data = self.get(identifier)?;
        let total = self.copied.get().checked_add(data.len())?;
        if data.len() > crate::attachments::MAX_ATTACHMENT_SIZE || total > MAX_KDBX_ATTACHMENT_TOTAL {
            return None;
        }
        self.copied.set(total);
        Some(data.to_vec())
    }

    fn get(&self, identifier: &str) -> Option<&'a [u8]> {
        let db = self.db;
        if !db.header_attachments.is_empty() {
            let i: usize = identifier.trim().parse().ok()?;
            return db.header_attachments.get(i).map(|a| a.content.as_slice());
        }
        db.meta
            .binaries
            .binaries
            .iter()
            .find(|b| b.identifier.as_deref() == Some(identifier))
            .map(|b| b.content.as_slice())
    }
}

fn lower_group(g: &keepass::db::Group, recycle: Option<&uuid::Uuid>, pool: &Pool) -> KdbxGroup {
    use keepass::db::Node;
    let mut groups = Vec::new();
    let mut entries = Vec::new();
    for node in &g.children {
        match node {
            Node::Group(child) => {
                if recycle == Some(&child.uuid) {
                    continue;
                }
                groups.push(lower_group(child, recycle, pool));
            }
            Node::Entry(e) => entries.push(lower_entry(e, pool)),
        }
    }
    KdbxGroup {
        name: g.name.clone(),
        groups,
        entries,
    }
}

fn lower_entry(e: &keepass::db::Entry, pool: &Pool) -> KdbxEntry {
    let title = field_str(e, "Title").unwrap_or_default();
    let username = field_str(e, "UserName");
    let password = field_str(e, "Password");
    let url = field_str(e, "URL");
    let notes = field_str(e, "Notes");
    let (totp_key, totp_raw) = match [
        "otp",
        "TOTP Seed",
        "TimeOtp-Secret-Base32",
        "TimeOtp-Secret",
    ]
    .iter()
    // A blank seed key must not shadow a populated alias after it.
    .find_map(|k| {
        field_str(e, k)
            .filter(|v| !v.trim().is_empty())
            .map(|v| (k.to_string(), v))
    })
    {
        Some((k, v)) => (Some(k), Some(v)),
        None => (None, None),
    };
    const STD: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];
    let mut custom = Vec::new();
    for (name, value) in &e.fields {
        // Only the picked seed key is consumed; other seed keys stay custom.
        if STD.contains(&name.as_str()) || totp_key.as_deref() == Some(name.as_str()) {
            continue;
        }
        if let Some(v) = value_str(value) {
            custom.push(KdbxField {
                name: name.clone(),
                value: v,
                protected: is_protected(value),
            });
        }
    }
    // `fields` is a HashMap: sort so custom field order is stable per import.
    custom.sort_by(|a, b| a.name.cmp(&b.name));
    let tags = e
        .tags
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    let (binaries, unread_binaries) = lower_binaries(e, pool);
    KdbxEntry {
        title,
        username,
        password,
        url,
        notes,
        totp_raw,
        totp_key,
        custom,
        binaries,
        unread_binaries,
        tags,
    }
}

/// The string content of a field (Unprotected/Protected), `None` if absent or
/// a raw byte value.
fn field_str(e: &keepass::db::Entry, key: &str) -> Option<String> {
    e.fields.get(key).and_then(value_str)
}

/// String content for Unprotected/Protected, `None` for `Value::Bytes`.
fn value_str(v: &keepass::db::Value) -> Option<String> {
    use keepass::db::Value;
    match v {
        Value::Unprotected(s) => Some(s.clone()),
        Value::Protected(p) => std::str::from_utf8(p.unsecure()).ok().map(str::to_string),
        Value::Bytes(_) => None,
    }
}

fn is_protected(v: &keepass::db::Value) -> bool {
    matches!(v, keepass::db::Value::Protected(_))
}

/// The entry's own attachments (not its history's) with their bytes, and how
/// many cannot be imported: over `attachments::MAX_ATTACHMENT_SIZE` or the
/// pool's total budget (not copied), or referring to nothing in the pool. The vendored keepass keeps
/// the references upstream drops (`Entry::binaries`).
fn lower_binaries(e: &keepass::db::Entry, pool: &Pool) -> (Vec<KdbxBinary>, usize) {
    let mut out = Vec::new();
    let mut unread = 0;
    for r in &e.binaries {
        match pool.copy(&r.identifier) {
            Some(data) => {
                let name = r.filename.trim();
                let filename = if name.is_empty() { "attachment".to_string() } else { name.to_string() };
                out.push(KdbxBinary { filename, data });
            }
            None => unread += 1,
        }
    }
    (out, unread)
}

/// Additive merge of a parsed `.kdbx` tree into the OPEN vault. Mirrors
/// `portable::import`'s machinery: one outer transaction, fresh uuid per
/// entry/field, INSERT-only, existing rows untouched. Never writes
/// `nmh_grants` -- a supplied file must never inject a grant.
pub fn import(conn: &Connection, tree: &KdbxTree, now: i64) -> Result<ImportReport> {
    let mut rep = ImportReport::default();
    let tx = conn.unchecked_transaction()?;
    let fts = crate::db::fts::suspend(&tx, row_count(&tree.root))?;
    import_group(&tx, &tree.root, Some("root"), Some("root"), now, &mut rep)?;
    fts.resume(&tx)?;
    tx.commit()?;
    Ok(rep)
}

/// Entries plus at least the fields they bring (a login has about three more).
fn row_count(g: &KdbxGroup) -> usize {
    g.entries.iter().map(|e| 4 + e.custom.len()).sum::<usize>() + g.groups.iter().map(row_count).sum::<usize>()
}

fn import_group(
    tx: &Connection,
    g: &KdbxGroup,
    entry_folder: Option<&str>,
    child_parent: Option<&str>,
    now: i64,
    rep: &mut ImportReport,
) -> Result<()> {
    for e in &g.entries {
        import_entry(tx, e, entry_folder, now, rep)?;
    }
    for child in &g.groups {
        let fid = match find_folder_by_name(tx, child_parent, &child.name)? {
            Some(id) => id,
            None => {
                let f = crate::folders::create(tx, &child.name, child_parent, now)?;
                rep.folders_new += 1;
                f.id
            }
        };
        import_group(tx, child, Some(&fid), Some(&fid), now, rep)?;
    }
    Ok(())
}

fn ensure_tag(tx: &Connection, name: &str, rep: &mut ImportReport) -> Result<Option<String>> {
    let name = name.trim();
    if name.is_empty() || name == crate::tags::FAVORITE_TAG {
        return Ok(None);
    }
    use rusqlite::OptionalExtension;
    let existing: Option<String> = tx
        .query_row("SELECT id FROM tags WHERE name = ?1", [name], |r| r.get(0))
        .optional()?;
    let id = match existing {
        Some(id) => id,
        None => {
            let created = crate::tags::create(tx, name, None)?;
            rep.tags_new += 1;
            created.id
        }
    };
    Ok(Some(id))
}

/// KeePassXC's passkey attributes (`KPEX_PASSKEY_*`).
const KPEX_PREFIX: &str = "KPEX_PASSKEY_";

/// The base64 body of a PEM block, decoded.
fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    crate::passkey::from_b64u(&body.replace('+', "-").replace('/', "_"))
}

/// A KeePassXC passkey from an entry's attributes, if it is one Kokos can use.
fn kpex_passkey(e: &KdbxEntry) -> Option<crate::passkey::store::NewPasskey> {
    let attr = |name: &str| {
        e.custom
            .iter()
            .find(|c| c.name == format!("{KPEX_PREFIX}{name}"))
            .map(|c| c.value.trim())
            .filter(|v| !v.is_empty())
    };
    let b64 = |v: &str| crate::passkey::from_b64u(&v.replace('+', "-").replace('/', "_"));
    let key = pem_der(attr("PRIVATE_KEY_PEM")?)?;
    Some(crate::passkey::store::NewPasskey {
        credential_id: b64(attr("CREDENTIAL_ID")?)?,
        rp_id: attr("RELYING_PARTY")?.to_string(),
        rp_name: None,
        user_handle: attr("USER_HANDLE").and_then(b64).filter(|h| !h.is_empty()),
        user_name: attr("USERNAME").map(str::to_string),
        user_display_name: None,
        // KeePassXC names no algorithm: the key says which (ES256 or EdDSA).
        algorithm: crate::passkey::alg_of_key(&key).unwrap_or(crate::passkey::COSE_ES256),
        private_key: zeroize::Zeroizing::new(key),
        prf_secret: None,
        discoverable: true,
        created_at: None,
        hidden_at: None,
    })
}

fn import_entry(
    tx: &Connection,
    e: &KdbxEntry,
    folder: Option<&str>,
    now: i64,
    rep: &mut ImportReport,
) -> Result<()> {
    let entry_id = uuid::Uuid::new_v4().to_string();
    tx.execute(
        "INSERT INTO entries (id, folder_id, title, notes, is_favorite, is_deleted, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, 0, 0, ?5, ?5)",
        params![entry_id, folder, e.title, e.notes, now],
    )?;
    let mut sort: i64 = 0;
    if let Some(v) = &e.username {
        insert_field(
            tx,
            &entry_id,
            Some("tpl_username"),
            "Username",
            v,
            false,
            "text",
            &mut sort,
        )?;
    }
    if let Some(v) = &e.password {
        insert_field(
            tx,
            &entry_id,
            Some("tpl_password"),
            "Password",
            v,
            true,
            "secret",
            &mut sort,
        )?;
    }
    if let Some(v) = &e.url {
        insert_field(
            tx,
            &entry_id,
            Some("tpl_url"),
            "URL",
            v,
            false,
            "url",
            &mut sort,
        )?;
    }
    if let Some(raw) = &e.totp_raw {
        if let Some(uri) = totp_uri(&e.title, raw) {
            insert_field(
                tx,
                &entry_id,
                Some("tpl_totp"),
                "TOTP",
                &uri,
                true,
                "otp",
                &mut sort,
            )?;
        } else {
            // Unparseable seed: keep it verbatim rather than drop it.
            insert_field(
                tx,
                &entry_id,
                None,
                e.totp_key.as_deref().unwrap_or("TOTP Seed"),
                raw,
                true,
                "secret",
                &mut sort,
            )?;
        }
    }
    // A passkey KeePassXC keeps in attributes goes to the passkey table; its
    // attributes then stay out of the fields. One Kokos cannot use (EdDSA, a
    // damaged key) keeps them as fields, so nothing is lost.
    let has_kpex = e.custom.iter().any(|c| c.name.starts_with(KPEX_PREFIX));
    let passkey_stored = if has_kpex {
        let stored = match kpex_passkey(e) {
            Some(p) => match crate::passkey::store::insert(tx, &entry_id, &p, now) {
                Ok(Some(_)) => Some(true),
                // Leaving the attributes out loses nothing only when a live
                // entry holds this very key; another key under the same id
                // keeps them as protected fields.
                Ok(None) if crate::passkey::store::holds_same(tx, &p.rp_id, &p.credential_id, &p.private_key)? => {
                    Some(false)
                }
                Ok(None) => None,
                Err(VaultError::PasskeyInvalid) => None,
                Err(err) => return Err(err),
            },
            None => None,
        };
        match stored {
            Some(true) => rep.passkeys += 1,
            _ => rep.passkeys_skipped += 1,
        }
        stored.is_some()
    } else {
        false
    };
    for c in &e.custom {
        let kpex = c.name.starts_with(KPEX_PREFIX);
        if passkey_stored && kpex {
            continue;
        }
        // A passkey Kokos cannot use stays as fields; its attributes are
        // protected whatever the file says, the private key above all. Typed as
        // text, not secret: they are not passwords, so the health scan and the
        // breach check must never read them.
        if kpex {
            insert_field(tx, &entry_id, None, &c.name, &c.value, true, "text", &mut sort)?;
            continue;
        }
        let lname = c.name.to_lowercase();
        if lname == "email" || lname == "e-mail" {
            insert_field(
                tx,
                &entry_id,
                Some("tpl_email"),
                &c.name,
                &c.value,
                c.protected,
                "email",
                &mut sort,
            )?;
        } else {
            let ft = if c.protected { "secret" } else { "text" };
            insert_field(
                tx,
                &entry_id,
                None,
                &c.name,
                &c.value,
                c.protected,
                ft,
                &mut sort,
            )?;
        }
    }
    rep.skipped_attachments =
        rep.skipped_attachments.saturating_add(u32::try_from(e.unread_binaries).unwrap_or(u32::MAX));
    for b in &e.binaries {
        match crate::attachments::add(tx, &entry_id, &b.filename, None, &b.data, now) {
            Ok(_) => {}
            Err(VaultError::AttachmentTooLarge) => rep.skipped_attachments = rep.skipped_attachments.saturating_add(1),
            Err(err) => return Err(err),
        }
    }
    for tag_name in &e.tags {
        if let Some(tag_id) = ensure_tag(tx, tag_name, rep)? {
            tx.execute(
                "INSERT OR IGNORE INTO entry_tags (entry_id, tag_id) VALUES (?1, ?2)",
                params![entry_id, tag_id],
            )?;
        }
    }
    rep.entries += 1;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn insert_field(
    tx: &Connection,
    entry_id: &str,
    template_id: Option<&str>,
    name: &str,
    value: &str,
    is_protected: bool,
    field_type: &str,
    sort: &mut i64,
) -> Result<()> {
    tx.execute(
        "INSERT INTO entry_fields (id, entry_id, template_id, name, value, is_protected, field_type, sort_order)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            uuid::Uuid::new_v4().to_string(),
            entry_id,
            template_id,
            name,
            value,
            is_protected as i64,
            field_type,
            *sort
        ],
    )?;
    *sort += 1;
    Ok(())
}

pub(crate) fn totp_uri(title: &str, raw: &str) -> Option<String> {
    let candidate = if raw.trim_start().starts_with("otpauth://") {
        raw.trim().to_string()
    } else {
        let label: String = title.chars().filter(|c| c.is_alphanumeric()).collect();
        let label = if label.is_empty() {
            "Account".to_string()
        } else {
            label
        };
        // The seed lands in a URI query unescaped: only a valid bare seed
        // (no `&`, `%`, `#`, ...) may, so it cannot smuggle in parameters.
        crate::totp::parse(raw.trim()).ok()?;
        format!("otpauth://totp/{}?secret={}", label, raw.trim())
    };
    crate::totp::parse(&candidate).ok().map(|_| candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    fn entry(title: &str) -> KdbxEntry {
        KdbxEntry {
            title: title.into(),
            username: None,
            password: None,
            url: None,
            notes: None,
            totp_raw: None,
            totp_key: None,
            custom: vec![],
            binaries: vec![],
            unread_binaries: 0,
            tags: vec![],
        }
    }
    fn one(root_entries: Vec<KdbxEntry>, groups: Vec<KdbxGroup>) -> KdbxTree {
        KdbxTree {
            root: KdbxGroup {
                name: "Root".into(),
                groups,
                entries: root_entries,
            },
        }
    }

    #[test]
    fn import_maps_standard_fields() {
        let conn = db::create_fresh().unwrap();
        let mut e = entry("GitHub");
        e.username = Some("me".into());
        e.password = Some("s3cr3t".into());
        e.url = Some("https://github.com".into());
        e.notes = Some("hello".into());
        let rep = import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        assert_eq!(rep.entries, 1);
        let (title, notes, folder): (String, Option<String>, Option<String>) = conn
            .query_row("SELECT title, notes, folder_id FROM entries", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(title, "GitHub");
        assert_eq!(notes.as_deref(), Some("hello"));
        assert_eq!(folder.as_deref(), Some("root"));
        let pw: (String, String, i64) = conn
            .query_row(
                "SELECT template_id, field_type, is_protected FROM entry_fields WHERE name='Password'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(pw, ("tpl_password".into(), "secret".into(), 1));
    }

    #[test]
    fn import_builds_totp_uri_from_seed() {
        let conn = db::create_fresh().unwrap();
        let mut e = entry("MFA");
        e.totp_raw = Some("JBSWY3DPEHPK3PXP".into());
        import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        let (tpl, ft, val): (String, String, String) = conn
            .query_row(
                "SELECT template_id, field_type, value FROM entry_fields WHERE name='TOTP'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(tpl, "tpl_totp");
        assert_eq!(ft, "otp");
        assert!(val.starts_with("otpauth://totp/"));
        assert!(crate::totp::parse(&val).is_ok());
    }

    fn kpex_fields(key_pem: &str, cred: &str) -> Vec<KdbxField> {
        let f = |name: &str, value: &str, protected: bool| KdbxField {
            name: format!("KPEX_PASSKEY_{name}"),
            value: value.into(),
            protected,
        };
        vec![
            f("CREDENTIAL_ID", cred, false),
            f("PRIVATE_KEY_PEM", key_pem, true),
            f("RELYING_PARTY", "forum.example", false),
            f("USERNAME", "quokka", false),
            f("USER_HANDLE", "AQID", false),
        ]
    }

    fn pem_of(der: &[u8]) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", lines.join("\n"))
    }

    #[test]
    fn keepassxc_passkey_goes_to_the_passkey_table() {
        let conn = db::create_fresh().unwrap();
        let (key, _, _) = crate::passkey::new_es256();
        let mut e = entry("Forum");
        e.custom = kpex_fields(&pem_of(&key), "AAECAwQFBgcICQoLDA0ODw");
        e.custom.push(KdbxField { name: "Recovery".into(), value: "note".into(), protected: false });
        let rep = import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        assert_eq!((rep.passkeys, rep.passkeys_skipped), (1, 0));
        let stored = crate::passkey::store::list_for_rp(&conn, "forum.example").unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].credential_id, (0u8..16).collect::<Vec<u8>>());
        assert_eq!(stored[0].user_name.as_deref(), Some("quokka"));
        assert_eq!(crate::passkey::store::private_key(&conn, &stored[0].id).unwrap().unwrap().as_slice(), key.as_slice());
        let kpex: i64 = conn
            .query_row("SELECT count(*) FROM entry_fields WHERE name LIKE 'KPEX_PASSKEY_%'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kpex, 0, "the attributes do not stay as fields");
        let other: i64 = conn.query_row("SELECT count(*) FROM entry_fields WHERE name = 'Recovery'", [], |r| r.get(0)).unwrap();
        assert_eq!(other, 1);
    }

    #[test]
    fn keepassxc_eddsa_passkey_is_imported_as_eddsa() {
        let conn = db::create_fresh().unwrap();
        let (key, _, _) = crate::passkey::new_ed25519();
        let mut e = entry("Forum");
        e.custom = kpex_fields(&pem_of(&key), "AAECAwQFBgcICQoLDA0ODw");
        let rep = import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        assert_eq!((rep.passkeys, rep.passkeys_skipped), (1, 0));
        let stored = crate::passkey::store::list_for_rp(&conn, "forum.example").unwrap();
        assert_eq!(stored[0].algorithm, crate::passkey::COSE_EDDSA);
        assert_eq!(crate::passkey::store::private_key(&conn, &stored[0].id).unwrap().unwrap().as_slice(), key.as_slice());
    }

    #[test]
    fn an_unusable_keepassxc_passkey_stays_as_fields() {
        let conn = db::create_fresh().unwrap();
        let mut e = entry("Forum");
        e.custom = kpex_fields("-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----", "AAEC");
        let rep = import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        assert_eq!((rep.passkeys, rep.passkeys_skipped), (0, 1));
        let kpex: i64 = conn
            .query_row(
                "SELECT count(*) FROM entry_fields WHERE name LIKE 'KPEX_PASSKEY_%' AND is_protected = 1 AND field_type = 'text'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kpex, 5, "kept, and every attribute protected");
        assert!(crate::hibp::scan_queries(&conn).unwrap().iter().all(|q| q.entry_id.is_empty()), "never sent to the breach check");
    }

    #[test]
    fn a_clashing_keepassxc_passkey_keeps_its_fields() {
        let conn = db::create_fresh().unwrap();
        let (key, _, _) = crate::passkey::new_es256();
        let (other, _, _) = crate::passkey::new_es256();
        let forum = |k: &[u8]| {
            let mut e = entry("Forum");
            e.custom = kpex_fields(&pem_of(k), "AAECAwQFBgcICQoLDA0ODw");
            e
        };
        import(&conn, &one(vec![forum(&key)], vec![]), 1_000).unwrap();
        // Same id, another key: kept as protected fields.
        import(&conn, &one(vec![forum(&other)], vec![]), 2_000).unwrap();
        let kpex = |c: &Connection| -> i64 {
            c.query_row("SELECT count(*) FROM entry_fields WHERE name LIKE 'KPEX_PASSKEY_%' AND is_protected = 1", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(kpex(&conn), 5);
        // The holder is in the Trash: the new entry takes the passkey.
        conn.execute("UPDATE entries SET is_deleted = 1", []).unwrap();
        let rep = import(&conn, &one(vec![forum(&key)], vec![]), 3_000).unwrap();
        assert_eq!((rep.passkeys, kpex(&conn)), (1, 5));
    }

    #[test]
    fn a_keepassxc_passkey_already_in_the_vault_leaves_no_fields() {
        let conn = db::create_fresh().unwrap();
        let (key, _, _) = crate::passkey::new_es256();
        let pem = pem_of(&key);
        let forum = || {
            let mut e = entry("Forum");
            e.custom = kpex_fields(&pem, "AAECAwQFBgcICQoLDA0ODw");
            e
        };
        import(&conn, &one(vec![forum()], vec![]), 1_000).unwrap();
        let rep = import(&conn, &one(vec![forum()], vec![]), 2_000).unwrap();
        assert_eq!((rep.passkeys, rep.passkeys_skipped), (0, 1));
        let kpex: i64 = conn
            .query_row("SELECT count(*) FROM entry_fields WHERE name LIKE 'KPEX_PASSKEY_%'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kpex, 0);
    }

    #[test]
    fn import_maps_custom_email_and_protected() {
        let conn = db::create_fresh().unwrap();
        let mut e = entry("Acct");
        e.custom = vec![
            KdbxField {
                name: "Email".into(),
                value: "a@b.com".into(),
                protected: false,
            },
            KdbxField {
                name: "Recovery".into(),
                value: "note".into(),
                protected: false,
            },
            KdbxField {
                name: "Backup Code".into(),
                value: "xyz".into(),
                protected: true,
            },
        ];
        import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        let email: (Option<String>, String) = conn
            .query_row(
                "SELECT template_id, field_type FROM entry_fields WHERE name='Email'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(email, (Some("tpl_email".into()), "email".into()));
        let rec: (Option<String>, String) = conn
            .query_row(
                "SELECT template_id, field_type FROM entry_fields WHERE name='Recovery'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(rec, (None, "text".into()));
        let bkp: (Option<String>, String, i64) = conn
            .query_row(
                "SELECT template_id, field_type, is_protected FROM entry_fields WHERE name='Backup Code'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(bkp, (None, "secret".into(), 1));
    }

    #[test]
    fn import_nests_folders_and_dedupes() {
        let conn = db::create_fresh().unwrap();
        let inner = KdbxGroup {
            name: "Sub".into(),
            groups: vec![],
            entries: vec![entry("A"), entry("B")],
        };
        let outer = KdbxGroup {
            name: "Work".into(),
            groups: vec![inner],
            entries: vec![],
        };
        let tree = one(
            vec![],
            vec![
                outer,
                KdbxGroup {
                    name: "Work".into(),
                    groups: vec![],
                    entries: vec![entry("C")],
                },
            ],
        );
        import(&conn, &tree, 1_000).unwrap();
        let work_folders: i64 = conn
            .query_row("SELECT count(*) FROM folders WHERE name='Work'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(work_folders, 1);
        let sub_parent: String = conn
            .query_row("SELECT parent_id FROM folders WHERE name='Sub'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let work_id: String = conn
            .query_row("SELECT id FROM folders WHERE name='Work'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sub_parent, work_id);
    }

    #[test]
    fn import_binary_added_and_oversized_skipped() {
        let conn = db::create_fresh().unwrap();
        let mut ok = entry("HasFile");
        ok.binaries = vec![KdbxBinary {
            filename: "a.txt".into(),
            data: vec![1, 2, 3],
        }];
        let mut big = entry("TooBig");
        big.binaries = vec![KdbxBinary {
            filename: "big.bin".into(),
            data: vec![0u8; crate::attachments::MAX_ATTACHMENT_SIZE + 1],
        }];
        let rep = import(&conn, &one(vec![ok, big], vec![]), 1_000).unwrap();
        assert_eq!(rep.skipped_attachments, 1);
        let n: i64 = conn
            .query_row("SELECT count(*) FROM attachments", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn import_counts_attachments_the_parser_could_not_read() {
        let conn = db::create_fresh().unwrap();
        let mut two = entry("Two");
        two.unread_binaries = 2;
        let mut big = entry("One and one too big");
        big.unread_binaries = 1;
        big.binaries = vec![KdbxBinary {
            filename: "big.bin".into(),
            data: vec![0u8; crate::attachments::MAX_ATTACHMENT_SIZE + 1],
        }];
        let rep = import(&conn, &one(vec![two, big, entry("None")], vec![]), 1_000).unwrap();
        assert_eq!(rep.entries, 3);
        assert_eq!(rep.skipped_attachments, 4);
    }

    #[test]
    fn lower_entry_reads_own_attachments_but_not_those_in_history() {
        use keepass::db::{BinaryRef, Entry, HeaderAttachment, History};
        let r = |name: &str, id: &str| BinaryRef { filename: name.into(), identifier: id.into() };
        let mut db = keepass::Database::new(Default::default());
        db.header_attachments = vec![
            HeaderAttachment { flags: 1, content: vec![1, 2, 3] },
            HeaderAttachment { flags: 0, content: vec![0u8; crate::attachments::MAX_ATTACHMENT_SIZE + 1] },
        ];
        let pool = Pool::new(&db);
        let mut old = Entry::new();
        old.binaries = vec![r("old.txt", "0")];
        let mut e = Entry::new();
        e.binaries = vec![r("a.txt", "0"), r("big.bin", "1"), r("gone.bin", "7"), r(" ", "0")];
        e.history = Some(History { entries: vec![old] });
        let low = lower_entry(&e, &pool);
        let names: Vec<&str> = low.binaries.iter().map(|b| b.filename.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "attachment"]);
        assert_eq!(low.binaries[0].data, vec![1, 2, 3]);
        assert_eq!(low.unread_binaries, 2);
        assert_eq!(lower_entry(&Entry::new(), &pool).unread_binaries, 0);
    }

    #[test]
    fn kdbx3_attachments_are_found_by_id() {
        use keepass::db::{BinaryAttachment, BinaryRef, Entry};
        let mut db = keepass::Database::new(Default::default());
        db.meta.binaries.binaries = vec![
            BinaryAttachment { identifier: Some("4".into()), compressed: false, content: b"four".to_vec() },
            BinaryAttachment { identifier: Some("5".into()), compressed: true, content: b"five".to_vec() },
        ];
        let mut e = Entry::new();
        e.binaries = vec![BinaryRef { filename: "f.txt".into(), identifier: "5".into() }];
        let low = lower_entry(&e, &Pool::new(&db));
        assert_eq!(low.binaries[0].data, b"five");
    }

    #[test]
    fn attachment_copies_stop_at_the_total_budget() {
        use keepass::db::HeaderAttachment;
        let mut db = keepass::Database::new(Default::default());
        db.header_attachments = vec![HeaderAttachment { flags: 0, content: vec![7u8; 10] }];
        let pool = Pool::new(&db);
        pool.copied.set(MAX_KDBX_ATTACHMENT_TOTAL - 15);
        assert!(pool.copy("0").is_some());
        assert!(pool.copy("0").is_none(), "a second copy would pass the budget");
        assert!(pool.copy("x").is_none());
    }

    #[test]
    fn compressed_kdbx3_attachments_share_one_inflate_budget() {
        use keepass::db::{BinaryAttachment, Entry, Node, Value};
        use keepass::{Database, DatabaseKey};
        const MIB: usize = 1024 * 1024;
        let mut db = Database::new(Default::default());
        // Each one inflates to 1 MiB from about a kilobyte of gzip.
        db.meta.binaries.binaries = (0..4)
            .map(|i| BinaryAttachment {
                identifier: Some(i.to_string()),
                compressed: true,
                content: vec![0u8; MIB],
            })
            .collect();
        let mut e = Entry::new();
        e.fields.insert("Title".into(), Value::Unprotected("Bombs".into()));
        db.root.children.push(Node::Entry(e));
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password("pw")).unwrap();
        assert!(out.len() < MIB, "the file itself stays small");

        // Each attachment fits under the limit alone, and so would two; all
        // four together do not.
        assert!(matches!(
            open_with_inflate_limit(&out, "pw", (2 * MIB + MIB / 2) as u64),
            Err(VaultError::KdbxCorrupt)
        ));
        let tree = open_with_inflate_limit(&out, "pw", 8 * MIB as u64).unwrap();
        assert_eq!(tree.root.entries.len(), 1);
    }

    #[test]
    fn open_and_import_keep_attachments() {
        use keepass::db::{BinaryRef, Entry, HeaderAttachment, Node, Value};
        use keepass::{Database, DatabaseKey};
        let mut db = Database::new(Default::default());
        db.header_attachments = vec![HeaderAttachment { flags: 1, content: b"hello".to_vec() }];
        let mut e = Entry::new();
        e.fields.insert("Title".into(), Value::Unprotected("With file".into()));
        e.binaries = vec![
            BinaryRef { filename: "hello.txt".into(), identifier: "0".into() },
            BinaryRef { filename: "lost.txt".into(), identifier: "3".into() },
        ];
        db.root.children.push(Node::Entry(e));
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password("pw")).unwrap();

        let tree = open(&out, "pw").unwrap();
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &tree, 1_000).unwrap();
        assert_eq!((rep.entries, rep.skipped_attachments), (1, 1));
        let (name, data): (String, Vec<u8>) = conn
            .query_row("SELECT filename, data FROM attachments", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!((name.as_str(), data.as_slice()), ("hello.txt", &b"hello"[..]));
    }

    #[test]
    fn import_is_additive_and_never_touches_nmh_grants() {
        let conn = db::create_fresh().unwrap();
        let pre = crate::entries::create(
            &conn,
            crate::entries::NewEntry {
                title: "Keep".into(),
                folder_id: None,
                notes: None,
                entry_type: "login".into(),
                fields: vec![],
            },
            1,
        )
        .unwrap();
        let grants_before: i64 = conn
            .query_row("SELECT count(*) FROM nmh_grants", [], |r| r.get(0))
            .unwrap();
        import(&conn, &one(vec![entry("New")], vec![]), 2_000).unwrap();
        let still: i64 = conn
            .query_row("SELECT count(*) FROM entries WHERE id=?1", [&pre.id], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(still, 1);
        let grants_after: i64 = conn
            .query_row("SELECT count(*) FROM nmh_grants", [], |r| r.get(0))
            .unwrap();
        assert_eq!(grants_after, grants_before);
    }

    #[test]
    fn import_maps_entry_tags_additively() {
        let conn = db::create_fresh().unwrap();
        let mut a = entry("A");
        a.tags = vec!["work".into(), "email".into()];
        let mut b = entry("B");
        b.tags = vec!["work".into()];
        let rep = import(&conn, &one(vec![a, b], vec![]), 1_000).unwrap();
        assert_eq!(rep.tags_new, 2);
        let names: i64 = conn
            .query_row(
                "SELECT count(*) FROM tags WHERE name IN ('work','email')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(names, 2);
        let links: i64 = conn
            .query_row("SELECT count(*) FROM entry_tags", [], |r| r.get(0))
            .unwrap();
        assert_eq!(links, 3);
    }

    #[test]
    fn import_skips_reserved_favorite_tag() {
        let conn = db::create_fresh().unwrap();
        let mut e = entry("A");
        e.tags = vec!["favorite".into(), "Favorite".into(), "real".into()];
        let rep = import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        // Only the exact reserved name is skipped; "Favorite" is an ordinary tag.
        assert_eq!(rep.tags_new, 2);
        let cap: i64 = conn
            .query_row("SELECT count(*) FROM tags WHERE name='Favorite'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(cap, 1);
        let real: i64 = conn
            .query_row("SELECT count(*) FROM tags WHERE name='real'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(real, 1);
        let fav: i64 = conn
            .query_row("SELECT count(*) FROM tags WHERE name='favorite'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fav, 0);
    }

    #[test]
    fn import_keeps_unparseable_totp_seed_as_protected_field() {
        let conn = db::create_fresh().unwrap();
        let mut e = entry("MFA");
        e.totp_raw = Some("!!not-base32!!".into());
        e.totp_key = Some("TimeOtp-Secret".into());
        import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        let (tpl, ft, prot, val): (Option<String>, String, i64, String) = conn
            .query_row(
                "SELECT template_id, field_type, is_protected, value FROM entry_fields
                 WHERE name='TimeOtp-Secret'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!((tpl, ft.as_str(), prot), (None, "secret", 1));
        assert_eq!(val, "!!not-base32!!");
        let otp: i64 = conn
            .query_row(
                "SELECT count(*) FROM entry_fields WHERE name='TOTP'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(otp, 0);
    }

    #[test]
    fn import_keeps_seed_with_query_syntax_as_protected_field() {
        let conn = db::create_fresh().unwrap();
        let mut e = entry("MFA");
        e.totp_raw = Some("JBSWY3DPEHPK3PXP&digits=8".into());
        e.totp_key = Some("TOTP Seed".into());
        import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        let otp: i64 = conn
            .query_row("SELECT count(*) FROM entry_fields WHERE name='TOTP'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(otp, 0, "a seed must not alter the URI parameters");
        let (prot, val): (i64, String) = conn
            .query_row(
                "SELECT is_protected, value FROM entry_fields WHERE name='TOTP Seed'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((prot, val.as_str()), (1, "JBSWY3DPEHPK3PXP&digits=8"));
    }

    #[test]
    fn lower_entry_skips_blank_seed_key() {
        use keepass::db::{Entry, Value};
        let mut e = Entry::new();
        e.fields.insert("otp".into(), Value::Unprotected("  ".into()));
        e.fields.insert(
            "TOTP Seed".into(),
            Value::Protected("JBSWY3DPEHPK3PXP".as_bytes().into()),
        );
        let empty = keepass::Database::new(Default::default());
        let low = lower_entry(&e, &Pool::new(&empty));
        assert_eq!(low.totp_key.as_deref(), Some("TOTP Seed"));
        assert_eq!(low.totp_raw.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn lower_entry_consumes_only_picked_seed_and_sorts_custom() {
        use keepass::db::{Entry, Value};
        let mut e = Entry::new();
        e.fields
            .insert("Title".into(), Value::Unprotected("T".into()));
        e.fields
            .insert("otp".into(), Value::Unprotected("JBSWY3DPEHPK3PXP".into()));
        e.fields.insert(
            "TOTP Seed".into(),
            Value::Protected("OTHERSEED".as_bytes().into()),
        );
        for n in ["zeta", "alpha", "mid"] {
            e.fields.insert(n.into(), Value::Unprotected("v".into()));
        }
        let empty = keepass::Database::new(Default::default());
        let low = lower_entry(&e, &Pool::new(&empty));
        assert_eq!(low.totp_key.as_deref(), Some("otp"));
        assert_eq!(low.totp_raw.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        let names: Vec<&str> = low.custom.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["TOTP Seed", "alpha", "mid", "zeta"]);
        let seed = low.custom.iter().find(|c| c.name == "TOTP Seed").unwrap();
        assert!(seed.protected, "a secondary seed key keeps its protection");
    }

    #[test]
    fn import_only_uses_allowed_field_types() {
        let conn = db::create_fresh().unwrap();
        let mut e = entry("All");
        e.username = Some("u".into());
        e.password = Some("p".into());
        e.url = Some("x".into());
        e.totp_raw = Some("JBSWY3DPEHPK3PXP".into());
        e.custom = vec![
            KdbxField {
                name: "Email".into(),
                value: "a@b.com".into(),
                protected: false,
            },
            KdbxField {
                name: "Note".into(),
                value: "n".into(),
                protected: true,
            },
        ];
        import(&conn, &one(vec![e], vec![]), 1_000).unwrap();
        let mut stmt = conn
            .prepare("SELECT DISTINCT field_type FROM entry_fields")
            .unwrap();
        let types: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let allowed = ["text", "secret", "url", "email", "otp", "date"];
        assert!(
            types.iter().all(|t| allowed.contains(&t.as_str())),
            "got {types:?}"
        );
    }

    fn mk_kdbx(password: &str, keyfile: Option<&[u8]>) -> Vec<u8> {
        use keepass::db::{Entry, Node, Value};
        use keepass::{Database, DatabaseKey};
        let mut db = Database::new(Default::default());
        db.root.name = "Root".to_string();
        let mut e = Entry::new();
        e.fields
            .insert("Title".into(), Value::Unprotected("GitHub".into()));
        e.fields
            .insert("UserName".into(), Value::Unprotected("me".into()));
        e.fields.insert(
            "Password".into(),
            Value::Protected("s3cr3t".as_bytes().into()),
        );
        db.root.children.push(Node::Entry(e));
        let mut key = DatabaseKey::new().with_password(password);
        if let Some(kf) = keyfile {
            key = key.with_keyfile(&mut &kf[..]).unwrap();
        }
        let mut out = Vec::new();
        db.save(&mut out, key).unwrap();
        out
    }

    #[test]
    fn open_good_returns_tree() {
        let bytes = mk_kdbx("pw", None);
        let tree = open(&bytes, "pw").unwrap();
        assert_eq!(tree.root.entries.len(), 1);
        let e = &tree.root.entries[0];
        assert_eq!(e.title, "GitHub");
        assert_eq!(e.username.as_deref(), Some("me"));
        assert_eq!(e.password.as_deref(), Some("s3cr3t"));
    }

    #[test]
    fn open_wrong_password_is_fail_closed() {
        let bytes = mk_kdbx("pw", None);
        assert!(matches!(
            open(&bytes, "nope"),
            Err(VaultError::KdbxWrongPassword)
        ));
    }

    #[test]
    fn open_corrupt_is_fail_closed() {
        assert!(matches!(
            open(b"not a kdbx file at all", "pw"),
            Err(VaultError::KdbxCorrupt)
        ));
    }

    #[test]
    fn open_oversized_is_rejected_before_parse() {
        let big = vec![0u8; MAX_KDBX_SIZE + 1];
        assert!(matches!(open(&big, "pw"), Err(VaultError::KdbxTooLarge)));
    }

    #[test]
    fn open_composite_key_required_maps_to_combined_bucket() {
        let bytes = mk_kdbx("pw", Some(b"my-key-file-bytes"));
        assert!(matches!(
            open(&bytes, "pw"),
            Err(VaultError::KdbxWrongPassword)
        ));
    }

    #[test]
    fn open_truncated_valid_header_is_fail_closed_no_panic() {
        let full = mk_kdbx("pw", None);
        for n in [12usize, 20, 40, 100, full.len().saturating_sub(1)] {
            let got = open(&full[..n.min(full.len())], "pw");
            assert!(got.is_err(), "truncation to {n} bytes must be Err, got Ok");
        }
        assert!(matches!(
            open(&full[..20], "pw"),
            Err(VaultError::KdbxCorrupt)
        ));
    }

    fn mk_kdbx_nested(password: &str, depth: usize) -> Vec<u8> {
        use keepass::db::{Group, Node};
        use keepass::{Database, DatabaseKey};
        let mut db = Database::new(Default::default());
        let mut chain = Group::new("g");
        for _ in 0..depth {
            let mut parent = Group::new("g");
            parent.children.push(Node::Group(chain));
            chain = parent;
        }
        db.root.children.push(Node::Group(chain));
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password(password))
            .unwrap();
        out
    }

    #[test]
    fn open_deeply_nested_groups_fails_closed_not_abort() {
        let deep = mk_kdbx_nested("pw", 500);
        assert!(
            matches!(open(&deep, "pw"), Err(VaultError::KdbxCorrupt)),
            "deep <Group> nesting must fail closed as KdbxCorrupt, not abort"
        );
    }

    fn mk_kdbx_argon2(iterations: Option<u64>, parallelism: Option<u32>) -> Vec<u8> {
        use keepass::config::{DatabaseConfig, KdfConfig};
        use keepass::{Database, DatabaseKey};
        let mut cfg = DatabaseConfig::default();
        if let KdfConfig::Argon2 {
            iterations: it,
            parallelism: p,
            ..
        } = &mut cfg.kdf_config
        {
            if let Some(v) = iterations {
                *it = v;
            }
            if let Some(v) = parallelism {
                *p = v;
            }
        } else {
            panic!("default KDF is expected to be Argon2");
        }
        let db = Database::new(cfg);
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password("pw"))
            .unwrap();
        out
    }

    #[test]
    fn open_hostile_kdf_cost_is_unsupported() {
        let many_iters = mk_kdbx_argon2(Some(101), None);
        assert!(matches!(
            open(&many_iters, "pw"),
            Err(VaultError::KdbxUnsupported)
        ));
        let many_lanes = mk_kdbx_argon2(None, Some(65));
        assert!(matches!(
            open(&many_lanes, "pw"),
            Err(VaultError::KdbxUnsupported)
        ));
    }

    #[test]
    fn open_moderately_nested_groups_still_imports() {
        let ok = mk_kdbx_nested("pw", 50);
        assert!(open(&ok, "pw").is_ok(), "50-deep nesting is legit and must still open");
    }

    fn mk_kdbx_deep_history(password: &str, depth: usize) -> Vec<u8> {
        use keepass::db::{Entry, History, Node, Value};
        use keepass::{Database, DatabaseKey};
        let mut db = Database::new(Default::default());
        let mut e = Entry::new();
        e.fields.insert("Title".into(), Value::Unprotected("leaf".into()));
        for _ in 0..depth {
            let mut parent = Entry::new();
            parent.history = Some(History { entries: vec![e] });
            e = parent;
        }
        db.root.children.push(Node::Entry(e));
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password(password))
            .unwrap();
        out
    }

    #[test]
    fn open_deeply_nested_entry_history_fails_closed_not_abort() {
        let deep = mk_kdbx_deep_history("pw", 300);
        assert!(
            matches!(open(&deep, "pw"), Err(VaultError::KdbxCorrupt)),
            "deep Entry/History nesting must fail closed as KdbxCorrupt, not abort"
        );
    }

    fn mk_kdbx_rich(password: &str) -> Vec<u8> {
        use keepass::db::{Entry, Group, Node, Value};
        use keepass::{Database, DatabaseKey};
        let mut db = Database::new(Default::default());
        db.root.name = "Root".to_string();
        let mut top = Entry::new();
        top.fields
            .insert("Title".into(), Value::Unprotected("GitHub".into()));
        top.fields
            .insert("UserName".into(), Value::Unprotected("me".into()));
        top.fields.insert(
            "Password".into(),
            Value::Protected("s3cr3t".as_bytes().into()),
        );
        db.root.children.push(Node::Entry(top));
        let mut sub = Group::new("Social");
        let mut e = Entry::new();
        e.fields
            .insert("Title".into(), Value::Unprotected("Twitter".into()));
        e.fields
            .insert("UserName".into(), Value::Unprotected("bird".into()));
        e.fields
            .insert("otp".into(), Value::Unprotected("JBSWY3DPEHPK3PXP".into()));
        e.fields
            .insert("Recovery".into(), Value::Unprotected("kittens".into()));
        e.tags.push("social".into());
        sub.children.push(Node::Entry(e));
        db.root.children.push(Node::Group(sub));
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password(password))
            .unwrap();
        out
    }

    #[test]
    fn round_trip_real_kdbx_bytes_into_vault() {
        let bytes = mk_kdbx_rich("pw");
        let tree = open(&bytes, "pw").unwrap();
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &tree, 5_000).unwrap();
        assert_eq!(rep.entries, 2);
        let social: i64 = conn
            .query_row(
                "SELECT count(*) FROM folders WHERE name='Social'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(social, 1);
        let pass: String = conn
            .query_row(
                "SELECT value FROM entry_fields WHERE name='Password'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pass, "s3cr3t");
        let (tpl, val): (String, String) = conn
            .query_row(
                "SELECT template_id, value FROM entry_fields WHERE name='TOTP'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(tpl, "tpl_totp");
        assert!(val.starts_with("otpauth://totp/") && crate::totp::parse(&val).is_ok());
        let rec_tpl: Option<String> = conn
            .query_row(
                "SELECT template_id FROM entry_fields WHERE name='Recovery'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rec_tpl, None);
        let tag_exists: i64 = conn
            .query_row("SELECT count(*) FROM tags WHERE name='social'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(tag_exists, 1);
        let tag_linked: i64 = conn
            .query_row(
                "SELECT count(*) FROM entry_tags et
                 JOIN tags t ON t.id = et.tag_id
                 JOIN entries e ON e.id = et.entry_id
                 WHERE t.name = 'social' AND e.title = 'Twitter'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tag_linked, 1);
    }

    #[test]
    fn import_skips_recycle_bin_entries() {
        use keepass::db::{Entry, Group, Node, Value};
        use keepass::{Database, DatabaseKey};
        let mut db = Database::new(Default::default());
        db.root.name = "Root".to_string();
        let mut live = Entry::new();
        live.fields
            .insert("Title".into(), Value::Unprotected("LiveAcct".into()));
        db.root.children.push(Node::Entry(live));
        let mut bin = Group::new("Recycle Bin");
        let mut dead = Entry::new();
        dead.fields
            .insert("Title".into(), Value::Unprotected("DeletedAcct".into()));
        bin.children.push(Node::Entry(dead));
        let bin_uuid = bin.uuid;
        db.root.children.push(Node::Group(bin));
        db.meta.recyclebin_uuid = Some(bin_uuid);

        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password("pw"))
            .unwrap();

        let tree = open(&bytes, "pw").unwrap();
        let names: Vec<&str> = tree.root.groups.iter().map(|g| g.name.as_str()).collect();
        assert!(
            !names.contains(&"Recycle Bin"),
            "recycle bin must not be lowered"
        );
        fn all_entry_titles<'a>(g: &'a KdbxGroup, out: &mut Vec<&'a str>) {
            for e in &g.entries {
                out.push(e.title.as_str());
            }
            for sub in &g.groups {
                all_entry_titles(sub, out);
            }
        }
        let mut titles = Vec::new();
        all_entry_titles(&tree.root, &mut titles);
        assert!(titles.contains(&"LiveAcct"));
        assert!(
            !titles.contains(&"DeletedAcct"),
            "deleted entry must not be imported"
        );
    }

    #[test]
    fn debug_never_prints_secrets() {
        let mut e = entry("Bank");
        e.password = Some("s3cr3t".into());
        e.notes = Some("pin is 4321".into());
        e.totp_raw = Some("JBSWY3DPEHPK3PXP".into());
        e.custom = vec![KdbxField {
            name: "Backup Code".into(),
            value: "topsecretvalue".into(),
            protected: true,
        }];
        let dbg = format!("{:?}", e);
        assert!(
            !dbg.contains("s3cr3t"),
            "password must never appear in Debug: {dbg}"
        );
        assert!(
            !dbg.contains("JBSWY3DPEHPK3PXP"),
            "totp seed must never appear in Debug: {dbg}"
        );
        assert!(
            !dbg.contains("4321"),
            "notes must never appear in Debug: {dbg}"
        );
        assert!(
            !dbg.contains("topsecretvalue"),
            "protected custom value must never appear in Debug: {dbg}"
        );
        assert!(dbg.contains("Bank"), "non-secret title may appear");
        assert!(
            dbg.contains("Backup Code"),
            "non-secret field name may appear"
        );
    }
}
