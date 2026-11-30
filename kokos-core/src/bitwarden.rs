//! One-time import of a Bitwarden export: the unencrypted JSON export (folders,
//! logins, secure notes, cards, identities, SSH keys, custom fields) and the
//! CSV export (logins and secure notes). The file is UNTRUSTED and holds
//! plaintext secrets: it is parsed here, in Rust, and only a count report
//! leaves this module. An encrypted (password-protected or account-restricted)
//! JSON export fails with a typed error; it is never decrypted.
//!
//! Duplicates are skipped so re-importing the same export adds nothing:
//! - any item matches on its full content (type, title, notes and every
//!   non-empty field in order) against every live entry and earlier items;
//! - a login with a site also matches a login with the same site, username and
//!   password (the browser import's key) that already holds everything else it
//!   has: hosts, TOTP, notes and custom fields. If it would add anything, it is
//!   imported: a second entry is better than lost data.

use std::collections::{HashMap, HashSet};

use rusqlite::{params, Connection};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::browser_csv::dup_key;
use crate::error::{Result, VaultError};
use crate::kdbx::{insert_field, totp_uri};

/// Largest export accepted. JSON is verbose, so the cap is above the browser
/// CSV one; an export never carries attachments.
pub const MAX_BITWARDEN_EXPORT_SIZE: usize = 20 * 1024 * 1024;

/// Title used when an item has no name, no parseable host and no URL.
const FALLBACK_TITLE: &str = "Imported item";

/// Deepest folder level built from a nested `a/b/c` folder name; deeper
/// segments stay joined in the last folder's name.
const MAX_FOLDER_DEPTH: usize = 32;

/// Most fields one item keeps, URIs included. Every field insert rebuilds the
/// entry's search row, so the cost grows with the square of the count, and the
/// vault is on loan meanwhile. What is over the limit is counted in the report.
const MAX_ITEM_FIELDS: usize = 200;
/// Most URIs one login keeps, so they cannot crowd out its TOTP.
const MAX_ITEM_URIS: usize = 100;

/// Longest folder path kept, in characters: every item carries a copy.
const MAX_FOLDER_CHARS: usize = 512;

/// Most entries with the same site, username and password one login is
/// compared with; beyond that it is imported.
const MAX_LOGIN_CANDIDATES: usize = 64;

/// Most site, username and password combinations read from one entry.
const MAX_ENTRY_KEYS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitwardenFormat {
    Json,
    Csv,
}

impl BitwardenFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            BitwardenFormat::Json => "json",
            BitwardenFormat::Csv => "csv",
        }
    }
}

/// One field of an item about to be imported.
#[derive(Zeroize)]
struct ItemField {
    #[zeroize(skip)]
    template_id: Option<&'static str>,
    name: String,
    value: String,
    protected: bool,
    #[zeroize(skip)]
    field_type: &'static str,
}

/// One export item mapped onto a vault entry. Every value is wiped when the
/// item drops.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BitwardenItem {
    #[zeroize(skip)]
    entry_type: &'static str,
    title: String,
    /// Stored in the entry's notes column (a secure note's body is a field).
    notes: String,
    favorite: bool,
    /// Bitwarden folder name, `/`-separated for nesting; empty = root.
    folder: String,
    /// Only non-empty values, in insertion order.
    fields: Vec<ItemField>,
    /// Fields and URIs over the per-item limits.
    dropped: u32,
}

pub struct BitwardenExport {
    pub format: BitwardenFormat,
    pub items: Vec<BitwardenItem>,
    /// Items of a type Kokos has no mapping for.
    pub skipped_unsupported: u32,
    /// Logins in the file that have a passkey: a passkey cannot be imported,
    /// whatever happens to the rest of the login. A CSV export has none.
    pub passkeys_not_imported: u32,
    /// Items in the file that have earlier passwords, which are not imported.
    pub histories_not_imported: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BitwardenImportReport {
    pub format: String,
    pub entries: u32,
    pub skipped_duplicates: u32,
    pub skipped_empty: u32,
    pub skipped_unsupported: u32,
    pub passkeys_not_imported: u32,
    pub histories_not_imported: u32,
    /// Fields and URIs left out because their item has too many.
    pub fields_dropped: u32,
    pub folders_new: u32,
}

// ---- mapping helpers ----

struct ItemBuilder {
    fields: Vec<ItemField>,
    dropped: u32,
}

impl ItemBuilder {
    fn new() -> Self {
        Self { fields: Vec::new(), dropped: 0 }
    }

    fn push(&mut self, template_id: Option<&'static str>, name: &str, value: &str, protected: bool, field_type: &'static str) {
        if value.is_empty() {
            return;
        }
        if self.fields.len() >= MAX_ITEM_FIELDS {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.fields.push(ItemField {
            template_id,
            name: name.to_string(),
            value: value.to_string(),
            protected,
            field_type,
        });
    }

    /// Username, password, every URI and the TOTP of a login, mapped like the
    /// browser and KeePass imports.
    fn login(&mut self, title: &str, username: &str, password: &str, uris: &[&str], totp: &str) {
        // Kept verbatim like the password (same rule as the browser import);
        // a whitespace-only value is no username at all.
        if !username.trim().is_empty() {
            self.push(Some("tpl_username"), "Username", username, false, "text");
        }
        self.push(Some("tpl_password"), "Password", password, true, "secret");
        let over = uris.len().saturating_sub(MAX_ITEM_URIS);
        self.dropped = self.dropped.saturating_add(u32::try_from(over).unwrap_or(u32::MAX));
        for (i, uri) in uris.iter().take(MAX_ITEM_URIS).enumerate() {
            if i == 0 {
                self.push(Some("tpl_url"), "URL", uri, false, "url");
            } else {
                self.push(None, &format!("URL {}", i + 1), uri, false, "url");
            }
        }
        let totp = totp.trim();
        if !totp.is_empty() {
            match totp_uri(title, totp) {
                Some(uri) => {
                    let uri = Zeroizing::new(uri);
                    self.push(Some("tpl_totp"), "TOTP", &uri, true, "otp");
                }
                // Unparseable seed (e.g. `steam://`): keep it verbatim.
                None => self.push(None, "TOTP Seed", totp, true, "secret"),
            }
        }
    }

    /// A custom field; `hidden` ones are protected like KeePass protected strings.
    fn custom(&mut self, name: &str, value: &str, hidden: bool) {
        let name = if name.trim().is_empty() { "Field" } else { name };
        if hidden {
            self.push(None, name, value, true, "secret");
        } else {
            self.push(None, name, value, false, "text");
        }
    }

    fn finish(self, entry_type: &'static str, title: String, notes: &str, favorite: bool, folder: &str) -> BitwardenItem {
        BitwardenItem {
            entry_type,
            title,
            notes: notes.to_string(),
            favorite,
            folder: folder.chars().take(MAX_FOLDER_CHARS).collect(),
            fields: self.fields,
            dropped: self.dropped,
        }
    }
}

fn title_for(name: &str, first_uri: Option<&str>) -> String {
    let name = name.trim();
    if !name.is_empty() {
        return name.to_string();
    }
    if let Some(uri) = first_uri {
        if let Some(host) = crate::url_match::host_of(uri) {
            return host;
        }
        return uri.to_string();
    }
    FALLBACK_TITLE.to_string()
}

/// Trimmed, non-empty, distinct URIs in export order.
fn clean_uris<'a>(uris: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = HashSet::new();
    uris.map(str::trim).filter(|u| !u.is_empty() && seen.insert(*u)).collect()
}

/// `MM/YY` from Bitwarden's separate month and year; whichever part is
/// present when the other is missing.
fn card_expiry(month: &str, year: &str) -> String {
    let m = month.trim();
    let y = year.trim();
    let mm = if m.len() == 1 && m.is_ascii() { format!("0{m}") } else { m.to_string() };
    let yy = if y.len() == 4 && y.is_ascii() { y[2..].to_string() } else { y.to_string() };
    match (mm.is_empty(), yy.is_empty()) {
        (false, false) => format!("{mm}/{yy}"),
        (false, true) => mm,
        (true, false) => yy,
        (true, true) => String::new(),
    }
}

// ---- entry point ----

/// Parses a Bitwarden export; the format is taken from the first character
/// (`{` = JSON, anything else = CSV). Strips a UTF-8 BOM.
pub fn parse(bytes: &[u8]) -> Result<BitwardenExport> {
    if bytes.len() > MAX_BITWARDEN_EXPORT_SIZE {
        return Err(VaultError::BitwardenTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| VaultError::BitwardenInvalid)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim_start().starts_with('{') {
        parse_json(text)
    } else {
        parse_csv(text)
    }
}

// ---- JSON ----

/// Only the top-level flags and whether `items` exists: read first, so an
/// encrypted export is named as such whatever its other values look like.
#[derive(Deserialize)]
struct JsonProbe {
    #[serde(default)]
    encrypted: Option<bool>,
    #[serde(default, rename = "passwordProtected")]
    password_protected: Option<bool>,
    #[serde(default)]
    items: Option<IgnoredAny>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct JsonExport {
    #[serde(default)]
    folders: Option<Vec<JsonFolder>>,
    #[serde(default)]
    items: Option<Vec<JsonItem>>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct JsonFolder {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct JsonItem {
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default, rename = "type")]
    kind: Option<i64>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    favorite: Option<bool>,
    #[serde(default)]
    fields: Option<Vec<JsonField>>,
    #[serde(default)]
    login: Option<JsonLogin>,
    #[serde(default)]
    card: Option<JsonCard>,
    #[serde(default)]
    identity: Option<JsonIdentity>,
    #[serde(default)]
    ssh_key: Option<JsonSshKey>,
    /// Only counted; the old passwords are never read.
    #[serde(default)]
    #[zeroize(skip)]
    password_history: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct JsonField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
    /// 0 text, 1 hidden, 2 boolean, 3 linked.
    #[serde(default, rename = "type")]
    kind: Option<i64>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct JsonLogin {
    #[serde(default)]
    uris: Option<Vec<JsonUri>>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    /// Only counted; the key material is never read.
    #[serde(default, rename = "fido2Credentials")]
    #[zeroize(skip)]
    passkeys: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct JsonUri {
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct JsonCard {
    #[serde(default)]
    cardholder_name: Option<String>,
    #[serde(default)]
    brand: Option<String>,
    #[serde(default)]
    number: Option<String>,
    #[serde(default)]
    exp_month: Option<String>,
    #[serde(default)]
    exp_year: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct JsonIdentity {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    middle_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    company: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    address1: Option<String>,
    #[serde(default)]
    address2: Option<String>,
    #[serde(default)]
    address3: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    postal_code: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    ssn: Option<String>,
    #[serde(default)]
    passport_number: Option<String>,
    #[serde(default)]
    license_number: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct JsonSshKey {
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    key_fingerprint: Option<String>,
}

fn s(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("")
}

fn parse_json(text: &str) -> Result<BitwardenExport> {
    let probe: JsonProbe = serde_json::from_str(text).map_err(|_| VaultError::BitwardenInvalid)?;
    if probe.encrypted == Some(true) || probe.password_protected == Some(true) {
        return Err(VaultError::BitwardenEncrypted);
    }
    if probe.items.is_none() {
        return Err(VaultError::BitwardenUnknownFormat);
    }
    let export: JsonExport = serde_json::from_str(text).map_err(|_| VaultError::BitwardenInvalid)?;

    let folder_names: HashMap<&str, &str> = export
        .folders
        .iter()
        .flatten()
        .filter_map(|f| Some((f.id.as_deref()?, f.name.as_deref()?)))
        .collect();

    let mut items = Vec::new();
    let mut skipped_unsupported = 0;
    for it in export.items.iter().flatten() {
        let folder = it.folder_id.as_deref().and_then(|id| folder_names.get(id)).copied().unwrap_or("");
        match json_item(it, folder) {
            Some(item) => items.push(item),
            None => skipped_unsupported += 1,
        }
    }
    let passkeys_not_imported = export
        .items
        .iter()
        .flatten()
        .filter(|it| it.kind == Some(1))
        .filter(|it| it.login.as_ref().and_then(|l| l.passkeys.as_ref()).is_some_and(|p| !p.is_empty()))
        .count();
    let histories_not_imported = export
        .items
        .iter()
        .flatten()
        .filter(|it| it.password_history.as_ref().is_some_and(|h| !h.is_empty()))
        .count();
    Ok(BitwardenExport {
        format: BitwardenFormat::Json,
        items,
        skipped_unsupported,
        passkeys_not_imported: u32::try_from(passkeys_not_imported).unwrap_or(u32::MAX),
        histories_not_imported: u32::try_from(histories_not_imported).unwrap_or(u32::MAX),
    })
}

/// Maps one JSON item; `None` for a type with no mapping.
fn json_item(it: &JsonItem, folder: &str) -> Option<BitwardenItem> {
    let name = s(&it.name);
    let notes = s(&it.notes);
    let favorite = it.favorite.unwrap_or(false);
    let mut b = ItemBuilder::new();
    let (entry_type, title, notes) = match it.kind? {
        // Login
        1 => {
            let login = it.login.as_ref();
            let uris = clean_uris(
                login
                    .and_then(|l| l.uris.as_ref())
                    .into_iter()
                    .flatten()
                    .map(|u| s(&u.uri)),
            );
            let title = title_for(name, uris.first().copied());
            b.login(
                &title,
                login.map(|l| s(&l.username)).unwrap_or(""),
                login.map(|l| s(&l.password)).unwrap_or(""),
                &uris,
                login.map(|l| s(&l.totp)).unwrap_or(""),
            );
            ("login", title, notes)
        }
        // Secure note: the body goes into the note field, like a new note.
        2 => {
            b.push(None, "Note", notes, false, "text");
            ("secure_note", title_for(name, None), "")
        }
        // Card: field names match the card template of a new entry.
        3 => {
            let c = it.card.as_ref();
            let get = |f: fn(&JsonCard) -> &Option<String>| c.map(|c| s(f(c))).unwrap_or("");
            b.push(None, "Cardholder name", get(|c| &c.cardholder_name), false, "text");
            b.push(None, "Card number", get(|c| &c.number), false, "text");
            let expiry = card_expiry(get(|c| &c.exp_month), get(|c| &c.exp_year));
            b.push(None, "Expiry (MM/YY)", &expiry, false, "text");
            b.push(None, "Security code (CVV)", get(|c| &c.code), true, "secret");
            b.push(None, "Brand", get(|c| &c.brand), false, "text");
            ("card", title_for(name, None), notes)
        }
        // Identity: no identity type, so a secure note with one field per
        // value. ID numbers are protected but typed as text so the health
        // report does not score them as passwords.
        4 => {
            if let Some(i) = it.identity.as_ref() {
                b.push(None, "Title", s(&i.title), false, "text");
                b.push(None, "First name", s(&i.first_name), false, "text");
                b.push(None, "Middle name", s(&i.middle_name), false, "text");
                b.push(None, "Last name", s(&i.last_name), false, "text");
                b.push(None, "Company", s(&i.company), false, "text");
                b.push(Some("tpl_email"), "Email", s(&i.email), false, "email");
                b.push(None, "Phone", s(&i.phone), false, "phone");
                b.push(None, "Username", s(&i.username), false, "text");
                b.push(None, "Address 1", s(&i.address1), false, "text");
                b.push(None, "Address 2", s(&i.address2), false, "text");
                b.push(None, "Address 3", s(&i.address3), false, "text");
                b.push(None, "City", s(&i.city), false, "text");
                b.push(None, "State / province", s(&i.state), false, "text");
                b.push(None, "Postal code", s(&i.postal_code), false, "text");
                b.push(None, "Country", s(&i.country), false, "text");
                b.push(None, "SSN", s(&i.ssn), true, "text");
                b.push(None, "Passport number", s(&i.passport_number), true, "text");
                b.push(None, "License number", s(&i.license_number), true, "text");
            }
            ("secure_note", title_for(name, None), notes)
        }
        // SSH key: a secure note; the private key is protected text (not a
        // password for the health report).
        5 => {
            if let Some(k) = it.ssh_key.as_ref() {
                b.push(None, "Private key", s(&k.private_key), true, "text");
                b.push(None, "Public key", s(&k.public_key), false, "text");
                b.push(None, "Fingerprint", s(&k.key_fingerprint), false, "text");
            }
            ("secure_note", title_for(name, None), notes)
        }
        _ => return None,
    };
    for f in it.fields.iter().flatten() {
        match f.kind.unwrap_or(0) {
            // Linked: an alias of the login's own username/password, which
            // is already imported; it has no value of its own.
            3 => continue,
            1 => b.custom(s(&f.name), s(&f.value), true),
            _ => b.custom(s(&f.name), s(&f.value), false),
        }
    }
    Some(b.finish(entry_type, title, notes, favorite, folder))
}

// ---- CSV ----

/// Every column a Bitwarden CSV export writes (`folder` for a personal
/// export, `collections` for an organization one; `archiveddate` since the
/// 2026 web vault, not needed here). A header must use ONLY
/// these, empty names from a trailing comma aside.
const CSV_COLUMNS: &[&str] = &[
    "folder",
    "collections",
    "favorite",
    "type",
    "name",
    "notes",
    "fields",
    "reprompt",
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
    "archiveddate",
];
const CSV_REQUIRED: &[&str] = &[
    "type",
    "name",
    "notes",
    "fields",
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
];

struct CsvColumns {
    folder: Option<usize>,
    favorite: Option<usize>,
    kind: usize,
    name: usize,
    notes: usize,
    fields: usize,
    uri: usize,
    username: usize,
    password: usize,
    totp: usize,
}

/// Whether a lowercased, trimmed CSV header is one this importer accepts.
pub(crate) fn is_csv_header(header: &[String]) -> bool {
    csv_columns(header).is_ok()
}

/// The `fields` cell as `(name, value)` pairs, one `name: value` per line. A
/// value may itself span lines: a line without the separator continues the
/// value before it. (A continuation that contains `: ` cannot be told from a
/// new field and becomes one; its text is kept either way.) Text before the
/// first field is kept under an empty name. Slices of the cell: the file is
/// untrusted, so no buffer is sized per field.
fn csv_custom_fields(cell: &str) -> Vec<(&str, &str)> {
    // (start of the line, name, start of the value)
    let mut starts: Vec<(usize, &str, usize)> = Vec::new();
    let mut pos = 0;
    for line in cell.split_inclusive('\n') {
        if let Some((name, _)) = line.split_once(": ") {
            starts.push((pos, name, pos + name.len() + 2));
        }
        pos += line.len();
    }
    let first = starts.first().map_or(cell.len(), |s| s.0);
    let mut out = Vec::with_capacity(starts.len() + 1);
    let loose = cell[..first].trim_matches(['\r', '\n']);
    if !loose.trim().is_empty() {
        out.push(("", loose));
    }
    for (i, &(_, name, from)) in starts.iter().enumerate() {
        let to = starts.get(i + 1).map_or(cell.len(), |s| s.0);
        out.push((name, cell[from..to].trim_end_matches(['\r', '\n'])));
    }
    out
}

fn csv_columns(header: &[String]) -> Result<CsvColumns> {
    let col = |name: &str| header.iter().position(|h| h == name);
    let known = header.iter().all(|h| h.is_empty() || CSV_COLUMNS.contains(&h.as_str()));
    let required = CSV_REQUIRED.iter().all(|c| col(c).is_some());
    let has_place = col("folder").is_some() || col("collections").is_some();
    if !(known && required && has_place) {
        return Err(VaultError::BitwardenUnknownFormat);
    }
    let req = |name: &str| col(name).ok_or(VaultError::BitwardenUnknownFormat);
    Ok(CsvColumns {
        folder: col("folder"),
        favorite: col("favorite"),
        kind: req("type")?,
        name: req("name")?,
        notes: req("notes")?,
        fields: req("fields")?,
        uri: req("login_uri")?,
        username: req("login_username")?,
        password: req("login_password")?,
        totp: req("login_totp")?,
    })
}

fn parse_csv(text: &str) -> Result<BitwardenExport> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());
    let header: Vec<String> = rdr
        .headers()
        .map_err(|_| VaultError::BitwardenInvalid)?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    let cols = csv_columns(&header)?;

    let mut items = Vec::new();
    let mut skipped_unsupported = 0;
    for rec in rdr.records() {
        let rec = rec.map_err(|_| VaultError::BitwardenInvalid)?;
        let get = |i: Option<usize>| i.and_then(|i| rec.get(i)).unwrap_or("");
        let name = get(Some(cols.name));
        let notes = get(Some(cols.notes));
        let folder = get(cols.folder);
        let favorite = matches!(get(cols.favorite).trim(), "1" | "true" | "TRUE" | "True");
        let mut b = ItemBuilder::new();
        let (entry_type, title, notes) = match get(Some(cols.kind)).trim().to_lowercase().as_str() {
            // A row with no type is a login, as Bitwarden itself reads it.
            "login" | "" => {
                // Several URIs share one cell, comma-separated.
                let uris = clean_uris(get(Some(cols.uri)).split(','));
                let title = title_for(name, uris.first().copied());
                b.login(
                    &title,
                    get(Some(cols.username)),
                    get(Some(cols.password)),
                    &uris,
                    get(Some(cols.totp)),
                );
                ("login", title, notes)
            }
            "note" => {
                b.push(None, "Note", notes, false, "text");
                ("secure_note", title_for(name, None), "")
            }
            _ => {
                skipped_unsupported += 1;
                continue;
            }
        };
        // The field type is lost in the CSV export, so every custom field
        // comes back as text.
        for (fname, fvalue) in csv_custom_fields(get(Some(cols.fields))) {
            b.custom(fname, fvalue, false);
        }
        items.push(b.finish(entry_type, title, notes, favorite, folder));
    }
    Ok(BitwardenExport { format: BitwardenFormat::Csv, items, skipped_unsupported, passkeys_not_imported: 0, histories_not_imported: 0 })
}

// ---- import ----

/// Length-prefixed so the hashed parts stay apart whatever they contain.
fn feed(h: &mut Sha256, part: &str) {
    h.update((part.len() as u64).to_le_bytes());
    h.update(part.as_bytes());
}

fn content_hasher(entry_type: &str, title: &str, notes: &str) -> Sha256 {
    let mut h = Sha256::new();
    feed(&mut h, entry_type);
    feed(&mut h, title);
    feed(&mut h, notes);
    h
}

fn item_content_key(item: &BitwardenItem) -> [u8; 32] {
    let mut h = content_hasher(item.entry_type, &item.title, &item.notes);
    for f in &item.fields {
        feed(&mut h, &f.name);
        feed(&mut h, &f.value);
    }
    h.finalize().into()
}

/// Content key of every live entry, built exactly like `item_content_key`
/// (empty field values skipped, fields in display order). Hashed so the set
/// never holds secrets in clear.
fn existing_content_keys(conn: &Connection) -> Result<HashSet<[u8; 32]>> {
    let mut hashers: HashMap<String, Sha256> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT id, entry_type, title, notes FROM entries WHERE is_deleted = 0")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let entry_type: String = r.get(1)?;
            let title = Zeroizing::new(r.get::<_, String>(2)?);
            let notes = Zeroizing::new(r.get::<_, Option<String>>(3)?.unwrap_or_default());
            hashers.insert(id, content_hasher(&entry_type, &title, &notes));
        }
    }
    let mut stmt = conn.prepare(
        "SELECT f.entry_id, f.name, f.value FROM entry_fields f
         JOIN entries e ON e.id = f.entry_id
         WHERE e.is_deleted = 0
         ORDER BY f.entry_id, f.sort_order, f.id",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let entry_id: String = r.get(0)?;
        let name = Zeroizing::new(r.get::<_, String>(1)?);
        let value = Zeroizing::new(r.get::<_, Option<String>>(2)?.unwrap_or_default());
        if value.is_empty() {
            continue;
        }
        if let Some(h) = hashers.get_mut(&entry_id) {
            feed(h, &name);
            feed(h, &value);
        }
    }
    Ok(hashers.into_values().map(|h| h.finalize().into()).collect())
}

/// The browser import's duplicate keys for a login that has a site and a
/// username or a password, one per URI. `None` for anything else: without a
/// site the credentials alone do not identify an account.
fn login_keys(item: &BitwardenItem) -> Option<Vec<[u8; 32]>> {
    if item.entry_type != "login" {
        return None;
    }
    let value_of = |tpl: &str| {
        item.fields
            .iter()
            .find(|f| f.template_id == Some(tpl))
            .map(|f| f.value.as_str())
            .unwrap_or("")
    };
    let username = value_of("tpl_username");
    let password = value_of("tpl_password");
    if username.is_empty() && password.is_empty() {
        return None;
    }
    let mut keys: Vec<[u8; 32]> = item
        .fields
        .iter()
        .filter(|f| f.field_type == "url")
        .map(|f| dup_key(&f.value, username, password))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    (!keys.is_empty()).then_some(keys)
}

type Detail = [u8; 32];

fn detail(kind: &str, name: &str, value: &str) -> Detail {
    let mut h = Sha256::new();
    feed(&mut h, kind);
    feed(&mut h, name);
    feed(&mut h, value);
    h.finalize().into()
}

/// The service a URL points at: userinfo, host without `www.`, port unless it
/// is the scheme's default, query and fragment (either may name a tenant).
/// Scheme and path are left out, they differ between exporters. A URL with no
/// http(s) host counts verbatim.
fn url_service(url: &str) -> Zeroizing<String> {
    let url = url.trim();
    let Some(host) = crate::url_match::host_of(url) else {
        return Zeroizing::new(url.to_string());
    };
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let (userinfo, host_port) = authority.rsplit_once('@').unwrap_or(("", authority));
    let port = match host_port.rsplit_once(']') {
        Some((_, after)) => after.strip_prefix(':').unwrap_or(""),
        None => host_port.split_once(':').map_or("", |(_, p)| p),
    };
    let secure = scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss");
    let plain = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws");
    let port = if (port == "443" && secure) || (port == "80" && plain) { "" } else { port };
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let extra = rest.find(['?', '#']).map_or("", |i| &rest[i..]);
    Zeroizing::new(format!("{userinfo}@{host}:{port}{extra}"))
}

/// What a field adds to a login besides its username and password, hashed.
fn field_detail(template_id: Option<&str>, field_type: &str, name: &str, value: &str) -> Option<Detail> {
    if value.is_empty() || matches!(template_id, Some("tpl_username" | "tpl_password")) {
        return None;
    }
    if template_id == Some("tpl_url") || field_type == "url" {
        return Some(detail("url", "", &url_service(value)));
    }
    if template_id == Some("tpl_totp") || field_type == "otp" {
        return Some(match crate::totp::parse(value) {
            Ok(p) => p.fingerprint(),
            Err(_) => detail("totp", "", value),
        });
    }
    Some(detail("field", name, value))
}

fn notes_detail(notes: &str) -> Option<Detail> {
    let notes = notes.trim();
    (!notes.is_empty()).then(|| detail("notes", "", notes))
}

fn item_details(item: &BitwardenItem) -> HashSet<Detail> {
    item.fields
        .iter()
        .filter_map(|f| field_detail(f.template_id, f.field_type, &f.name, &f.value))
        .chain(notes_detail(&item.notes))
        .collect()
}

/// Logins to compare with: those in the vault, then those just imported.
struct KnownLogins {
    details: Vec<HashSet<Detail>>,
    by_key: HashMap<[u8; 32], Vec<usize>>,
}

/// The parts of a vault login its duplicate keys are made of.
#[derive(Default)]
struct LoginParts {
    urls: Vec<Zeroizing<String>>,
    usernames: Vec<Zeroizing<String>>,
    passwords: Vec<Zeroizing<String>>,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl LoginParts {
    fn add(&mut self, template_id: Option<&str>, field_type: &str, name: &str, protected: bool, value: Zeroizing<String>) {
        if template_id == Some("tpl_username") && self.username.is_empty() {
            self.username = value.clone();
        }
        if template_id == Some("tpl_password") && self.password.is_empty() {
            self.password = value.clone();
        }
        if template_id == Some("tpl_url") || field_type == "url" {
            self.urls.push(value);
        } else if crate::health::is_password_field("login", field_type, template_id) {
            self.passwords.push(value);
        } else if !protected
            && (matches!(template_id, Some("tpl_username" | "tpl_email"))
                || field_type == "email"
                || (template_id.is_none()
                    && field_type == "text"
                    && matches!(name.to_lowercase().as_str(), "username" | "login" | "user" | "user name")))
        {
            self.usernames.push(value);
        }
    }

    /// Every key the browser import would give this entry (same fields as
    /// `browser_csv::existing_keys`), plus the one `login_keys` gives it, which
    /// ignores other secrets and login-like fields. Too many combinations, and
    /// only the latter remain.
    fn for_each_key(&self, mut f: impl FnMut([u8; 32])) {
        for u in &self.urls {
            f(dup_key(u, &self.username, &self.password));
        }
        let total = self
            .urls
            .len()
            .saturating_mul(self.usernames.len().max(1))
            .saturating_mul(self.passwords.len().max(1));
        if total > MAX_ENTRY_KEYS {
            return;
        }
        let none = [Zeroizing::new(String::new())];
        let names = if self.usernames.is_empty() { &none[..] } else { &self.usernames };
        let words = if self.passwords.is_empty() { &none[..] } else { &self.passwords };
        for u in &self.urls {
            for n in names {
                for p in words {
                    f(dup_key(u, n, p));
                }
            }
        }
    }
}

impl KnownLogins {
    /// Reads the live logins; only keys in `wanted` (the export's own) are kept.
    fn load(conn: &Connection, wanted: &HashSet<[u8; 32]>) -> Result<Self> {
        let mut known = KnownLogins { details: Vec::new(), by_key: HashMap::new() };
        let mut stmt = conn.prepare(
            "SELECT e.id, e.notes, f.template_id, f.field_type, f.name, f.value, f.is_protected
             FROM entries e LEFT JOIN entry_fields f ON f.entry_id = e.id
             WHERE e.is_deleted = 0 AND e.entry_type = 'login'
             ORDER BY e.id",
        )?;
        let mut rows = stmt.query([])?;
        let mut current: Option<String> = None;
        let mut parts = LoginParts::default();
        let mut details = HashSet::new();
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            if current.as_deref() != Some(id.as_str()) {
                if current.is_some() {
                    known.add_parts(std::mem::take(&mut parts), std::mem::take(&mut details), wanted);
                }
                let notes = Zeroizing::new(r.get::<_, Option<String>>(1)?.unwrap_or_default());
                details.extend(notes_detail(&notes));
                current = Some(id);
            }
            let Some(name) = r.get::<_, Option<String>>(4)?.map(Zeroizing::new) else { continue };
            let template_id: Option<String> = r.get(2)?;
            let field_type = r.get::<_, Option<String>>(3)?.unwrap_or_default();
            let value = Zeroizing::new(r.get::<_, Option<String>>(5)?.unwrap_or_default());
            let protected = r.get::<_, Option<i64>>(6)?.unwrap_or(0) != 0;
            details.extend(field_detail(template_id.as_deref(), &field_type, &name, &value));
            parts.add(template_id.as_deref(), &field_type, &name, protected, value);
        }
        if current.is_some() {
            known.add_parts(parts, details, wanted);
        }
        Ok(known)
    }

    fn add_parts(&mut self, parts: LoginParts, details: HashSet<Detail>, wanted: &HashSet<[u8; 32]>) {
        let mut keys: HashSet<[u8; 32]> = HashSet::new();
        parts.for_each_key(|k| {
            if wanted.contains(&k) {
                keys.insert(k);
            }
        });
        if !keys.is_empty() {
            self.add(keys, details);
        }
    }

    /// Whether a known login with one of `keys` already holds all of `details`.
    fn covers(&self, keys: &[[u8; 32]], details: &HashSet<Detail>) -> bool {
        keys.iter()
            .filter_map(|k| self.by_key.get(k))
            .any(|list| list.iter().take(MAX_LOGIN_CANDIDATES).any(|&i| details.is_subset(&self.details[i])))
    }

    /// `keys` are distinct.
    fn add(&mut self, keys: impl IntoIterator<Item = [u8; 32]>, details: HashSet<Detail>) {
        let i = self.details.len();
        self.details.push(details);
        for k in keys {
            self.by_key.entry(k).or_default().push(i);
        }
    }
}

/// Nothing worth an entry: no notes and no field besides URLs.
fn is_empty_item(item: &BitwardenItem) -> bool {
    item.notes.is_empty() && item.fields.iter().all(|f| f.field_type == "url")
}

fn folder_segments(path: &str) -> Vec<String> {
    let mut segs: Vec<String> = path
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if segs.len() > MAX_FOLDER_DEPTH {
        let tail = segs.split_off(MAX_FOLDER_DEPTH - 1).join("/");
        segs.push(tail);
    }
    segs
}

/// The folder an item goes to: `a/b` becomes `b` inside `a`, each level
/// reused by name when it already exists. Created only when an entry lands
/// in it.
fn resolve_folder(tx: &Connection, path: &str, cache: &mut HashMap<String, String>, now: i64) -> Result<String> {
    let segs = folder_segments(path);
    if segs.is_empty() {
        return Ok("root".to_string());
    }
    let key = segs.join("/");
    if let Some(id) = cache.get(&key) {
        return Ok(id.clone());
    }
    let mut parent = "root".to_string();
    for seg in &segs {
        parent = crate::folders::find_or_create(tx, Some(&parent), seg, now)?.id;
    }
    cache.insert(key, parent.clone());
    Ok(parent)
}

fn folder_count(tx: &Connection) -> Result<i64> {
    Ok(tx.query_row("SELECT count(*) FROM folders", [], |r| r.get(0))?)
}

/// Imports the parsed items in one transaction.
pub fn import(conn: &Connection, export: &BitwardenExport, now: i64) -> Result<BitwardenImportReport> {
    let mut rep = BitwardenImportReport {
        format: export.format.as_str().to_string(),
        skipped_unsupported: export.skipped_unsupported,
        passkeys_not_imported: export.passkeys_not_imported,
        histories_not_imported: export.histories_not_imported,
        ..Default::default()
    };
    let tx = conn.unchecked_transaction()?;
    let folders_before = folder_count(&tx)?;
    let wanted: HashSet<[u8; 32]> = export.items.iter().filter_map(login_keys).flatten().collect();
    let mut logins = KnownLogins::load(&tx, &wanted)?;
    let mut content_seen = existing_content_keys(&tx)?;
    let mut folder_ids = HashMap::new();
    for item in &export.items {
        // Counted for a skipped item too: what is over the limit is not in the
        // vault either way.
        rep.fields_dropped = rep.fields_dropped.saturating_add(item.dropped);
        if is_empty_item(item) {
            rep.skipped_empty += 1;
            continue;
        }
        if !content_seen.insert(item_content_key(item)) {
            rep.skipped_duplicates += 1;
            continue;
        }
        if let Some(keys) = login_keys(item) {
            let details = item_details(item);
            if logins.covers(&keys, &details) {
                rep.skipped_duplicates += 1;
                continue;
            }
            logins.add(keys, details);
        }
        let folder = resolve_folder(&tx, &item.folder, &mut folder_ids, now)?;
        insert_item(&tx, item, &folder, now)?;
        rep.entries += 1;
    }
    rep.folders_new = u32::try_from(folder_count(&tx)? - folders_before).unwrap_or(0);
    tx.commit()?;
    Ok(rep)
}

fn insert_item(tx: &Connection, item: &BitwardenItem, folder_id: &str, now: i64) -> Result<()> {
    let entry_id = uuid::Uuid::new_v4().to_string();
    let notes = (!item.notes.is_empty()).then_some(item.notes.as_str());
    tx.execute(
        "INSERT INTO entries (id, folder_id, title, notes, is_favorite, entry_type, is_deleted, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?7)",
        params![entry_id, folder_id, item.title, notes, item.favorite as i64, item.entry_type, now],
    )?;
    let mut sort: i64 = 0;
    for f in &item.fields {
        insert_field(tx, &entry_id, f.template_id, &f.name, &f.value, f.protected, f.field_type, &mut sort)?;
    }
    if item.favorite {
        let fav = crate::tags::ensure_favorite_tag(tx)?;
        tx.execute(
            "INSERT OR IGNORE INTO entry_tags (entry_id, tag_id) VALUES (?1, ?2)",
            params![entry_id, fav],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    const JSON_ALL: &str = r#"{
      "encrypted": false,
      "folders": [
        {"id": "f1", "name": "Work"},
        {"id": "f2", "name": "Work/Servers"}
      ],
      "items": [
        {"id": "i1", "folderId": "f2", "type": 1, "name": "GitHub", "notes": "login note", "favorite": true,
         "fields": [
           {"name": "Recovery", "value": "abc", "type": 1, "linkedId": null},
           {"name": "Plan", "value": "pro", "type": 0, "linkedId": null},
           {"name": "Remember", "value": "true", "type": 2, "linkedId": null},
           {"name": "Alias", "value": null, "type": 3, "linkedId": 100}
         ],
         "login": {
           "uris": [{"match": null, "uri": "https://github.com/login"}, {"match": null, "uri": "https://gist.github.com"}],
           "username": "octo", "password": "pw1",
           "totp": "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP"
         }},
        {"id": "i2", "folderId": null, "type": 2, "name": "Wifi codes", "notes": "line1\nline2",
         "favorite": false, "secureNote": {"type": 0}},
        {"id": "i3", "folderId": "f1", "type": 3, "name": "Visa", "notes": null, "favorite": false,
         "card": {"cardholderName": "Jane Doe", "brand": "Visa", "number": "4111111111111111",
                  "expMonth": "3", "expYear": "2029", "code": "123"}},
        {"id": "i4", "folderId": null, "type": 4, "name": "Me", "notes": null, "favorite": false,
         "identity": {"firstName": "Jane", "lastName": "Doe", "email": "jane@example.com",
                      "phone": "+100", "ssn": "123-45-6789", "city": "Springfield"}},
        {"id": "i5", "folderId": null, "type": 5, "name": "Server key", "notes": null, "favorite": false,
         "sshKey": {"privateKey": "-----BEGIN KEY-----", "publicKey": "ssh-ed25519 AAA", "keyFingerprint": "SHA256:x"}},
        {"id": "i6", "folderId": null, "type": 9, "name": "Future type", "favorite": false}
      ]
    }"#;

    fn field(conn: &Connection, title: &str, name: &str) -> (Option<String>, String, String, i64) {
        conn.query_row(
            "SELECT f.template_id, f.value, f.field_type, f.is_protected FROM entry_fields f
             JOIN entries e ON e.id = f.entry_id WHERE e.title = ?1 AND f.name = ?2",
            [title, name],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
    }

    fn entry_type(conn: &Connection, title: &str) -> String {
        conn.query_row("SELECT entry_type FROM entries WHERE title = ?1", [title], |r| r.get(0)).unwrap()
    }

    // ---- parse ----

    #[test]
    fn json_maps_every_supported_type() {
        let export = parse(JSON_ALL.as_bytes()).unwrap();
        assert_eq!(export.format, BitwardenFormat::Json);
        assert_eq!(export.items.len(), 5);
        assert_eq!(export.skipped_unsupported, 1);
    }

    #[test]
    fn logins_with_passkeys_are_counted() {
        let json = br#"{"encrypted": false, "items": [
            {"type": 1, "name": "A", "login": {"username": "u", "fido2Credentials": [{"credentialId": "x", "keyValue": "k"}]}},
            {"type": 1, "name": "B", "login": {"username": "v", "fido2Credentials": []}},
            {"type": 1, "name": "C", "login": {"username": "w", "fido2Credentials": null}}]}"#;
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &parse(json).unwrap(), 1).unwrap();
        assert_eq!((rep.entries, rep.passkeys_not_imported), (3, 1));
    }

    #[test]
    fn items_with_password_history_are_counted() {
        let json = br#"{"encrypted": false, "items": [
            {"type": 1, "name": "A", "login": {"username": "u"}, "passwordHistory": [{"lastUsedDate": "x", "password": "old"}]},
            {"type": 1, "name": "B", "login": {"username": "v"}, "passwordHistory": []},
            {"type": 1, "name": "C", "login": {"username": "w"}, "passwordHistory": null}]}"#;
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &parse(json).unwrap(), 1).unwrap();
        assert_eq!((rep.entries, rep.histories_not_imported), (3, 1));
    }

    #[test]
    fn long_folder_names_are_cut() {
        let json = format!(
            r#"{{"encrypted": false, "folders": [{{"id": "f", "name": "{}"}}], "items": [{{"type": 1, "name": "A", "folderId": "f", "login": {{"username": "u"}}}}]}}"#,
            "é".repeat(5000)
        );
        let export = parse(json.as_bytes()).unwrap();
        assert_eq!(export.items[0].folder.chars().count(), MAX_FOLDER_CHARS);
    }

    #[test]
    fn encrypted_json_is_rejected() {
        let pw = br#"{"encrypted": true, "passwordProtected": true, "salt": "x", "kdfType": 0, "data": "2.abc"}"#;
        assert!(matches!(parse(pw), Err(VaultError::BitwardenEncrypted)));
        let account = br#"{"encrypted": true, "encKeyValidation_DO_NOT_EDIT": "2.x", "folders": [], "items": [{"type": 1, "name": "2.enc"}]}"#;
        assert!(matches!(parse(account), Err(VaultError::BitwardenEncrypted)));
    }

    #[test]
    fn json_without_items_is_unknown() {
        assert!(matches!(parse(br#"{"foo": 1}"#), Err(VaultError::BitwardenUnknownFormat)));
    }

    #[test]
    fn broken_json_is_invalid() {
        assert!(matches!(parse(br#"{"items": [ {"type": 1"#), Err(VaultError::BitwardenInvalid)));
        assert!(matches!(parse(br#"{"items": [{"type": "login"}]}"#), Err(VaultError::BitwardenInvalid)));
    }

    #[test]
    fn wrong_csv_header_is_unknown() {
        for header in [
            "name,url,username,password,note",
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,extra",
            "favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
        ] {
            let csv = format!("{header}\n");
            assert!(matches!(parse(csv.as_bytes()), Err(VaultError::BitwardenUnknownFormat)), "{header}");
        }
        assert!(matches!(parse(b""), Err(VaultError::BitwardenUnknownFormat)));
    }

    #[test]
    fn non_utf8_is_invalid() {
        assert!(matches!(parse(b"folder,type\n\xff\n"), Err(VaultError::BitwardenInvalid)));
    }

    #[test]
    fn oversize_is_rejected() {
        let big = vec![b'a'; MAX_BITWARDEN_EXPORT_SIZE + 1];
        assert!(matches!(parse(&big), Err(VaultError::BitwardenTooLarge)));
    }

    #[test]
    fn card_expiry_formats() {
        assert_eq!(card_expiry("3", "2029"), "03/29");
        assert_eq!(card_expiry("12", "29"), "12/29");
        assert_eq!(card_expiry("", "2029"), "29");
        assert_eq!(card_expiry("", ""), "");
    }

    #[test]
    fn deep_folder_names_are_capped() {
        let path = vec!["x"; MAX_FOLDER_DEPTH + 3].join("/");
        let segs = folder_segments(&path);
        assert_eq!(segs.len(), MAX_FOLDER_DEPTH);
        assert_eq!(segs.last().unwrap(), "x/x/x/x");
        assert_eq!(folder_segments(" / a // b "), vec!["a", "b"]);
    }

    // ---- import ----

    #[test]
    fn json_import_maps_fields_folders_and_favorite() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &parse(JSON_ALL.as_bytes()).unwrap(), 1).unwrap();
        assert_eq!(rep.format, "json");
        assert_eq!(
            (rep.entries, rep.skipped_duplicates, rep.skipped_empty, rep.skipped_unsupported, rep.folders_new),
            (5, 0, 0, 1, 2)
        );

        // Login
        assert_eq!(entry_type(&conn, "GitHub"), "login");
        assert_eq!(field(&conn, "GitHub", "Username").0.as_deref(), Some("tpl_username"));
        let pw = field(&conn, "GitHub", "Password");
        assert_eq!((pw.0.as_deref(), pw.1.as_str(), pw.3), (Some("tpl_password"), "pw1", 1));
        assert_eq!(field(&conn, "GitHub", "URL").1, "https://github.com/login");
        assert_eq!(field(&conn, "GitHub", "URL 2").2, "url");
        assert_eq!(field(&conn, "GitHub", "TOTP").0.as_deref(), Some("tpl_totp"));
        let hidden = field(&conn, "GitHub", "Recovery");
        assert_eq!((hidden.2.as_str(), hidden.3), ("secret", 1));
        assert_eq!(field(&conn, "GitHub", "Plan").3, 0);
        assert_eq!(field(&conn, "GitHub", "Remember").1, "true");
        let linked: i64 = conn
            .query_row("SELECT count(*) FROM entry_fields WHERE name = 'Alias'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(linked, 0);
        let (notes, fav, folder): (Option<String>, i64, String) = conn
            .query_row("SELECT notes, is_favorite, folder_id FROM entries WHERE title = 'GitHub'", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((notes.as_deref(), fav), (Some("login note"), 1));
        let fav_tag: i64 = conn
            .query_row(
                "SELECT count(*) FROM entry_tags et JOIN tags t ON t.id = et.tag_id WHERE t.name = ?1",
                [crate::tags::FAVORITE_TAG],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fav_tag, 1);
        // Nested folder: Servers inside Work, Work reused for the card.
        let (fname, parent): (String, String) = conn
            .query_row("SELECT name, parent_id FROM folders WHERE id = ?1", [&folder], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        let parent_name: String = conn.query_row("SELECT name FROM folders WHERE id = ?1", [&parent], |r| r.get(0)).unwrap();
        assert_eq!((fname.as_str(), parent_name.as_str()), ("Servers", "Work"));
        let card_folder: String = conn
            .query_row("SELECT folder_id FROM entries WHERE title = 'Visa'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(card_folder, parent);

        // Secure note: body in the note field, entry notes empty.
        assert_eq!(entry_type(&conn, "Wifi codes"), "secure_note");
        assert_eq!(field(&conn, "Wifi codes", "Note").1, "line1\nline2");

        // Card
        assert_eq!(entry_type(&conn, "Visa"), "card");
        assert_eq!(field(&conn, "Visa", "Expiry (MM/YY)").1, "03/29");
        let cvv = field(&conn, "Visa", "Security code (CVV)");
        assert_eq!((cvv.1.as_str(), cvv.3), ("123", 1));

        // Identity
        assert_eq!(entry_type(&conn, "Me"), "secure_note");
        assert_eq!(field(&conn, "Me", "Email").2, "email");
        let ssn = field(&conn, "Me", "SSN");
        assert_eq!((ssn.2.as_str(), ssn.3), ("text", 1));

        // SSH key
        assert_eq!(entry_type(&conn, "Server key"), "secure_note");
        assert_eq!(field(&conn, "Server key", "Private key").3, 1);
    }

    #[test]
    fn json_reimport_skips_everything() {
        let conn = db::create_fresh().unwrap();
        let export = parse(JSON_ALL.as_bytes()).unwrap();
        import(&conn, &export, 1).unwrap();
        let rep = import(&conn, &export, 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates, rep.folders_new), (0, 5, 0));
    }

    const CSV_HEADER: &str = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp";

    fn csv(rows: &str) -> BitwardenExport {
        parse(format!("{CSV_HEADER}\n{rows}").as_bytes()).unwrap()
    }

    #[test]
    fn csv_imports_logins_notes_and_fields() {
        let conn = db::create_fresh().unwrap();
        let export = csv(
            "Social,1,login,Twitter,hi,\"PIN: 1234\nColor: blue: dark\",0,\"https://twitter.com,https://x.com\",me,pw,JBSWY3DPEHPK3PXP\n\
             ,,note,Diary,\"dear diary\",,0,,,,\n\
             ,,card,Nope,,,0,,,,\n",
        );
        assert_eq!(export.format, BitwardenFormat::Csv);
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!(rep.format, "csv");
        assert_eq!((rep.entries, rep.skipped_unsupported, rep.folders_new), (2, 1, 1));
        assert_eq!(field(&conn, "Twitter", "PIN").1, "1234");
        assert_eq!(field(&conn, "Twitter", "Color").1, "blue: dark");
        assert_eq!(field(&conn, "Twitter", "URL 2").1, "https://x.com");
        assert_eq!(field(&conn, "Twitter", "TOTP").2, "otp");
        let fav: i64 = conn.query_row("SELECT is_favorite FROM entries WHERE title = 'Twitter'", [], |r| r.get(0)).unwrap();
        assert_eq!(fav, 1);
        assert_eq!(entry_type(&conn, "Diary"), "secure_note");
        assert_eq!(field(&conn, "Diary", "Note").1, "dear diary");
    }

    #[test]
    fn csv_header_with_archived_date_is_accepted() {
        let export = parse(
            b"folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\n\
              ,,login,A,,,0,,https://a.com,u,p,\n",
        )
        .unwrap();
        assert_eq!(export.items.len(), 1);
    }

    #[test]
    fn csv_custom_field_values_keep_their_lines() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &csv(",,login,A,,\"Recovery: first\nsecond\n\nfourth\nPIN: 1\",0,https://a.com,u,p,\n"), 1).unwrap();
        assert_eq!(field(&conn, "A", "Recovery").1, "first\nsecond\n\nfourth");
        assert_eq!(field(&conn, "A", "PIN").1, "1");
    }

    #[test]
    fn csv_custom_fields_split_into_slices_of_the_cell() {
        assert_eq!(
            csv_custom_fields("loose\r\nA: 1\r\nmore\r\nB: \nC: x: y\n"),
            vec![("", "loose"), ("A", "1\r\nmore"), ("B", ""), ("C", "x: y")]
        );
        assert!(csv_custom_fields(" \n").is_empty());
    }

    #[test]
    fn csv_organization_header_is_accepted() {
        let export = parse(
            b"collections,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
              Team,login,A,,,0,https://a.com,u,p,\n",
        )
        .unwrap();
        assert_eq!(export.items.len(), 1);
    }

    #[test]
    fn csv_keeps_username_verbatim_and_blank_as_empty() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &csv(",,login,A,,,0,https://a.com, alice ,p,\n,,login,B,,,0,https://b.com,  ,q,\n"), 1).unwrap();
        assert_eq!(field(&conn, "A", "Username").1, " alice ");
        let b_users: i64 = conn
            .query_row(
                "SELECT count(*) FROM entry_fields f JOIN entries e ON e.id = f.entry_id
                 WHERE e.title = 'B' AND f.name = 'Username'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(b_users, 0);
    }

    #[test]
    fn duplicate_inside_file_is_skipped() {
        let conn = db::create_fresh().unwrap();
        let rep = import(
            &conn,
            &csv(",,login,A,,,0,https://a.com/login,u,p,\n,,login,A2,,,0,https://www.a.com,u,p,\n,,note,N,body,,0,,,,\n,,note,N,body,,0,,,,\n"),
            1,
        )
        .unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (2, 2));
    }

    #[test]
    fn login_already_in_vault_is_a_duplicate() {
        let conn = db::create_fresh().unwrap();
        // Same login saved earlier through the browser import.
        let browser = crate::browser_csv::parse(b"name,url,username,password\nA,https://login.a.com,u,p\n").unwrap();
        crate::browser_csv::import(&conn, &browser, 1).unwrap();
        let rep = import(&conn, &csv(",,login,A,,,0,https://login.a.com/in,u,p,\n,,login,A,,,0,https://a.com,u,other,\n"), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (1, 1));
    }

    #[test]
    fn logins_without_a_site_match_on_their_content() {
        let conn = db::create_fresh().unwrap();
        let export = csv(",,login,Router A,,,0,,admin,admin,\n,,login,Router B,,,0,,admin,admin,\n");
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (2, 0));
        let again = import(&conn, &export, 2).unwrap();
        assert_eq!((again.entries, again.skipped_duplicates), (0, 2));
    }

    #[test]
    fn login_that_adds_something_is_not_a_duplicate() {
        let base = ",,login,A,,,0,https://git.a.com,u,p,\n";
        for more in [
            ",,login,A,,,0,https://jira.a.com,u,p,\n",
            ",,login,A,,,0,\"https://git.a.com,https://b.com\",u,p,\n",
            ",,login,A,,,0,https://git.a.com,u,p,JBSWY3DPEHPK3PXP\n",
            ",,login,A,a note,,0,https://git.a.com,u,p,\n",
            ",,login,A,,PIN: 1,0,https://git.a.com,u,p,\n",
        ] {
            let conn = db::create_fresh().unwrap();
            let rep = import(&conn, &csv(&format!("{base}{more}")), 1).unwrap();
            assert_eq!((rep.entries, rep.skipped_duplicates), (2, 0), "{more:?}");
            let again = import(&conn, &csv(&format!("{base}{more}")), 2).unwrap();
            assert_eq!((again.entries, again.skipped_duplicates), (0, 2), "{more:?}");
        }
    }

    #[test]
    fn services_on_one_host_differ_by_port_and_userinfo() {
        for (a, b, same) in [
            ("http://192.168.1.10:3000", "http://192.168.1.10:9000", false),
            ("https://a.com", "https://a.com:8443", false),
            ("https://a.com", "https://t:k@a.com", false),
            ("https://a.com", "https://a.com:443/in", true),
            ("http://a.com:80", "https://www.a.com/x", true),
            ("https://a.com/?company=1", "https://a.com/?company=2", false),
            ("https://a.com/#/one", "https://a.com/#/two", false),
            ("http://[::1]:80/", "http://[::1]", true),
            ("http://[::1]:81/", "http://[::1]", false),
        ] {
            let conn = db::create_fresh().unwrap();
            let rep = import(&conn, &csv(&format!(",,login,A,,,0,{a},u,p,\n,,login,B,,,0,{b},u,p,\n")), 1).unwrap();
            assert_eq!(rep.entries, if same { 1 } else { 2 }, "{a} {b}");
        }
    }

    /// The second import compares with what the vault stored, not with the
    /// items in memory: extra secrets and login-like fields must not hide the
    /// entry that covered a duplicate the first time.
    #[test]
    fn reimport_with_a_covered_login_adds_nothing() {
        for extra in [
            r#","fields":[{"name":"Recovery","value":"abc","type":1}]"#,
            r#","fields":[{"name":"Login","value":"other","type":0}]"#,
            r#","notes":"n""#,
        ] {
            for login in [
                r#"{"username":"u","uris":[{"uri":"https://a.com"}]}"#,
                r#"{"password":"p","uris":[{"uri":"https://a.com"}]}"#,
                r#"{"username":"u","password":"p","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://a.com"}]}"#,
                r#"{"username":"u","totp":"steam://JBSWY3DPEHPK3PXP","uris":[{"uri":"https://a.com"}]}"#,
            ] {
                let json = format!(
                    r#"{{"encrypted":false,"items":[{{"type":1,"name":"A","login":{login}{extra}}},{{"type":1,"name":"B","login":{login}}}]}}"#
                );
                let export = parse(json.as_bytes()).unwrap();
                let conn = db::create_fresh().unwrap();
                let first = import(&conn, &export, 1).unwrap();
                assert_eq!((first.entries, first.skipped_duplicates), (1, 1), "{json}");
                let again = import(&conn, &export, 2).unwrap();
                assert_eq!((again.entries, again.skipped_duplicates), (0, 2), "{json}");
            }
        }
    }

    #[test]
    fn totp_with_other_parameters_is_not_a_duplicate() {
        let item = |totp: &str| {
            format!(r#"{{"type":1,"name":"A","login":{{"username":"u","password":"p","totp":"{totp}","uris":[{{"uri":"https://a.com"}}]}}}}"#)
        };
        for (other, entries) in [
            ("otpauth://totp/B?secret=JBSWY3DPEHPK3PXP&digits=8", 2),
            ("otpauth://totp/B?secret=JBSWY3DPEHPK3PXP&period=60", 2),
            ("otpauth://totp/B?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256", 2),
            ("otpauth://totp/B?secret=JBSWY3DPEHPK3PXP&issuer=X", 1),
        ] {
            let json = format!(
                r#"{{"encrypted":false,"items":[{},{}]}}"#,
                item("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP"),
                item(other)
            );
            let conn = db::create_fresh().unwrap();
            assert_eq!(import(&conn, &parse(json.as_bytes()).unwrap(), 1).unwrap().entries, entries, "{other}");
        }
    }

    #[test]
    fn entry_with_too_many_combinations_still_matches_its_own_login() {
        let conn = db::create_fresh().unwrap();
        let custom: Vec<String> = (0..50)
            .flat_map(|i| {
                [
                    format!(r#"{{"name":"S{i}","value":"s{i}","type":1}}"#),
                    format!(r#"{{"name":"user","value":"n{i}","type":0}}"#),
                ]
            })
            .collect();
        let uris: Vec<String> = (0..50).map(|i| format!(r#"{{"uri":"https://h{i}.com"}}"#)).collect();
        let json = |fields: &str, name: &str| {
            format!(
                r#"{{"encrypted":false,"items":[{{"type":1,"name":"{name}","login":{{"username":"u","password":"p","uris":[{}]}},"fields":[{fields}]}}]}}"#,
                uris.join(",")
            )
        };
        import(&conn, &parse(json(&custom.join(","), "A").as_bytes()).unwrap(), 1).unwrap();
        let rep = import(&conn, &parse(json("", "B").as_bytes()).unwrap(), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (0, 1));
    }

    #[test]
    fn same_totp_under_another_title_adds_nothing() {
        let conn = db::create_fresh().unwrap();
        let rep = import(
            &conn,
            &csv(",,login,A,,,0,https://a.com,u,p,JBSWY3DPEHPK3PXP\n,,login,B,,,0,https://a.com/x,u,p,JBSWY3DPEHPK3PXP\n"),
            1,
        )
        .unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (1, 1));
    }

    #[test]
    fn fields_over_the_limit_are_left_out_and_counted() {
        let conn = db::create_fresh().unwrap();
        let uris: Vec<String> = (0..MAX_ITEM_URIS + 5).map(|i| format!("https://a.com/{i}")).collect();
        let uris = uris.join(",");
        let fields: String = (0..MAX_ITEM_FIELDS).map(|i| format!("F{i}: v\n")).collect();
        let row = format!(",,login,A,,\"{fields}\",0,\"{uris}\",u,p,JBSWY3DPEHPK3PXP\n");
        let rep = import(&conn, &csv(&row), 1).unwrap();
        let kept: i64 = conn.query_row("SELECT count(*) FROM entry_fields", [], |r| r.get(0)).unwrap();
        assert_eq!(kept as usize, MAX_ITEM_FIELDS);
        // Username, password and TOTP come before the custom fields.
        assert_eq!(field(&conn, "A", "TOTP").2, "otp");
        assert_eq!(rep.fields_dropped as usize, 5 + MAX_ITEM_URIS + 3);
        let again = import(&conn, &csv(&row), 2).unwrap();
        assert_eq!((again.entries, again.skipped_duplicates), (0, 1));
        assert_eq!(again.fields_dropped, rep.fields_dropped);
    }

    #[test]
    fn passwordless_login_matches_existing_entry() {
        let conn = db::create_fresh().unwrap();
        let export = csv(",,login,A,,,0,https://a.com,u,,\n");
        assert_eq!(import(&conn, &export, 1).unwrap().entries, 1);
        assert_eq!(import(&conn, &export, 2).unwrap().skipped_duplicates, 1);
    }

    #[test]
    fn deleted_entry_does_not_count_as_duplicate() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &csv(",,login,A,,,0,https://a.com,u,p,\n,,note,N,body,,0,,,,\n"), 1).unwrap();
        conn.execute("UPDATE entries SET is_deleted = 1", []).unwrap();
        let rep = import(&conn, &csv(",,login,A,,,0,https://a.com,u,p,\n,,note,N,body,,0,,,,\n"), 2).unwrap();
        assert_eq!(rep.entries, 2);
    }

    #[test]
    fn empty_rows_are_skipped() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &csv(",,login,A,,,0,https://a.com,,,\n,,note,N,,,0,,,,\n,,,,,,,,,,\n"), 1).unwrap();
        assert_eq!((rep.entries, rep.skipped_empty), (0, 3));
    }

    #[test]
    fn same_name_card_with_other_number_is_imported() {
        let conn = db::create_fresh().unwrap();
        let json = |number: &str| {
            format!(
                r#"{{"encrypted": false, "items": [{{"type": 3, "name": "Visa", "card": {{"number": "{number}"}}}}]}}"#
            )
        };
        import(&conn, &parse(json("4111").as_bytes()).unwrap(), 1).unwrap();
        let rep = import(&conn, &parse(json("4222").as_bytes()).unwrap(), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (1, 0));
    }
}
