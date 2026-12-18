//! One-time import of a Bitwarden export: the unencrypted JSON export (folders,
//! logins, secure notes, cards, identities, SSH keys, custom fields) and the
//! CSV export (logins and secure notes). The file is UNTRUSTED and holds
//! plaintext secrets: it is parsed here, in Rust, and only a count report
//! leaves this module. An encrypted (password-protected or account-restricted)
//! JSON export fails with a typed error; it is never decrypted. Duplicates are
//! skipped as `item_import` describes.

use std::collections::HashMap;

use rusqlite::Connection;
use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Result, VaultError};
use crate::entries::{SSH_FINGERPRINT, SSH_PRIVATE_KEY, SSH_PUBLIC_KEY};
use crate::item_import::{
    card_expiry, clean_uris, iso8601_secs, lenient, title_for, CappedVec, ImportItem, ImportPasskey, ItemBuilder,
    MAX_ITEM_FIELDS,
};
pub use crate::item_import::ManagerImportReport as BitwardenImportReport;

/// Largest export accepted. JSON is verbose, so the cap is above the browser
/// CSV one; an export never carries attachments.
pub const MAX_BITWARDEN_EXPORT_SIZE: usize = 20 * 1024 * 1024;

/// Most items, and most folders, accepted: a three-byte `{},` costs hundreds
/// of bytes in memory.
pub const MAX_BITWARDEN_ITEMS: usize = 50_000;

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

pub struct BitwardenExport {
    pub format: BitwardenFormat,
    pub items: Vec<ImportItem>,
    /// Items of a type Kokos has no mapping for.
    pub skipped_unsupported: u32,
    /// Passkeys in the file Kokos cannot use: not ECDSA P-256, damaged, or
    /// past the per-login cap. A CSV export has none.
    pub passkeys_not_imported: u32,
    /// Items in the file that have earlier passwords, which are not imported.
    pub histories_not_imported: u32,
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
/// `IgnoredAny` stores nothing, so this pass costs no memory per item.
#[derive(Deserialize)]
struct JsonProbe {
    #[serde(default)]
    encrypted: Option<bool>,
    #[serde(default, rename = "passwordProtected")]
    password_protected: Option<bool>,
    #[serde(default)]
    items: Option<IgnoredAny>,
}

/// Holds no secrets itself: folders and items wipe themselves when dropped.
#[derive(Deserialize)]
struct JsonExport {
    #[serde(default)]
    folders: Option<CappedList<JsonFolder>>,
    #[serde(default)]
    items: Option<CappedList<JsonItem>>,
}

/// An array read up to `MAX_BITWARDEN_ITEMS` elements. The rest is skipped
/// without being stored, and only `over` tells that there was more.
struct CappedList<T> {
    list: Vec<T>,
    over: bool,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for CappedList<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct ListVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ListVisitor<T> {
            type Value = CappedList<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
                let mut out = CappedList { list: Vec::new(), over: false };
                while out.list.len() < MAX_BITWARDEN_ITEMS {
                    match seq.next_element()? {
                        Some(v) => out.list.push(v),
                        None => return Ok(out),
                    }
                }
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    out.over = true;
                }
                Ok(out)
            }
        }

        d.deserialize_seq(ListVisitor(std::marker::PhantomData))
    }
}

/// The custom fields of one item that can be imported: one with a value, and
/// not a linked one (an alias of the login's own username or password). An
/// item keeps at most `MAX_ITEM_FIELDS`, so more are counted, not stored.
#[derive(Zeroize, ZeroizeOnDrop)]
struct JsonFields {
    list: Vec<JsonField>,
    over: u32,
}

impl<'de> Deserialize<'de> for JsonFields {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct FieldsVisitor;

        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = JsonFields;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an array of fields")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<JsonFields, A::Error> {
                let mut out = JsonFields { list: Vec::new(), over: 0 };
                while let Some(field) = seq.next_element::<JsonField>()? {
                    if field.kind == Some(3) || s(&field.value).is_empty() {
                        continue;
                    }
                    if out.list.len() < MAX_ITEM_FIELDS {
                        out.list.push(field);
                    } else {
                        out.over = out.over.saturating_add(1);
                    }
                }
                Ok(out)
            }
        }

        d.deserialize_seq(FieldsVisitor)
    }
}

/// The non-blank addresses of one login.
#[derive(Zeroize, ZeroizeOnDrop)]
struct JsonUris(Vec<String>);

impl<'de> Deserialize<'de> for JsonUris {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct UrisVisitor;

        impl<'de> Visitor<'de> for UrisVisitor {
            type Value = JsonUris;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an array of addresses")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<JsonUris, A::Error> {
                let mut out = JsonUris(Vec::new());
                while let Some(mut u) = seq.next_element::<JsonUri>()? {
                    if let Some(uri) = u.uri.take().filter(|u| !u.trim().is_empty()) {
                        out.0.push(uri);
                    }
                }
                Ok(out)
            }
        }

        d.deserialize_seq(UrisVisitor)
    }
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
    fields: Option<JsonFields>,
    // Boxed: an item has one of these at most, and an empty item should not
    // pay for all of them. Each wipes itself when dropped.
    #[serde(default)]
    #[zeroize(skip)]
    login: Option<Box<JsonLogin>>,
    #[serde(default)]
    #[zeroize(skip)]
    card: Option<Box<JsonCard>>,
    #[serde(default)]
    #[zeroize(skip)]
    identity: Option<Box<JsonIdentity>>,
    #[serde(default)]
    #[zeroize(skip)]
    ssh_key: Option<Box<JsonSshKey>>,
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
    uris: Option<JsonUris>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default, rename = "fido2Credentials")]
    passkeys: Option<CappedVec<JsonPasskey, MAX_LOGIN_PASSKEYS>>,
}

/// Most passkeys read from one login; the rest are counted as not imported.
const MAX_LOGIN_PASSKEYS: usize = 16;

/// One `fido2Credentials` element. Every value may come as a string, number
/// or boolean (`counter` and `discoverable` are strings in real exports).
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct JsonPasskey {
    #[serde(default, deserialize_with = "lenient")]
    credential_id: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    key_type: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    key_algorithm: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    key_curve: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    key_value: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    rp_id: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    rp_name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    user_handle: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    user_name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    user_display_name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    discoverable: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    creation_date: Option<String>,
}

/// Bitwarden writes a credential id as a GUID (its 16 bytes), or as
/// `b64.` + base64url for one that is not a GUID; plain base64url is taken too.
fn credential_id_bytes(id: &str) -> Option<Vec<u8>> {
    let id = id.trim();
    if let Some(rest) = id.strip_prefix("b64.") {
        return crate::passkey::from_b64u(rest);
    }
    let hex: String = id.chars().filter(|c| *c != '-').collect();
    let guid_shape = id.len() == 36 && id.chars().filter(|c| *c == '-').count() == 4;
    if guid_shape && hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return (0..32).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok()).collect();
    }
    crate::passkey::from_b64u(id)
}

/// base64url, or standard base64 (with or without padding).
fn b64_any(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    crate::passkey::from_b64u(s).or_else(|| crate::passkey::from_b64u(&s.replace('+', "-").replace('/', "_")))
}

/// The passkey, if Kokos can use it: an ECDSA P-256 key with an id and a site.
fn json_passkey(p: &JsonPasskey) -> Option<ImportPasskey> {
    let is = |v: &Option<String>, want: &str| v.as_deref().is_none_or(|x| x.trim().eq_ignore_ascii_case(want));
    if !is(&p.key_type, "public-key") || !is(&p.key_algorithm, "ECDSA") || !is(&p.key_curve, "P-256") {
        return None;
    }
    let rp_id = p.rp_id.as_deref().map(str::trim).filter(|r| !r.is_empty())?.to_string();
    let name = |v: &Option<String>| v.as_deref().map(str::trim).filter(|n| !n.is_empty()).map(str::to_string);
    Some(ImportPasskey {
        credential_id: credential_id_bytes(p.credential_id.as_deref()?)?,
        private_key: b64_any(p.key_value.as_deref()?)?,
        rp_name: name(&p.rp_name),
        user_handle: p.user_handle.as_deref().and_then(b64_any).filter(|h| !h.is_empty()),
        user_name: name(&p.user_name),
        user_display_name: name(&p.user_display_name),
        discoverable: !p.discoverable.as_deref().is_some_and(|d| d.trim().eq_ignore_ascii_case("false")),
        created_at: p.creation_date.as_deref().and_then(iso8601_secs),
        rp_id,
    })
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
    if export.items.as_ref().is_some_and(|l| l.over) || export.folders.as_ref().is_some_and(|l| l.over) {
        return Err(VaultError::BitwardenTooManyItems);
    }
    let json_items: &[JsonItem] = export.items.as_ref().map_or(&[], |l| &l.list);

    let folder_names: HashMap<&str, &str> = export
        .folders
        .iter()
        .flat_map(|l| &l.list)
        .filter_map(|f| Some((f.id.as_deref()?, f.name.as_deref()?)))
        .collect();

    let mut items = Vec::new();
    let mut skipped_unsupported = 0;
    for it in json_items {
        let folder = it.folder_id.as_deref().and_then(|id| folder_names.get(id)).copied().unwrap_or("");
        match json_item(it, folder) {
            Some(item) => items.push(item),
            None => skipped_unsupported += 1,
        }
    }
    // Passkeys Kokos cannot use (another algorithm, a damaged entry) and those
    // past the per-login cap. Ones that decode but fail to store are counted
    // by the import.
    let passkeys_not_imported: usize = json_items
        .iter()
        .filter(|it| it.kind == Some(1))
        .filter_map(|it| it.login.as_ref().and_then(|l| l.passkeys.as_ref()))
        .map(|p| p.list.iter().filter(|x| json_passkey(x).is_none()).count() + p.over as usize)
        .sum();
    let histories_not_imported = json_items
        .iter()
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
fn json_item(it: &JsonItem, folder: &str) -> Option<ImportItem> {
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
                    .flat_map(|u| &u.0)
                    .map(String::as_str),
            );
            let title = title_for(name, uris.first().copied());
            b.login(
                &title,
                login.map(|l| s(&l.username)).unwrap_or(""),
                login.map(|l| s(&l.password)).unwrap_or(""),
                &uris,
                login.map(|l| s(&l.totp)).unwrap_or(""),
            );
            if let Some(list) = login.and_then(|l| l.passkeys.as_ref()) {
                b.passkeys.extend(list.list.iter().filter_map(json_passkey));
            }
            ("login", title, notes)
        }
        // Secure note: the body goes into the note field, like a new note.
        2 => {
            b.push(None, "Note", notes, false, "text");
            ("secure_note", title_for(name, None), "")
        }
        // Card: field names match the card template of a new entry.
        3 => {
            let c = it.card.as_deref();
            let get = |f: fn(&JsonCard) -> &Option<String>| c.map(|c| s(f(c))).unwrap_or("");
            b.push(None, "Cardholder name", get(|c| &c.cardholder_name), false, "text");
            b.push(None, crate::entries::CARD_NUMBER, get(|c| &c.number), true, "text");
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
        // SSH key; the private key is protected text (not a password for
        // the health report).
        5 => {
            if let Some(k) = it.ssh_key.as_ref() {
                b.push(None, SSH_PRIVATE_KEY, s(&k.private_key), true, "text");
                b.push(None, SSH_PUBLIC_KEY, s(&k.public_key), false, "text");
                b.push(None, SSH_FINGERPRINT, s(&k.key_fingerprint), false, "text");
            }
            ("ssh_key", title_for(name, None), notes)
        }
        _ => return None,
    };
    if let Some(fields) = it.fields.as_ref() {
        for f in &fields.list {
            b.custom(s(&f.name), s(&f.value), f.kind == Some(1));
        }
        b.dropped = b.dropped.saturating_add(fields.over);
    }
    Some(b.finish(entry_type, title, notes, favorite, folder, '/'))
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
/// first field is kept under an empty name. Slices of the cell, one at a time:
/// the file is untrusted, so nothing is stored per field.
fn csv_custom_fields<'a>(cell: &'a str, mut each: impl FnMut(&'a str, &'a str)) {
    // `None` for the loose text before the first field; a field with an empty
    // name is `Some("")` and keeps its value as written.
    let mut emit = |name: Option<&'a str>, value: &'a str| match name {
        None => {
            let loose = value.trim_matches(['\r', '\n']);
            if !loose.trim().is_empty() {
                each("", loose);
            }
        }
        Some(name) => each(name, value.trim_end_matches(['\r', '\n'])),
    };
    // Name and start of the field being read.
    let mut current = (None, 0);
    let mut pos = 0;
    for line in cell.split_inclusive('\n') {
        if let Some((name, _)) = line.split_once(": ") {
            emit(current.0, &cell[current.1..pos]);
            current = (Some(name), pos + name.len() + 2);
        }
        pos += line.len();
    }
    emit(current.0, &cell[current.1..]);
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
        // Every row counts, as in the JSON export: unsupported ones too.
        if items.len() + skipped_unsupported as usize >= MAX_BITWARDEN_ITEMS {
            return Err(VaultError::BitwardenTooManyItems);
        }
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
        csv_custom_fields(get(Some(cols.fields)), |fname, fvalue| b.custom(fname, fvalue, false));
        items.push(b.finish(entry_type, title, notes, favorite, folder, '/'));
    }
    Ok(BitwardenExport { format: BitwardenFormat::Csv, items, skipped_unsupported, passkeys_not_imported: 0, histories_not_imported: 0 })
}

// ---- import ----

/// Imports the parsed items in one transaction.
pub fn import(conn: &Connection, export: &BitwardenExport, now: i64) -> Result<BitwardenImportReport> {
    let rep = BitwardenImportReport {
        format: export.format.as_str().to_string(),
        skipped_unsupported: export.skipped_unsupported,
        passkeys_not_imported: export.passkeys_not_imported,
        histories_not_imported: export.histories_not_imported,
        ..Default::default()
    };
    crate::item_import::import(conn, &export.items, rep, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use crate::item_import::{MAX_FOLDER_CHARS, MAX_ITEM_URIS};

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

    fn passkey_json(cred: &str, key: &[u8], extra: &str) -> String {
        format!(
            r#"{{"credentialId": "{cred}", "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
                "keyValue": "{}", "rpId": "shop.example", "userHandle": "AQID", "userName": "quokka",
                "counter": "0", "rpName": "Shop", "userDisplayName": "Quokka", "discoverable": "true",
                "creationDate": "2026-03-01T12:00:00.000Z"{extra}}}"#,
            crate::passkey::b64u(key)
        )
    }

    #[test]
    fn passkeys_are_imported_with_their_login() {
        let (key, _, _) = crate::passkey::new_es256();
        let good = passkey_json("6f1c9ad2-0000-4000-8000-00000000abcd", &key, "");
        let b64 = passkey_json("b64.AAECAwQ", &key, "");
        let eddsa = passkey_json("AAAA", &key, "").replace(r#""keyAlgorithm": "ECDSA""#, r#""keyAlgorithm": "EdDSA""#);
        let json = format!(
            r#"{{"encrypted": false, "items": [
                {{"type": 1, "name": "Shop", "login": {{"username": "quokka", "uris": [{{"uri": "https://shop.example"}}],
                  "fido2Credentials": [{good}, {b64}, {eddsa}]}}}}]}}"#
        );
        let export = parse(json.as_bytes()).unwrap();
        assert_eq!(export.passkeys_not_imported, 1, "EdDSA is not imported");
        let conn = crate::db::create_fresh().unwrap();
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!((rep.entries, rep.passkeys_imported, rep.passkeys_not_imported), (1, 2, 1));
        let stored = crate::passkey::store::list_for_rp(&conn, "shop.example").unwrap();
        let mut ids: Vec<Vec<u8>> = stored.iter().map(|p| p.credential_id.clone()).collect();
        ids.sort();
        assert_eq!(ids, vec![vec![0, 1, 2, 3, 4], vec![0x6f, 0x1c, 0x9a, 0xd2, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0xab, 0xcd]]);
        let m = stored.iter().find(|p| p.credential_id.len() == 16).unwrap();
        assert_eq!(m.created_at, 1_772_366_400, "2026-03-01T12:00:00Z");
        assert_eq!(m.user_handle.as_deref(), Some(&[1u8, 2, 3][..]));
        assert_eq!(m.rp_name.as_deref(), Some("Shop"));
        assert_eq!(crate::passkey::store::private_key(&conn, &m.id).unwrap().unwrap().as_slice(), key.as_slice());

        // The same export again: the passkeys are here, the login is a duplicate.
        let again = import(&conn, &parse(json.as_bytes()).unwrap(), 2).unwrap();
        assert_eq!((again.entries, again.skipped_duplicates, again.passkeys_imported), (0, 1, 0));

        // The holder goes to the Trash: the same export brings them back.
        conn.execute("UPDATE entries SET is_deleted = 1", []).unwrap();
        let back = import(&conn, &parse(json.as_bytes()).unwrap(), 3).unwrap();
        assert_eq!((back.entries, back.passkeys_imported), (1, 2));
    }

    #[test]
    fn an_unusable_passkey_of_a_duplicate_login_is_counted() {
        let (key, _, _) = crate::passkey::new_es256();
        let json = format!(
            r#"{{"encrypted": false, "items": [{{"type": 1, "name": "Shop", "login": {{"username": "quokka",
              "password": "pw", "uris": [{{"uri": "https://shop.example"}}], "fido2Credentials": [{}]}}}}]}}"#,
            passkey_json("b64.AAEC", &key, "").replace("\"rpId\": \"shop.example\"", "\"rpId\": \"https://shop.example\"")
        );
        assert!(json.contains("\"rpId\": \"https://shop.example\""));
        let conn = crate::db::create_fresh().unwrap();
        let counts = |now| {
            let rep = import(&conn, &parse(json.as_bytes()).unwrap(), now).unwrap();
            (rep.entries, rep.skipped_duplicates, rep.passkeys_not_imported)
        };
        assert_eq!(counts(1), (1, 0, 1));
        assert_eq!(counts(2), (0, 1, 1), "counted again, no second entry");
    }

    #[test]
    fn a_reimport_brings_the_passkeys_of_logins_already_imported_without_them() {
        let (key, _, _) = crate::passkey::new_es256();
        let with = format!(
            r#"{{"encrypted": false, "items": [{{"type": 1, "name": "Shop", "login": {{"username": "quokka",
              "password": "pw", "uris": [{{"uri": "https://shop.example"}}], "fido2Credentials": [{}]}}}}]}}"#,
            passkey_json("b64.AAEC", &key, "")
        );
        let without = with.replace(&format!("[{}]", passkey_json("b64.AAEC", &key, "")), "[]");
        let conn = crate::db::create_fresh().unwrap();
        assert_eq!(import(&conn, &parse(without.as_bytes()).unwrap(), 1).unwrap().entries, 1);
        let rep = import(&conn, &parse(with.as_bytes()).unwrap(), 2).unwrap();
        assert_eq!((rep.entries, rep.passkeys_imported), (1, 1), "a second entry, with the passkey");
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
        assert_eq!(export.items[0].folder[0].chars().count(), MAX_FOLDER_CHARS);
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
    fn too_many_items_or_folders_are_rejected() {
        let list = |n: usize| vec!["{}"; n].join(",");
        let json = |folders: usize, items: usize| {
            format!(r#"{{"encrypted":false,"folders":[{}],"items":[{}]}}"#, list(folders), list(items))
        };
        let at_limit = parse(json(MAX_BITWARDEN_ITEMS, MAX_BITWARDEN_ITEMS).as_bytes()).unwrap();
        assert_eq!(at_limit.skipped_unsupported as usize, MAX_BITWARDEN_ITEMS);
        for (folders, items) in [(0, MAX_BITWARDEN_ITEMS + 1), (MAX_BITWARDEN_ITEMS + 1, 0)] {
            assert!(matches!(parse(json(folders, items).as_bytes()), Err(VaultError::BitwardenTooManyItems)));
        }
        // An encrypted export is still named as such.
        let encrypted = format!(r#"{{"encrypted":true,"items":[{}]}}"#, list(MAX_BITWARDEN_ITEMS + 1));
        assert!(matches!(parse(encrypted.as_bytes()), Err(VaultError::BitwardenEncrypted)));
        assert!(std::mem::size_of::<JsonItem>() <= 200, "an empty item must stay cheap");

        let rows = format!("{CSV_HEADER}\n{}", "a\n".repeat(MAX_BITWARDEN_ITEMS + 1));
        let err = parse(rows.replace("\na", "\na,,note").as_bytes());
        assert!(matches!(err, Err(VaultError::BitwardenTooManyItems)));
        let supported = format!("{CSV_HEADER}\n{}", "a\n".repeat(MAX_BITWARDEN_ITEMS));
        assert!(parse(supported.as_bytes()).is_ok());
        let with_unsupported = format!("{supported},,card\n");
        let err = parse(with_unsupported.as_bytes());
        assert!(matches!(err, Err(VaultError::BitwardenTooManyItems)), "unsupported rows count too");
    }

    #[test]
    fn json_fields_over_the_limit_are_counted_and_useless_ones_ignored() {
        let useful: Vec<String> = (0..MAX_ITEM_FIELDS + 7).map(|i| format!(r#"{{"name":"F{i}","value":"v"}}"#)).collect();
        let json = format!(
            r#"{{"encrypted":false,"items":[{{"type":1,"name":"A","login":{{"username":"u","uris":[{{"uri":" "}},{{}},{{"uri":"https://a.com"}}]}},
                "fields":[{{}},{{"value":""}},{{"value":"x","type":3}},{}]}}]}}"#,
            useful.join(",")
        );
        let export = parse(json.as_bytes()).unwrap();
        let item = &export.items[0];
        assert_eq!(item.fields.len(), MAX_ITEM_FIELDS);
        assert_eq!(item.fields[1].value, "https://a.com");
        // The username and the address take two of the places.
        assert_eq!(item.dropped, 9);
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
        let number = field(&conn, "Visa", "Card number");
        assert_eq!((number.1.as_str(), number.2.as_str(), number.3), ("4111111111111111", "text", 1));

        // Identity
        assert_eq!(entry_type(&conn, "Me"), "secure_note");
        assert_eq!(field(&conn, "Me", "Email").2, "email");
        let ssn = field(&conn, "Me", "SSN");
        assert_eq!((ssn.2.as_str(), ssn.3), ("text", 1));

        // SSH key
        assert_eq!(entry_type(&conn, "Server key"), "ssh_key");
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
        let fields = |cell| {
            let mut out = Vec::new();
            csv_custom_fields(cell, |name, value| out.push((name, value)));
            out
        };
        assert_eq!(
            fields("loose\r\nA: 1\r\nmore\r\nB: \nC: x: y\n"),
            vec![("", "loose"), ("A", "1\r\nmore"), ("B", ""), ("C", "x: y")]
        );
        assert!(fields(" \n").is_empty());
        assert_eq!(fields("A: 1\n: 2\nB: 3"), vec![("A", "1"), ("", "2"), ("B", "3")]);
        assert_eq!(fields(": \nsecond line"), vec![("", "\nsecond line")], "a field opened by the separator keeps its value");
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
