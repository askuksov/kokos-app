//! One-time import of a Proton Pass export: the ZIP (`Proton Pass/data.json`
//! with every vault, plus the attached files under `Proton Pass/files/` when
//! they were exported), that `data.json` on its own, or the CSV export.
//! Vaults become folders; logins, aliases, notes, cards, identities, SSH keys,
//! Wi-Fi networks and custom items keep their custom fields. The file is
//! UNTRUSTED and holds plaintext secrets: it is parsed here, in Rust, and only
//! a count report leaves this module. A PGP-encrypted export fails with a typed
//! error; it is never decrypted. Duplicates are skipped as `item_import`
//! describes.

use std::collections::BTreeMap;

use rusqlite::Connection;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Result, VaultError};
use crate::item_import::{
    card_expiry, clean_uris, lenient, s, title_for, CappedVec, ImportItem, ItemBuilder, ManagerImportReport, MAX_ITEM_FIELDS,
    MAX_ITEM_URIS,
};
use crate::zip_read::{looks_like_zip, EntryRead, ZipReadError, ZipReader};

/// Largest export accepted: a ZIP may carry attachments.
pub const MAX_PROTON_EXPORT_SIZE: usize = 256 * 1024 * 1024;
/// Largest `data.json` accepted, inside a ZIP or on its own.
const MAX_PROTON_JSON_SIZE: usize = 64 * 1024 * 1024;
/// Most items accepted, all vaults together.
pub const MAX_PROTON_ITEMS: usize = 50_000;
/// Most vaults accepted.
const MAX_PROTON_VAULTS: usize = 10_000;
/// Most sections one item keeps; their fields count against `MAX_ITEM_FIELDS`.
const MAX_SECTIONS: usize = 50;
/// Most files one item may name.
const MAX_ITEM_FILES: usize = 1_000;

/// Where the export's JSON sits in its ZIP: `Proton Pass/data.json` (or at the
/// root, or under another single folder name).
const DATA_JSON: &str = "data.json";
const DATA_PGP: &str = "data.pgp";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtonFormat {
    Zip,
    Json,
    Csv,
}

impl ProtonFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            ProtonFormat::Zip => "zip",
            ProtonFormat::Json => "json",
            ProtonFormat::Csv => "csv",
        }
    }
}

pub struct ProtonExport {
    pub format: ProtonFormat,
    pub items: Vec<ImportItem>,
    /// Items of a type Kokos has no mapping for.
    pub skipped_unsupported: u32,
    /// Logins in the file that have a passkey, which cannot be imported.
    pub passkeys_not_imported: u32,
}

// ---- entry point ----

/// Parses a Proton Pass export: a ZIP, a bare `data.json` or a CSV, told
/// apart by their first bytes. Strips a UTF-8 BOM.
pub fn parse(bytes: &[u8]) -> Result<ProtonExport> {
    if bytes.len() > MAX_PROTON_EXPORT_SIZE {
        return Err(VaultError::ProtonTooLarge);
    }
    if looks_like_zip(bytes) {
        return parse_zip(bytes);
    }
    if is_pgp(bytes) {
        return Err(VaultError::ProtonEncrypted);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| VaultError::ProtonInvalid)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim_start().starts_with('{') {
        if text.len() > MAX_PROTON_JSON_SIZE {
            return Err(VaultError::ProtonTooLarge);
        }
        parse_json(text, ProtonFormat::Json, None)
    } else {
        parse_csv(text)
    }
}

/// An OpenPGP message: ASCII-armored, or binary starting with a
/// symmetric-key packet (tag 3) in either packet format.
fn is_pgp(bytes: &[u8]) -> bool {
    let armored = std::str::from_utf8(&bytes[..bytes.len().min(64)])
        .is_ok_and(|t| t.trim_start_matches('\u{feff}').trim_start().starts_with("-----BEGIN PGP MESSAGE-----"));
    armored || bytes.first().is_some_and(|b| *b == 0xc3 || (*b & 0xfc) == 0x8c)
}

fn zip_error(e: ZipReadError) -> VaultError {
    match e {
        ZipReadError::Invalid => VaultError::ProtonInvalid,
        ZipReadError::TooLarge => VaultError::ProtonTooLarge,
    }
}

/// The folder (`""` or `name/`) holding the export's `file`: at the root or
/// one folder deep.
fn export_dir<'a>(names: &'a [String], file: &str) -> Option<&'a str> {
    names.iter().find_map(|n| {
        let dir = n.strip_suffix(file)?;
        (dir.is_empty() || (dir.ends_with('/') && dir.matches('/').count() == 1)).then_some(dir)
    })
}

fn parse_zip(bytes: &[u8]) -> Result<ProtonExport> {
    let mut zip = ZipReader::new(bytes).map_err(zip_error)?;
    let names = zip.file_names();
    let Some(dir) = export_dir(&names, DATA_JSON) else {
        return Err(if export_dir(&names, DATA_PGP).is_some() {
            VaultError::ProtonEncrypted
        } else {
            VaultError::ProtonUnknownFormat
        });
    };
    let dir = dir.to_string();
    let json = match zip.read(&format!("{dir}{DATA_JSON}"), MAX_PROTON_JSON_SIZE as u64).map_err(zip_error)? {
        Some(EntryRead::Data(d)) => d,
        Some(EntryRead::OverCap) => return Err(VaultError::ProtonTooLarge),
        None => return Err(VaultError::ProtonUnknownFormat),
    };
    let text = std::str::from_utf8(&json).map_err(|_| VaultError::ProtonInvalid)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    parse_json(text, ProtonFormat::Zip, Some((&mut zip, &format!("{dir}files/"))))
}

// ---- JSON ----

/// Read first, storing nothing per item: whether the export is encrypted, and
/// how many vaults and items it has, so the full parse is bounded.
#[derive(Deserialize)]
struct JsonProbe {
    #[serde(default, deserialize_with = "lenient")]
    encrypted: Option<String>,
    #[serde(default)]
    vaults: Option<VaultsCount>,
}

#[derive(Default)]
struct VaultsCount {
    vaults: usize,
    items: usize,
}

#[derive(Deserialize)]
struct VaultProbe {
    #[serde(default)]
    items: Option<Count>,
}

/// The length of an array, its elements skipped.
struct Count(usize);

impl<'de> Deserialize<'de> for Count {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Count;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Count, A::Error> {
                let mut n = 0usize;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    n += 1;
                }
                Ok(Count(n))
            }
        }
        d.deserialize_seq(V)
    }
}

impl<'de> Deserialize<'de> for VaultsCount {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = VaultsCount;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a map of vaults")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<VaultsCount, A::Error> {
                let mut out = VaultsCount::default();
                while let Some((IgnoredAny, vault)) = map.next_entry::<IgnoredAny, VaultProbe>()? {
                    out.vaults += 1;
                    out.items = out.items.saturating_add(vault.items.map_or(0, |c| c.0));
                }
                Ok(out)
            }
        }
        d.deserialize_map(V)
    }
}

#[derive(Deserialize)]
struct JsonExport {
    vaults: BTreeMap<String, JsonVault>,
}

#[derive(Deserialize)]
struct JsonVault {
    #[serde(default, deserialize_with = "lenient")]
    name: Option<String>,
    #[serde(default)]
    items: Option<Vec<JsonItem>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsonItem {
    #[serde(default)]
    data: Option<JsonData>,
    /// 1 live, 2 trashed.
    #[serde(default, deserialize_with = "lenient")]
    state: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    alias_email: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    pinned: Option<String>,
    #[serde(default)]
    files: Option<CappedVec<Text, MAX_ITEM_FILES>>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct JsonData {
    #[serde(default)]
    metadata: Option<Metadata>,
    #[serde(default)]
    extra_fields: Option<CappedVec<ExtraField, MAX_ITEM_FIELDS>>,
    #[serde(default, rename = "type", deserialize_with = "lenient")]
    kind: Option<String>,
    #[serde(default)]
    content: Option<Content>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Metadata {
    #[serde(default, deserialize_with = "lenient")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    note: Option<String>,
}

/// A scalar read as text; see `lenient`.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct Text(Option<String>);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        lenient(d).map(Text)
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExtraField {
    #[serde(default, deserialize_with = "lenient")]
    field_name: Option<String>,
    /// `text`, `hidden`, `totp` or `timestamp`.
    #[serde(default, rename = "type", deserialize_with = "lenient")]
    kind: Option<String>,
    #[serde(default)]
    data: Option<ExtraData>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExtraData {
    #[serde(default, deserialize_with = "lenient")]
    content: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    totp_uri: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    timestamp: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Section {
    #[serde(default, deserialize_with = "lenient")]
    section_name: Option<String>,
    #[serde(default, alias = "fields")]
    section_fields: Option<CappedVec<ExtraField, MAX_ITEM_FIELDS>>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct AutofillUrl {
    #[serde(default, deserialize_with = "lenient")]
    url: Option<String>,
}

type Fields = Option<CappedVec<ExtraField, MAX_ITEM_FIELDS>>;
type Sections = Option<CappedVec<Section, MAX_SECTIONS>>;

/// Every type's content in one struct: each type fills its own keys.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Content {
    // Login
    #[serde(default, deserialize_with = "lenient")]
    item_email: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    item_username: Option<String>,
    /// Older exports: the one login name, before email and username split.
    #[serde(default, deserialize_with = "lenient")]
    username: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    password: Option<String>,
    #[serde(default)]
    urls: Option<CappedVec<Text, MAX_ITEM_URIS>>,
    #[serde(default)]
    autofill_urls: Option<CappedVec<AutofillUrl, MAX_ITEM_URIS>>,
    #[serde(default, deserialize_with = "lenient")]
    totp_uri: Option<String>,
    /// Only counted; the key material is never read.
    #[serde(default)]
    #[zeroize(skip)]
    passkeys: Option<CappedVec<IgnoredAny, 1>>,
    // Card
    #[serde(default, deserialize_with = "lenient")]
    cardholder_name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    number: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    verification_number: Option<String>,
    /// `YYYY-MM`.
    #[serde(default, deserialize_with = "lenient")]
    expiration_date: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    pin: Option<String>,
    /// A card's note, where the CSV export carries the content as JSON.
    #[serde(default, deserialize_with = "lenient")]
    note: Option<String>,
    // Identity
    #[serde(default, deserialize_with = "lenient")]
    full_name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    first_name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    middle_name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    last_name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    birthdate: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    gender: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    email: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    phone_number: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    second_phone_number: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    organization: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    street_address: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    floor: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    zip_or_postal_code: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    city: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    county: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    state_or_province: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    country_or_region: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    social_security_number: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    passport_number: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    license_number: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    website: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    x_handle: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    linkedin: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    reddit: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    facebook: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    yahoo: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    instagram: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    company: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    job_title: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    personal_website: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    work_phone_number: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    work_email: Option<String>,
    #[serde(default)]
    extra_personal_details: Fields,
    #[serde(default)]
    extra_address_details: Fields,
    #[serde(default)]
    extra_contact_details: Fields,
    #[serde(default)]
    extra_work_details: Fields,
    #[serde(default)]
    extra_sections: Sections,
    // SSH key
    #[serde(default, deserialize_with = "lenient")]
    private_key: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    public_key: Option<String>,
    // Wi-Fi
    #[serde(default, deserialize_with = "lenient")]
    ssid: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    security: Option<String>,
    // SSH key, Wi-Fi, custom
    #[serde(default)]
    sections: Sections,
}

type Attachments<'z, 'a> = Option<(&'z mut ZipReader<'a>, &'z str)>;

fn parse_json(text: &str, format: ProtonFormat, mut zip: Attachments<'_, '_>) -> Result<ProtonExport> {
    let probe: JsonProbe = serde_json::from_str(text).map_err(|_| VaultError::ProtonInvalid)?;
    if probe.encrypted.as_deref() == Some("true") {
        return Err(VaultError::ProtonEncrypted);
    }
    let Some(count) = probe.vaults else {
        return Err(VaultError::ProtonUnknownFormat);
    };
    if count.items > MAX_PROTON_ITEMS || count.vaults > MAX_PROTON_VAULTS {
        return Err(VaultError::ProtonTooManyItems);
    }
    let export: JsonExport = serde_json::from_str(text).map_err(|_| VaultError::ProtonInvalid)?;

    let mut out = ProtonExport { format, items: Vec::new(), skipped_unsupported: 0, passkeys_not_imported: 0 };
    for vault in export.vaults.values() {
        let folder = s(&vault.name);
        for it in vault.items.iter().flatten() {
            // A trashed item was deleted in Proton Pass: it stays behind.
            if it.state.as_deref() == Some("2") {
                continue;
            }
            let Some(data) = it.data.as_ref() else {
                out.skipped_unsupported += 1;
                continue;
            };
            let meta = data.metadata.as_ref();
            let name = meta.map(|m| s(&m.name)).unwrap_or("");
            let note = meta.map(|m| s(&m.note)).unwrap_or("");
            let favorite = it.pinned.as_deref() == Some("true");
            let mut b = ItemBuilder::new();
            let extra = data.extra_fields.as_ref();
            let content = data.content.as_ref();
            if content.and_then(|c| c.passkeys.as_ref()).is_some_and(|p| !p.list.is_empty() || p.over > 0) {
                out.passkeys_not_imported += 1;
            }
            let mapped = map_item(&mut b, s(&data.kind), name, note, content, s(&it.alias_email));
            let Some((entry_type, title, notes)) = mapped else {
                out.skipped_unsupported += 1;
                continue;
            };
            if let Some(extra) = extra {
                extra_fields(&mut b, &title, &extra.list);
                b.dropped = b.dropped.saturating_add(extra.over);
            }
            if let Some(files) = it.files.as_ref() {
                attach_files(&mut b, &files.list, &mut zip)?;
                b.attachments_skipped = b.attachments_skipped.saturating_add(files.over);
            }
            out.items.push(b.finish(entry_type, title, &notes, favorite, folder, '\0'));
        }
    }
    Ok(out)
}

/// The name Proton Pass shows for a stored file: without the `.<16 hex>` tag
/// it adds before the extension, and without any folder.
fn display_name(stored: &str) -> String {
    let base = stored.rsplit(['/', '\\']).next().unwrap_or(stored);
    let (stem, ext) = match base.rfind('.') {
        Some(i) if i > 0 => (&base[..i], &base[i..]),
        _ => (base, ""),
    };
    match stem.rfind('.') {
        Some(i) if i > 0 && stem.len() - i - 1 == 16 && stem[i + 1..].bytes().all(|b| b.is_ascii_hexdigit()) => {
            format!("{}{ext}", &stem[..i])
        }
        _ => base.to_string(),
    }
}

/// Attaches the files an item names: read from the ZIP's `files/` folder, or
/// counted as skipped when too large or not exported.
fn attach_files(b: &mut ItemBuilder, files: &[Text], zip: &mut Attachments<'_, '_>) -> Result<()> {
    for f in files {
        let Some(stored) = f.0.as_deref().filter(|n| !n.trim().is_empty()) else {
            b.attachment("", None);
            continue;
        };
        let data = match zip {
            Some((z, dir)) => match z.read(&format!("{dir}{stored}"), crate::attachments::MAX_ATTACHMENT_SIZE as u64) {
                Ok(Some(EntryRead::Data(mut d))) => Some(std::mem::take(&mut *d)),
                // Too large, missing, or unreadable (encrypted, another
                // compression, a suspicious ratio): that file stays behind.
                Ok(Some(EntryRead::OverCap) | None) | Err(ZipReadError::Invalid) => None,
                // The archive as a whole is past its budget.
                Err(e @ ZipReadError::TooLarge) => return Err(zip_error(e)),
            },
            None => None,
        };
        b.attachment(&display_name(stored), data);
    }
    Ok(())
}

/// Custom fields: `hidden` ones are protected, a `totp` one becomes a code.
fn extra_fields(b: &mut ItemBuilder, title: &str, fields: &[ExtraField]) {
    for f in fields {
        let name = s(&f.field_name);
        let data = f.data.as_ref();
        let get = |v: fn(&ExtraData) -> &Option<String>| data.map(|d| s(v(d))).unwrap_or("");
        match s(&f.kind) {
            "hidden" => b.custom(name, get(|d| &d.content), true),
            "totp" => {
                let raw = if get(|d| &d.totp_uri).is_empty() { get(|d| &d.content) } else { get(|d| &d.totp_uri) };
                let name = if name.trim().is_empty() { "TOTP" } else { name };
                b.totp(title, Some(name), raw);
            }
            "timestamp" => b.custom(name, get(|d| &d.timestamp), false),
            _ => b.custom(name, get(|d| &d.content), false),
        }
    }
}

fn sections(b: &mut ItemBuilder, title: &str, list: &Sections) {
    let Some(list) = list else { return };
    b.dropped = b.dropped.saturating_add(list.over);
    for section in &list.list {
        if let Some(fields) = section.section_fields.as_ref() {
            extra_fields(b, title, &fields.list);
            b.dropped = b.dropped.saturating_add(fields.over);
        }
    }
}

fn field_list(b: &mut ItemBuilder, title: &str, list: &Fields) {
    if let Some(list) = list {
        extra_fields(b, title, &list.list);
        b.dropped = b.dropped.saturating_add(list.over);
    }
}

/// Maps one item's type and content; `None` for a type with no mapping.
/// Returns the entry type, title and the entry's notes.
fn map_item(
    b: &mut ItemBuilder,
    kind: &str,
    name: &str,
    note: &str,
    content: Option<&Content>,
    alias_email: &str,
) -> Option<(&'static str, String, String)> {
    let get = |v: fn(&Content) -> &Option<String>| content.map(|c| s(v(c))).unwrap_or("");
    let mapped = match kind {
        "login" => {
            let urls = content.and_then(|c| c.urls.as_ref());
            let autofill = content.and_then(|c| c.autofill_urls.as_ref());
            let uris = clean_uris(
                urls.into_iter()
                    .flat_map(|u| &u.list)
                    .map(|u| s(&u.0))
                    .chain(autofill.into_iter().flat_map(|u| &u.list).map(|u| s(&u.url))),
            );
            b.dropped = b
                .dropped
                .saturating_add(urls.map_or(0, |u| u.over))
                .saturating_add(autofill.map_or(0, |u| u.over));
            let title = title_for(name, uris.first().copied());
            let username = if get(|c| &c.item_username).is_empty() { get(|c| &c.username) } else { get(|c| &c.item_username) };
            b.login(&title, username, get(|c| &c.password), &uris, get(|c| &c.totp_uri));
            // An email-only login keeps its address in the Email field.
            b.push(Some("tpl_email"), "Email", get(|c| &c.item_email), false, "email");
            ("login", title, note.to_string())
        }
        "alias" => {
            let title = title_for(if name.trim().is_empty() { alias_email } else { name }, None);
            b.push(Some("tpl_email"), "Email", alias_email, false, "email");
            ("login", title, note.to_string())
        }
        "note" => {
            b.push(None, "Note", note, false, "text");
            ("secure_note", title_for(name, None), String::new())
        }
        "creditCard" => {
            b.push(None, "Cardholder name", get(|c| &c.cardholder_name), false, "text");
            b.push(None, crate::entries::CARD_NUMBER, get(|c| &c.number), true, "text");
            let (year, month) = get(|c| &c.expiration_date).split_once('-').unwrap_or(("", get(|c| &c.expiration_date)));
            b.push(None, "Expiry (MM/YY)", &card_expiry(month, year), false, "text");
            b.push(None, "Security code (CVV)", get(|c| &c.verification_number), true, "secret");
            b.push(Some("tpl_pin"), "PIN", get(|c| &c.pin), true, "secret");
            let notes = if note.is_empty() { get(|c| &c.note) } else { note };
            ("card", title_for(name, None), notes.to_string())
        }
        // No identity type: a secure note with one field per value. ID numbers
        // are protected but typed as text so the health report does not score
        // them as passwords.
        "identity" => {
            for (label, value, protected, field_type) in [
                ("Full name", get(|c| &c.full_name), false, "text"),
                ("First name", get(|c| &c.first_name), false, "text"),
                ("Middle name", get(|c| &c.middle_name), false, "text"),
                ("Last name", get(|c| &c.last_name), false, "text"),
                ("Birthdate", get(|c| &c.birthdate), false, "text"),
                ("Gender", get(|c| &c.gender), false, "text"),
                ("Phone", get(|c| &c.phone_number), false, "phone"),
                ("Second phone", get(|c| &c.second_phone_number), false, "phone"),
                ("Organization", get(|c| &c.organization), false, "text"),
                ("Street address", get(|c| &c.street_address), false, "text"),
                ("Floor", get(|c| &c.floor), false, "text"),
                ("Postal code", get(|c| &c.zip_or_postal_code), false, "text"),
                ("City", get(|c| &c.city), false, "text"),
                ("County", get(|c| &c.county), false, "text"),
                ("State / province", get(|c| &c.state_or_province), false, "text"),
                ("Country", get(|c| &c.country_or_region), false, "text"),
                ("SSN", get(|c| &c.social_security_number), true, "text"),
                ("Passport number", get(|c| &c.passport_number), true, "text"),
                ("License number", get(|c| &c.license_number), true, "text"),
                ("Website", get(|c| &c.website), false, "url"),
                ("X", get(|c| &c.x_handle), false, "text"),
                ("LinkedIn", get(|c| &c.linkedin), false, "text"),
                ("Reddit", get(|c| &c.reddit), false, "text"),
                ("Facebook", get(|c| &c.facebook), false, "text"),
                ("Yahoo", get(|c| &c.yahoo), false, "text"),
                ("Instagram", get(|c| &c.instagram), false, "text"),
                ("Company", get(|c| &c.company), false, "text"),
                ("Job title", get(|c| &c.job_title), false, "text"),
                ("Personal website", get(|c| &c.personal_website), false, "url"),
                ("Work phone", get(|c| &c.work_phone_number), false, "phone"),
                ("Work email", get(|c| &c.work_email), false, "email"),
            ] {
                b.push(None, label, value, protected, field_type);
            }
            b.push(Some("tpl_email"), "Email", get(|c| &c.email), false, "email");
            if let Some(c) = content {
                for list in [&c.extra_personal_details, &c.extra_address_details, &c.extra_contact_details, &c.extra_work_details] {
                    field_list(b, name, list);
                }
                sections(b, name, &c.extra_sections);
            }
            ("secure_note", title_for(name, None), note.to_string())
        }
        // The private key is protected text, not a password for the health report.
        "sshKey" => {
            b.push(None, "Private key", get(|c| &c.private_key), true, "text");
            b.push(None, "Public key", get(|c| &c.public_key), false, "text");
            if let Some(c) = content {
                sections(b, name, &c.sections);
            }
            ("secure_note", title_for(name, None), note.to_string())
        }
        "wifi" => {
            b.push(None, "Network name (SSID)", get(|c| &c.ssid), false, "text");
            b.push(Some("tpl_password"), "Password", get(|c| &c.password), true, "secret");
            // Proton Pass stores the security type as a number: only a named
            // one means something here.
            let security = get(|c| &c.security);
            if !security.bytes().all(|b| b.is_ascii_digit()) {
                b.push(None, "Security", security, false, "text");
            }
            if let Some(c) = content {
                sections(b, name, &c.sections);
            }
            ("wifi", title_for(name, None), note.to_string())
        }
        "custom" => {
            if let Some(c) = content {
                sections(b, name, &c.sections);
            }
            ("secure_note", title_for(name, None), note.to_string())
        }
        _ => return None,
    };
    Some(mapped)
}

// ---- CSV ----

/// Every column a Proton Pass CSV export writes. A header must use ONLY
/// these, empty names from a trailing comma aside.
const CSV_COLUMNS: &[&str] = &[
    "type",
    "name",
    "url",
    "autofillurls",
    "email",
    "username",
    "password",
    "note",
    "totp",
    "createtime",
    "modifytime",
    "vault",
];
const CSV_REQUIRED: &[&str] = &["type", "name", "url", "email", "username", "password", "note", "totp", "vault"];

struct CsvColumns {
    kind: usize,
    name: usize,
    url: usize,
    autofill: Option<usize>,
    email: usize,
    username: usize,
    password: usize,
    note: usize,
    totp: usize,
    vault: usize,
}

fn csv_columns(header: &[String]) -> Option<CsvColumns> {
    let col = |name: &str| header.iter().position(|h| h == name);
    let known = header.iter().all(|h| h.is_empty() || CSV_COLUMNS.contains(&h.as_str()));
    if !known || !CSV_REQUIRED.iter().all(|c| col(c).is_some()) {
        return None;
    }
    Some(CsvColumns {
        kind: col("type")?,
        name: col("name")?,
        url: col("url")?,
        autofill: col("autofillurls"),
        email: col("email")?,
        username: col("username")?,
        password: col("password")?,
        note: col("note")?,
        totp: col("totp")?,
        vault: col("vault")?,
    })
}

/// Whether a lowercased, trimmed CSV header is one this importer accepts.
pub(crate) fn is_csv_header(header: &[String]) -> bool {
    csv_columns(header).is_some()
}

fn parse_csv(text: &str) -> Result<ProtonExport> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());
    let header: Vec<String> = rdr
        .headers()
        .map_err(|_| VaultError::ProtonInvalid)?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    let cols = csv_columns(&header).ok_or(VaultError::ProtonUnknownFormat)?;

    let mut out = ProtonExport { format: ProtonFormat::Csv, items: Vec::new(), skipped_unsupported: 0, passkeys_not_imported: 0 };
    for rec in rdr.records() {
        let rec = rec.map_err(|_| VaultError::ProtonInvalid)?;
        if out.items.len() + out.skipped_unsupported as usize >= MAX_PROTON_ITEMS {
            return Err(VaultError::ProtonTooManyItems);
        }
        let get = |i: Option<usize>| i.and_then(|i| rec.get(i)).unwrap_or("");
        let kind = get(Some(cols.kind)).trim();
        let name = get(Some(cols.name));
        let note = get(Some(cols.note));
        let folder = get(Some(cols.vault));
        let mut b = ItemBuilder::new();
        let mapped = match kind {
            "login" => {
                let mut uris = clean_uris(get(Some(cols.url)).split(','));
                let autofill = serde_json::from_str::<CappedVec<AutofillUrl, MAX_ITEM_URIS>>(get(cols.autofill)).unwrap_or_default();
                for u in &autofill.list {
                    let u = s(&u.url).trim();
                    if !u.is_empty() && !uris.contains(&u) {
                        uris.push(u);
                    }
                }
                let title = title_for(name, uris.first().copied());
                b.login(&title, get(Some(cols.username)), get(Some(cols.password)), &uris, get(Some(cols.totp)));
                b.push(Some("tpl_email"), "Email", get(Some(cols.email)), false, "email");
                Some(("login", title, note.to_string()))
            }
            "alias" => map_item(&mut b, "alias", name, note, None, get(Some(cols.email))),
            "note" => map_item(&mut b, "note", name, note, None, ""),
            // The CSV export carries these types' content as JSON in the note.
            // A note that is not such JSON is kept as a note.
            "creditCard" | "identity" | "sshKey" | "wifi" | "custom" => match serde_json::from_str::<Content>(note) {
                Ok(content) => map_item(&mut b, kind, name, "", Some(&content), ""),
                Err(_) => map_item(&mut b, "note", name, note, None, ""),
            },
            _ => None,
        };
        let Some((entry_type, title, notes)) = mapped else {
            out.skipped_unsupported += 1;
            continue;
        };
        out.items.push(b.finish(entry_type, title, &notes, false, folder, '\0'));
    }
    Ok(out)
}

// ---- import ----

/// Imports the parsed items in one transaction.
pub fn import(conn: &Connection, export: &ProtonExport, now: i64) -> Result<ManagerImportReport> {
    let rep = ManagerImportReport {
        format: export.format.as_str().to_string(),
        skipped_unsupported: export.skipped_unsupported,
        passkeys_not_imported: export.passkeys_not_imported,
        ..Default::default()
    };
    crate::item_import::import(conn, &export.items, rep, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use crate::zip_read::tests::zip_of;

    const JSON: &str = r#"{
      "version": "1.40.2",
      "userId": "u1",
      "encrypted": false,
      "vaults": {
        "share1": {
          "name": "Personal",
          "description": "",
          "display": {"color": 0, "icon": 0},
          "items": [
            {"itemId": "i1", "shareId": "share1", "state": 1, "aliasEmail": null, "pinned": true,
             "createTime": 1, "modifyTime": 2, "contentFormatVersion": 1, "shareCount": 0,
             "files": ["scan.426d8f9a45a37a6a.png", "missing.txt"],
             "data": {
               "metadata": {"name": "GitHub", "note": "login note", "itemUuid": "x"},
               "extraFields": [
                 {"fieldName": "Recovery", "type": "hidden", "data": {"content": "abc"}},
                 {"fieldName": "Plan", "type": "text", "data": {"content": "pro"}},
                 {"fieldName": "Backup code", "type": "totp", "data": {"totpUri": "JBSWY3DPEHPK3PXP"}},
                 {"fieldName": "Renewal", "type": "timestamp", "data": {"timestamp": "2027-01-31"}}
               ],
               "type": "login",
               "content": {
                 "itemEmail": "octo@example.com", "itemUsername": "octo", "password": "pw1",
                 "urls": ["https://github.com/login"],
                 "autofillUrls": [{"url": "https://gist.github.com", "mode": 0}],
                 "totpUri": "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP",
                 "passkeys": [{"keyId": "k"}]
               }
             }},
            {"itemId": "i2", "state": 1, "pinned": false,
             "data": {"metadata": {"name": "Mail only", "note": ""}, "type": "login",
                      "content": {"itemEmail": "me@example.com", "itemUsername": "", "password": "pw2", "urls": []}}},
            {"itemId": "i3", "state": 2,
             "data": {"metadata": {"name": "Trashed", "note": "x"}, "type": "note", "content": {}}}
          ]
        },
        "share2": {
          "name": "Work",
          "items": [
            {"itemId": "i4", "state": 1, "aliasEmail": "shop.abc@passmail.net",
             "data": {"metadata": {"name": "", "note": "for shops"}, "type": "alias", "content": {}}},
            {"itemId": "i5", "state": 1,
             "data": {"metadata": {"name": "Visa", "note": ""}, "type": "creditCard",
                      "content": {"cardholderName": "Jane Doe", "cardType": 0, "number": "4111111111111111",
                                  "verificationNumber": "123", "expirationDate": "2029-03", "pin": "0000"}}},
            {"itemId": "i6", "state": 1,
             "data": {"metadata": {"name": "Me", "note": ""}, "type": "identity",
                      "content": {"fullName": "Jane Doe", "email": "jane@example.com", "phoneNumber": "+380000000000",
                                  "socialSecurityNumber": "123-45-6789", "city": "Springfield",
                                  "extraPersonalDetails": [{"fieldName": "Nickname", "type": "text", "data": {"content": "JD"}}],
                                  "extraSections": [{"sectionName": "Pets", "sectionFields": [{"fieldName": "Cat", "type": "text", "data": {"content": "Tom"}}]}]}}},
            {"itemId": "i7", "state": 1,
             "data": {"metadata": {"name": "Home Wi-Fi", "note": ""}, "type": "wifi",
                      "content": {"ssid": "HomeNet", "password": "wifipw", "security": 2}}},
            {"itemId": "i8", "state": 1,
             "data": {"metadata": {"name": "Server key", "note": ""}, "type": "sshKey",
                      "content": {"privateKey": "-----BEGIN KEY-----", "publicKey": "ssh-ed25519 AAA"}}},
            {"itemId": "i9", "state": 1,
             "data": {"metadata": {"name": "Diary", "note": "dear diary"}, "type": "note", "content": {}}},
            {"itemId": "i10", "state": 1,
             "data": {"metadata": {"name": "Future", "note": ""}, "type": "hologram", "content": {}}}
          ]
        }
      }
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

    fn entry(conn: &Connection, title: &str) -> (String, Option<String>, i64) {
        conn.query_row(
            "SELECT entry_type, notes, is_favorite FROM entries WHERE title = ?1",
            [title],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    }

    fn zip_export() -> Vec<u8> {
        zip_of(&[
            ("Proton Pass/", b""),
            ("Proton Pass/data.json", JSON.as_bytes()),
            ("Proton Pass/files/", b""),
            ("Proton Pass/files/scan.426d8f9a45a37a6a.png", b"\x89PNG fake"),
        ])
    }

    #[test]
    fn zip_import_maps_every_type_vaults_and_files() {
        let conn = db::create_fresh().unwrap();
        let export = parse(&zip_export()).unwrap();
        assert_eq!(export.format, ProtonFormat::Zip);
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!(rep.format, "zip");
        assert_eq!(
            (rep.entries, rep.skipped_unsupported, rep.passkeys_not_imported, rep.folders_new),
            (8, 1, 1, 2)
        );
        assert_eq!((rep.attachments_imported, rep.attachments_skipped), (1, 1));

        // Login
        assert_eq!(entry(&conn, "GitHub"), ("login".into(), Some("login note".into()), 1));
        assert_eq!(field(&conn, "GitHub", "Username").1, "octo");
        assert_eq!(field(&conn, "GitHub", "Email"), (Some("tpl_email".into()), "octo@example.com".into(), "email".into(), 0));
        assert_eq!(field(&conn, "GitHub", "URL 2").1, "https://gist.github.com");
        assert_eq!(field(&conn, "GitHub", "TOTP").2, "otp");
        assert_eq!(field(&conn, "GitHub", "Recovery").3, 1);
        assert_eq!(field(&conn, "GitHub", "Plan").1, "pro");
        assert_eq!(field(&conn, "GitHub", "Backup code").2, "otp");
        assert_eq!(field(&conn, "GitHub", "Renewal").1, "2027-01-31");
        let file: (String, i64) = conn
            .query_row("SELECT filename, size FROM attachments", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(file, ("scan.png".into(), 9));
        let folder: String = conn
            .query_row(
                "SELECT f.name FROM folders f JOIN entries e ON e.folder_id = f.id WHERE e.title = 'GitHub'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(folder, "Personal");

        // Email-only login keeps its address.
        assert_eq!(field(&conn, "Mail only", "Email").1, "me@example.com");
        let usernames: i64 = conn
            .query_row(
                "SELECT count(*) FROM entry_fields f JOIN entries e ON e.id = f.entry_id
                 WHERE e.title = 'Mail only' AND f.template_id = 'tpl_username'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(usernames, 0);

        // Alias
        assert_eq!(entry(&conn, "shop.abc@passmail.net"), ("login".into(), Some("for shops".into()), 0));
        assert_eq!(field(&conn, "shop.abc@passmail.net", "Email").1, "shop.abc@passmail.net");

        // Card
        assert_eq!(entry(&conn, "Visa").0, "card");
        let number = field(&conn, "Visa", crate::entries::CARD_NUMBER);
        assert_eq!((number.1.as_str(), number.2.as_str(), number.3), ("4111111111111111", "text", 1));
        assert_eq!(field(&conn, "Visa", "Expiry (MM/YY)").1, "03/29");
        assert_eq!(field(&conn, "Visa", "Security code (CVV)").3, 1);
        assert_eq!(field(&conn, "Visa", "PIN").0.as_deref(), Some("tpl_pin"));

        // Identity
        assert_eq!(entry(&conn, "Me").0, "secure_note");
        assert_eq!(field(&conn, "Me", "SSN").3, 1);
        assert_eq!(field(&conn, "Me", "Phone").2, "phone");
        assert_eq!(field(&conn, "Me", "Nickname").1, "JD");
        assert_eq!(field(&conn, "Me", "Cat").1, "Tom");

        // Wi-Fi: a numeric security type is left out.
        assert_eq!(entry(&conn, "Home Wi-Fi").0, "wifi");
        assert_eq!(field(&conn, "Home Wi-Fi", "Password").0.as_deref(), Some("tpl_password"));
        let security: i64 = conn
            .query_row("SELECT count(*) FROM entry_fields WHERE name = 'Security'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(security, 0);

        // SSH key and note
        assert_eq!(field(&conn, "Server key", "Private key").3, 1);
        assert_eq!(field(&conn, "Diary", "Note").1, "dear diary");

        // Trashed item stays behind.
        let trashed: i64 = conn.query_row("SELECT count(*) FROM entries WHERE title = 'Trashed'", [], |r| r.get(0)).unwrap();
        assert_eq!(trashed, 0);
    }

    #[test]
    fn reimport_skips_everything() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &parse(&zip_export()).unwrap(), 1).unwrap();
        let rep = import(&conn, &parse(&zip_export()).unwrap(), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates, rep.folders_new, rep.attachments_imported), (0, 8, 0, 0));
    }

    #[test]
    fn bare_json_counts_files_as_skipped() {
        let conn = db::create_fresh().unwrap();
        let export = parse(JSON.as_bytes()).unwrap();
        assert_eq!(export.format, ProtonFormat::Json);
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!((rep.entries, rep.attachments_imported, rep.attachments_skipped), (8, 0, 2));
    }

    #[test]
    fn oversized_attachment_is_skipped() {
        let json = r#"{"vaults": {"s": {"name": "V", "items": [
            {"state": 1, "files": ["big.bin"], "data": {"metadata": {"name": "N", "note": "n"}, "type": "note"}}]}}}"#;
        // Pseudo-random, so it does not compress like a bomb.
        let mut x: u32 = 1;
        let big: Vec<u8> = (0..crate::attachments::MAX_ATTACHMENT_SIZE + 1)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        let z = zip_of(&[("Proton Pass/data.json", json.as_bytes()), ("Proton Pass/files/big.bin", &big)]);
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &parse(&z).unwrap(), 1).unwrap();
        assert_eq!((rep.entries, rep.attachments_imported, rep.attachments_skipped), (1, 0, 1));
        // A file that inflates like a bomb is skipped too, not the whole import.
        let zeros = vec![0u8; 4 * 1024 * 1024];
        let z = zip_of(&[("Proton Pass/data.json", json.as_bytes()), ("Proton Pass/files/big.bin", &zeros)]);
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &parse(&z).unwrap(), 1).unwrap();
        assert_eq!((rep.entries, rep.attachments_imported, rep.attachments_skipped), (1, 0, 1));
    }

    #[test]
    fn encrypted_exports_are_rejected() {
        let z = zip_of(&[("Proton Pass/data.pgp", b"-----BEGIN PGP MESSAGE-----\n...")]);
        assert!(matches!(parse(&z), Err(VaultError::ProtonEncrypted)));
        assert!(matches!(parse(b"-----BEGIN PGP MESSAGE-----\n\nwcBMA\n"), Err(VaultError::ProtonEncrypted)));
        assert!(matches!(parse(&[0xc3, 0x2e, 0x05]), Err(VaultError::ProtonEncrypted)));
        assert!(matches!(parse(br#"{"encrypted": true, "vaults": {}}"#), Err(VaultError::ProtonEncrypted)));
    }

    #[test]
    fn foreign_files_are_unknown_or_invalid() {
        let other = zip_of(&[("export.data", b"{}")]);
        assert!(matches!(parse(&other), Err(VaultError::ProtonUnknownFormat)));
        let deep = zip_of(&[("a/b/data.json", JSON.as_bytes())]);
        assert!(matches!(parse(&deep), Err(VaultError::ProtonUnknownFormat)));
        assert!(matches!(parse(br#"{"items": []}"#), Err(VaultError::ProtonUnknownFormat)));
        assert!(matches!(parse(b"url,username,password\n"), Err(VaultError::ProtonUnknownFormat)));
        assert!(matches!(parse(br#"{"vaults": {"s": {"items": [{"data": 5}]}}}"#), Err(VaultError::ProtonInvalid)));
        assert!(matches!(parse(&[0xff, 0xfe, 0x00]), Err(VaultError::ProtonInvalid)));
        assert!(matches!(parse(b"PK\x03\x04broken"), Err(VaultError::ProtonInvalid)));
    }

    #[test]
    fn odd_value_shapes_cost_only_that_value() {
        let json = r#"{"vaults": {"s": {"name": ["x"], "items": [
            {"state": "1", "pinned": "yes", "files": [{"fileName": "a"}],
             "data": {"metadata": {"name": "N", "note": {"x": 1}}, "type": "login",
                      "content": {"itemUsername": 42, "password": true, "urls": [null, "https://a.com"]}}}]}}}"#;
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &parse(json.as_bytes()).unwrap(), 1).unwrap();
        assert_eq!((rep.entries, rep.attachments_skipped), (1, 1));
        assert_eq!(field(&conn, "N", "Username").1, "42");
        assert_eq!(field(&conn, "N", "URL").1, "https://a.com");
    }

    #[test]
    fn too_many_items_or_vaults_are_rejected() {
        let items = vec![r#"{"state":1}"#; MAX_PROTON_ITEMS + 1].join(",");
        let json = format!(r#"{{"vaults": {{"a": {{"items": [{items}]}}}}}}"#);
        assert!(matches!(parse(json.as_bytes()), Err(VaultError::ProtonTooManyItems)));
        let vaults: Vec<String> = (0..=MAX_PROTON_VAULTS).map(|i| format!(r#""v{i}": {{}}"#)).collect();
        let json = format!(r#"{{"vaults": {{{}}}}}"#, vaults.join(","));
        assert!(matches!(parse(json.as_bytes()), Err(VaultError::ProtonTooManyItems)));
    }

    #[test]
    fn display_name_drops_the_storage_tag() {
        assert_eq!(display_name("Screenshot 7.17.02 PM.426d8f9a45a37a6a.png"), "Screenshot 7.17.02 PM.png");
        assert_eq!(display_name("notes.txt"), "notes.txt");
        assert_eq!(display_name("../x/report.0123456789abcdef"), "report.0123456789abcdef");
        assert_eq!(display_name("archive.0123456789abcdef.tar"), "archive.tar");
    }

    const CSV_HEADER: &str = "type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault";

    #[test]
    fn csv_maps_logins_aliases_notes_and_json_content() {
        let conn = db::create_fresh().unwrap();
        let card = r#"{""cardholderName"":""Jane Doe"",""cardType"":0,""number"":""4111111111111111"",""verificationNumber"":""123"",""expirationDate"":""2029-03"",""pin"":"""",""note"":""card note""}"#;
        let csv = format!(
            "{CSV_HEADER}\n\
             login,GitHub,https://github.com,\"[{{\"\"url\"\":\"\"https://gist.github.com\"\",\"\"mode\"\":0}}]\",octo@example.com,octo,pw1,hi,JBSWY3DPEHPK3PXP,1,2,Personal\n\
             login,Mail only,https://mail.example.com,[],me@example.com,,pw2,,,1,2,Personal\n\
             alias,,,,shop@passmail.net,,,for shops,,1,2,Work\n\
             note,Diary,,,,,,dear diary,,1,2,Work\n\
             creditCard,Visa,,,,,,\"{card}\",,1,2,Work\n\
             identity,Me,,,,,,not json at all,,1,2,Work\n\
             hologram,Future,,,,,,,,1,2,Work\n"
        );
        let export = parse(csv.as_bytes()).unwrap();
        assert_eq!(export.format, ProtonFormat::Csv);
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!((rep.entries, rep.skipped_unsupported, rep.folders_new), (6, 1, 2));
        assert_eq!(field(&conn, "GitHub", "Email").1, "octo@example.com");
        assert_eq!(field(&conn, "GitHub", "URL 2").1, "https://gist.github.com");
        assert_eq!(field(&conn, "GitHub", "TOTP").2, "otp");
        assert_eq!(field(&conn, "Mail only", "Email").1, "me@example.com");
        assert_eq!(field(&conn, "shop@passmail.net", "Email").1, "shop@passmail.net");
        assert_eq!(field(&conn, "Diary", "Note").1, "dear diary");
        assert_eq!(entry(&conn, "Visa"), ("card".into(), Some("card note".into()), 0));
        assert_eq!(field(&conn, "Visa", crate::entries::CARD_NUMBER).3, 1);
        assert_eq!(field(&conn, "Visa", "Expiry (MM/YY)").1, "03/29");
        // Content that is not JSON stays a note.
        assert_eq!(field(&conn, "Me", "Note").1, "not json at all");
    }

    #[test]
    fn csv_without_autofill_column_is_accepted() {
        let csv = "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
                   login,A,https://a.com,,u,p,,,1,2,V\n";
        assert_eq!(parse(csv.as_bytes()).unwrap().items.len(), 1);
    }
}
