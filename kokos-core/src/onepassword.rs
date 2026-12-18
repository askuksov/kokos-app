//! One-time import of a 1Password export: the `.1pux` file (a ZIP with
//! `export.data`, the JSON of every account and vault, and the attached files
//! under `files/`), that `export.data` on its own, or the CSV export
//! (`Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes`).
//! Vaults become folders, 1Password tags become tags, and archived items are
//! imported with the `archived` tag. Logins, passwords, cards, notes, Wi-Fi
//! routers and SSH keys map onto their Kokos types; every other category becomes a
//! secure note with one field per value. The file is UNTRUSTED and holds
//! plaintext secrets: it is parsed here, in Rust, and only a count report
//! leaves this module. Duplicates are skipped as `item_import` describes.

use rusqlite::Connection;
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Result, VaultError};
use crate::entries::{SSH_FINGERPRINT, SSH_PRIVATE_KEY, SSH_PUBLIC_KEY};
use crate::item_import::{
    card_expiry, clean_uris, lenient, s, title_for, CappedVec, Count, ElementBudget, ImportItem, ItemBuilder,
    ManagerImportReport, MAX_ITEM_FIELDS, MAX_ITEM_TAGS, MAX_ITEM_URIS, MAX_PARSE_ELEMENTS,
};
use crate::zip_read::{looks_like_zip, EntryRead, ZipReadError, ZipReader};

/// Largest export accepted: a `.1pux` may carry attachments.
pub const MAX_ONEPASSWORD_EXPORT_SIZE: usize = 256 * 1024 * 1024;
/// Largest `export.data` accepted, inside a `.1pux` or on its own.
const MAX_EXPORT_DATA_SIZE: usize = 64 * 1024 * 1024;
/// Most items accepted, all accounts and vaults together.
pub const MAX_ONEPASSWORD_ITEMS: usize = 50_000;
/// Most vaults accepted, all accounts together.
const MAX_ONEPASSWORD_VAULTS: usize = 10_000;
/// Most accounts accepted.
const MAX_ONEPASSWORD_ACCOUNTS: usize = 1_000;
/// Most sections one item keeps; their fields count against `MAX_ITEM_FIELDS`.
const MAX_SECTIONS: usize = 50;

const EXPORT_DATA: &str = "export.data";
/// Tag given to an item that is archived in 1Password.
pub const ARCHIVED_TAG: &str = "archived";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnepasswordFormat {
    Pux,
    Json,
    Csv,
}

impl OnepasswordFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            OnepasswordFormat::Pux => "1pux",
            OnepasswordFormat::Json => "json",
            OnepasswordFormat::Csv => "csv",
        }
    }
}

pub struct OnepasswordExport {
    pub format: OnepasswordFormat,
    pub items: Vec<ImportItem>,
    /// Items with a passkey. A 1Password export does not carry the passkey's
    /// private key, so only the count is reported.
    pub passkeys_not_imported: u32,
    /// Items in the file that have earlier passwords, which are not imported.
    pub histories_not_imported: u32,
}

// ---- entry point ----

/// Parses a 1Password export: a `.1pux`, a bare `export.data` or a CSV, told
/// apart by their first bytes. Strips a UTF-8 BOM.
pub fn parse(bytes: &[u8]) -> Result<OnepasswordExport> {
    if bytes.len() > MAX_ONEPASSWORD_EXPORT_SIZE {
        return Err(VaultError::OnepasswordTooLarge);
    }
    if looks_like_zip(bytes) {
        return parse_pux(bytes);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| VaultError::OnepasswordInvalid)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim_start().starts_with('{') {
        if text.len() > MAX_EXPORT_DATA_SIZE {
            return Err(VaultError::OnepasswordTooLarge);
        }
        parse_json(text, OnepasswordFormat::Json, None)
    } else {
        parse_csv(text)
    }
}

fn zip_error(e: ZipReadError) -> VaultError {
    match e {
        ZipReadError::Invalid => VaultError::OnepasswordInvalid,
        ZipReadError::TooLarge => VaultError::OnepasswordTooLarge,
    }
}

fn parse_pux(bytes: &[u8]) -> Result<OnepasswordExport> {
    let mut zip = ZipReader::new(bytes).map_err(zip_error)?;
    let data = match zip.read(EXPORT_DATA, MAX_EXPORT_DATA_SIZE as u64).map_err(zip_error)? {
        Some(EntryRead::Data(d)) => d,
        Some(EntryRead::OverCap) => return Err(VaultError::OnepasswordTooLarge),
        None => return Err(VaultError::OnepasswordUnknownFormat),
    };
    let text = std::str::from_utf8(&data).map_err(|_| VaultError::OnepasswordInvalid)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    parse_json(text, OnepasswordFormat::Pux, Some(Files::new(&mut zip)))
}

/// The `.1pux` the attached files are read from.
struct Files<'z, 'a> {
    zip: &'z mut ZipReader<'a>,
    /// Entry name of each file under `files/<documentId>__<fileName>`, by
    /// document id (the first one when an id repeats).
    by_id: std::collections::HashMap<String, String>,
}

impl<'z, 'a> Files<'z, 'a> {
    fn new(zip: &'z mut ZipReader<'a>) -> Self {
        let mut by_id = std::collections::HashMap::new();
        for name in zip.file_names() {
            if let Some((id, _)) = name.strip_prefix("files/").and_then(|rest| rest.split_once("__")) {
                by_id.entry(id.to_string()).or_insert(name);
            }
        }
        Self { zip, by_id }
    }

    /// The file stored under `document_id`, whatever name it was stored with.
    fn read(&mut self, document_id: &str) -> Result<Option<Vec<u8>>> {
        match self.by_id.get(document_id) {
            Some(path) => self.zip.read_attachment(path).map_err(zip_error),
            None => Ok(None),
        }
    }
}

// ---- JSON ----

/// Read first, storing nothing per item: how many vaults and items the
/// export has, so the full parse is bounded.
#[derive(Deserialize)]
struct Probe {
    #[serde(default)]
    accounts: Option<AccountsCount>,
}

/// How many accounts, vaults and items the export has, one account at a time.
#[derive(Default)]
struct AccountsCount {
    accounts: usize,
    vaults: usize,
    items: usize,
}

impl<'de> Deserialize<'de> for AccountsCount {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::{SeqAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = AccountsCount;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an array of accounts")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<AccountsCount, A::Error> {
                let mut out = AccountsCount::default();
                while let Some(account) = seq.next_element::<AccountProbe>()? {
                    out.accounts += 1;
                    if let Some(v) = account.vaults {
                        out.vaults = out.vaults.saturating_add(v.vaults);
                        out.items = out.items.saturating_add(v.items);
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_seq(V)
    }
}

#[derive(Deserialize)]
struct AccountProbe {
    #[serde(default)]
    vaults: Option<VaultsCount>,
}

#[derive(Deserialize)]
struct VaultProbe {
    #[serde(default)]
    items: Option<Count>,
}

/// How many vaults an account has and how many items they hold together,
/// one vault at a time.
#[derive(Default)]
struct VaultsCount {
    vaults: usize,
    items: usize,
}

impl<'de> Deserialize<'de> for VaultsCount {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::{SeqAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = VaultsCount;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an array of vaults")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<VaultsCount, A::Error> {
                let mut out = VaultsCount::default();
                while let Some(vault) = seq.next_element::<VaultProbe>()? {
                    out.vaults += 1;
                    out.items = out.items.saturating_add(vault.items.map_or(0, |c| c.0));
                }
                Ok(out)
            }
        }
        d.deserialize_seq(V)
    }
}

#[derive(Deserialize)]
struct ExportData {
    #[serde(default)]
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
struct Account {
    #[serde(default)]
    vaults: Vec<Vault>,
}

#[derive(Deserialize)]
struct Vault {
    #[serde(default)]
    attrs: Option<VaultAttrs>,
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct VaultAttrs {
    #[serde(default, deserialize_with = "lenient")]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    #[serde(default, deserialize_with = "lenient")]
    fav_index: Option<String>,
    /// `active` or `archived`.
    #[serde(default, deserialize_with = "lenient")]
    state: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    category_uuid: Option<String>,
    #[serde(default)]
    overview: Option<Overview>,
    #[serde(default)]
    details: Option<Details>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Overview {
    #[serde(default, deserialize_with = "lenient")]
    title: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    url: Option<String>,
    #[serde(default)]
    urls: Option<CappedVec<UrlRef, MAX_ITEM_URIS>>,
    #[serde(default)]
    tags: Option<CappedVec<Text, MAX_ITEM_TAGS>>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct UrlRef {
    #[serde(default, deserialize_with = "lenient")]
    url: Option<String>,
}

/// A scalar read as text; see `lenient`.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct Text(Option<String>);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        lenient(d).map(Text)
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Details {
    #[serde(default)]
    login_fields: Option<CappedVec<LoginField, MAX_ITEM_FIELDS>>,
    #[serde(default, deserialize_with = "lenient")]
    notes_plain: Option<String>,
    #[serde(default)]
    sections: Option<CappedVec<Section, MAX_SECTIONS>>,
    /// Only counted; the old passwords are never read.
    #[serde(default)]
    #[zeroize(skip)]
    password_history: Option<Count>,
    #[serde(default)]
    document_attributes: Option<FileRef>,
    /// The value of a Password (005) item.
    #[serde(default, deserialize_with = "lenient")]
    password: Option<String>,
    /// A login's passkey (`details.passkey`): ids only, never the key, so it
    /// is only counted.
    #[serde(default)]
    #[zeroize(skip)]
    passkey: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct LoginField {
    #[serde(default, deserialize_with = "lenient")]
    value: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    name: Option<String>,
    /// `T` text, `P` password, `E` email, `C` checkbox, ...
    #[serde(default, deserialize_with = "lenient")]
    field_type: Option<String>,
    /// `username` or `password` for the two fields that sign in.
    #[serde(default, deserialize_with = "lenient")]
    designation: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Section {
    #[serde(default)]
    fields: Option<CappedVec<Field, MAX_ITEM_FIELDS>>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Field {
    #[serde(default, deserialize_with = "lenient")]
    title: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    id: Option<String>,
    #[serde(default)]
    // Boxed so an empty element stays small; wipes itself when dropped.
    #[zeroize(skip)]
    value: Option<Box<Value>>,
}

/// A section field's value: an object whose one key names its kind.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Value {
    #[serde(default, deserialize_with = "lenient")]
    string: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    concealed: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    url: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    phone: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    menu: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    gender: Option<String>,
    /// Seconds since the epoch.
    #[serde(default, deserialize_with = "lenient")]
    date: Option<String>,
    /// `YYYYMM`.
    #[serde(default, deserialize_with = "lenient")]
    month_year: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    totp: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    credit_card_number: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    credit_card_type: Option<String>,
    #[serde(default)]
    email: Option<Email>,
    #[serde(default)]
    address: Option<Address>,
    #[serde(default)]
    file: Option<FileRef>,
    #[serde(default)]
    ssh_key: Option<SshKey>,
}

/// An email value: a string in older exports, `{email_address, provider}`
/// in newer ones.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct Email(Option<String>);

impl<'de> Deserialize<'de> for Email {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::{IgnoredAny, MapAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Email;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an email")
            }
            fn visit_str<E>(self, v: &str) -> std::result::Result<Email, E> {
                Ok(Email(Some(v.to_string())))
            }
            fn visit_unit<E>(self) -> std::result::Result<Email, E> {
                Ok(Email(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Email, A::Error> {
                let mut out = Email(None);
                while let Some(key) = map.next_key::<String>()? {
                    if key == "email_address" {
                        out.0 = map.next_value::<Text>()?.0.take();
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Address {
    #[serde(default, deserialize_with = "lenient")]
    street: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    city: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    state: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    zip: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    country: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct FileRef {
    #[serde(default, deserialize_with = "lenient")]
    file_name: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    document_id: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct SshKey {
    #[serde(default, deserialize_with = "lenient")]
    private_key: Option<String>,
    #[serde(default)]
    metadata: Option<SshKeyMetadata>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct SshKeyMetadata {
    #[serde(default, deserialize_with = "lenient")]
    public_key: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    fingerprint: Option<String>,
}

fn parse_json(text: &str, format: OnepasswordFormat, mut files: Option<Files<'_, '_>>) -> Result<OnepasswordExport> {
    let probe: Probe = serde_json::from_str(text).map_err(|_| VaultError::OnepasswordInvalid)?;
    let Some(count) = probe.accounts else {
        return Err(VaultError::OnepasswordUnknownFormat);
    };
    if count.items > MAX_ONEPASSWORD_ITEMS || count.vaults > MAX_ONEPASSWORD_VAULTS || count.accounts > MAX_ONEPASSWORD_ACCOUNTS {
        return Err(VaultError::OnepasswordTooManyItems);
    }
    let budget = ElementBudget::start(MAX_PARSE_ELEMENTS);
    let export: ExportData = serde_json::from_str(text).map_err(|_| VaultError::OnepasswordInvalid)?;
    if budget.exhausted() {
        return Err(VaultError::OnepasswordTooLarge);
    }
    drop(budget);

    let mut out = OnepasswordExport { format, items: Vec::new(), passkeys_not_imported: 0, histories_not_imported: 0 };
    for vault in export.accounts.iter().flat_map(|a| &a.vaults) {
        let folder = vault.attrs.as_ref().map(|a| s(&a.name)).unwrap_or("");
        for it in &vault.items {
            let details = it.details.as_ref();
            if details.and_then(|d| d.password_history.as_ref()).is_some_and(|h| h.0 > 0) {
                out.histories_not_imported += 1;
            }
            if details.is_some_and(|d| d.passkey.is_some()) {
                out.passkeys_not_imported += 1;
            }
            let item = json_item(it, folder, &mut files)?;
            out.items.push(item);
        }
    }
    Ok(out)
}

/// `YYYY-MM-DD` of a time in seconds since the epoch (UTC), or the text as it
/// is when it is not a number.
fn date_text(v: &str) -> String {
    let Ok(secs) = v.trim().parse::<i64>() else {
        return v.to_string();
    };
    // Days to civil date (Howard Hinnant's algorithm).
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `(MM, YYYY)` of a `YYYYMM` value.
fn month_year(v: &str) -> Option<(String, String)> {
    let v = v.trim();
    (v.len() == 6 && v.bytes().all(|b| b.is_ascii_digit())).then(|| (v[4..].to_string(), v[..4].to_string()))
}

/// One line of an address: the parts that are there, comma-separated.
fn address_text(a: &Address) -> String {
    let zip_city = [s(&a.zip), s(&a.city)].iter().filter(|p| !p.trim().is_empty()).copied().collect::<Vec<_>>().join(" ");
    [s(&a.street), &zip_city, s(&a.state), s(&a.country)]
        .iter()
        .filter(|p| !p.trim().is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(", ")
}

/// Card fields by 1Password's field id, in the card template's order.
const CARD_IDS: &[&str] = &["cardholder", "ccnum", "expiry", "cvv", "type", "pin"];
/// Wi-Fi fields by 1Password's field id.
const WIFI_IDS: &[&str] = &["network_name", "wireless_password", "wireless_security"];

fn json_item(it: &Item, folder: &str, files: &mut Option<Files<'_, '_>>) -> Result<ImportItem> {
    let ov = it.overview.as_ref();
    let details = it.details.as_ref();
    let name = ov.map(|o| s(&o.title)).unwrap_or("");
    let notes = details.map(|d| s(&d.notes_plain)).unwrap_or("");
    let favorite = it.fav_index.as_deref().and_then(|f| f.trim().parse::<f64>().ok()).is_some_and(|f| f > 0.0);
    let mut b = ItemBuilder::new();
    let mut fields: Vec<&Field> = Vec::new();
    if let Some(sections) = details.and_then(|d| d.sections.as_ref()) {
        b.dropped = b.dropped.saturating_add(sections.over);
        for list in sections.list.iter().filter_map(|sec| sec.fields.as_ref()) {
            b.dropped = b.dropped.saturating_add(list.over);
            fields.extend(&list.list);
        }
    }
    let by_id = |id: &str| fields.iter().find(|f| f.id.as_deref() == Some(id)).and_then(|f| f.value.as_deref());
    let category = s(&it.category_uuid);
    let (entry_type, title, notes, consumed): (&'static str, String, &str, &[&str]) = match category {
        // Login, Password
        "001" | "005" => {
            let uris = clean_uris(
                ov.map(|o| s(&o.url))
                    .into_iter()
                    .chain(ov.and_then(|o| o.urls.as_ref()).into_iter().flat_map(|u| &u.list).map(|u| s(&u.url))),
            );
            b.dropped = b.dropped.saturating_add(ov.and_then(|o| o.urls.as_ref()).map_or(0, |u| u.over));
            let title = title_for(name, uris.first().copied());
            let login_fields: &[LoginField] = details.and_then(|d| d.login_fields.as_ref()).map_or(&[], |l| &l.list);
            let designated = |d: &str| {
                login_fields.iter().find(|f| f.designation.as_deref() == Some(d)).map(|f| s(&f.value)).unwrap_or("")
            };
            let password = if category == "005" { details.map(|d| s(&d.password)).unwrap_or("") } else { designated("password") };
            // The login's own code is its first one-time code field.
            let totp = fields.iter().find_map(|f| f.value.as_deref().and_then(|v| v.totp.as_deref())).unwrap_or("");
            b.login(&title, designated("username"), password, &uris, totp);
            // Other filled-in form fields; checkboxes and buttons say nothing.
            for f in login_fields.iter().filter(|f| f.designation.is_none()) {
                match s(&f.field_type) {
                    "C" | "B" | "I" | "R" => {}
                    "P" => b.custom(s(&f.name), s(&f.value), true),
                    _ => b.custom(s(&f.name), s(&f.value), false),
                }
            }
            ("login", title, notes, &[])
        }
        // Credit Card
        "002" => {
            let text = |id: &str| by_id(id).map(any_text).unwrap_or_default();
            b.push(None, "Cardholder name", &text("cardholder"), false, "text");
            b.push(None, crate::entries::CARD_NUMBER, &text("ccnum"), true, "text");
            let expiry = by_id("expiry")
                .and_then(|v| v.month_year.as_deref())
                .and_then(month_year)
                .map(|(m, y)| card_expiry(&m, &y))
                .unwrap_or_else(|| text("expiry"));
            b.push(None, "Expiry (MM/YY)", &expiry, false, "text");
            b.push(None, "Security code (CVV)", &text("cvv"), true, "secret");
            b.push(None, "Brand", &text("type"), false, "text");
            b.push(Some("tpl_pin"), "PIN", &text("pin"), true, "secret");
            ("card", title_for(name, None), notes, CARD_IDS)
        }
        // Secure Note: the body goes into the note field, like a new note.
        "003" => {
            b.push(None, "Note", notes, false, "text");
            ("secure_note", title_for(name, None), "", &[])
        }
        // Wireless Router
        "109" => {
            let text = |id: &str| by_id(id).map(any_text).unwrap_or_default();
            b.push(None, "Network name (SSID)", &text("network_name"), false, "text");
            b.push(Some("tpl_password"), "Password", &text("wireless_password"), true, "secret");
            b.push(None, "Security", &text("wireless_security"), false, "text");
            ("wifi", title_for(name, None), notes, WIFI_IDS)
        }
        // SSH key: its key value carries the private and public halves.
        "114" => ("ssh_key", title_for(name, None), notes, &[]),
        // Document, identity and every other category: a secure note with
        // one field per value. A document's file is attached.
        _ => ("secure_note", title_for(name, None), notes, &[]),
    };
    // A login took its first one-time code field as its own TOTP.
    let mut skip_first_totp = entry_type == "login";
    for f in &fields {
        if f.id.as_deref().is_some_and(|id| consumed.contains(&id)) {
            continue;
        }
        let Some(v) = f.value.as_deref() else { continue };
        let label = if s(&f.title).trim().is_empty() { s(&f.id) } else { s(&f.title) };
        if v.totp.is_some() && skip_first_totp {
            skip_first_totp = false;
            continue;
        }
        section_field(&mut b, &title, label, v, files)?;
    }
    if let Some(doc) = details.and_then(|d| d.document_attributes.as_ref()) {
        attach(&mut b, doc, files)?;
    }
    // First, so a full set of the item's own tags cannot crowd it out.
    if it.state.as_deref() == Some("archived") {
        b.tag(ARCHIVED_TAG);
    }
    if let Some(tags) = ov.and_then(|o| o.tags.as_ref()) {
        for t in &tags.list {
            b.tag(s(&t.0));
        }
        b.dropped = b.dropped.saturating_add(tags.over);
    }
    Ok(b.finish(entry_type, title, notes, favorite, folder, '\0'))
}

/// A value as plain text, whatever its kind.
fn any_text(v: &Value) -> String {
    for t in [&v.string, &v.concealed, &v.credit_card_number, &v.credit_card_type, &v.menu, &v.url, &v.phone, &v.gender] {
        if let Some(t) = t.as_deref().filter(|t| !t.is_empty()) {
            return t.to_string();
        }
    }
    if let Some(e) = v.email.as_ref().and_then(|e| e.0.as_deref()) {
        return e.to_string();
    }
    if let Some(my) = v.month_year.as_deref() {
        return month_year(my).map_or_else(|| my.to_string(), |(m, y)| format!("{m}/{y}"));
    }
    if let Some(d) = v.date.as_deref() {
        return date_text(d);
    }
    v.address.as_ref().map(address_text).unwrap_or_default()
}

/// One section field, mapped by the kind of its value.
fn section_field(b: &mut ItemBuilder, title: &str, label: &str, v: &Value, files: &mut Option<Files<'_, '_>>) -> Result<()> {
    if let Some(totp) = v.totp.as_deref() {
        let label = if label.trim().is_empty() { "TOTP" } else { label };
        b.totp(title, Some(label), totp);
    } else if let Some(t) = v.concealed.as_deref() {
        b.custom(label, t, true);
    } else if let Some(t) = v.credit_card_number.as_deref() {
        b.push(None, if label.trim().is_empty() { "Field" } else { label }, t, true, "text");
    } else if let Some(t) = v.url.as_deref() {
        b.push(None, if label.trim().is_empty() { "URL" } else { label }, t, false, "url");
    } else if let Some(t) = v.phone.as_deref() {
        b.push(None, if label.trim().is_empty() { "Phone" } else { label }, t, false, "phone");
    } else if let Some(e) = v.email.as_ref().and_then(|e| e.0.as_deref()) {
        b.push(None, if label.trim().is_empty() { "Email" } else { label }, e, false, "email");
    } else if let Some(f) = v.file.as_ref() {
        attach(b, f, files)?;
    } else if let Some(k) = v.ssh_key.as_ref() {
        b.push(None, SSH_PRIVATE_KEY, s(&k.private_key), true, "text");
        if let Some(m) = k.metadata.as_ref() {
            b.push(None, SSH_PUBLIC_KEY, s(&m.public_key), false, "text");
            b.push(None, SSH_FINGERPRINT, s(&m.fingerprint), false, "text");
        }
    } else {
        b.custom(label, &any_text(v), false);
    }
    Ok(())
}

/// Attaches a stored file; counted as skipped when there is no `.1pux` to read
/// it from, or it is too large or missing.
fn attach(b: &mut ItemBuilder, f: &FileRef, files: &mut Option<Files<'_, '_>>) -> Result<()> {
    let name = s(&f.file_name);
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let data = match (files, s(&f.document_id)) {
        (Some(files), id) if !id.is_empty() => files.read(id)?,
        _ => None,
    };
    b.attachment(name, data);
    Ok(())
}

// ---- CSV ----

/// Every column the 1Password CSV export writes. A header must use ONLY these,
/// empty names from a trailing comma aside.
const CSV_COLUMNS: &[&str] = &["title", "url", "username", "password", "otpauth", "favorite", "archived", "tags", "notes"];
const CSV_REQUIRED: &[&str] = &["title", "url", "username", "password", "otpauth", "favorite", "archived", "tags", "notes"];

struct CsvColumns {
    title: usize,
    url: usize,
    username: usize,
    password: usize,
    otpauth: usize,
    favorite: usize,
    archived: usize,
    tags: usize,
    notes: usize,
}

fn csv_columns(header: &[String]) -> Option<CsvColumns> {
    let col = |name: &str| header.iter().position(|h| h == name);
    let known = header.iter().all(|h| h.is_empty() || CSV_COLUMNS.contains(&h.as_str()));
    if !known || !CSV_REQUIRED.iter().all(|c| col(c).is_some()) {
        return None;
    }
    Some(CsvColumns {
        title: col("title")?,
        url: col("url")?,
        username: col("username")?,
        password: col("password")?,
        otpauth: col("otpauth")?,
        favorite: col("favorite")?,
        archived: col("archived")?,
        tags: col("tags")?,
        notes: col("notes")?,
    })
}

/// Whether a lowercased, trimmed CSV header is one this importer accepts.
pub(crate) fn is_csv_header(header: &[String]) -> bool {
    csv_columns(header).is_some()
}

fn parse_csv(text: &str) -> Result<OnepasswordExport> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());
    let header: Vec<String> = rdr
        .headers()
        .map_err(|_| VaultError::OnepasswordInvalid)?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    let cols = csv_columns(&header).ok_or(VaultError::OnepasswordUnknownFormat)?;

    let mut items = Vec::new();
    for rec in rdr.records() {
        let rec = rec.map_err(|_| VaultError::OnepasswordInvalid)?;
        if items.len() >= MAX_ONEPASSWORD_ITEMS {
            return Err(VaultError::OnepasswordTooManyItems);
        }
        let get = |i: usize| rec.get(i).unwrap_or("");
        let is_true = |i: usize| get(i).trim().eq_ignore_ascii_case("true");
        let mut b = ItemBuilder::new();
        let uris = clean_uris(std::iter::once(get(cols.url)));
        let title = title_for(get(cols.title), uris.first().copied());
        b.login(&title, get(cols.username), get(cols.password), &uris, get(cols.otpauth));
        // First, so a full set of the item's own tags cannot crowd it out.
        if is_true(cols.archived) {
            b.tag(ARCHIVED_TAG);
        }
        for tag in get(cols.tags).split(',') {
            b.tag(tag);
        }
        items.push(b.finish("login", title, get(cols.notes), is_true(cols.favorite), "", '\0'));
    }
    Ok(OnepasswordExport { format: OnepasswordFormat::Csv, items, passkeys_not_imported: 0, histories_not_imported: 0 })
}

// ---- import ----

/// Imports the parsed items in one transaction.
pub fn import(conn: &Connection, export: &OnepasswordExport, now: i64) -> Result<ManagerImportReport> {
    let rep = ManagerImportReport {
        format: export.format.as_str().to_string(),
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
    use crate::zip_read::tests::zip_of;

    const DATA: &str = r#"{
      "accounts": [{
        "attrs": {"accountName": "Example", "name": "Example", "email": "jane@example.com", "uuid": "a1", "domain": "example.1password.com"},
        "vaults": [
          {"attrs": {"uuid": "v1", "name": "Private", "desc": "", "type": "P"},
           "items": [
             {"uuid": "i1", "favIndex": 1, "createdAt": 1, "updatedAt": 2, "state": "active", "categoryUuid": "001",
              "overview": {"title": "GitHub", "url": "https://github.com/login",
                           "urls": [{"label": "", "url": "https://github.com/login"}, {"label": "gist", "url": "https://gist.github.com"}],
                           "tags": ["dev", "work"]},
              "details": {
                "loginFields": [
                  {"value": "octo", "id": "", "name": "login", "fieldType": "T", "designation": "username"},
                  {"value": "pw1", "id": "", "name": "password", "fieldType": "P", "designation": "password"},
                  {"value": "✓", "id": "", "name": "remember", "fieldType": "C"},
                  {"value": "blue", "id": "", "name": "color", "fieldType": "T"}
                ],
                "notesPlain": "login note",
                "sections": [
                  {"title": "", "name": "", "fields": [
                    {"title": "one-time password", "id": "TOTP_1", "value": {"totp": "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP"}},
                    {"title": "backup code", "id": "TOTP_2", "value": {"totp": "JBSWY3DPEHPK3PXP"}},
                    {"title": "recovery", "id": "r1", "value": {"concealed": "abc"}},
                    {"title": "since", "id": "d1", "value": {"date": 1700000000}},
                    {"title": "contact", "id": "e1", "value": {"email": {"email_address": "octo@example.com", "provider": null}}},
                    {"title": "receipt", "id": "f1", "value": {"file": {"fileName": "receipt.pdf", "documentId": "doc1", "decryptedSize": 8}}}
                  ]}
                ],
                "passwordHistory": [{"value": "old", "time": 1}]
              }},
             {"uuid": "i2", "favIndex": 0, "state": "archived", "categoryUuid": "002",
              "overview": {"title": "Visa", "tags": []},
              "details": {"notesPlain": "", "sections": [{"title": "", "fields": [
                {"title": "cardholder name", "id": "cardholder", "value": {"string": "Jane Doe"}},
                {"title": "type", "id": "type", "value": {"creditCardType": "visa"}},
                {"title": "number", "id": "ccnum", "value": {"creditCardNumber": "4111111111111111"}},
                {"title": "verification number", "id": "cvv", "value": {"concealed": "123"}},
                {"title": "expiry date", "id": "expiry", "value": {"monthYear": 202903}},
                {"title": "issuing bank", "id": "bank", "value": {"string": "Example Bank"}}
              ]}]}},
             {"uuid": "i3", "categoryUuid": "003", "state": "active",
              "overview": {"title": "Diary"}, "details": {"notesPlain": "dear diary"}}
          ]},
          {"attrs": {"uuid": "v2", "name": "Shared", "type": "U"},
           "items": [
             {"uuid": "i4", "categoryUuid": "109", "state": "active", "overview": {"title": "Home Wi-Fi"},
              "details": {"sections": [{"fields": [
                {"title": "network name", "id": "network_name", "value": {"string": "HomeNet"}},
                {"title": "wireless network password", "id": "wireless_password", "value": {"concealed": "wifipw"}},
                {"title": "wireless security", "id": "wireless_security", "value": {"menu": "wpa2p"}}
              ]}]}},
             {"uuid": "i5", "categoryUuid": "004", "state": "active", "overview": {"title": "Me"},
              "details": {"sections": [{"title": "Identification", "fields": [
                {"title": "first name", "id": "firstname", "value": {"string": "Jane"}},
                {"title": "address", "id": "address", "value": {"address": {"street": "1 Main St", "city": "Springfield", "zip": "12345", "state": "", "country": "us"}}},
                {"title": "phone", "id": "phone", "value": {"phone": "+380000000000"}},
                {"title": "expires", "id": "x", "value": {"monthYear": 203001}}
              ]}]}},
             {"uuid": "i6", "categoryUuid": "006", "state": "active", "overview": {"title": "Passport scan"},
              "details": {"documentAttributes": {"fileName": "passport.jpg", "documentId": "doc2", "decryptedSize": 5}}},
             {"uuid": "i7", "categoryUuid": "005", "state": "active", "overview": {"title": "Router admin", "url": "http://192.168.0.1"},
              "details": {"password": "admin-pw"}},
             {"uuid": "i8", "categoryUuid": "114", "state": "active", "overview": {"title": "Server key"},
              "details": {"sections": [{"fields": [
                {"title": "private key", "id": "private_key", "value": {"sshKey": {"privateKey": "-----BEGIN KEY-----", "metadata": {"publicKey": "ssh-ed25519 AAA", "fingerprint": "SHA256:x"}}}}
              ]}]}}
          ]}
        ]
      }]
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

    fn tags_of(conn: &Connection, title: &str) -> Vec<String> {
        let mut stmt = conn
            .prepare(
                "SELECT t.name FROM tags t JOIN entry_tags et ON et.tag_id = t.id
                 JOIN entries e ON e.id = et.entry_id WHERE e.title = ?1 ORDER BY t.name",
            )
            .unwrap();
        stmt.query_map([title], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
    }

    fn pux() -> Vec<u8> {
        zip_of(&[
            ("export.attributes", br#"{"version": 3, "description": "1Password Unencrypted Export", "timestamp": 1}"#),
            ("export.data", DATA.as_bytes()),
            ("files/", b""),
            ("files/doc1__receipt.pdf", b"%PDF-1.7"),
            ("files/doc2__passport.jpg", b"\xff\xd8jpg"),
        ])
    }

    #[test]
    fn pux_import_maps_categories_tags_and_files() {
        let conn = db::create_fresh().unwrap();
        let export = parse(&pux()).unwrap();
        assert_eq!(export.format, OnepasswordFormat::Pux);
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!(rep.format, "1pux");
        assert_eq!(
            (rep.entries, rep.skipped_unsupported, rep.histories_not_imported, rep.folders_new),
            (8, 0, 1, 2)
        );
        assert_eq!((rep.attachments_imported, rep.attachments_skipped), (2, 0));

        // Login
        assert_eq!(entry(&conn, "GitHub"), ("login".into(), Some("login note".into()), 1));
        assert_eq!(field(&conn, "GitHub", "Username").1, "octo");
        assert_eq!(field(&conn, "GitHub", "Password").1, "pw1");
        assert_eq!(field(&conn, "GitHub", "URL 2").1, "https://gist.github.com");
        assert_eq!(field(&conn, "GitHub", "TOTP").1, "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP");
        assert_eq!(field(&conn, "GitHub", "backup code").2, "otp");
        assert_eq!(field(&conn, "GitHub", "recovery").3, 1);
        assert_eq!(field(&conn, "GitHub", "since").1, "2023-11-14");
        assert_eq!(field(&conn, "GitHub", "contact").2, "email");
        assert_eq!(field(&conn, "GitHub", "color").1, "blue");
        let remember: i64 = conn
            .query_row("SELECT count(*) FROM entry_fields WHERE name = 'remember'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remember, 0);
        assert_eq!(tags_of(&conn, "GitHub"), vec!["dev", crate::tags::FAVORITE_TAG, "work"]);
        let files: Vec<(String, String)> = conn
            .prepare("SELECT e.title, a.filename FROM attachments a JOIN entries e ON e.id = a.entry_id ORDER BY e.title")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            files,
            vec![("GitHub".into(), "receipt.pdf".into()), ("Passport scan".into(), "passport.jpg".into())]
        );

        // Archived card
        assert_eq!(entry(&conn, "Visa").0, "card");
        assert_eq!(tags_of(&conn, "Visa"), vec![ARCHIVED_TAG]);
        let number = field(&conn, "Visa", crate::entries::CARD_NUMBER);
        assert_eq!((number.1.as_str(), number.2.as_str(), number.3), ("4111111111111111", "text", 1));
        assert_eq!(field(&conn, "Visa", "Expiry (MM/YY)").1, "03/29");
        assert_eq!(field(&conn, "Visa", "Security code (CVV)").3, 1);
        assert_eq!(field(&conn, "Visa", "Brand").1, "visa");
        assert_eq!(field(&conn, "Visa", "issuing bank").1, "Example Bank");

        // Note, Wi-Fi, identity, password, SSH key
        assert_eq!(field(&conn, "Diary", "Note").1, "dear diary");
        assert_eq!(entry(&conn, "Home Wi-Fi").0, "wifi");
        assert_eq!(field(&conn, "Home Wi-Fi", "Network name (SSID)").1, "HomeNet");
        assert_eq!(field(&conn, "Home Wi-Fi", "Password").0.as_deref(), Some("tpl_password"));
        assert_eq!(field(&conn, "Home Wi-Fi", "Security").1, "wpa2p");
        assert_eq!(entry(&conn, "Me").0, "secure_note");
        assert_eq!(field(&conn, "Me", "address").1, "1 Main St, 12345 Springfield, us");
        assert_eq!(field(&conn, "Me", "phone").2, "phone");
        assert_eq!(field(&conn, "Me", "expires").1, "01/2030");
        assert_eq!(field(&conn, "Router admin", "Password").1, "admin-pw");
        assert_eq!(field(&conn, "Router admin", "URL").1, "http://192.168.0.1");
        assert_eq!(entry(&conn, "Server key").0, "ssh_key");
        assert_eq!(field(&conn, "Server key", "Private key").3, 1);
        assert_eq!(field(&conn, "Server key", "Public key").1, "ssh-ed25519 AAA");

        let folder: String = conn
            .query_row(
                "SELECT f.name FROM folders f JOIN entries e ON e.folder_id = f.id WHERE e.title = 'Home Wi-Fi'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(folder, "Shared");
    }

    #[test]
    fn logins_with_a_passkey_are_counted_not_imported() {
        let data = DATA.replacen(
            r#""passwordHistory": [{"value": "old", "time": 1}]"#,
            r#""passwordHistory": [{"value": "old", "time": 1}],
                "passkey": {"credentialId": "AAEC", "rpId": "github.com", "userHandle": "AQID"}"#,
            1,
        );
        assert_ne!(data, DATA, "the fixture has the login to extend");
        let export = parse(data.as_bytes()).unwrap();
        assert_eq!(export.passkeys_not_imported, 1);
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!((rep.passkeys_not_imported, rep.passkeys_imported), (1, 0));
        assert_eq!(parse(DATA.as_bytes()).unwrap().passkeys_not_imported, 0);
    }

    #[test]
    fn reimport_skips_everything() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &parse(&pux()).unwrap(), 1).unwrap();
        let rep = import(&conn, &parse(&pux()).unwrap(), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates, rep.folders_new, rep.attachments_imported), (0, 8, 0, 0));
    }

    #[test]
    fn bare_export_data_counts_files_as_skipped() {
        let conn = db::create_fresh().unwrap();
        let export = parse(DATA.as_bytes()).unwrap();
        assert_eq!(export.format, OnepasswordFormat::Json);
        let rep = import(&conn, &export, 1).unwrap();
        // The document has nothing but its file, so it stays behind with it.
        assert_eq!((rep.entries, rep.skipped_empty, rep.attachments_imported, rep.attachments_skipped), (7, 1, 0, 2));
    }

    #[test]
    fn file_stored_under_another_name_is_found_by_its_document_id() {
        let z = zip_of(&[("export.data", DATA.as_bytes()), ("files/doc1__receipt (1).pdf", b"%PDF")]);
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &parse(&z).unwrap(), 1).unwrap();
        assert_eq!((rep.attachments_imported, rep.attachments_skipped), (1, 1));
    }

    #[test]
    fn foreign_files_are_unknown_or_invalid() {
        let other = zip_of(&[("Proton Pass/data.json", b"{}")]);
        assert!(matches!(parse(&other), Err(VaultError::OnepasswordUnknownFormat)));
        assert!(matches!(parse(br#"{"vaults": {}}"#), Err(VaultError::OnepasswordUnknownFormat)));
        assert!(matches!(parse(b"url,username,password\n"), Err(VaultError::OnepasswordUnknownFormat)));
        assert!(matches!(parse(br#"{"accounts": [{"vaults": [{"items": [5]}]}]}"#), Err(VaultError::OnepasswordInvalid)));
        assert!(matches!(parse(&[0xff, 0xfe]), Err(VaultError::OnepasswordInvalid)));
        assert!(matches!(parse(b"PK\x03\x04broken"), Err(VaultError::OnepasswordInvalid)));
    }

    #[test]
    fn too_many_items_or_vaults_are_rejected() {
        let items = vec!["{}"; MAX_ONEPASSWORD_ITEMS + 1].join(",");
        let json = format!(r#"{{"accounts": [{{"vaults": [{{"items": [{items}]}}]}}]}}"#);
        assert!(matches!(parse(json.as_bytes()), Err(VaultError::OnepasswordTooManyItems)));
        let vaults = vec!["{}"; MAX_ONEPASSWORD_VAULTS + 1].join(",");
        let json = format!(r#"{{"accounts": [{{"vaults": [{vaults}]}}]}}"#);
        assert!(matches!(parse(json.as_bytes()), Err(VaultError::OnepasswordTooManyItems)));
    }

    #[test]
    fn exports_that_store_too_many_elements_are_rejected() {
        let fields = vec!["{}"; MAX_ITEM_FIELDS].join(",");
        let item = format!(r#"{{"details": {{"sections": [{{"fields": [{fields}]}}]}}}}"#);
        let count = MAX_PARSE_ELEMENTS / MAX_ITEM_FIELDS + 1;
        let json = format!(r#"{{"accounts": [{{"vaults": [{{"items": [{}]}}]}}]}}"#, vec![item; count].join(","));
        assert!(matches!(parse(json.as_bytes()), Err(VaultError::OnepasswordTooLarge)));
    }

    #[test]
    fn too_many_accounts_are_rejected() {
        let accounts = vec!["{}"; MAX_ONEPASSWORD_ACCOUNTS + 1].join(",");
        let json = format!(r#"{{"accounts": [{accounts}]}}"#);
        assert!(matches!(parse(json.as_bytes()), Err(VaultError::OnepasswordTooManyItems)));
    }

    #[test]
    fn archived_tag_is_kept_when_the_item_has_a_full_set_of_tags() {
        let tags: Vec<String> = (0..MAX_ITEM_TAGS).map(|i| format!("t{i}")).collect();
        let csv = format!("{CSV_HEADER}\nA,https://a.example.com,u,p,,false,true,\"{}\",\n", tags.join(","));
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &parse(csv.as_bytes()).unwrap(), 1).unwrap();
        assert!(tags_of(&conn, "A").contains(&ARCHIVED_TAG.to_string()));
        assert_eq!(rep.fields_dropped, 1);
    }

    #[test]
    fn dates_and_month_years_format() {
        assert_eq!(date_text("0"), "1970-01-01");
        assert_eq!(date_text("951782400"), "2000-02-29");
        assert_eq!(date_text("-86400"), "1969-12-31");
        assert_eq!(date_text("soon"), "soon");
        assert_eq!(month_year("202903"), Some(("03".into(), "2029".into())));
        assert_eq!(month_year("2029"), None);
    }

    const CSV_HEADER: &str = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes";

    #[test]
    fn csv_maps_logins_tags_favorites_and_archived() {
        let conn = db::create_fresh().unwrap();
        let csv = format!(
            "{CSV_HEADER}\n\
             GitHub,https://github.com,octo,pw1,otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP,true,false,\"dev,work\",hi\n\
             Old,https://old.example.com,me,pw2,,false,true,,\n"
        );
        let export = parse(csv.as_bytes()).unwrap();
        assert_eq!(export.format, OnepasswordFormat::Csv);
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!((rep.entries, rep.format.as_str()), (2, "csv"));
        assert_eq!(entry(&conn, "GitHub"), ("login".into(), Some("hi".into()), 1));
        assert_eq!(field(&conn, "GitHub", "TOTP").2, "otp");
        assert_eq!(tags_of(&conn, "GitHub"), vec!["dev", crate::tags::FAVORITE_TAG, "work"]);
        assert_eq!(tags_of(&conn, "Old"), vec![ARCHIVED_TAG]);
        let again = import(&conn, &parse(csv.as_bytes()).unwrap(), 2).unwrap();
        assert_eq!((again.entries, again.skipped_duplicates), (0, 2));
    }
}
