//! What the imports from other password managers share once a file is parsed:
//! the item each export entry is mapped onto, and the one-transaction import of
//! those items with duplicate detection, nested folders, tags, attachments
//! and a count report. Each manager's module only parses its UNTRUSTED file into items.
//!
//! A login's passkeys are stored with it (`passkey::store`). A login that
//! brings a passkey the vault does not hold yet is never skipped as a
//! duplicate, so importing an export again after an upgrade brings its
//! passkeys in, a second entry being better than a lost passkey.
//!
//! Duplicates are skipped so re-importing the same export adds nothing:
//! - any item matches on its full content (type, title, notes, every non-empty
//!   field in order, and its attached files by name and size) against every
//!   live entry and earlier items; an item without files also matches an
//!   entry that has some;
//! - a login with a site and no files also matches a login with the same site,
//!   username (or email, without one) and password (the browser import's key)
//!   that already holds everything else it has: hosts, TOTP, notes and custom
//!   fields. If it would add anything, it is imported: a second entry is better
//!   than lost data.

use std::collections::{HashMap, HashSet};

use rusqlite::{params, Connection, OptionalExtension};
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, VaultError};
use crate::kdbx::{insert_field, totp_uri};
use crate::login_match::{dup_key, feed, field_detail, notes_detail, Detail, KnownLogins};

/// Title used when an item has no name, no parseable host and no URL.
const FALLBACK_TITLE: &str = "Imported item";

/// Deepest folder level built from a nested folder path; deeper segments stay
/// joined in the last folder's name.
pub(crate) const MAX_FOLDER_DEPTH: usize = 32;

/// Most fields one item keeps, URIs included. Every later field edit rebuilds
/// the entry's search row from all of them. What is over the limit is counted
/// in the report.
pub(crate) const MAX_ITEM_FIELDS: usize = 200;
/// Most URIs one login keeps, so they cannot crowd out its TOTP.
pub(crate) const MAX_ITEM_URIS: usize = 100;

/// Longest folder path kept, in characters: every item carries a copy.
pub(crate) const MAX_FOLDER_CHARS: usize = 512;

/// One field of an item about to be imported.
#[derive(Zeroize)]
pub(crate) struct ItemField {
    #[zeroize(skip)]
    pub(crate) template_id: Option<&'static str>,
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) protected: bool,
    #[zeroize(skip)]
    pub(crate) field_type: &'static str,
}

/// Most tags one item keeps; the rest are counted with the dropped fields.
pub(crate) const MAX_ITEM_TAGS: usize = 50;
/// Longest tag name kept, in characters.
const MAX_TAG_CHARS: usize = 100;

/// A file attached to an item.
#[derive(Zeroize)]
pub(crate) struct ImportAttachment {
    pub(crate) name: String,
    pub(crate) data: Vec<u8>,
}

/// A login's passkey as the parser decoded it (ES256, PKCS#8 DER key).
#[derive(Zeroize)]
pub(crate) struct ImportPasskey {
    pub(crate) credential_id: Vec<u8>,
    pub(crate) rp_id: String,
    pub(crate) rp_name: Option<String>,
    pub(crate) user_handle: Option<Vec<u8>>,
    pub(crate) user_name: Option<String>,
    pub(crate) user_display_name: Option<String>,
    pub(crate) private_key: Vec<u8>,
    #[zeroize(skip)]
    pub(crate) discoverable: bool,
    #[zeroize(skip)]
    pub(crate) created_at: Option<i64>,
}

/// One export item mapped onto a vault entry. Every value is wiped when the
/// item drops.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ImportItem {
    #[zeroize(skip)]
    pub(crate) entry_type: &'static str,
    pub(crate) title: String,
    /// Stored in the entry's notes column (a secure note's body is a field).
    pub(crate) notes: String,
    pub(crate) favorite: bool,
    /// Folder path from the outermost folder in; empty = root.
    pub(crate) folder: Vec<String>,
    /// Tag names, trimmed, distinct, never the reserved favorite tag.
    pub(crate) tags: Vec<String>,
    /// Only non-empty values, in insertion order.
    pub(crate) fields: Vec<ItemField>,
    /// Fields, URIs and tags over the per-item limits.
    pub(crate) dropped: u32,
    /// Files to attach, each within `attachments::MAX_ATTACHMENT_SIZE`.
    pub(crate) attachments: Vec<ImportAttachment>,
    /// Files the export names that cannot be attached: over the size limit or
    /// not in the file.
    pub(crate) attachments_skipped: u32,
    /// A login's passkeys.
    pub(crate) passkeys: Vec<ImportPasskey>,
}

/// Count report of an import from another password manager. Counters a
/// format cannot produce stay 0.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ManagerImportReport {
    pub format: String,
    pub entries: u32,
    pub skipped_duplicates: u32,
    pub skipped_empty: u32,
    pub skipped_unsupported: u32,
    /// Passkeys stored with imported logins.
    pub passkeys_imported: u32,
    /// Passkeys in the file that could not be imported: a format that does
    /// not export the key, another algorithm than ES256 and EdDSA, a damaged key.
    pub passkeys_not_imported: u32,
    pub histories_not_imported: u32,
    /// Fields, URIs and tags left out because their item has too many.
    pub fields_dropped: u32,
    pub folders_new: u32,
    pub attachments_imported: u32,
    /// Files of imported items left out: over the size limit, past what the
    /// vault can hold, or missing from the export.
    pub attachments_skipped: u32,
}

// ---- mapping helpers ----

pub(crate) struct ItemBuilder {
    pub(crate) fields: Vec<ItemField>,
    pub(crate) tags: Vec<String>,
    pub(crate) dropped: u32,
    pub(crate) attachments: Vec<ImportAttachment>,
    pub(crate) attachments_skipped: u32,
    pub(crate) passkeys: Vec<ImportPasskey>,
}

impl ItemBuilder {
    pub(crate) fn new() -> Self {
        Self {
            fields: Vec::new(),
            tags: Vec::new(),
            dropped: 0,
            attachments: Vec::new(),
            attachments_skipped: 0,
            passkeys: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, template_id: Option<&'static str>, name: &str, value: &str, protected: bool, field_type: &'static str) {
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
    pub(crate) fn login(&mut self, title: &str, username: &str, password: &str, uris: &[&str], totp: &str) {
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
        self.totp(title, None, totp);
    }

    /// A one-time code: an `otpauth://` URI, or a bare seed turned into one.
    /// `name` is `None` for the login's own code, a field name for any other.
    pub(crate) fn totp(&mut self, title: &str, name: Option<&str>, totp: &str) {
        let totp = totp.trim();
        if totp.is_empty() {
            return;
        }
        match (totp_uri(title, totp), name) {
            (Some(uri), None) => {
                let uri = Zeroizing::new(uri);
                self.push(Some("tpl_totp"), "TOTP", &uri, true, "otp");
            }
            (Some(uri), Some(name)) => {
                let uri = Zeroizing::new(uri);
                self.push(None, name, &uri, true, "otp");
            }
            // Unparseable seed (e.g. `steam://`): keep it verbatim.
            (None, None) => self.push(None, "TOTP Seed", totp, true, "secret"),
            (None, Some(name)) => self.push(None, name, totp, true, "secret"),
        }
    }

    /// A tag by name; blank names, repeats and the reserved favorite tag are
    /// ignored (a favorite is the item's own flag).
    pub(crate) fn tag(&mut self, name: &str) {
        let name: String = name.trim().chars().take(MAX_TAG_CHARS).collect();
        let name = name.trim();
        if name.is_empty() || name == crate::tags::FAVORITE_TAG || self.tags.iter().any(|t| t == name) {
            return;
        }
        if self.tags.len() >= MAX_ITEM_TAGS {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.tags.push(name.to_string());
    }

    /// A file to attach; `None` data counts it as skipped.
    pub(crate) fn attachment(&mut self, name: &str, data: Option<Vec<u8>>) {
        match data {
            Some(data) if data.len() <= crate::attachments::MAX_ATTACHMENT_SIZE => {
                let name = if name.trim().is_empty() { "attachment" } else { name };
                self.attachments.push(ImportAttachment { name: name.to_string(), data });
            }
            Some(mut data) => {
                data.zeroize();
                self.attachments_skipped = self.attachments_skipped.saturating_add(1);
            }
            None => self.attachments_skipped = self.attachments_skipped.saturating_add(1),
        }
    }

    /// A custom field; `hidden` ones are protected like KeePass protected strings.
    pub(crate) fn custom(&mut self, name: &str, value: &str, hidden: bool) {
        let name = if name.trim().is_empty() { "Field" } else { name };
        if hidden {
            self.push(None, name, value, true, "secret");
        } else {
            self.push(None, name, value, false, "text");
        }
    }

    /// The item; `folder` is a path whose levels are split on `sep`.
    pub(crate) fn finish(self, entry_type: &'static str, title: String, notes: &str, favorite: bool, folder: &str, sep: char) -> ImportItem {
        let folder: String = folder.chars().take(MAX_FOLDER_CHARS).collect();
        ImportItem {
            entry_type,
            title,
            notes: notes.to_string(),
            favorite,
            folder: folder_segments(&folder, sep),
            tags: self.tags,
            fields: self.fields,
            dropped: self.dropped,
            attachments: self.attachments,
            attachments_skipped: self.attachments_skipped,
            passkeys: self.passkeys,
        }
    }
}

/// Seconds since the epoch of an ISO 8601 UTC time as exports write it
/// (`2026-03-01T12:34:56Z`, fractions and a `+hh:mm` offset allowed). `None`
/// for anything else.
pub(crate) fn iso8601_secs(s: &str) -> Option<i64> {
    let s = s.trim();
    // Byte offsets below are only safe on ASCII; a real date is ASCII.
    if !s.is_ascii() {
        return None;
    }
    let num = |a: usize, b: usize| -> Option<i64> {
        let t = s.get(a..b)?;
        t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok()).flatten()
    };
    if s.len() < 19 || s.as_bytes().get(4) != Some(&b'-') || s.as_bytes().get(7) != Some(&b'-') {
        return None;
    }
    if !matches!(s.as_bytes().get(10), Some(b'T' | b't' | b' ')) {
        return None;
    }
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hh, mm, ss) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if s.as_bytes().get(13) != Some(&b':') || s.as_bytes().get(16) != Some(&b':') {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let month_days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=month_days).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &frac[digits..];
    }
    let offset = match rest {
        "" | "Z" | "z" => 0,
        o if o.len() == 6 && matches!(&o[..1], "+" | "-") && &o[3..4] == ":" => {
            let digits = |t: &str| t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse::<i64>().ok()).flatten();
            let (h, m) = (digits(&o[1..3])?, digits(&o[4..6])?);
            if h > 23 || m > 59 {
                return None;
            }
            let v = h * 3600 + m * 60;
            if &o[..1] == "-" { -v } else { v }
        }
        _ => return None,
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss - offset)
}

/// The item's name, else the host of its first URI, else the URI itself.
pub(crate) fn title_for(name: &str, first_uri: Option<&str>) -> String {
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
pub(crate) fn clean_uris<'a>(uris: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = HashSet::new();
    uris.map(str::trim).filter(|u| !u.is_empty() && seen.insert(*u)).collect()
}

/// `MM/YY` from a separate month and year; whichever part is present when
/// the other is missing.
pub(crate) fn card_expiry(month: &str, year: &str) -> String {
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

/// The levels of a folder path split on `sep`, blank ones dropped. Levels past
/// `MAX_FOLDER_DEPTH` stay joined (with `sep`) in the last one.
pub(crate) fn folder_segments(path: &str, sep: char) -> Vec<String> {
    let mut segs: Vec<String> = path
        .split(sep)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if segs.len() > MAX_FOLDER_DEPTH {
        let tail = segs.split_off(MAX_FOLDER_DEPTH - 1).join(&sep.to_string());
        segs.push(tail);
    }
    segs
}

// ---- serde helpers for untrusted JSON ----

/// Most array elements all `CappedVec`s of one parse may store together. The
/// per-array caps alone allow far more: nested lists multiply, and an empty
/// `{}` costs a few bytes of JSON but tens of bytes in memory. Real exports
/// stay far below it.
pub(crate) const MAX_PARSE_ELEMENTS: usize = 1_000_000;

thread_local! {
    /// Elements the running parse may still store; `None` outside one.
    static ELEMENTS_LEFT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// Whether the running parse ran out of `ELEMENTS_LEFT`.
    static ELEMENTS_EXHAUSTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Puts every `CappedVec` read on this thread under one shared element budget
/// while it lives; `exhausted` says whether the parse needed more.
pub(crate) struct ElementBudget(());

impl ElementBudget {
    pub(crate) fn start(elements: usize) -> Self {
        ELEMENTS_LEFT.with(|c| c.set(Some(elements)));
        ELEMENTS_EXHAUSTED.with(|c| c.set(false));
        ElementBudget(())
    }

    pub(crate) fn exhausted(&self) -> bool {
        ELEMENTS_EXHAUSTED.with(|c| c.get())
    }
}

impl Drop for ElementBudget {
    fn drop(&mut self) {
        ELEMENTS_LEFT.with(|c| c.set(None));
        ELEMENTS_EXHAUSTED.with(|c| c.set(false));
    }
}

/// Takes one element from the running budget; `false` once it is spent.
fn take_element() -> bool {
    ELEMENTS_LEFT.with(|c| match c.get() {
        None => true,
        Some(0) => {
            ELEMENTS_EXHAUSTED.with(|e| e.set(true));
            false
        }
        Some(n) => {
            c.set(Some(n - 1));
            true
        }
    })
}

/// A JSON array read up to `N` elements; the rest is skipped without being
/// stored and only counted in `over`. Each stored element also comes out of
/// the running `ElementBudget`, if any.
pub(crate) struct CappedVec<T, const N: usize> {
    pub(crate) list: Vec<T>,
    pub(crate) over: u32,
}

impl<T: Zeroize, const N: usize> Zeroize for CappedVec<T, N> {
    fn zeroize(&mut self) {
        self.list.zeroize();
    }
}

impl<T, const N: usize> Default for CappedVec<T, N> {
    fn default() -> Self {
        Self { list: Vec::new(), over: 0 }
    }
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for CappedVec<T, N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V<T, const N: usize>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for V<T, N> {
            type Value = CappedVec<T, N>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an array")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(CappedVec::default())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
                let mut out = CappedVec::default();
                while out.list.len() < N {
                    match seq.next_element()? {
                        // Taken once the element exists, so the end of the
                        // array costs nothing.
                        Some(v) if take_element() => out.list.push(v),
                        Some(_) => {
                            out.over = out.over.saturating_add(1);
                            break;
                        }
                        None => return Ok(out),
                    }
                }
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    out.over = out.over.saturating_add(1);
                }
                Ok(out)
            }
        }

        d.deserialize_any(V::<T, N>(std::marker::PhantomData))
    }
}

/// A scalar read as text: a string, number or boolean. `null`, arrays and
/// objects read as nothing instead of failing the whole export, so a value of
/// an unexpected shape costs that value only.
pub(crate) fn lenient<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    struct V;

    impl<'de> Visitor<'de> for V {
        type Value = Option<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a scalar")
        }

        fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(None)
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self::Value, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(None)
        }
    }

    d.deserialize_any(V)
}

/// The length of a JSON array, its elements skipped without being stored.
pub(crate) struct Count(pub(crate) usize);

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

/// The text of an optional value, `""` when missing.
pub(crate) fn s(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("")
}

// ---- import ----

fn content_hasher(entry_type: &str, title: &str, notes: &str) -> Sha256 {
    let mut h = Sha256::new();
    // Before SSH keys had their own type the importers stored them as secure
    // notes with the same fields; hashing both alike keeps re-importing the
    // same export after the upgrade from adding a second copy.
    let entry_type = if entry_type == "ssh_key" { "secure_note" } else { entry_type };
    feed(&mut h, entry_type);
    feed(&mut h, title);
    feed(&mut h, notes);
    h
}

/// Adds a set of attachments (name and size, order-independent) to a content
/// key. Nothing is added for no attachments, so the key stays the plain one.
fn feed_attachments(h: &mut Sha256, files: &mut [(String, i64)]) {
    if files.is_empty() {
        return;
    }
    files.sort_unstable();
    feed(h, "\u{1}attachments");
    for (name, size) in files.iter() {
        feed(h, name);
        feed(h, &size.to_string());
    }
}

/// An item's content keys: without its attachments, and with them (the same
/// key when it has none). Matching the second means the vault already holds
/// the item and its files; the first is what a file-less copy of it matches.
fn item_content_keys(item: &ImportItem) -> ([u8; 32], [u8; 32]) {
    let mut h = content_hasher(item.entry_type, &item.title, &item.notes);
    for f in &item.fields {
        feed(&mut h, &f.name);
        feed(&mut h, &f.value);
    }
    let plain = h.clone().finalize().into();
    let mut files: Vec<(String, i64)> = item
        .attachments
        .iter()
        .map(|a| (a.name.clone(), i64::try_from(a.data.len()).unwrap_or(i64::MAX)))
        .collect();
    feed_attachments(&mut h, &mut files);
    (plain, h.finalize().into())
}

/// Both content keys of every live entry, built exactly like
/// `item_content_keys` (empty field values skipped, fields in display order,
/// attachments by name and size). Hashed so the set never holds secrets in
/// clear.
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
    let mut files: HashMap<String, Vec<(String, i64)>> = HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT a.entry_id, a.filename, a.size FROM attachments a
         JOIN entries e ON e.id = a.entry_id WHERE e.is_deleted = 0",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        files.entry(r.get(0)?).or_default().push((r.get(1)?, r.get(2)?));
    }
    let mut keys = HashSet::with_capacity(hashers.len());
    for (id, mut h) in hashers {
        keys.insert(h.clone().finalize().into());
        if let Some(list) = files.get_mut(&id) {
            feed_attachments(&mut h, list);
            keys.insert(h.finalize().into());
        }
    }
    Ok(keys)
}

/// The browser import's duplicate keys for a login that has a site and a
/// username or a password, one per URI. `None` for anything else: without a
/// site the credentials alone do not identify an account.
fn login_keys(item: &ImportItem) -> Option<Vec<[u8; 32]>> {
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
    // Without a username, a login is known by its email, as `KnownLogins`
    // indexes the entries already in the vault.
    let username = match value_of("tpl_username") {
        u if !u.trim().is_empty() => u,
        _ => item
            .fields
            .iter()
            .find(|f| !f.protected && (f.template_id == Some("tpl_email") || f.field_type == "email") && !f.value.trim().is_empty())
            .map(|f| f.value.as_str())
            .unwrap_or(""),
    };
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

fn item_details(item: &ImportItem) -> HashSet<Detail> {
    item.fields
        .iter()
        .filter_map(|f| field_detail(f.template_id, f.field_type, &f.name, &f.value))
        .chain(notes_detail(&item.notes))
        .collect()
}

/// Nothing worth an entry: no notes, no file and no field; for a login, no
/// field besides its addresses (a site alone is no account).
fn is_empty_item(item: &ImportItem) -> bool {
    let no_fields = if item.entry_type == "login" {
        item.fields.iter().all(|f| f.field_type == "url")
    } else {
        item.fields.is_empty()
    };
    item.notes.is_empty() && item.attachments.is_empty() && item.passkeys.is_empty() && no_fields
}

fn new_passkey(p: &ImportPasskey) -> crate::passkey::store::NewPasskey {
    crate::passkey::store::NewPasskey {
        credential_id: p.credential_id.clone(),
        rp_id: p.rp_id.clone(),
        rp_name: p.rp_name.clone(),
        user_handle: p.user_handle.clone(),
        user_name: p.user_name.clone(),
        user_display_name: p.user_display_name.clone(),
        // The key says which: Bitwarden's are ES256; anything else is refused
        // when stored.
        algorithm: crate::passkey::alg_of_key(&p.private_key).unwrap_or(crate::passkey::COSE_ES256),
        private_key: Zeroizing::new(p.private_key.clone()),
        prf_secret: None,
        discoverable: p.discoverable,
        created_at: p.created_at,
        hidden_at: None,
    }
}

/// How many passkeys of a skipped duplicate are not in the vault: ones Kokos
/// cannot use, or whose id a live entry holds with another key.
fn passkeys_left_behind(tx: &Connection, item: &ImportItem) -> Result<u32> {
    let mut n = 0;
    for p in &item.passkeys {
        let held = item.entry_type == "login"
            && match crate::passkey::store::usable_rp_id(&new_passkey(p)) {
                Some(rp_id) => crate::passkey::store::holds_same(tx, &rp_id, &p.credential_id, &p.private_key)?,
                None => false,
            };
        n += u32::from(!held);
    }
    Ok(n)
}

/// Whether the item brings a passkey Kokos can use and would store: its id is
/// free, or only a trashed entry holds this very key.
fn brings_new_passkey(tx: &Connection, item: &ImportItem) -> Result<bool> {
    for p in &item.passkeys {
        let Some(rp_id) = crate::passkey::store::usable_rp_id(&new_passkey(p)) else { continue };
        let held: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM entry_passkeys p JOIN entries e ON e.id = p.entry_id
                           WHERE p.rp_id = ?1 AND p.credential_id = ?2
                             AND (COALESCE(e.is_deleted, 0) = 0 OR p.private_key <> ?3))",
            params![rp_id, p.credential_id, p.private_key.as_slice()],
            |r| r.get(0),
        )?;
        if !held {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The folder an item goes to: `[a, b]` becomes `b` inside `a`, each level
/// reused by name when it already exists. Created only when an entry lands
/// in it.
fn resolve_folder(tx: &Connection, segs: &[String], cache: &mut HashMap<Vec<String>, String>, now: i64) -> Result<String> {
    if segs.is_empty() {
        return Ok("root".to_string());
    }
    if let Some(id) = cache.get(segs) {
        return Ok(id.clone());
    }
    let mut parent = "root".to_string();
    for seg in segs {
        parent = crate::folders::find_or_create(tx, Some(&parent), seg, now)?.id;
    }
    cache.insert(segs.to_vec(), parent.clone());
    Ok(parent)
}

fn folder_count(tx: &Connection) -> Result<i64> {
    Ok(tx.query_row("SELECT count(*) FROM folders", [], |r| r.get(0))?)
}

/// The id of the tag named `name`, created when missing.
fn resolve_tag(tx: &Connection, name: &str, cache: &mut HashMap<String, String>) -> Result<String> {
    if let Some(id) = cache.get(name) {
        return Ok(id.clone());
    }
    let existing: Option<String> = tx
        .query_row("SELECT id FROM tags WHERE name = ?1", [name], |r| r.get(0))
        .optional()?;
    let id = match existing {
        Some(id) => id,
        None => crate::tags::create(tx, name, None)?.id,
    };
    cache.insert(name.to_string(), id.clone());
    Ok(id)
}

/// Imports the parsed items in one transaction. `rep` carries the counts the
/// parser already made (format, unsupported items, ...); the import adds its
/// own.
pub(crate) fn import(conn: &Connection, items: &[ImportItem], mut rep: ManagerImportReport, now: i64) -> Result<ManagerImportReport> {
    let tx = conn.unchecked_transaction()?;
    let folders_before = folder_count(&tx)?;
    let wanted: HashSet<[u8; 32]> = items.iter().filter_map(login_keys).flatten().collect();
    let mut logins = KnownLogins::load(&tx, &wanted)?;
    let mut content_seen = existing_content_keys(&tx)?;
    let mut folder_ids = HashMap::new();
    let mut tag_ids = HashMap::new();
    let fts = crate::db::fts::suspend(&tx, items.iter().map(|i| 1 + i.fields.len()).sum())?;
    for item in items {
        // Counted for a skipped item too: what is over the limit is not in the
        // vault either way.
        rep.fields_dropped = rep.fields_dropped.saturating_add(item.dropped);
        if is_empty_item(item) {
            rep.skipped_empty += 1;
            // Its files stayed behind too.
            rep.attachments_skipped = rep.attachments_skipped.saturating_add(item.attachments_skipped);
            continue;
        }
        let (plain, full) = item_content_keys(item);
        // A duplicate's files that could not be read stayed behind as well.
        let left_behind = item.attachments_skipped;
        let has_new_passkey = item.entry_type == "login" && brings_new_passkey(&tx, item)?;
        if content_seen.contains(&full) && !has_new_passkey {
            rep.skipped_duplicates += 1;
            rep.passkeys_not_imported = rep.passkeys_not_imported.saturating_add(passkeys_left_behind(&tx, item)?);
            rep.attachments_skipped = rep.attachments_skipped.saturating_add(left_behind);
            continue;
        }
        content_seen.insert(plain);
        content_seen.insert(full);
        if let Some(keys) = login_keys(item) {
            let details = item_details(item);
            // The login check does not see files: an item that brings some is
            // imported, a second entry being better than a lost file.
            if item.attachments.is_empty() && !has_new_passkey && logins.covers(&keys, &details) {
                rep.skipped_duplicates += 1;
                rep.passkeys_not_imported = rep.passkeys_not_imported.saturating_add(passkeys_left_behind(&tx, item)?);
                rep.attachments_skipped = rep.attachments_skipped.saturating_add(left_behind);
                continue;
            }
            logins.add(keys, details);
        }
        let folder = resolve_folder(&tx, &item.folder, &mut folder_ids, now)?;
        insert_item(&tx, item, &folder, &mut tag_ids, now, &mut rep)?;
        rep.entries += 1;
    }
    rep.folders_new = u32::try_from(folder_count(&tx)? - folders_before).unwrap_or(0);
    fts.resume(&tx)?;
    tx.commit()?;
    Ok(rep)
}

fn insert_item(
    tx: &Connection,
    item: &ImportItem,
    folder_id: &str,
    tag_ids: &mut HashMap<String, String>,
    now: i64,
    rep: &mut ManagerImportReport,
) -> Result<()> {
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
    rep.attachments_skipped = rep.attachments_skipped.saturating_add(item.attachments_skipped);
    for a in &item.attachments {
        match crate::attachments::add(tx, &entry_id, &a.name, None, &a.data, now) {
            Ok(_) => rep.attachments_imported = rep.attachments_imported.saturating_add(1),
            // Over the size limit, or the vault would grow past what it can open.
            Err(VaultError::AttachmentTooLarge) => rep.attachments_skipped = rep.attachments_skipped.saturating_add(1),
            Err(e) => return Err(e),
        }
    }
    let mut tags: Vec<String> = Vec::with_capacity(item.tags.len() + 1);
    if item.favorite {
        tags.push(crate::tags::ensure_favorite_tag(tx)?);
    }
    for name in &item.tags {
        tags.push(resolve_tag(tx, name, tag_ids)?);
    }
    for tag_id in tags {
        tx.execute(
            "INSERT OR IGNORE INTO entry_tags (entry_id, tag_id) VALUES (?1, ?2)",
            params![entry_id, tag_id],
        )?;
    }
    for p in &item.passkeys {
        if item.entry_type != "login" {
            rep.passkeys_not_imported = rep.passkeys_not_imported.saturating_add(1);
            continue;
        }
        match crate::passkey::store::insert(tx, &entry_id, &new_passkey(p), now) {
            Ok(Some(_)) => rep.passkeys_imported = rep.passkeys_imported.saturating_add(1),
            // The vault already holds it (an earlier item of this file), or
            // another key under its id.
            Ok(None) => {
                if !crate::passkey::store::holds_same(tx, &p.rp_id, &p.credential_id, &p.private_key)? {
                    rep.passkeys_not_imported = rep.passkeys_not_imported.saturating_add(1);
                }
            }
            Err(VaultError::PasskeyInvalid) => rep.passkeys_not_imported = rep.passkeys_not_imported.saturating_add(1),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    #[test]
    fn element_budget_is_shared_by_every_capped_list() {
        let json = "[[1,2,3],[4,5,6]]";
        let budget = ElementBudget::start(5);
        let lists: CappedVec<CappedVec<u8, 10>, 10> = serde_json::from_str(json).unwrap();
        assert!(budget.exhausted());
        // The first list and its three numbers fit; the fourth number spends
        // the rest, so the second list is counted, not kept.
        assert_eq!((lists.list.len(), lists.over), (1, 1));
        assert_eq!(lists.list[0].list.len(), 3);
        drop(budget);
        let free: CappedVec<CappedVec<u8, 10>, 10> = serde_json::from_str(json).unwrap();
        assert_eq!(free.list[1].list.len(), 3, "no budget outside a parse");
    }

    #[test]
    fn deep_folder_names_are_capped() {
        let path = vec!["x"; MAX_FOLDER_DEPTH + 3].join("/");
        let segs = folder_segments(&path, '/');
        assert_eq!(segs.len(), MAX_FOLDER_DEPTH);
        assert_eq!(segs.last().unwrap(), "x/x/x/x");
        assert_eq!(folder_segments(" / a // b ", '/'), vec!["a", "b"]);
        assert_eq!(folder_segments("a/b\\c", '\\'), vec!["a/b", "c"]);
    }

    #[test]
    fn iso8601_reads_export_dates() {
        assert_eq!(iso8601_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso8601_secs("2026-03-01T12:00:00.123Z"), Some(1_772_366_400));
        assert_eq!(iso8601_secs("2026-03-01T14:00:00+02:00"), Some(1_772_366_400));
        assert_eq!(iso8601_secs("2024-02-29T00:00:00Z"), Some(1_709_164_800));
        assert_eq!(iso8601_secs("2026-03-01"), None);
        assert_eq!(iso8601_secs("2026-13-01T00:00:00Z"), None);
        assert_eq!(iso8601_secs("2026-02-31T00:00:00Z"), None);
        assert_eq!(iso8601_secs("2025-02-29T00:00:00Z"), None);
        assert_eq!(iso8601_secs("2026-04-31T00:00:00Z"), None);
        assert_eq!(iso8601_secs("1970-01-01T00x00y00Z"), None);
        assert_eq!(iso8601_secs("1970-01-01T00:00:00.Z"), None);
        assert_eq!(iso8601_secs("2026-03-01T12:00:00 GMT"), None);
        assert_eq!(iso8601_secs("yesterday"), None);
        assert_eq!(iso8601_secs("2026-03-01T12:00:00+ж:00"), None, "non-ASCII never panics");
        assert_eq!(iso8601_secs("2026-03-01T12:00:0ж"), None);
        assert_eq!(iso8601_secs("2026-03-01T12:00:00+99:00"), None);
        assert_eq!(iso8601_secs("2026-03-01T12:00:00+-1:00"), None);
    }

    #[test]
    fn card_expiry_formats() {
        assert_eq!(card_expiry("3", "2029"), "03/29");
        assert_eq!(card_expiry("12", "29"), "12/29");
        assert_eq!(card_expiry("", "2029"), "29");
        assert_eq!(card_expiry("", ""), "");
    }

    #[test]
    fn tags_are_trimmed_distinct_capped_and_never_the_favorite_tag() {
        let mut b = ItemBuilder::new();
        for t in [" work ", "work", "", crate::tags::FAVORITE_TAG] {
            b.tag(t);
        }
        assert_eq!(b.tags, vec!["work"]);
        for i in 0..MAX_ITEM_TAGS + 2 {
            b.tag(&format!("t{i}"));
        }
        assert_eq!(b.tags.len(), MAX_ITEM_TAGS);
        assert_eq!(b.dropped, 3);
    }

    #[test]
    fn import_attaches_tags_and_reuses_existing_ones() {
        let conn = db::create_fresh().unwrap();
        crate::tags::create(&conn, "work", None).unwrap();
        let mut a = ItemBuilder::new();
        a.login("A", "u", "p", &["https://a.com"], "");
        a.tag("work");
        a.tag("archived");
        let mut b = ItemBuilder::new();
        b.login("B", "v", "q", &["https://b.com"], "");
        b.tag("archived");
        let items = [
            a.finish("login", "A".into(), "", true, "", '/'),
            b.finish("login", "B".into(), "", false, "", '/'),
        ];
        let rep = import(&conn, &items, ManagerImportReport::default(), 1).unwrap();
        assert_eq!(rep.entries, 2);
        let tags: i64 = conn.query_row("SELECT count(*) FROM tags", [], |r| r.get(0)).unwrap();
        assert_eq!(tags, 3, "work, archived and the favorite tag");
        let links: i64 = conn.query_row("SELECT count(*) FROM entry_tags", [], |r| r.get(0)).unwrap();
        assert_eq!(links, 4);
    }

    fn email_login(title: &str) -> ImportItem {
        let mut b = ItemBuilder::new();
        b.login(title, "", "pw", &["https://a.example.com"], "");
        b.push(Some("tpl_email"), "Email", "jane@example.com", false, "email");
        b.finish("login", title.into(), "", false, "", '/')
    }

    fn with_file(title: &str, file: Option<&[u8]>) -> ImportItem {
        let mut b = ItemBuilder::new();
        b.push(None, "Note", "body", false, "text");
        if let Some(data) = file {
            b.attachment("scan.png", Some(data.to_vec()));
        }
        b.finish("secure_note", title.into(), "", false, "", '/')
    }

    #[test]
    fn email_only_login_matches_by_its_email_on_reimport() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &[email_login("A")], ManagerImportReport::default(), 1).unwrap();
        let rep = import(&conn, &[email_login("B")], ManagerImportReport::default(), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (0, 1));
    }

    #[test]
    fn non_login_with_only_an_address_is_kept() {
        let conn = db::create_fresh().unwrap();
        let mut b = ItemBuilder::new();
        b.push(None, "Website", "https://example.com", false, "url");
        let note = b.finish("secure_note", "Me".into(), "", false, "", '/');
        let rep = import(&conn, &[note], ManagerImportReport::default(), 1).unwrap();
        assert_eq!((rep.entries, rep.skipped_empty), (1, 0));
    }

    #[test]
    fn files_take_part_in_duplicate_detection() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &[with_file("N", None)], ManagerImportReport::default(), 1).unwrap();
        assert_eq!(rep.entries, 1);
        // The same item with a file the vault does not hold is imported.
        let rep = import(&conn, &[with_file("N", Some(b"png"))], ManagerImportReport::default(), 2).unwrap();
        assert_eq!((rep.entries, rep.attachments_imported), (1, 1));
        // Again with the file, or without it: nothing new.
        let rep = import(
            &conn,
            &[with_file("N", Some(b"png")), with_file("N", None)],
            ManagerImportReport::default(),
            3,
        )
        .unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (0, 2));
    }

    fn ssh_item(entry_type: &'static str) -> ImportItem {
        let mut b = ItemBuilder::new();
        b.push(None, "Private key", "-----BEGIN KEY-----", true, "text");
        b.push(None, "Public key", "ssh-ed25519 AAA", false, "text");
        b.finish(entry_type, "Server key".into(), "", false, "", '/')
    }

    #[test]
    fn an_ssh_key_matches_the_secure_note_an_older_import_made() {
        let conn = db::create_fresh().unwrap();
        // What the importers wrote before SSH keys had their own type.
        import(&conn, &[ssh_item("secure_note")], ManagerImportReport::default(), 1).unwrap();
        let rep = import(&conn, &[ssh_item("ssh_key")], ManagerImportReport::default(), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (0, 1));
        // An unrelated note is still told apart.
        let rep = import(&conn, &[with_file("Server key", None)], ManagerImportReport::default(), 3).unwrap();
        assert_eq!(rep.entries, 1);
    }

    #[test]
    fn a_duplicate_reports_the_files_it_could_not_bring() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &[with_file("N", None)], ManagerImportReport::default(), 1).unwrap();
        let mut b = ItemBuilder::new();
        b.push(None, "Note", "body", false, "text");
        b.attachment("huge.bin", None);
        let item = b.finish("secure_note", "N".into(), "", false, "", '/');
        let rep = import(&conn, &[item], ManagerImportReport::default(), 2).unwrap();
        assert_eq!((rep.skipped_duplicates, rep.attachments_skipped), (1, 1));
    }

    #[test]
    fn folder_levels_that_contain_the_other_separator_stay_one_level() {
        let conn = db::create_fresh().unwrap();
        let mut a = ItemBuilder::new();
        a.login("A", "u", "p", &["https://a.com"], "");
        let a = a.finish("login", "A".into(), "", false, "Work/Home\\Mail", '\\');
        let rep = import(&conn, &[a], ManagerImportReport::default(), 1).unwrap();
        assert_eq!(rep.folders_new, 2);
        let n: i64 = conn.query_row("SELECT count(*) FROM folders WHERE name = 'Work/Home'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }
}
