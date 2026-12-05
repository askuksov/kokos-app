//! One-time import of the password CSV a browser exports: the Chromium family
//! (Chrome, Edge, Brave, Opera, Vivaldi), Firefox, and Safari / Apple
//! Passwords. The file is UNTRUSTED and holds plaintext secrets: it is parsed
//! here, in Rust, and only a count report leaves this module. The format is
//! detected from the header row by column name; an unknown header fails with
//! a typed error instead of guessing columns.
//!
//! A row is skipped as a duplicate when a live entry of the vault, or an
//! earlier row of the same file, has the same site + username + password and
//! already holds the row's note and one-time code, so re-importing the same
//! export adds nothing. Without a URL the title counts as the site. A row that would add either is imported: a second
//! entry is better than lost data.

use std::collections::HashSet;

use rusqlite::{params, Connection};
use serde::Serialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, VaultError};
use crate::kdbx::{insert_field, totp_uri};
use crate::login_match::{field_detail, notes_detail, titled_key, Detail, KnownLogins};

/// Largest export accepted (a CSV of tens of thousands of logins is ~1-2 MB).
pub const MAX_BROWSER_CSV_SIZE: usize = 10 * 1024 * 1024;

/// Most rows accepted: a two-byte row costs far more than two bytes in memory.
pub const MAX_BROWSER_CSV_ROWS: usize = 50_000;

/// Title used when a row has no title, no parseable host and no URL.
const FALLBACK_TITLE: &str = "Imported login";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFormat {
    /// `name,url,username,password[,note]`
    Chromium,
    /// `url,username,password,httpRealm,formActionOrigin,guid,timeCreated,...`
    Firefox,
    /// `Title,URL,Username,Password,Notes,OTPAuth`
    Safari,
}

impl BrowserFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            BrowserFormat::Chromium => "chromium",
            BrowserFormat::Firefox => "firefox",
            BrowserFormat::Safari => "safari",
        }
    }
}

/// One login from the export. Every value is wiped when the row drops.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
pub struct BrowserRow {
    pub title: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub otpauth: String,
}

pub struct BrowserCsv {
    pub format: BrowserFormat,
    pub rows: Vec<BrowserRow>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BrowserImportReport {
    pub format: String,
    pub entries: u32,
    pub skipped_duplicates: u32,
    pub skipped_empty: u32,
}

/// Column positions for one format, looked up by (lowercased) header name.
struct Columns {
    title: Option<usize>,
    url: Option<usize>,
    username: usize,
    password: usize,
    notes: Option<usize>,
    otpauth: Option<usize>,
}

/// Every column each browser writes. A header must use ONLY these (empty
/// names from a trailing comma aside): other password managers' CSVs share the
/// core columns but carry TOTP, folders or notes under other names, and
/// importing them as a browser export would drop that data silently.
const CHROMIUM_COLUMNS: &[&str] = &["name", "url", "username", "password", "note"];
const FIREFOX_COLUMNS: &[&str] = &[
    "url",
    "username",
    "password",
    "httprealm",
    "formactionorigin",
    "guid",
    "timecreated",
    "timelastused",
    "timepasswordchanged",
];
const SAFARI_COLUMNS: &[&str] = &["title", "url", "username", "password", "notes", "otpauth"];

fn only_known(header: &[String], known: &[&str]) -> bool {
    header.iter().all(|h| h.is_empty() || known.contains(&h.as_str()))
}

fn detect(header: &[String]) -> Result<(BrowserFormat, Columns)> {
    let col = |name: &str| header.iter().position(|h| h == name);
    // A password manager's CSV with its own importer: name it instead of "unknown".
    if crate::bitwarden::is_csv_header(header) {
        return Err(VaultError::BrowserCsvBitwarden);
    }
    if crate::lastpass::is_csv_header(header) {
        return Err(VaultError::BrowserCsvLastpass);
    }
    if crate::proton::is_csv_header(header) {
        return Err(VaultError::BrowserCsvProton);
    }
    let (Some(username), Some(password)) = (col("username"), col("password")) else {
        return Err(VaultError::BrowserCsvUnknownFormat);
    };
    if col("httprealm").is_some() && col("guid").is_some() && only_known(header, FIREFOX_COLUMNS) {
        let url = col("url").ok_or(VaultError::BrowserCsvUnknownFormat)?;
        return Ok((
            BrowserFormat::Firefox,
            Columns { title: None, url: Some(url), username, password, notes: None, otpauth: None },
        ));
    }
    if col("title").is_some() && col("otpauth").is_some() && only_known(header, SAFARI_COLUMNS) {
        return Ok((
            BrowserFormat::Safari,
            Columns {
                title: col("title"),
                url: col("url"),
                username,
                password,
                notes: col("notes"),
                otpauth: col("otpauth"),
            },
        ));
    }
    if col("name").is_some() && col("url").is_some() && only_known(header, CHROMIUM_COLUMNS) {
        return Ok((
            BrowserFormat::Chromium,
            Columns { title: col("name"), url: col("url"), username, password, notes: col("note"), otpauth: None },
        ));
    }
    Err(VaultError::BrowserCsvUnknownFormat)
}

fn title_for(title: &str, url: &str) -> String {
    let title = title.trim();
    if !title.is_empty() {
        return title.to_string();
    }
    if let Some(host) = crate::url_match::host_of(url) {
        return host;
    }
    let url = url.trim();
    if !url.is_empty() {
        return url.to_string();
    }
    FALLBACK_TITLE.to_string()
}

/// Parses a browser password export. Strips a UTF-8 BOM, tolerates rows
/// shorter than the header (Chromium exports from before the `note` column),
/// and keeps quoted multi-line notes intact.
pub fn parse(bytes: &[u8]) -> Result<BrowserCsv> {
    if bytes.len() > MAX_BROWSER_CSV_SIZE {
        return Err(VaultError::BrowserCsvTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| VaultError::BrowserCsvInvalid)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());
    let header: Vec<String> = rdr
        .headers()
        .map_err(|_| VaultError::BrowserCsvInvalid)?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    let (format, cols) = detect(&header)?;

    let mut rows = Vec::new();
    for rec in rdr.records() {
        let rec = rec.map_err(|_| VaultError::BrowserCsvInvalid)?;
        if rows.len() >= MAX_BROWSER_CSV_ROWS {
            return Err(VaultError::BrowserCsvTooManyItems);
        }
        let get = |i: Option<usize>| i.and_then(|i| rec.get(i)).unwrap_or("");
        let url = get(cols.url).trim().to_string();
        // Kept verbatim like the password (and like KeePass import and the
        // extension's save): a site may accept spaces around a login. A
        // whitespace-only cell is no username at all.
        let username = get(Some(cols.username));
        let username = if username.trim().is_empty() { String::new() } else { username.to_string() };
        rows.push(BrowserRow {
            title: title_for(get(cols.title), &url),
            username,
            password: get(Some(cols.password)).to_string(),
            notes: get(cols.notes).to_string(),
            otpauth: get(cols.otpauth).trim().to_string(),
            url,
        });
    }
    Ok(BrowserCsv { format, rows })
}

/// Imports the parsed rows into the root folder in one transaction.
pub fn import(conn: &Connection, csv: &BrowserCsv, now: i64) -> Result<BrowserImportReport> {
    let mut rep = BrowserImportReport { format: csv.format.as_str().to_string(), ..Default::default() };
    let tx = conn.unchecked_transaction()?;
    let key_of = |row: &BrowserRow| titled_key(&row.url, &row.title, &row.username, &row.password);
    let wanted: HashSet<[u8; 32]> = csv.rows.iter().map(key_of).collect();
    let mut known = KnownLogins::load(&tx, &wanted)?;
    // An entry and at least two fields per row.
    let fts = crate::db::fts::suspend(&tx, csv.rows.len().saturating_mul(3))?;
    for row in &csv.rows {
        if row.username.is_empty() && row.password.is_empty() {
            rep.skipped_empty += 1;
            continue;
        }
        let key = key_of(row);
        let details = row_details(row);
        if known.covers(&[key], &details) {
            rep.skipped_duplicates += 1;
            continue;
        }
        import_row(&tx, row, now)?;
        known.add([key], details);
        rep.entries += 1;
    }
    fts.resume(&tx)?;
    tx.commit()?;
    Ok(rep)
}

/// The one-time code field of a row: template, name, value, field type. An
/// unparseable seed is kept verbatim rather than dropped.
fn row_totp(row: &BrowserRow) -> Option<(Option<&'static str>, &'static str, Zeroizing<String>, &'static str)> {
    if row.otpauth.is_empty() {
        return None;
    }
    Some(match totp_uri(&row.title, &row.otpauth) {
        Some(uri) => (Some("tpl_totp"), "TOTP", Zeroizing::new(uri), "otp"),
        None => (None, "TOTP Seed", Zeroizing::new(row.otpauth.clone()), "secret"),
    })
}

/// What a row holds besides its site, username and password.
fn row_details(row: &BrowserRow) -> HashSet<Detail> {
    row_totp(row)
        .and_then(|(template_id, name, value, field_type)| field_detail(template_id, field_type, name, &value))
        .into_iter()
        .chain(notes_detail(&row.notes))
        .collect()
}

fn import_row(tx: &Connection, row: &BrowserRow, now: i64) -> Result<()> {
    let entry_id = uuid::Uuid::new_v4().to_string();
    let notes = (!row.notes.is_empty()).then_some(row.notes.as_str());
    tx.execute(
        "INSERT INTO entries (id, folder_id, title, notes, is_favorite, is_deleted, created_at, updated_at)
         VALUES (?1, 'root', ?2, ?3, 0, 0, ?4, ?4)",
        params![entry_id, row.title, notes, now],
    )?;
    let mut sort: i64 = 0;
    if !row.username.is_empty() {
        insert_field(tx, &entry_id, Some("tpl_username"), "Username", &row.username, false, "text", &mut sort)?;
    }
    if !row.password.is_empty() {
        insert_field(tx, &entry_id, Some("tpl_password"), "Password", &row.password, true, "secret", &mut sort)?;
    }
    if !row.url.is_empty() {
        insert_field(tx, &entry_id, Some("tpl_url"), "URL", &row.url, false, "url", &mut sort)?;
    }
    if let Some((template_id, name, value, field_type)) = row_totp(row) {
        insert_field(tx, &entry_id, template_id, name, &value, true, field_type, &mut sort)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    // ---- parse ----

    #[test]
    fn detects_chromium_with_note() {
        let c = parse(b"name,url,username,password,note\nGitHub,https://github.com/login,me,pw1,hi\n").unwrap();
        assert_eq!(c.format, BrowserFormat::Chromium);
        let r = &c.rows[0];
        assert_eq!(
            (r.title.as_str(), r.username.as_str(), r.password.as_str(), r.notes.as_str()),
            ("GitHub", "me", "pw1", "hi")
        );
    }

    #[test]
    fn detects_chromium_without_note_column() {
        let c = parse(b"name,url,username,password\nA,https://a.com,u,p\n").unwrap();
        assert_eq!(c.format, BrowserFormat::Chromium);
        assert_eq!(c.rows[0].notes, "");
    }

    #[test]
    fn detects_firefox_and_titles_from_host() {
        let c = parse(
            b"\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
              \"https://www.mozilla.org/en\",\"ff\",\"pw\",,\"https://www.mozilla.org\",\"{x}\",\"1\",\"2\",\"3\"\n",
        )
        .unwrap();
        assert_eq!(c.format, BrowserFormat::Firefox);
        assert_eq!(c.rows[0].title, "www.mozilla.org");
        assert_eq!(c.rows[0].username, "ff");
    }

    #[test]
    fn detects_safari_with_otpauth() {
        let c = parse(
            b"Title,URL,Username,Password,Notes,OTPAuth\n\
              Bank,https://bank.example,me,pw,n,otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP\n",
        )
        .unwrap();
        assert_eq!(c.format, BrowserFormat::Safari);
        assert!(c.rows[0].otpauth.starts_with("otpauth://totp/"));
        assert_eq!(c.rows[0].notes, "n");
    }

    #[test]
    fn strips_bom_and_ignores_header_case() {
        let c = parse("\u{feff}NAME,URL,USERNAME,PASSWORD\nA,https://a.com,u,p\n".as_bytes()).unwrap();
        assert_eq!(c.format, BrowserFormat::Chromium);
        assert_eq!(c.rows[0].username, "u");
    }

    #[test]
    fn keeps_quoted_multiline_note() {
        let c = parse(b"name,url,username,password,note\nA,https://a.com,u,p,\"line1, \"\"q\"\"\nline2\"\n").unwrap();
        assert_eq!(c.rows[0].notes, "line1, \"q\"\nline2");
    }

    #[test]
    fn password_keeps_surrounding_spaces() {
        let c = parse(b"name,url,username,password\nA,https://a.com,u, p \n").unwrap();
        assert_eq!(c.rows[0].password, " p ");
    }

    #[test]
    fn username_keeps_surrounding_spaces_but_blank_is_empty() {
        let c = parse(b"name,url,username,password\nA,https://a.com, alice ,p\nB,https://b.com,  ,p\n").unwrap();
        assert_eq!(c.rows[0].username, " alice ");
        assert_eq!(c.rows[1].username, "");
    }

    #[test]
    fn title_falls_back_to_url_then_constant() {
        let c = parse(b"name,url,username,password\n,android://x@com.app/,u,p\n,,v,q\n").unwrap();
        assert_eq!(c.rows[0].title, "android://x@com.app/");
        assert_eq!(c.rows[1].title, FALLBACK_TITLE);
    }

    #[test]
    fn other_managers_csv_is_not_taken_for_a_browser() {
        // 1Password shares the core columns but carries TOTP/notes/tags under
        // other names.
        for header in [
            "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes",
        ] {
            let csv = format!("{header}\n");
            assert!(
                matches!(parse(csv.as_bytes()), Err(VaultError::BrowserCsvUnknownFormat)),
                "{header}"
            );
        }
    }

    #[test]
    fn partial_bitwarden_header_is_an_unknown_format() {
        assert!(matches!(parse(b"login_uri,login_password\n"), Err(VaultError::BrowserCsvUnknownFormat)));
    }

    #[test]
    fn bitwarden_csv_is_rejected_with_its_own_token() {
        let csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n";
        assert!(matches!(parse(csv), Err(VaultError::BrowserCsvBitwarden)));
    }

    #[test]
    fn lastpass_csv_is_rejected_with_its_own_token() {
        for csv in [&b"url,username,password,totp,extra,name,grouping,fav\n"[..], b"url,username,password,extra,name,grouping,fav\n"] {
            assert!(matches!(parse(csv), Err(VaultError::BrowserCsvLastpass)));
        }
    }

    #[test]
    fn proton_csv_is_rejected_with_its_own_token() {
        for csv in [
            &b"type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n"[..],
            b"type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault\n",
        ] {
            assert!(matches!(parse(csv), Err(VaultError::BrowserCsvProton)));
        }
    }

    #[test]
    fn trailing_comma_in_header_is_tolerated() {
        let c = parse(b"name,url,username,password,note,\nA,https://a.com,u,p,,\n").unwrap();
        assert_eq!(c.format, BrowserFormat::Chromium);
    }

    #[test]
    fn unknown_header_is_rejected() {
        assert!(matches!(parse(b"foo,bar\n1,2\n"), Err(VaultError::BrowserCsvUnknownFormat)));
    }

    #[test]
    fn empty_file_is_rejected_as_unknown() {
        assert!(matches!(parse(b""), Err(VaultError::BrowserCsvUnknownFormat)));
    }

    #[test]
    fn non_utf8_is_invalid() {
        assert!(matches!(
            parse(b"name,url,username,password\n\xff,x,y,z\n"),
            Err(VaultError::BrowserCsvInvalid)
        ));
    }

    #[test]
    fn oversize_is_rejected() {
        let big = vec![b'a'; MAX_BROWSER_CSV_SIZE + 1];
        assert!(matches!(parse(&big), Err(VaultError::BrowserCsvTooLarge)));
    }

    // ---- import ----

    fn chromium(rows: &str) -> BrowserCsv {
        parse(format!("name,url,username,password,note\n{rows}").as_bytes()).unwrap()
    }

    #[test]
    fn imports_fields_into_root() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &chromium("GitHub,https://github.com,me,pw1,hi\n"), 1_000).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates, rep.skipped_empty), (1, 0, 0));
        assert_eq!(rep.format, "chromium");
        let (title, notes, folder): (String, Option<String>, String) = conn
            .query_row("SELECT title, notes, folder_id FROM entries", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((title.as_str(), notes.as_deref(), folder.as_str()), ("GitHub", Some("hi"), "root"));
        let (tpl, prot): (String, i64) = conn
            .query_row(
                "SELECT template_id, is_protected FROM entry_fields WHERE name='Password'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((tpl.as_str(), prot), ("tpl_password", 1));
    }

    #[test]
    fn duplicate_inside_file_is_skipped() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &chromium("A,https://a.com/login,u,p,\nA2,https://A.com/other,u,p,\n"), 1).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (1, 1));
    }

    #[test]
    fn same_login_on_subdomain_is_a_duplicate() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &chromium("A,https://www.a.com,u,p,\nA,https://a.com,u,p,\nA,https://login.a.com,u,p,\n"), 1).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (1, 2));
    }

    #[test]
    fn existing_untemplated_and_email_logins_are_duplicates() {
        let conn = db::create_fresh().unwrap();
        let add = |id: &str, tpl_user: Option<&str>, user_name: &str, user_type: &str, tpl_url: Option<&str>| {
            conn.execute(
                "INSERT INTO entries (id, folder_id, title, is_favorite, is_deleted, created_at, updated_at)
                 VALUES (?1, 'root', 'x', 0, 0, 1, 1)",
                [id],
            )
            .unwrap();
            let mut sort = 0;
            insert_field(&conn, id, tpl_user, user_name, &format!("{id}@mail"), false, user_type, &mut sort).unwrap();
            insert_field(&conn, id, None, "Password", "pw", true, "secret", &mut sort).unwrap();
            insert_field(&conn, id, tpl_url, "Website", &format!("https://{id}.com"), false, "url", &mut sort).unwrap();
        };
        add("kee", Some("tpl_email"), "Email", "email", Some("tpl_url"));
        add("ai", None, "Username", "text", None);
        let rep = import(&conn, &chromium("K,https://kee.com,kee@mail,pw,\nI,https://ai.com,ai@mail,pw,\n"), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (0, 2));
    }

    #[test]
    fn same_login_other_password_is_imported() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &chromium("A,https://a.com,u,p1,\nA,https://a.com,u,p2,\n"), 1).unwrap();
        assert_eq!(rep.entries, 2);
    }

    #[test]
    fn reimport_skips_everything() {
        let conn = db::create_fresh().unwrap();
        let csv = chromium("A,https://a.com,u,p,\nB,android://x@com.app/,v,q,\n");
        import(&conn, &csv, 1).unwrap();
        let rep = import(&conn, &csv, 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (0, 2));
    }

    #[test]
    fn reimport_skips_passwordless_and_spaced_usernames() {
        let conn = db::create_fresh().unwrap();
        let csv = chromium("A,https://a.com,u,,\nB,https://b.com, v ,q,\nC,https://c.com,  ,r,\n");
        assert_eq!(import(&conn, &csv, 1).unwrap().entries, 3);
        let rep = import(&conn, &csv, 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (0, 3));
    }

    #[test]
    fn row_with_a_new_note_or_code_is_not_a_duplicate() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &chromium("A,https://a.com,u,p,\n"), 1).unwrap();
        let noted = chromium("A,https://a.com,u,p,remember me\n");
        assert_eq!(import(&conn, &noted, 2).unwrap().entries, 1);
        let rep = import(&conn, &noted, 3).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (0, 1));
        // The row without a note adds nothing to either entry.
        assert_eq!(import(&conn, &chromium("A,https://a.com,u,p,\n"), 4).unwrap().skipped_duplicates, 1);

        let safari = |otp: &str| {
            parse(format!("Title,URL,Username,Password,Notes,OTPAuth\nA,https://a.com,u,p,,{otp}\n").as_bytes()).unwrap()
        };
        for otp in ["otpauth://totp/A?secret=JBSWY3DPEHPK3PXP", "not a seed!"] {
            assert_eq!(import(&conn, &safari(otp), 5).unwrap().entries, 1, "{otp}");
            assert_eq!(import(&conn, &safari(otp), 6).unwrap().skipped_duplicates, 1, "{otp}");
        }
    }

    #[test]
    fn login_like_field_does_not_hide_another_account() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &chromium("A,https://a.com,alice,p,\n"), 1).unwrap();
        let id: String = conn.query_row("SELECT id FROM entries", [], |r| r.get(0)).unwrap();
        let mut sort = 9;
        insert_field(&conn, &id, Some("tpl_email"), "Email", "bob", false, "email", &mut sort).unwrap();
        let rep = import(&conn, &chromium("A,https://a.com,bob,p,\nA,https://a.com,alice,p,\n"), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (1, 1));
    }

    #[test]
    fn rows_without_a_site_match_on_their_title() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &chromium("Router,,admin,pw,\nNAS,,admin,pw,\n router ,,admin,pw,\n"), 1).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (2, 1));
        // Against the vault: a new title is another service, a known one is not.
        let rep = import(&conn, &chromium("Printer,,admin,pw,\nNas,,admin,pw,\n"), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (1, 1));
        // A login with a site is not the one without.
        assert_eq!(import(&conn, &chromium("Router,https://r.com,admin,pw,\n"), 3).unwrap().entries, 1);
        assert_eq!(import(&conn, &chromium("R,https://r.com,admin,pw,\n"), 4).unwrap().skipped_duplicates, 1);
        // Same title, but a note the vault does not have.
        assert_eq!(import(&conn, &chromium("Router,,admin,pw,second floor\n"), 5).unwrap().entries, 1);
    }

    #[test]
    fn more_devices_than_candidates_reimport_without_doubles() {
        let conn = db::create_fresh().unwrap();
        let rows: String = (0..100).map(|i| format!("Device {i},,admin,pw,\n")).collect();
        assert_eq!(import(&conn, &chromium(&rows), 1).unwrap().entries, 100);
        assert_eq!(import(&conn, &chromium(&rows), 2).unwrap().skipped_duplicates, 100);
    }

    #[test]
    fn more_notes_than_candidates_reimport_without_doubles() {
        let conn = db::create_fresh().unwrap();
        let rows: String = (0..100).map(|i| format!("A,https://a.com,admin,pw,note {i}\n")).collect();
        assert_eq!(import(&conn, &chromium(&rows), 1).unwrap().entries, 100);
        assert_eq!(import(&conn, &chromium(&rows), 2).unwrap().skipped_duplicates, 100);
    }

    #[test]
    fn entry_with_a_blank_url_field_counts_as_without_a_site() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &chromium("Router,,admin,pw,\n"), 1).unwrap();
        let id: String = conn.query_row("SELECT id FROM entries", [], |r| r.get(0)).unwrap();
        let mut sort = 9;
        insert_field(&conn, &id, Some("tpl_url"), "URL", " ", false, "url", &mut sort).unwrap();
        assert_eq!(import(&conn, &chromium("Router,,admin,pw,\n"), 2).unwrap().skipped_duplicates, 1);
        insert_field(&conn, &id, None, "URL 2", "https://r.com", false, "url", &mut sort).unwrap();
        assert_eq!(import(&conn, &chromium("Router,,admin,pw,\n"), 3).unwrap().entries, 1);
    }

    #[test]
    fn entry_with_a_huge_product_of_fields_still_matches() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &chromium("A,https://a.com,u,p,\n"), 1).unwrap();
        let id: String = conn.query_row("SELECT id FROM entries", [], |r| r.get(0)).unwrap();
        let mut sort = 9;
        for i in 0..150 {
            insert_field(&conn, &id, None, "URL", &format!("https://h{i}.com"), false, "url", &mut sort).unwrap();
            insert_field(&conn, &id, None, "S", &format!("s{i}"), true, "secret", &mut sort).unwrap();
        }
        let rep = import(&conn, &chromium("A,https://a.com,u,p,\nH,https://h5.com,u,p,\n"), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates), (0, 2));
    }

    #[test]
    fn too_many_rows_are_rejected() {
        let csv = |rows: usize| format!("name,url,username,password\n{}", "a\n".repeat(rows));
        assert_eq!(parse(csv(MAX_BROWSER_CSV_ROWS).as_bytes()).unwrap().rows.len(), MAX_BROWSER_CSV_ROWS);
        assert!(matches!(
            parse(csv(MAX_BROWSER_CSV_ROWS + 1).as_bytes()),
            Err(VaultError::BrowserCsvTooManyItems)
        ));
    }

    /// A large import goes around the index triggers; the index and the
    /// schema must end up as with them.
    #[test]
    fn large_import_keeps_the_search_index_and_schema() {
        let conn = db::create_fresh().unwrap();
        let schema = |c: &Connection| -> Vec<String> {
            c.prepare("SELECT type || name || rootpage || COALESCE(sql, '') FROM sqlite_master ORDER BY type, name")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        let before = schema(&conn);
        let rows: String = (0..200).map(|i| format!("Site{i},https://s{i}.com,user{i},p,\n")).collect();
        assert_eq!(import(&conn, &chromium(&rows), 1).unwrap().entries, 200);
        assert_eq!(schema(&conn), before);
        for (word, hits) in [("user7", 1), ("Site199", 1), ("Username", 200)] {
            let n: i64 = conn
                .query_row("SELECT count(*) FROM entries_fts WHERE entries_fts MATCH ?1", [word], |r| r.get(0))
                .unwrap();
            assert_eq!(n, hits, "{word}");
        }
    }

    #[test]
    fn deleted_entry_does_not_count_as_duplicate() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &chromium("A,https://a.com,u,p,\n"), 1).unwrap();
        conn.execute("UPDATE entries SET is_deleted = 1", []).unwrap();
        assert_eq!(import(&conn, &chromium("A,https://a.com,u,p,\n"), 2).unwrap().entries, 1);
    }

    #[test]
    fn empty_row_is_skipped() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &chromium("A,https://a.com,,,\n"), 1).unwrap();
        assert_eq!((rep.entries, rep.skipped_empty), (0, 1));
    }

    #[test]
    fn safari_otpauth_becomes_totp_field() {
        let conn = db::create_fresh().unwrap();
        let csv = parse(
            b"Title,URL,Username,Password,Notes,OTPAuth\n\
              Bank,https://bank.example,me,pw,,otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP\n",
        )
        .unwrap();
        import(&conn, &csv, 1).unwrap();
        let (tpl, ft): (String, String) = conn
            .query_row(
                "SELECT template_id, field_type FROM entry_fields WHERE name='TOTP'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((tpl.as_str(), ft.as_str()), ("tpl_totp", "otp"));
    }
}
