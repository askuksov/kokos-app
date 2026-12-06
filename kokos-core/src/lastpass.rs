//! One-time import of a LastPass CSV export
//! (`url,username,password,totp,extra,name,grouping,fav`; older exports have
//! no `totp`). Logins keep their note, one-time code, folder (`grouping`,
//! nested with `\`) and favorite flag. Secure notes (`url` = `http://sn`)
//! become notes; a credit card note becomes a card. The file is UNTRUSTED and
//! holds plaintext secrets: it is parsed here, in Rust, and only a count report
//! leaves this module. Duplicates are skipped as `item_import` describes.

use rusqlite::Connection;

use crate::error::{Result, VaultError};
use zeroize::Zeroizing;

use crate::item_import::{card_expiry, clean_uris, title_for, ImportItem, ItemBuilder, ManagerImportReport, MAX_ITEM_FIELDS};

/// Largest export accepted.
pub const MAX_LASTPASS_EXPORT_SIZE: usize = 20 * 1024 * 1024;

/// Most rows accepted: a short row costs far more than its bytes in memory.
pub const MAX_LASTPASS_ITEMS: usize = 50_000;

/// The `url` LastPass writes for a secure note.
const SECURE_NOTE_URL: &str = "http://sn";

/// Every column a LastPass export writes. A header must use ONLY these, empty
/// names from a trailing comma aside.
const CSV_COLUMNS: &[&str] = &["url", "username", "password", "totp", "extra", "name", "grouping", "fav"];
const CSV_REQUIRED: &[&str] = &["url", "username", "password", "extra", "name", "grouping"];

pub struct LastpassExport {
    pub items: Vec<ImportItem>,
}

struct CsvColumns {
    url: usize,
    username: usize,
    password: usize,
    totp: Option<usize>,
    extra: usize,
    name: usize,
    grouping: usize,
    fav: Option<usize>,
}

fn csv_columns(header: &[String]) -> Option<CsvColumns> {
    let col = |name: &str| header.iter().position(|h| h == name);
    let known = header.iter().all(|h| h.is_empty() || CSV_COLUMNS.contains(&h.as_str()));
    if !known || !CSV_REQUIRED.iter().all(|c| col(c).is_some()) {
        return None;
    }
    Some(CsvColumns {
        url: col("url")?,
        username: col("username")?,
        password: col("password")?,
        totp: col("totp"),
        extra: col("extra")?,
        name: col("name")?,
        grouping: col("grouping")?,
        fav: col("fav"),
    })
}

/// Whether a lowercased, trimmed CSV header is one this importer accepts.
pub(crate) fn is_csv_header(header: &[String]) -> bool {
    csv_columns(header).is_some()
}

/// Parses a LastPass CSV export. Strips a UTF-8 BOM.
pub fn parse(bytes: &[u8]) -> Result<LastpassExport> {
    if bytes.len() > MAX_LASTPASS_EXPORT_SIZE {
        return Err(VaultError::LastpassTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| VaultError::LastpassInvalid)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());
    let header: Vec<String> = rdr
        .headers()
        .map_err(|_| VaultError::LastpassInvalid)?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    let cols = csv_columns(&header).ok_or(VaultError::LastpassUnknownFormat)?;

    let mut items = Vec::new();
    for rec in rdr.records() {
        let rec = rec.map_err(|_| VaultError::LastpassInvalid)?;
        if items.len() >= MAX_LASTPASS_ITEMS {
            return Err(VaultError::LastpassTooManyItems);
        }
        let get = |i: Option<usize>| i.and_then(|i| rec.get(i)).unwrap_or("");
        let url = get(Some(cols.url)).trim();
        let name = get(Some(cols.name));
        let extra = get(Some(cols.extra));
        let folder = get(Some(cols.grouping));
        let favorite = get(cols.fav).trim() == "1";
        let mut b = ItemBuilder::new();
        let item = if url == SECURE_NOTE_URL {
            secure_note(b, name, extra, favorite, folder)
        } else {
            // A login without an address is exported as a bare `http://`.
            let uris = clean_uris(std::iter::once(url).filter(|u| *u != "http://" && *u != "https://"));
            let title = title_for(name, uris.first().copied());
            b.login(
                &title,
                get(Some(cols.username)),
                get(Some(cols.password)),
                &uris,
                get(cols.totp),
            );
            b.finish("login", title, extra, favorite, folder, '\\')
        };
        items.push(item);
    }
    Ok(LastpassExport { items })
}

/// A secure note. A typed one starts with a `NoteType:` line followed by
/// `Key:value` lines; a credit card becomes a card, any other type keeps its
/// text whole in the note.
fn secure_note(mut b: ItemBuilder, name: &str, extra: &str, favorite: bool, folder: &str) -> ImportItem {
    let title = title_for(name, None);
    if let Some(body) = extra.strip_prefix("NoteType:Credit Card") {
        if body.is_empty() || body.starts_with(['\r', '\n']) {
            let notes = card_fields(&mut b, body);
            return b.finish("card", title, &notes, favorite, folder, '\\');
        }
    }
    b.push(None, "Note", extra, false, "text");
    b.finish("secure_note", title, "", favorite, folder, '\\')
}

/// The fields of a credit card note, in the card template's order; returns the
/// card's notes. `Notes:` is the last key and runs to the end of the text.
/// Unknown keys become text fields.
fn card_fields(b: &mut ItemBuilder, body: &str) -> String {
    let mut holder = "";
    let mut number = "";
    let mut code = "";
    let mut expiry = String::new();
    let mut brand = "";
    let mut others: Vec<(&str, Zeroizing<String>)> = Vec::new();
    let mut notes = "";
    let mut rest = body.trim_start_matches(['\r', '\n']);
    while !rest.is_empty() {
        let (line, tail) = rest.split_once('\n').unwrap_or((rest, ""));
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.starts_with("Notes:") {
            // `rest` starts with this line: the note is all of the text after the key.
            notes = &rest["Notes:".len()..];
            break;
        }
        match line.split_once(':') {
            Some(("Name on Card", v)) => holder = v,
            Some(("Number", v)) => number = v,
            Some(("Security Code", v)) => code = v,
            Some(("Type", v)) => brand = v,
            Some(("Expiration Date", v)) => expiry = month_year(v),
            Some(("Start Date", v)) => others.push(("Start date", month_year(v).into())),
            // LastPass's own UI language, not part of the card.
            Some(("Language", _)) => {}
            // An item keeps at most `MAX_ITEM_FIELDS`: the rest is only counted.
            _ if others.len() >= MAX_ITEM_FIELDS => b.dropped = b.dropped.saturating_add(1),
            Some((k, v)) => others.push((k, Zeroizing::new(v.to_string()))),
            None => others.push(("", Zeroizing::new(line.to_string()))),
        }
        rest = tail;
    }
    b.push(None, "Cardholder name", holder, false, "text");
    b.push(None, crate::entries::CARD_NUMBER, number, true, "text");
    b.push(None, "Expiry (MM/YY)", &expiry, false, "text");
    b.push(None, "Security code (CVV)", code, true, "secret");
    b.push(None, "Brand", brand, false, "text");
    for (k, v) in &others {
        b.custom(k, v, false);
    }
    notes.trim_end_matches(['\r', '\n']).to_string()
}

/// `MM/YY` from LastPass's `Month,Year` (`January,2027`); the text as it is
/// when the month is not an English month name.
fn month_year(v: &str) -> String {
    const MONTHS: [&str; 12] = [
        "january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
        "november", "december",
    ];
    let (month, year) = v.split_once(',').unwrap_or((v, ""));
    let month = month.trim();
    if month.is_empty() {
        return card_expiry("", year);
    }
    match MONTHS.iter().position(|m| m.eq_ignore_ascii_case(month)) {
        Some(i) => card_expiry(&(i + 1).to_string(), year),
        None => v.trim().to_string(),
    }
}

/// Imports the parsed items in one transaction.
pub fn import(conn: &Connection, export: &LastpassExport, now: i64) -> Result<ManagerImportReport> {
    let rep = ManagerImportReport { format: "csv".to_string(), ..Default::default() };
    crate::item_import::import(conn, &export.items, rep, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    const HEADER: &str = "url,username,password,totp,extra,name,grouping,fav";

    fn csv(rows: &str) -> LastpassExport {
        parse(format!("{HEADER}\n{rows}").as_bytes()).unwrap()
    }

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

    const CARD: &str = "NoteType:Credit Card\nLanguage:en-US\nName on Card:Jane Doe\nType:Visa\n\
        Number:4111111111111111\nSecurity Code:123\nStart Date:,\nExpiration Date:March,2029\n\
        Notes:first line\nPIN hint: none";

    #[test]
    fn imports_logins_notes_cards_folders_and_favorites() {
        let conn = db::create_fresh().unwrap();
        let rows = format!(
            "https://github.com/login,octo,pw1,JBSWY3DPEHPK3PXP,login note,GitHub,Work\\Dev,1\n\
             http://sn,,,,\"line1\nline2\",Wifi,,0\n\
             http://sn,,,,\"{CARD}\",Visa,Finance,0\n\
             http://sn,,,,\"NoteType:Bank Account\nBank Name:Example Bank\",Bank,,0\n\
             http://,me,pw2,,,No site,,0\n"
        );
        let export = csv(&rows);
        let rep = import(&conn, &export, 1).unwrap();
        assert_eq!(rep.format, "csv");
        assert_eq!((rep.entries, rep.skipped_duplicates, rep.skipped_empty, rep.folders_new), (5, 0, 0, 3));

        assert_eq!(entry(&conn, "GitHub"), ("login".into(), Some("login note".into()), 1));
        assert_eq!(field(&conn, "GitHub", "Username").1, "octo");
        assert_eq!(field(&conn, "GitHub", "URL").1, "https://github.com/login");
        assert_eq!(field(&conn, "GitHub", "TOTP").2, "otp");
        let dev: i64 = conn
            .query_row(
                "SELECT count(*) FROM folders d JOIN folders w ON w.id = d.parent_id
                 JOIN entries e ON e.folder_id = d.id
                 WHERE d.name = 'Dev' AND w.name = 'Work' AND e.title = 'GitHub'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(dev, 1);

        assert_eq!(entry(&conn, "Wifi").0, "secure_note");
        assert_eq!(field(&conn, "Wifi", "Note").1, "line1\nline2");

        assert_eq!(entry(&conn, "Visa"), ("card".into(), Some("first line\nPIN hint: none".into()), 0));
        assert_eq!(field(&conn, "Visa", "Cardholder name").1, "Jane Doe");
        let number = field(&conn, "Visa", crate::entries::CARD_NUMBER);
        assert_eq!((number.1.as_str(), number.2.as_str(), number.3), ("4111111111111111", "text", 1));
        assert_eq!(field(&conn, "Visa", "Expiry (MM/YY)").1, "03/29");
        let cvv = field(&conn, "Visa", "Security code (CVV)");
        assert_eq!((cvv.1.as_str(), cvv.2.as_str(), cvv.3), ("123", "secret", 1));
        assert_eq!(field(&conn, "Visa", "Brand").1, "Visa");
        let language: i64 = conn
            .query_row("SELECT count(*) FROM entry_fields WHERE name IN ('Language', 'Start date')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(language, 0);

        assert_eq!(entry(&conn, "Bank").0, "secure_note");
        assert_eq!(field(&conn, "Bank", "Note").1, "NoteType:Bank Account\nBank Name:Example Bank");

        let no_site: i64 = conn
            .query_row(
                "SELECT count(*) FROM entry_fields f JOIN entries e ON e.id = f.entry_id
                 WHERE e.title = 'No site' AND f.field_type = 'url'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(no_site, 0);
    }

    #[test]
    fn reimport_skips_everything() {
        let conn = db::create_fresh().unwrap();
        let rows = format!(
            "https://a.com,u,p,,,A,X,0\nhttp://sn,,,,body,N,,0\nhttp://sn,,,,\"{CARD}\",Visa,,0\n"
        );
        import(&conn, &csv(&rows), 1).unwrap();
        let rep = import(&conn, &csv(&rows), 2).unwrap();
        assert_eq!((rep.entries, rep.skipped_duplicates, rep.folders_new), (0, 3, 0));
    }

    #[test]
    fn card_keeps_unknown_keys_and_odd_dates() {
        let conn = db::create_fresh().unwrap();
        let note = "NoteType:Credit Card\r\nNumber:4111111111111111\r\nExpiration Date:13,2029\r\n\
                    Start Date:January,2020\r\nIssuer:Example Bank\r\nloose line";
        import(&conn, &csv(&format!("http://sn,,,,\"{note}\",Card,,0\n")), 1).unwrap();
        assert_eq!(entry(&conn, "Card").0, "card");
        assert_eq!(field(&conn, "Card", "Expiry (MM/YY)").1, "13,2029");
        assert_eq!(field(&conn, "Card", "Start date").1, "01/20");
        assert_eq!(field(&conn, "Card", "Issuer").1, "Example Bank");
        assert_eq!(field(&conn, "Card", "Field").1, "loose line");
    }

    #[test]
    fn card_note_lines_over_the_field_limit_are_counted() {
        let conn = db::create_fresh().unwrap();
        let lines: String = (0..MAX_ITEM_FIELDS + 10).map(|i| format!("K{i}:v\n")).collect();
        let note = format!("NoteType:Credit Card\nNumber:4111111111111111\n{lines}");
        let rep = import(&conn, &csv(&format!("http://sn,,,,\"{note}\",Card,,0\n")), 1).unwrap();
        assert_eq!(rep.entries, 1);
        assert_eq!(rep.fields_dropped, 11, "200 fields kept: the number and 199 extra lines");
    }

    #[test]
    fn note_type_lookalikes_stay_notes() {
        let conn = db::create_fresh().unwrap();
        import(&conn, &csv("http://sn,,,,NoteType:Credit Cards,N,,0\n"), 1).unwrap();
        assert_eq!(entry(&conn, "N").0, "secure_note");
    }

    #[test]
    fn header_without_totp_is_accepted() {
        let export = parse(b"url,username,password,extra,name,grouping,fav\nhttps://a.com,u,p,,A,,0\n").unwrap();
        assert_eq!(export.items.len(), 1);
    }

    #[test]
    fn other_headers_are_unknown() {
        for h in [
            "url,username,password,extra,name",
            "url,username,password,extra,name,grouping,fav,folder",
            "name,url,username,password,note",
        ] {
            assert!(matches!(parse(format!("{h}\n").as_bytes()), Err(VaultError::LastpassUnknownFormat)), "{h}");
        }
    }

    #[test]
    fn broken_input_is_rejected() {
        assert!(matches!(parse(&[0xff, 0xfe]), Err(VaultError::LastpassInvalid)));
        let big = vec![b'a'; MAX_LASTPASS_EXPORT_SIZE + 1];
        assert!(matches!(parse(&big), Err(VaultError::LastpassTooLarge)));
        let rows: String = (0..=MAX_LASTPASS_ITEMS).map(|i| format!("https://a.com,u{i},p,,,A,,0\n")).collect();
        assert!(matches!(
            parse(format!("{HEADER}\n{rows}").as_bytes()),
            Err(VaultError::LastpassTooManyItems)
        ));
    }

    #[test]
    fn empty_rows_are_skipped() {
        let conn = db::create_fresh().unwrap();
        let rep = import(&conn, &csv("https://a.com,,,,,A,,0\nhttp://sn,,,,,N,,0\n"), 1).unwrap();
        assert_eq!((rep.entries, rep.skipped_empty), (0, 2));
    }
}
