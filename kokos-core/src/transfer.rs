//! Copying entries from one open vault into another without touching disk.
//!
//! `snapshot` reads the chosen entries of the source connection into an
//! in-memory `EntryBundle` (secret values, notes and blobs are zeroized on
//! drop); `import_bundle` writes that bundle into the target connection in a
//! single transaction. Only one vault is ever needed at a time, so a caller
//! never holds both vaults out of their sessions at once.
//!
//! What travels: title, type, notes, favorite flag, every field (template
//! mapped by id+name, else by name, else dropped to NULL), tags (matched by
//! name in the target), custom icon (a new icon row), attachments and
//! passkeys (the same credential then works from both vaults, as a synced
//! passkey does; one the target already holds is not written twice). What
//! does not: ids, timestamps, field history and relations between entries.

use std::collections::{HashMap, HashSet};

use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};

/// The selected entries, in the order they were asked for.
pub struct EntryBundle {
    pub entries: Vec<BundledEntry>,
}

pub struct BundledEntry {
    pub title: String,
    pub entry_type: String,
    pub icon: Option<BundledIcon>,
    pub notes: Option<Zeroizing<String>>,
    pub is_favorite: bool,
    pub fields: Vec<BundledField>,
    /// User tags only: the reserved favorite tag is carried by `is_favorite`.
    pub tags: Vec<BundledTag>,
    pub attachments: Vec<BundledAttachment>,
    /// Passkeys with their private keys (zeroized on drop), creation date kept.
    pub passkeys: Vec<crate::passkey::store::NewPasskey>,
    /// The entry takes part in at least one relation (either end). Relations
    /// are never copied; this only lets the caller tell the user.
    pub has_relations: bool,
}

pub struct BundledField {
    /// Source template `(id, name)` when the field was made from one that
    /// still exists in the source.
    pub template: Option<(String, String)>,
    pub name: String,
    pub value: Option<Zeroizing<String>>,
    pub is_protected: bool,
    pub field_type: String,
    pub sort_order: i64,
}

pub struct BundledTag {
    pub name: String,
    pub color: Option<String>,
}

pub struct BundledIcon {
    pub name: Option<String>,
    pub mime_type: Option<String>,
    pub data: Zeroizing<Vec<u8>>,
}

pub struct BundledAttachment {
    pub filename: String,
    pub mime_type: Option<String>,
    pub data: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct CopyReport {
    /// New entry ids in the target, in bundle order.
    pub copied: Vec<String>,
    /// Bundled entries that had relations in the source (dropped by the copy).
    pub relations_dropped: usize,
}

const FIELD_TYPES: [&str; 7] = ["text", "secret", "url", "email", "otp", "date", "phone"];

/// Reads `ids` (live entries only) into a bundle, in `ids` order; repeated ids
/// are copied once. A missing or trashed id fails the whole snapshot with
/// `EntryNotFound`: a race with a delete must not turn into a silent partial
/// copy. Read-only.
pub fn snapshot(conn: &Connection, ids: &[String]) -> Result<EntryBundle> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut entries = Vec::with_capacity(ids.len());
    for id in ids {
        if !seen.insert(id.as_str()) {
            continue;
        }
        entries.push(read_entry(conn, id)?);
    }
    Ok(EntryBundle { entries })
}

fn read_entry(conn: &Connection, id: &str) -> Result<BundledEntry> {
    let row = conn
        .query_row(
            "SELECT title, entry_type, icon_id, notes, is_favorite
             FROM entries WHERE id = ?1 AND is_deleted = 0",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<i64>>(4)?.unwrap_or(0) != 0,
                ))
            },
        )
        .optional()?;
    let (title, entry_type, icon_id, notes, is_favorite) = row.ok_or(VaultError::EntryNotFound)?;
    let notes = notes.map(Zeroizing::new);

    let icon = match icon_id {
        Some(icon_id) => conn
            .query_row(
                "SELECT name, mime_type, data FROM icons WHERE id = ?1",
                [&icon_id],
                |r| {
                    Ok(BundledIcon {
                        name: r.get(0)?,
                        mime_type: r.get(1)?,
                        data: Zeroizing::new(r.get::<_, Vec<u8>>(2)?),
                    })
                },
            )
            .optional()?,
        None => None,
    };

    let fields = {
        let mut stmt = conn.prepare(
            "SELECT t.id, t.name, f.name, f.value, f.is_protected, f.field_type, f.sort_order
             FROM entry_fields f LEFT JOIN field_templates t ON t.id = f.template_id
             WHERE f.entry_id = ?1 ORDER BY f.sort_order, f.rowid",
        )?;
        let rows = stmt.query_map([id], |r| {
            let tpl_id: Option<String> = r.get(0)?;
            let tpl_name: Option<String> = r.get(1)?;
            Ok(BundledField {
                template: tpl_id.zip(tpl_name),
                name: r.get(2)?,
                value: r.get::<_, Option<String>>(3)?.map(Zeroizing::new),
                is_protected: r.get::<_, Option<i64>>(4)?.unwrap_or(0) != 0,
                field_type: r.get::<_, Option<String>>(5)?.unwrap_or_else(|| "text".to_string()),
                sort_order: r.get::<_, Option<i64>>(6)?.unwrap_or(0),
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };

    let tags = {
        let mut stmt = conn.prepare(
            "SELECT t.name, t.color FROM entry_tags et JOIN tags t ON t.id = et.tag_id
             WHERE et.entry_id = ?1 AND t.name != ?2 ORDER BY t.name",
        )?;
        let rows = stmt.query_map(params![id, crate::tags::FAVORITE_TAG], |r| {
            Ok(BundledTag { name: r.get(0)?, color: r.get(1)? })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };

    let attachments = {
        let mut stmt = conn.prepare(
            "SELECT filename, mime_type, data FROM attachments
             WHERE entry_id = ?1 ORDER BY created_at ASC, filename ASC",
        )?;
        let rows = stmt.query_map([id], |r| {
            Ok(BundledAttachment {
                filename: r.get(0)?,
                mime_type: r.get(1)?,
                data: Zeroizing::new(r.get::<_, Vec<u8>>(2)?),
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };

    let passkeys = crate::passkey::store::full_for_entry(conn, id)?
        .into_iter()
        .map(|(meta, secrets)| crate::passkey::store::NewPasskey::from_stored(&meta, secrets))
        .collect();

    let has_relations: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM entry_relations WHERE source_id = ?1 OR target_id = ?1)",
        [id],
        |r| r.get(0),
    )?;

    Ok(BundledEntry {
        title,
        entry_type,
        icon,
        notes,
        is_favorite,
        fields,
        tags,
        attachments,
        passkeys,
        has_relations,
    })
}

/// Bytes the bundle adds to the target's database image: attachment, icon
/// and passkey blobs plus the text of entries, fields and tags, everything `snapshot`
/// loads for each of them (a template's name once per field). Text counts twice, as the
/// full-text index stores titles, notes and some values again; row overhead
/// is covered by the budget's headroom.
pub fn bundle_size(bundle: &EntryBundle) -> i64 {
    bundle
        .entries
        .iter()
        .map(|e| {
            let len = |v: &Option<String>| v.as_ref().map_or(0, String::len);
            let att: usize =
                e.attachments.iter().map(|a| a.data.len() + a.filename.len() + len(&a.mime_type)).sum();
            let icon = e.icon.as_ref().map_or(0, |i| i.data.len() + len(&i.name) + len(&i.mime_type));
            let fields: usize = e
                .fields
                .iter()
                .map(|f| {
                    let template = f.template.as_ref().map_or(0, |(id, name)| id.len() + name.len());
                    f.name.len() + f.value.as_ref().map_or(0, |v| v.len()) + template
                })
                .sum();
            let tags: usize = e.tags.iter().map(|t| t.name.len() + len(&t.color)).sum();
            let passkeys: usize = e
                .passkeys
                .iter()
                .map(|p| {
                    p.private_key.len()
                        + p.credential_id.len()
                        + p.rp_id.len()
                        + len(&p.rp_name)
                        + p.user_handle.as_ref().map_or(0, Vec::len)
                        + len(&p.user_name)
                        + len(&p.user_display_name)
                })
                .sum();
            let text = e.title.len() + e.notes.as_ref().map_or(0, |n| n.len()) + fields + tags;
            (att + icon + passkeys) as i64 + 2 * text as i64
        })
        .fold(0i64, i64::saturating_add)
}

/// What `bundle_size` will be for `ids`, from lengths alone: no blob or value
/// is read, so it is cheap however much the selection holds. Unknown ids add
/// nothing; `snapshot` is what rejects them.
fn selection_size(conn: &Connection, ids: &[String]) -> Result<i64> {
    let mut stmt = conn.prepare(
        "SELECT (SELECT COALESCE(SUM(octet_length(a.data) + octet_length(a.filename)
                                     + COALESCE(octet_length(a.mime_type), 0)), 0)
                 FROM attachments a WHERE a.entry_id = e.id)
              + (SELECT COALESCE(SUM(octet_length(p.private_key) + octet_length(p.credential_id)
                                     + octet_length(p.rp_id) + COALESCE(octet_length(p.rp_name), 0)
                                     + COALESCE(octet_length(p.user_handle), 0)
                                     + COALESCE(octet_length(p.user_name), 0)
                                     + COALESCE(octet_length(p.user_display_name), 0)), 0)
                 FROM entry_passkeys p WHERE p.entry_id = e.id)
              + COALESCE((SELECT octet_length(i.data) + COALESCE(octet_length(i.name), 0)
                                 + COALESCE(octet_length(i.mime_type), 0)
                          FROM icons i WHERE i.id = e.icon_id), 0)
              + 2 * (octet_length(e.title) + COALESCE(octet_length(e.notes), 0)
                     + (SELECT COALESCE(SUM(octet_length(f.name) + COALESCE(octet_length(f.value), 0)
                                            + COALESCE(octet_length(ft.id) + octet_length(ft.name), 0)), 0)
                        FROM entry_fields f LEFT JOIN field_templates ft ON ft.id = f.template_id
                        WHERE f.entry_id = e.id)
                     + (SELECT COALESCE(SUM(octet_length(t.name) + COALESCE(octet_length(t.color), 0)), 0)
                        FROM entry_tags et JOIN tags t ON t.id = et.tag_id
                        WHERE et.entry_id = e.id AND t.name != ?2))
         FROM entries e WHERE e.id = ?1 AND e.is_deleted = 0",
    )?;
    let mut seen: HashSet<&str> = HashSet::new();
    let mut total = 0i64;
    for id in ids.iter().filter(|id| seen.insert(id.as_str())) {
        let size: Option<i64> =
            stmt.query_row(params![id, crate::tags::FAVORITE_TAG], |r| r.get(0)).optional()?;
        total = total.saturating_add(size.unwrap_or(0));
    }
    Ok(total)
}

/// `CopyTooLarge` when copying `ids` would break the budget `import_bundle`
/// enforces, before `snapshot` loads anything. Without a `target` (it is on
/// loan) only the selection itself is measured.
pub fn check_copy_fits(source: &Connection, ids: &[String], target: Option<&Connection>) -> Result<()> {
    check_copy_fits_within(source, ids, target, crate::attachments::MAX_DB_IMAGE_BYTES)
}

fn check_copy_fits_within(source: &Connection, ids: &[String], target: Option<&Connection>, budget: i64) -> Result<()> {
    let image = target.map_or(Ok(0), crate::attachments::db_image_bytes)?;
    if image.saturating_add(selection_size(source, ids)?) > budget {
        return Err(VaultError::CopyTooLarge);
    }
    Ok(())
}

/// `CopyTooLarge` when adding `add` bytes would grow the target past the
/// database budget that `attachments::add` enforces.
pub(crate) fn check_budget(conn: &Connection, add: i64) -> Result<()> {
    if crate::attachments::fits_budget(crate::attachments::db_image_bytes(conn)?, add) {
        Ok(())
    } else {
        Err(VaultError::CopyTooLarge)
    }
}

/// Writes `bundle` into `conn` under `folder_id` (`None` = the root folder),
/// all or nothing. Every entry gets a new id and `created_at = updated_at =
/// now`; field history and relations are not written. No duplicate check.
pub fn import_bundle(
    conn: &Connection,
    bundle: &EntryBundle,
    folder_id: Option<&str>,
    now: i64,
) -> Result<CopyReport> {
    let folder = folder_id.unwrap_or("root");
    crate::folders::get_folder(conn, folder)?.ok_or(VaultError::FolderNotFound)?;
    check_budget(conn, bundle_size(bundle))?;

    let tx = conn.unchecked_transaction()?;
    let fts = crate::db::fts::suspend(&tx, bundle.entries.iter().map(|e| 1 + e.fields.len()).sum())?;
    let mut report = CopyReport::default();
    let mut tag_ids: HashMap<String, Option<String>> = HashMap::new();
    let mut tpl_ids: HashMap<(String, String), Option<String>> = HashMap::new();
    let mut fav_tag: Option<String> = None;
    for e in &bundle.entries {
        let new_id = insert_entry(&tx, e, folder, now, &mut tag_ids, &mut tpl_ids, &mut fav_tag)?;
        report.copied.push(new_id);
        if e.has_relations {
            report.relations_dropped += 1;
        }
    }
    fts.resume(&tx)?;
    tx.commit()?;
    Ok(report)
}

/// One bundled entry, without a transaction of its own (the caller's).
fn insert_entry(
    tx: &Connection,
    e: &BundledEntry,
    folder_id: &str,
    now: i64,
    tag_ids: &mut HashMap<String, Option<String>>,
    tpl_ids: &mut HashMap<(String, String), Option<String>>,
    fav_tag: &mut Option<String>,
) -> Result<String> {
    let entry_id = uuid::Uuid::new_v4().to_string();
    let entry_type = if crate::entries::is_valid_entry_type(&e.entry_type) {
        e.entry_type.as_str()
    } else {
        "login"
    };
    let icon_id = match &e.icon {
        Some(icon) => {
            let id = uuid::Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO icons (id, name, data, mime_type) VALUES (?1, ?2, ?3, COALESCE(?4, 'image/png'))",
                params![id, icon.name, icon.data.as_slice(), icon.mime_type],
            )?;
            Some(id)
        }
        None => None,
    };
    tx.execute(
        "INSERT INTO entries (id, folder_id, title, entry_type, icon_id, notes, is_favorite, is_deleted, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?8)",
        params![
            entry_id,
            folder_id,
            e.title,
            entry_type,
            icon_id,
            e.notes.as_deref().map(String::as_str),
            e.is_favorite as i64,
            now
        ],
    )?;

    for f in &e.fields {
        let template_id = match &f.template {
            Some(key) => {
                if !tpl_ids.contains_key(key) {
                    let mapped = map_template(tx, &key.0, &key.1)?;
                    tpl_ids.insert(key.clone(), mapped);
                }
                tpl_ids.get(key).cloned().flatten()
            }
            None => None,
        };
        let field_type = if FIELD_TYPES.contains(&f.field_type.as_str()) { f.field_type.as_str() } else { "text" };
        tx.execute(
            "INSERT INTO entry_fields (id, entry_id, template_id, name, value, is_protected, field_type, sort_order)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                uuid::Uuid::new_v4().to_string(),
                entry_id,
                template_id,
                f.name,
                f.value.as_deref().map(String::as_str),
                f.is_protected as i64,
                field_type,
                f.sort_order
            ],
        )?;
    }

    for t in &e.tags {
        if !tag_ids.contains_key(&t.name) {
            let resolved = resolve_tag(tx, t)?;
            tag_ids.insert(t.name.clone(), resolved);
        }
        if let Some(tag_id) = tag_ids.get(&t.name).cloned().flatten() {
            tx.execute(
                "INSERT OR IGNORE INTO entry_tags (entry_id, tag_id) VALUES (?1, ?2)",
                params![entry_id, tag_id],
            )?;
        }
    }
    if e.is_favorite {
        if fav_tag.is_none() {
            *fav_tag = Some(crate::tags::ensure_favorite_tag(tx)?);
        }
        tx.execute(
            "INSERT OR IGNORE INTO entry_tags (entry_id, tag_id) VALUES (?1, ?2)",
            params![entry_id, fav_tag.as_deref()],
        )?;
    }

    for a in &e.attachments {
        tx.execute(
            "INSERT INTO attachments (id, entry_id, filename, mime_type, data, size, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                uuid::Uuid::new_v4().to_string(),
                entry_id,
                a.filename,
                a.mime_type,
                a.data.as_slice(),
                a.data.len() as i64,
                now
            ],
        )?;
    }

    // Only a login holds passkeys; `entry_type` is copied as is, so this is
    // the login the source had.
    if entry_type == "login" {
        for p in &e.passkeys {
            crate::passkey::store::insert(tx, &entry_id, p, now)?;
        }
    }
    Ok(entry_id)
}

/// The target template for a source `(id, name)`: the same id when it has the
/// same name there (built-ins), else one with the same name, else none.
fn map_template(tx: &Connection, id: &str, name: &str) -> Result<Option<String>> {
    let same_id: Option<String> = tx
        .query_row(
            "SELECT id FROM field_templates WHERE id = ?1 AND name = ?2",
            params![id, name],
            |r| r.get(0),
        )
        .optional()?;
    if same_id.is_some() {
        return Ok(same_id);
    }
    Ok(tx
        .query_row("SELECT id FROM field_templates WHERE name = ?1", [name], |r| r.get(0))
        .optional()?)
}

/// The target tag for a source tag: an existing one with the same name (its
/// colour kept), else a new one with the source colour. A blank or reserved
/// name is not a user tag and is dropped, as the JSON import does.
fn resolve_tag(tx: &Connection, t: &BundledTag) -> Result<Option<String>> {
    let trimmed = t.name.trim();
    if trimmed.is_empty() || trimmed == crate::tags::FAVORITE_TAG {
        return Ok(None);
    }
    let existing: Option<String> = tx
        .query_row("SELECT id FROM tags WHERE name = ?1", [&t.name], |r| r.get(0))
        .optional()?;
    if existing.is_some() {
        return Ok(existing);
    }
    let color = t.color.as_deref().filter(|c| crate::tags::is_valid_color(c));
    Ok(Some(crate::tags::create(tx, &t.name, color)?.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use crate::testutil::seed_folder;

    const NOW: i64 = 1_700_000_000;

    fn vaults() -> (Connection, Connection) {
        (db::create_fresh().unwrap(), db::create_fresh().unwrap())
    }

    fn count(conn: &Connection, table: &str) -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap()
    }

    fn insert_icon(conn: &Connection, id: &str, data: &[u8]) {
        conn.execute(
            "INSERT INTO icons (id, name, data, mime_type) VALUES (?1, 'logo', ?2, 'image/png')",
            params![id, data],
        )
        .unwrap();
    }

    /// A login with username, protected password, TOTP and a custom field.
    fn seed_login(conn: &Connection, title: &str, folder_id: Option<String>) -> String {
        crate::entries::create(
            conn,
            crate::entries::NewEntry {
                title: title.into(),
                folder_id,
                notes: Some("private note".into()),
                entry_type: "login".into(),
                fields: vec![
                    crate::entries::NewField {
                        template_id: Some("tpl_username".into()),
                        name: "Username".into(),
                        value: Some("me@example.com".into()),
                        is_protected: false,
                        field_type: "text".into(),
                    },
                    crate::entries::NewField {
                        template_id: Some("tpl_password".into()),
                        name: "Password".into(),
                        value: Some("s3cr3t-pw".into()),
                        is_protected: true,
                        field_type: "secret".into(),
                    },
                    crate::entries::NewField {
                        template_id: Some("tpl_totp".into()),
                        name: "TOTP".into(),
                        value: Some("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into()),
                        is_protected: true,
                        field_type: "otp".into(),
                    },
                    crate::entries::NewField {
                        template_id: None,
                        name: "Recovery".into(),
                        value: Some("abc-123".into()),
                        is_protected: false,
                        field_type: "text".into(),
                    },
                ],
            },
            NOW - 100,
        )
        .unwrap()
        .id
    }

    type FieldRow = (Option<String>, String, Option<String>, i64, String, i64);

    fn fields_of(conn: &Connection, entry_id: &str) -> Vec<FieldRow> {
        let mut stmt = conn
            .prepare(
                "SELECT template_id, name, value, is_protected, field_type, sort_order
                 FROM entry_fields WHERE entry_id = ?1 ORDER BY sort_order",
            )
            .unwrap();
        stmt.query_map([entry_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn tag_names(conn: &Connection, entry_id: &str) -> Vec<String> {
        let mut stmt = conn
            .prepare(
                "SELECT t.name FROM entry_tags et JOIN tags t ON t.id = et.tag_id
                 WHERE et.entry_id = ?1 ORDER BY t.name",
            )
            .unwrap();
        stmt.query_map([entry_id], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }

    fn passkey(rp_id: &str, cred: &[u8], created_at: i64) -> crate::passkey::store::NewPasskey {
        crate::passkey::store::NewPasskey {
            credential_id: cred.to_vec(),
            rp_id: rp_id.into(),
            rp_name: Some("Example".into()),
            user_handle: Some(vec![9, 9]),
            user_name: Some("me@example.com".into()),
            user_display_name: None,
            algorithm: crate::passkey::COSE_ES256,
            private_key: crate::passkey::new_es256().0,
            prf_secret: None,
            discoverable: true,
            created_at: Some(created_at),
            hidden_at: None,
        }
    }

    #[test]
    fn copies_passkeys_with_their_keys_once_per_vault() {
        use crate::passkey::store;
        let (src, dst) = vaults();
        let id = seed_login(&src, "Example", None);
        let pk_id = store::insert(&src, &id, &passkey("example.com", b"cred-1", 42), NOW).unwrap().unwrap();
        let src_key = store::private_key(&src, &pk_id).unwrap().unwrap();

        let bundle = snapshot(&src, &[id.clone()]).unwrap();
        assert!(bundle_size(&bundle) >= src_key.len() as i64);
        let first = import_bundle(&dst, &bundle, None, NOW).unwrap().copied[0].clone();
        let copied = store::list_for_entry(&dst, &first).unwrap();
        assert_eq!(copied.len(), 1);
        let m = &copied[0];
        assert_eq!((m.rp_id.as_str(), m.credential_id.as_slice(), m.created_at), ("example.com", &b"cred-1"[..], 42));
        assert_eq!(m.user_handle.as_deref(), Some(&[9u8, 9][..]));
        assert_eq!(store::private_key(&dst, &m.id).unwrap().unwrap(), src_key, "the same key signs from both vaults");

        // A second copy into the same vault keeps the entry but not a second
        // row for the same credential.
        let second = import_bundle(&dst, &bundle, None, NOW).unwrap().copied[0].clone();
        assert!(store::list_for_entry(&dst, &second).unwrap().is_empty());
        assert_eq!(store::list_for_rp(&dst, "example.com").unwrap().len(), 1);
    }

    #[test]
    fn a_copy_keeps_a_hidden_passkey_hidden() {
        use crate::passkey::store;
        let (src, dst) = vaults();
        let id = seed_login(&src, "Example", None);
        let pk_id = store::insert(&src, &id, &passkey("example.com", b"cred-1", 42), NOW).unwrap().unwrap();
        store::set_hidden(&src, &pk_id, Some(77)).unwrap();
        let bundle = snapshot(&src, &[id]).unwrap();
        let copied = import_bundle(&dst, &bundle, None, NOW).unwrap().copied[0].clone();
        assert_eq!(store::list_for_entry(&dst, &copied).unwrap()[0].hidden_at, Some(77));
    }

    #[test]
    fn copy_size_counts_passkeys() {
        let (src, _dst) = vaults();
        let id = seed_login(&src, "Example", None);
        let without = selection_size(&src, &[id.clone()]).unwrap();
        crate::passkey::store::insert(&src, &id, &passkey("example.com", b"cred-1", 1), NOW).unwrap();
        let with = selection_size(&src, &[id.clone()]).unwrap();
        let bundle = snapshot(&src, &[id]).unwrap();
        assert!(with > without);
        assert_eq!(with, bundle_size(&bundle), "measured and loaded sizes agree");
    }

    #[test]
    fn copies_fields_tags_icon_attachments_and_favorite() {
        let (src, dst) = vaults();
        let id = seed_login(&src, "GitHub", None);
        let work = crate::tags::create(&src, "Work", Some("#3366ff")).unwrap();
        let plain = crate::tags::create(&src, "Plain", None).unwrap();
        crate::tags::set_entry_tags(&src, &id, &[work.id, plain.id], NOW).unwrap();
        crate::tags::toggle_favorite(&src, &id, NOW).unwrap();
        insert_icon(&src, "icon-1", b"\x89PNG-icon-bytes");
        src.execute("UPDATE entries SET icon_id = 'icon-1' WHERE id = ?1", [&id]).unwrap();
        crate::attachments::add(&src, &id, "proof.bin", Some("application/octet-stream"), b"\x00\x01binary\xff", NOW)
            .unwrap();

        let bundle = snapshot(&src, &[id.clone()]).unwrap();
        let report = import_bundle(&dst, &bundle, None, NOW).unwrap();
        assert_eq!(report.copied.len(), 1);
        assert_eq!(report.relations_dropped, 0);
        let new_id = &report.copied[0];
        assert_ne!(new_id, &id, "the copy gets a new id");

        let (title, notes, fav, folder, created, updated, entry_type): (String, Option<String>, i64, String, i64, i64, String) = dst
            .query_row(
                "SELECT title, notes, is_favorite, folder_id, created_at, updated_at, entry_type FROM entries WHERE id = ?1",
                [new_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .unwrap();
        assert_eq!(title, "GitHub");
        assert_eq!(notes.as_deref(), Some("private note"));
        assert_eq!(fav, 1);
        assert_eq!(folder, "root");
        assert_eq!((created, updated), (NOW, NOW), "timestamps are the copy time");
        assert_eq!(entry_type, "login");

        assert_eq!(fields_of(&dst, new_id), fields_of(&src, &id), "fields equal incl. protected/type/order");
        assert_eq!(tag_names(&dst, new_id), vec!["Plain", "Work", crate::tags::FAVORITE_TAG]);
        let work_color: Option<String> =
            dst.query_row("SELECT color FROM tags WHERE name = 'Work'", [], |r| r.get(0)).unwrap();
        assert_eq!(work_color.as_deref(), Some("#3366ff"), "a created tag takes the source colour");

        let icon: Vec<u8> = dst
            .query_row(
                "SELECT i.data FROM icons i JOIN entries e ON e.icon_id = i.id WHERE e.id = ?1",
                [new_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(icon, b"\x89PNG-icon-bytes");
        let icon_id: String = dst.query_row("SELECT icon_id FROM entries WHERE id = ?1", [new_id], |r| r.get(0)).unwrap();
        assert_ne!(icon_id, "icon-1", "the icon is a new row");

        let metas = crate::attachments::list(&dst, new_id).unwrap();
        assert_eq!(metas.len(), 1);
        let att = crate::attachments::get(&dst, &metas[0].id).unwrap();
        assert_eq!(att.data, b"\x00\x01binary\xff");
        assert_eq!(att.meta.filename, "proof.bin");
        assert_eq!(att.meta.mime_type.as_deref(), Some("application/octet-stream"));

        assert_eq!(count(&src, "entries"), 1, "the source is unchanged");
    }

    #[test]
    fn history_and_relations_are_not_copied() {
        let (src, dst) = vaults();
        let a = seed_login(&src, "A", None);
        let b = seed_login(&src, "B", None);
        src.execute(
            "INSERT INTO entry_field_history (id, entry_id, field_name, value, changed_at)
             VALUES ('h1', ?1, 'Password', 'old-pw', ?2)",
            params![a, NOW - 50],
        )
        .unwrap();
        crate::relations::add(&src, &a, &b, "related", NOW).unwrap();

        let report = import_bundle(&dst, &snapshot(&src, &[a]).unwrap(), None, NOW).unwrap();
        assert_eq!(report.relations_dropped, 1);
        assert_eq!(count(&dst, "entry_field_history"), 0);
        assert_eq!(count(&dst, "entry_relations"), 0);
    }

    #[test]
    fn relations_inside_the_selection_are_dropped_too() {
        let (src, dst) = vaults();
        let a = seed_login(&src, "A", None);
        let b = seed_login(&src, "B", None);
        let c = seed_login(&src, "C", None);
        crate::relations::add(&src, &a, &b, "parent", NOW).unwrap();

        let report = import_bundle(&dst, &snapshot(&src, &[a, b, c]).unwrap(), None, NOW).unwrap();
        assert_eq!(report.copied.len(), 3);
        assert_eq!(report.relations_dropped, 2);
        assert_eq!(count(&dst, "entry_relations"), 0);
    }

    #[test]
    fn unknown_custom_template_becomes_null() {
        let (src, dst) = vaults();
        let tpl = crate::templates::create(&src, "Recovery code", "secret", true).unwrap();
        let id = crate::entries::create(
            &src,
            crate::entries::NewEntry {
                title: "Bank".into(),
                folder_id: None,
                notes: None,
                entry_type: "login".into(),
                fields: vec![
                    crate::entries::NewField {
                        template_id: Some("tpl_password".into()),
                        name: "Password".into(),
                        value: Some("pw".into()),
                        is_protected: true,
                        field_type: "secret".into(),
                    },
                    crate::entries::NewField {
                        template_id: Some(tpl.id.clone()),
                        name: "Recovery code".into(),
                        value: Some("r-1".into()),
                        is_protected: true,
                        field_type: "secret".into(),
                    },
                ],
            },
            NOW,
        )
        .unwrap()
        .id;

        let report = import_bundle(&dst, &snapshot(&src, &[id]).unwrap(), None, NOW).unwrap();
        let fields = fields_of(&dst, &report.copied[0]);
        assert_eq!(fields[0].0.as_deref(), Some("tpl_password"), "built-in template kept");
        assert_eq!(fields[1].0, None, "custom template unknown in the target");
        assert_eq!(fields[1].1, "Recovery code");
        assert_eq!(fields[1].4, "secret");
        assert_eq!(fields[1].3, 1);
    }

    #[test]
    fn custom_template_is_matched_by_name_in_the_target() {
        let (src, dst) = vaults();
        let src_tpl = crate::templates::create(&src, "Recovery code", "secret", true).unwrap();
        let dst_tpl = crate::templates::create(&dst, "Recovery code", "secret", true).unwrap();
        assert_ne!(src_tpl.id, dst_tpl.id);
        let id = crate::entries::create(
            &src,
            crate::entries::NewEntry {
                title: "Bank".into(),
                folder_id: None,
                notes: None,
                entry_type: "login".into(),
                fields: vec![crate::entries::NewField {
                    template_id: Some(src_tpl.id.clone()),
                    name: "Recovery code".into(),
                    value: Some("r-1".into()),
                    is_protected: true,
                    field_type: "secret".into(),
                }],
            },
            NOW,
        )
        .unwrap()
        .id;

        let report = import_bundle(&dst, &snapshot(&src, &[id]).unwrap(), None, NOW).unwrap();
        assert_eq!(fields_of(&dst, &report.copied[0])[0].0, Some(dst_tpl.id));
    }

    #[test]
    fn existing_tag_is_reused_with_its_colour() {
        let (src, dst) = vaults();
        crate::tags::create(&dst, "Work", Some("#ff0000")).unwrap();
        let id = seed_login(&src, "GitHub", None);
        let blue = crate::tags::create(&src, "Work", Some("#0000ff")).unwrap();
        crate::tags::set_entry_tags(&src, &id, &[blue.id], NOW).unwrap();

        let report = import_bundle(&dst, &snapshot(&src, &[id]).unwrap(), None, NOW).unwrap();
        let rows: Vec<(String, Option<String>)> = {
            let mut stmt = dst.prepare("SELECT name, color FROM tags WHERE name = 'Work'").unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap()
        };
        assert_eq!(rows, vec![("Work".to_string(), Some("#ff0000".to_string()))]);
        assert_eq!(tag_names(&dst, &report.copied[0]), vec!["Work"]);
    }

    #[test]
    fn missing_or_trashed_entry_is_rejected() {
        let (src, _dst) = vaults();
        let live = seed_login(&src, "Live", None);
        let trashed = seed_login(&src, "Trashed", None);
        crate::entries::soft_delete(&src, &trashed, NOW).unwrap();

        assert!(matches!(snapshot(&src, &[live.clone(), trashed]), Err(VaultError::EntryNotFound)));
        assert!(matches!(snapshot(&src, &[live, "no-such-id".into()]), Err(VaultError::EntryNotFound)));
    }

    #[test]
    fn repeated_ids_are_copied_once() {
        let (src, _dst) = vaults();
        let id = seed_login(&src, "Once", None);
        assert_eq!(snapshot(&src, &[id.clone(), id]).unwrap().entries.len(), 1);
    }

    #[test]
    fn missing_folder_is_rejected_and_nothing_written() {
        let (src, dst) = vaults();
        let id = seed_login(&src, "GitHub", None);
        let bundle = snapshot(&src, &[id]).unwrap();
        let before = count(&dst, "entries");
        assert!(matches!(
            import_bundle(&dst, &bundle, Some("no-such-folder"), NOW),
            Err(VaultError::FolderNotFound)
        ));
        assert_eq!(count(&dst, "entries"), before);
        assert_eq!(count(&dst, "entry_fields"), 0);
    }

    #[test]
    fn failed_insert_rolls_back_the_whole_copy() {
        let (src, dst) = vaults();
        let a = seed_login(&src, "A", None);
        let b = seed_login(&src, "B", None);
        let mut bundle = snapshot(&src, &[a, b]).unwrap();
        // The first entry goes in cleanly; the target then rejects the second
        // entry's attachment, which must undo the first entry as well.
        bundle.entries[1].attachments.push(BundledAttachment {
            filename: "x".into(),
            mime_type: None,
            data: Zeroizing::new(b"x".to_vec()),
        });
        dst.execute_batch(
            "CREATE TRIGGER reject_attachments BEFORE INSERT ON attachments
             BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
        )
        .unwrap();
        assert!(import_bundle(&dst, &bundle, None, NOW).is_err());
        assert_eq!(count(&dst, "entries"), 0, "no partial rows after a failure");
        assert_eq!(count(&dst, "entry_fields"), 0);
    }

    #[test]
    fn copy_over_budget_writes_nothing() {
        let (src, dst) = vaults();
        let id = seed_login(&src, "GitHub", None);
        crate::attachments::add(&src, &id, "a.bin", None, &[7u8; 300], NOW).unwrap();
        insert_icon(&src, "icon-1", &[1u8; 20]);
        src.execute("UPDATE entries SET icon_id = 'icon-1' WHERE id = ?1", [&id]).unwrap();
        let bundle = snapshot(&src, &[id]).unwrap();
        let text = "private note".len() + "me@example.com".len() + "s3cr3t-pw".len();
        assert!(bundle_size(&bundle) >= (320 + 2 * text) as i64, "attachments, icon and text are counted");

        let before = count(&dst, "entries");
        assert!(check_budget(&dst, bundle_size(&bundle)).is_ok());
        assert!(matches!(check_budget(&dst, i64::MAX), Err(VaultError::CopyTooLarge)));
        assert_eq!(count(&dst, "entries"), before, "a budget check writes nothing");
    }

    #[test]
    fn size_precheck_agrees_with_the_bundle() {
        let (src, dst) = vaults();
        let id = seed_login(&src, "Почта", None);
        let other = seed_login(&src, "Other", None);
        crate::attachments::add(&src, &id, "файл.bin", None, &[0u8; 300], NOW).unwrap();
        insert_icon(&src, "icon-1", &[1u8; 20]);
        src.execute("UPDATE entries SET icon_id = 'icon-1' WHERE id = ?1", [&id]).unwrap();
        let tag = crate::tags::create(&src, "Work", Some("#ff0000")).unwrap();
        crate::tags::set_entry_tags(&src, &id, &[tag.id], NOW).unwrap();
        crate::tags::toggle_favorite(&src, &id, NOW).unwrap();
        let mime = "x/".to_string() + &"m".repeat(500);
        src.execute("UPDATE attachments SET mime_type = ?1", [&mime]).unwrap();
        src.execute("UPDATE icons SET name = ?1, mime_type = ?1", [&mime]).unwrap();

        let ids = [id.clone(), other, id];
        let plain = selection_size(&src, &ids).unwrap();
        src.execute("UPDATE field_templates SET name = name || ?1 WHERE id = 'tpl_password'", ["n".repeat(700)]).unwrap();
        let size = selection_size(&src, &ids).unwrap();
        assert!(size >= plain + 2 * 2 * 700, "a template name counts for every field that loads it");
        assert_eq!(size, bundle_size(&snapshot(&src, &ids).unwrap()));
        assert!(check_copy_fits(&src, &ids, Some(&dst)).is_ok());
        assert!(check_copy_fits(&src, &ids, None).is_ok());

        let image = crate::attachments::db_image_bytes(&dst).unwrap();
        let too_large = |target, budget| {
            matches!(check_copy_fits_within(&src, &ids, target, budget), Err(VaultError::CopyTooLarge))
        };
        assert!(!too_large(Some(&dst), image + size));
        assert!(too_large(Some(&dst), image + size - 1), "the target's own size counts");
        assert!(!too_large(None, size));
        assert!(too_large(None, size - 1));
        assert_eq!(selection_size(&src, &["no-such-id".into()]).unwrap(), 0);
    }

    #[test]
    fn target_folder_is_used() {
        let (src, dst) = vaults();
        let src_folder = crate::folders::create(&src, "Source only", None, NOW).unwrap();
        let id = seed_login(&src, "GitHub", Some(src_folder.id));
        seed_folder(&dst, "f-target", "Target", Some("root"));

        let report = import_bundle(&dst, &snapshot(&src, &[id]).unwrap(), Some("f-target"), NOW).unwrap();
        let folder: String =
            dst.query_row("SELECT folder_id FROM entries WHERE id = ?1", [&report.copied[0]], |r| r.get(0)).unwrap();
        assert_eq!(folder, "f-target");
        let source_folder_in_target: i64 =
            dst.query_row("SELECT COUNT(*) FROM folders WHERE name = 'Source only'", [], |r| r.get(0)).unwrap();
        assert_eq!(source_folder_in_target, 0, "the source folder path is not recreated");
    }

    #[test]
    fn copy_is_searchable_in_the_target() {
        let (src, dst) = vaults();
        let id = seed_login(&src, "Unique Searchable Title", None);
        let report = import_bundle(&dst, &snapshot(&src, &[id]).unwrap(), None, NOW).unwrap();
        let hit: String = dst
            .query_row("SELECT id FROM entries_fts WHERE entries_fts MATCH 'Searchable'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(hit, report.copied[0]);
    }
}
