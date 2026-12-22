//! Migration of a live v1 container to the current schema.
//!
//! Runs in memory at open time: the file on disk is untouched until the user
//! saves. A re-saved file always carries the `KOKOS` magic, which the Go
//! version cannot read, so rollback is only via the pre-migration copy
//! (`<file>.bak-schema<N>`) that the first save keeps. Mostly additive, but
//! widening a CHECK constraint (entry_fields.field_type,
//! field_templates.field_type, entries.entry_type) is not expressible as an
//! ALTER in SQLite, so those columns go through a drop-and-rename table
//! rebuild in place.

use rusqlite::{Connection, OptionalExtension};

use super::schema::{self, SCHEMA_VERSION};
use crate::error::{Result, VaultError};

/// Returns true if the database was legacy and has been migrated.
///
/// Compares versions numerically rather than as opaque strings: a plain
/// string-equality guard treats "not equal to the current version" as one
/// bucket, so a container from a *future* version (e.g. `schema_version =
/// "3"` while this binary's `SCHEMA_VERSION` is `"2"`) would fail the
/// equality check, fall through, and get its FTS shape rebuilt to the older
/// v2 layout and its version stamped back down to `"2"` — destroying data on
/// a downgrade. Parsing lets a future version be told apart from a legacy one
/// and refused instead. An absent row is legacy and migrates; a row that is
/// present but not a number is damaged and refused the same way, because
/// nothing says which layout the data is in.
pub fn migrate(conn: &Connection) -> Result<bool> {
    let current: u32 = SCHEMA_VERSION.parse().expect("SCHEMA_VERSION must be a plain integer");
    let stored = stored_schema_version(conn)?;

    match stored {
        Some(found) if found == current => return Ok(false),
        Some(found) if found > current => return Err(VaultError::UnsupportedVersion { found }),
        _ => {}
    }

    if !column_exists(conn, "entries", "is_favorite")? {
        conn.execute("ALTER TABLE entries ADD COLUMN is_favorite INTEGER DEFAULT 0", [])?;
    }

    if !column_exists(conn, "entries", "entry_type")? {
        conn.execute(
            "ALTER TABLE entries ADD COLUMN entry_type TEXT NOT NULL DEFAULT 'login' \
             CHECK (entry_type IN ('login','card','secure_note','wifi','ssh_key'))",
            [],
        )?;
    }

    conn.execute(
        "UPDATE entries SET is_favorite = 1 WHERE id IN (
             SELECT et.entry_id FROM entry_tags et
             JOIN tags t ON t.id = et.tag_id
             WHERE t.name = 'favorite'
         )",
        [],
    )?;

    conn.execute_batch(schema::TARGET_SCHEMA)?;

    // v12: a passkey the site said it no longer knows is hidden, not deleted.
    if !column_exists(conn, "entry_passkeys", "hidden_at")? {
        conn.execute("ALTER TABLE entry_passkeys ADD COLUMN hidden_at INTEGER", [])?;
    }

    super::populate_defaults(conn, super::now_unix())?;

    if !entry_fields_field_type_check_allows_phone(conn)? {
        conn.execute_batch(
            "CREATE TABLE entry_fields_new (
                 id TEXT PRIMARY KEY,
                 entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
                 template_id TEXT REFERENCES field_templates(id) ON DELETE SET NULL,
                 name TEXT NOT NULL,
                 value TEXT,
                 is_protected INTEGER DEFAULT 0,
                 field_type TEXT DEFAULT 'text' CHECK (field_type IN ('text','secret','url','email','otp','date','phone')),
                 sort_order INTEGER DEFAULT 0
             );
             INSERT INTO entry_fields_new
                 (id, entry_id, template_id, name, value, is_protected, field_type, sort_order)
             SELECT id, entry_id, template_id, name, value, is_protected,
                    CASE WHEN field_type IN ('text','secret','url','email','otp','date','phone')
                         THEN field_type ELSE 'text' END,
                    sort_order
             FROM entry_fields;
             DROP TABLE entry_fields;
             DROP TRIGGER IF EXISTS entries_fts_ai;
             DROP TRIGGER IF EXISTS entries_fts_ad;
             DROP TRIGGER IF EXISTS entries_fts_au;
             ALTER TABLE entry_fields_new RENAME TO entry_fields;
             CREATE INDEX IF NOT EXISTS idx_entry_fields_entry ON entry_fields(entry_id);",
        )?;
    }

    if !field_templates_field_type_check_allows_phone(conn)? {
        conn.pragma_update(None, "foreign_keys", "OFF")?;
        conn.execute_batch(
            "CREATE TABLE field_templates_new (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL UNIQUE,
                 field_type TEXT NOT NULL CHECK (field_type IN ('text','secret','url','email','otp','date','phone')),
                 is_protected INTEGER DEFAULT 0,
                 sort_order INTEGER DEFAULT 0
             );
             INSERT INTO field_templates_new (id, name, field_type, is_protected, sort_order)
             SELECT id, name,
                    CASE WHEN field_type IN ('text','secret','url','email','otp','date','phone')
                         THEN field_type ELSE 'text' END,
                    is_protected, sort_order
             FROM field_templates;
             DROP TABLE field_templates;
             ALTER TABLE field_templates_new RENAME TO field_templates;",
        )?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
        let orphaned = stmt.query([])?.next()?.is_some();
        if orphaned {
            return Err(VaultError::Db(
                "field_templates rebuild left a dangling entry_fields.template_id reference".into(),
            ));
        }
    }

    if !entries_entry_type_check_allows_ssh_key(conn)? {
        rebuild_entries(conn)?;
    }

    conn.execute_batch("DROP TABLE IF EXISTS entries_fts;")?;
    conn.execute_batch(schema::FTS_SCHEMA)?;
    conn.execute_batch(schema::FTS_TRIGGERS)?;
    rebuild_fts(conn)?;

    conn.execute(
        "INSERT OR IGNORE INTO metadata (key, value) VALUES ('device_id', ?1)",
        [uuid::Uuid::new_v4().to_string()],
    )?;
    conn.execute("INSERT OR IGNORE INTO metadata (key, value) VALUES ('sync_revision', '0')", [])?;

    conn.execute(
        "INSERT INTO metadata (key, value) VALUES ('schema_version', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [SCHEMA_VERSION],
    )?;

    Ok(true)
}

/// Backfills the freshly (re)created FTS index from existing rows. The
/// insert/update/delete triggers installed above only cover writes from this
/// point forward; rows that already existed in the v1 container need to be
/// indexed explicitly once.
fn rebuild_fts(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM entries_fts", [])?;
    conn.execute(
        "INSERT INTO entries_fts (id, title, notes, fields)
         SELECT e.id, e.title, COALESCE(e.notes, ''),
                COALESCE(GROUP_CONCAT(ef.name || ': ' || CASE WHEN ef.is_protected = 0 THEN COALESCE(ef.value, '') ELSE '' END, ' '), '')
         FROM entries e
         LEFT JOIN entry_fields ef ON ef.entry_id = e.id
         WHERE e.is_deleted = 0
         GROUP BY e.id",
        [],
    )?;
    Ok(())
}

/// The schema_version recorded in `metadata`, or `None` if the row is absent
/// or the container predates the `metadata` table entirely (there is no such
/// fixture in practice — the Go app always creates `metadata` — but this keeps
/// `migrate` from panicking on a container that somehow lacks it). A NULL
/// value is a present row and reads as "". Any other read error propagates.
fn current_version(conn: &Connection) -> Result<Option<String>> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='metadata'",
        [],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Ok(None);
    }
    let v: Option<Option<String>> = conn
        .query_row("SELECT value FROM metadata WHERE key='schema_version'", [], |r| r.get(0))
        .optional()?;
    Ok(v.map(|v| v.unwrap_or_default()))
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// True if the live `entry_fields` table already carries a CHECK on field_type
/// (i.e. this DB is already at/after v7). Read from the stored DDL text.
///
/// Only the v6 test below still calls this (the v9 guard uses the more
/// specific `entry_fields_field_type_check_allows_phone` instead) — cfg-gated
/// to `test` so a non-test `cargo build` doesn't flag it as dead code.
#[cfg(test)]
fn entry_fields_has_field_type_check(conn: &Connection) -> Result<bool> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='entry_fields'",
            [],
            |r| r.get(0),
        )
        .ok();
    Ok(sql.map(|s| s.contains("CHECK")).unwrap_or(false))
}

/// True if the live `entry_fields` field_type CHECK already lists 'phone' (this
/// DB is at/after v9). Distinct from `entry_fields_has_field_type_check`, which
/// only detects *some* CHECK: a v8 vault has a CHECK but not 'phone' and must
/// still be rebuilt to gain it.
fn entry_fields_field_type_check_allows_phone(conn: &Connection) -> Result<bool> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='entry_fields'",
            [],
            |r| r.get(0),
        )
        .ok();
    Ok(sql.map(|s| s.contains("'phone'")).unwrap_or(false))
}

/// True if the live `field_templates` field_type CHECK already lists 'phone'
/// (this DB is at/after v9). field_templates has carried a field_type CHECK
/// since the first schema commit, so — unlike entry_fields, which only grew a
/// CHECK at v7 — every existing vault already matches "some CHECK present";
/// only the exact allow-list distinguishes an old CHECK from the v9 one.
fn field_templates_field_type_check_allows_phone(conn: &Connection) -> Result<bool> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='field_templates'",
            [],
            |r| r.get(0),
        )
        .ok();
    Ok(sql.map(|s| s.contains("'phone'")).unwrap_or(false))
}

/// The schema version stored in the vault, parsed. `None` for a legacy
/// container without one; a stored value that is not a number is refused
/// (see `migrate`). Read before `migrate` to name the pre-migration copy.
pub fn stored_schema_version(conn: &Connection) -> Result<Option<u32>> {
    match current_version(conn)? {
        Some(v) => Ok(Some(v.parse::<u32>().map_err(|_| VaultError::SchemaVersionInvalid)?)),
        None => Ok(None),
    }
}

/// Columns of the v10 `entries` table, in `schema::TARGET_SCHEMA` order.
const ENTRIES_COLUMNS: [&str; 11] = [
    "id", "folder_id", "title", "entry_type", "icon_id", "notes",
    "is_favorite", "is_deleted", "deleted_at", "created_at", "updated_at",
];

/// Rebuilds `entries` with the v10 `entry_type` CHECK (adds 'ssh_key').
///
/// Five tables reference `entries(id) ON DELETE CASCADE` (fields, history,
/// tags, attachments, relations): with foreign keys enforced, `DROP TABLE
/// entries` would delete every row in them. So enforcement is switched off
/// first, outside any transaction (inside one the pragma is a no-op).
///
/// Every trigger that mentions `entries` is dropped before the rename:
/// SQLite re-checks the schema on `ALTER TABLE ... RENAME` and refuses while
/// a trigger refers to a table that does not exist. `migrate` recreates them
/// (`FTS_TRIGGERS`) right after. The indexes go with the old table and are
/// recreated from `TARGET_SCHEMA`.
///
/// Columns are copied by name. Legacy vaults never declared foreign keys on
/// `entries`, so a `folder_id`/`icon_id` pointing at a row that is gone
/// becomes NULL — what `ON DELETE SET NULL` would have left — instead of a
/// violation that would make the vault unopenable. Afterwards the rebuild
/// may not add a single foreign-key violation anywhere.
fn rebuild_entries(conn: &Connection) -> Result<()> {
    let old_columns = table_columns(conn, "entries")?;
    if let Some(extra) = old_columns.iter().find(|c| !ENTRIES_COLUMNS.contains(&c.as_str())) {
        return Err(VaultError::Db(format!("entries has an unknown column {extra}; refusing to rebuild it")));
    }
    let copied: Vec<&str> = ENTRIES_COLUMNS
        .iter()
        .copied()
        .filter(|c| old_columns.iter().any(|o| o == c))
        .collect();
    let select: Vec<String> = copied
        .iter()
        .map(|&c| match c {
            "folder_id" => "CASE WHEN folder_id IN (SELECT id FROM folders) THEN folder_id END".to_string(),
            "icon_id" => "CASE WHEN icon_id IN (SELECT id FROM icons) THEN icon_id END".to_string(),
            "entry_type" => "CASE WHEN entry_type IN ('login','card','secure_note','wifi','ssh_key') \
                             THEN entry_type ELSE 'login' END"
                .to_string(),
            other => other.to_string(),
        })
        .collect();

    let violations_before = foreign_key_violations(conn)?;
    let rows_before: i64 = conn.query_row("SELECT COUNT(*) FROM entries", [], |r| r.get(0))?;

    conn.pragma_update(None, "foreign_keys", "OFF")?;
    let result = (|| -> Result<()> {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "DROP TRIGGER IF EXISTS entries_fts_ai;
             DROP TRIGGER IF EXISTS entries_fts_ad;
             DROP TRIGGER IF EXISTS entries_fts_au;
             DROP TRIGGER IF EXISTS entry_fields_fts_ai;
             DROP TRIGGER IF EXISTS entry_fields_fts_au;
             DROP TRIGGER IF EXISTS entry_fields_fts_ad;
             CREATE TABLE entries_new (
                 id TEXT PRIMARY KEY,
                 folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
                 title TEXT NOT NULL,
                 entry_type TEXT NOT NULL DEFAULT 'login' CHECK (entry_type IN ('login','card','secure_note','wifi','ssh_key')),
                 icon_id TEXT REFERENCES icons(id) ON DELETE SET NULL,
                 notes TEXT,
                 is_favorite INTEGER DEFAULT 0,
                 is_deleted INTEGER DEFAULT 0,
                 deleted_at INTEGER,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );",
        )?;
        tx.execute(
            &format!(
                "INSERT INTO entries_new ({}) SELECT {} FROM entries",
                copied.join(", "),
                select.join(", ")
            ),
            [],
        )?;
        tx.execute_batch(
            "DROP TABLE entries;
             ALTER TABLE entries_new RENAME TO entries;",
        )?;
        tx.execute_batch(schema::TARGET_SCHEMA)?;
        tx.commit()?;
        Ok(())
    })();
    conn.pragma_update(None, "foreign_keys", "ON")?;
    result?;

    let rows_after: i64 = conn.query_row("SELECT COUNT(*) FROM entries", [], |r| r.get(0))?;
    if rows_after != rows_before {
        return Err(VaultError::Db(format!("entries rebuild kept {rows_after} of {rows_before} rows")));
    }
    if foreign_key_violations(conn)? > violations_before {
        return Err(VaultError::Db("entries rebuild left a dangling foreign key".into()));
    }
    Ok(())
}

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
    Ok(names.collect::<rusqlite::Result<_>>()?)
}

/// Number of rows `PRAGMA foreign_key_check` reports for the whole database.
fn foreign_key_violations(conn: &Connection) -> Result<usize> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
    let mut rows = stmt.query([])?;
    let mut n = 0;
    while rows.next()?.is_some() {
        n += 1;
    }
    Ok(n)
}

/// True if the live `entries` entry_type CHECK already lists 'ssh_key' (this
/// DB is at/after v10). Every vault since v7 has some entry_type CHECK, so
/// only the exact allow-list tells the v10 one apart.
fn entries_entry_type_check_allows_ssh_key(conn: &Connection) -> Result<bool> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='entries'",
            [],
            |r| r.get(0),
        )
        .ok();
    Ok(sql.map(|s| s.contains("'ssh_key'")).unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_vault_migrates_in_sync_rows() {
        let conn = crate::db::create_fresh().unwrap();
        conn.execute("UPDATE metadata SET value='4' WHERE key='schema_version'", []).unwrap();
        conn.execute("DELETE FROM metadata WHERE key IN ('device_id','sync_revision')", []).unwrap();
        assert!(crate::db::get_device_id(&conn).is_err(), "pre-migration v4 vault must have no device_id row");

        let migrated = migrate(&conn).unwrap();
        assert!(migrated);

        assert_eq!(crate::db::get_sync_revision(&conn).unwrap(), 0);
        assert_eq!(crate::db::get_device_id(&conn).unwrap().len(), 36);
        let ver: String =
            conn.query_row("SELECT value FROM metadata WHERE key='schema_version'", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, SCHEMA_VERSION);
    }

    fn stored_version(conn: &Connection) -> Option<String> {
        conn.query_row("SELECT value FROM metadata WHERE key='schema_version'", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn absent_schema_version_is_legacy() {
        let conn = crate::db::create_fresh().unwrap();
        conn.execute("DELETE FROM metadata WHERE key='schema_version'", []).unwrap();
        assert!(migrate(&conn).unwrap());
        assert_eq!(stored_version(&conn).as_deref(), Some(SCHEMA_VERSION));
    }

    #[test]
    fn unparsable_schema_version_is_refused_and_left_alone() {
        for bad in ["", "abc", "9x", "-1", "1.0", "4294967296"] {
            let conn = crate::db::create_fresh().unwrap();
            conn.execute("UPDATE metadata SET value=?1 WHERE key='schema_version'", [bad]).unwrap();
            let changes = conn.total_changes();
            assert!(
                matches!(migrate(&conn), Err(VaultError::SchemaVersionInvalid)),
                "{bad:?} must be refused"
            );
            assert_eq!(stored_version(&conn).as_deref(), Some(bad), "must not be stamped over");
            assert_eq!(conn.total_changes(), changes, "a refusal writes nothing");
        }
    }

    #[test]
    fn null_schema_version_is_refused() {
        let conn = crate::db::create_fresh().unwrap();
        conn.execute("UPDATE metadata SET value=NULL WHERE key='schema_version'", []).unwrap();
        assert!(matches!(migrate(&conn), Err(VaultError::SchemaVersionInvalid)));
        assert_eq!(stored_version(&conn), None);
    }

    #[test]
    fn schema_version_read_error_propagates() {
        let conn = crate::db::create_fresh().unwrap();
        conn.execute("UPDATE metadata SET value=X'39' WHERE key='schema_version'", []).unwrap();
        assert!(matches!(migrate(&conn), Err(VaultError::Db(_))));
    }

    #[test]
    fn v5_vault_gains_nmh_grants() {
        let conn = crate::db::create_fresh().unwrap();
        conn.execute("DROP TABLE nmh_grants", []).unwrap();
        conn.execute("UPDATE metadata SET value='5' WHERE key='schema_version'", []).unwrap();

        let probe: rusqlite::Result<i64> =
            conn.query_row("SELECT COUNT(*) FROM nmh_grants", [], |r| r.get(0));
        assert!(probe.is_err(), "pre-migration v5 vault must have no nmh_grants table");

        let migrated = migrate(&conn).unwrap();
        assert!(migrated);

        let count: i64 = conn.query_row("SELECT COUNT(*) FROM nmh_grants", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0, "migration (re)creates the table, empty");

        let ver: String =
            conn.query_row("SELECT value FROM metadata WHERE key='schema_version'", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, SCHEMA_VERSION);
    }

    #[test]
    fn v6_vault_gains_entry_fields_check() {
        let conn = crate::db::create_fresh().unwrap();
        conn.execute_batch(
            "DROP TABLE entry_fields;
             CREATE TABLE entry_fields (
                 id TEXT PRIMARY KEY,
                 entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
                 template_id TEXT REFERENCES field_templates(id) ON DELETE SET NULL,
                 name TEXT NOT NULL, value TEXT,
                 is_protected INTEGER DEFAULT 0,
                 field_type TEXT DEFAULT 'text',
                 sort_order INTEGER DEFAULT 0
             );",
        )
        .unwrap();
        conn.execute("UPDATE metadata SET value='6' WHERE key='schema_version'", []).unwrap();
        assert!(!entry_fields_has_field_type_check(&conn).unwrap(), "pre-state must lack the CHECK");

        assert!(migrate(&conn).unwrap());

        assert!(entry_fields_has_field_type_check(&conn).unwrap(), "migration must add the CHECK");
        let ver: String =
            conn.query_row("SELECT value FROM metadata WHERE key='schema_version'", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, SCHEMA_VERSION);
    }

    #[test]
    fn v7_vault_gains_entry_type_defaulting_existing_rows_to_login() {
        let conn = crate::db::create_fresh().unwrap();
        conn.execute("ALTER TABLE entries DROP COLUMN entry_type", []).unwrap();
        conn.execute(
            "INSERT INTO entries (id, folder_id, title, is_deleted, created_at, updated_at)
             VALUES ('e_pre', 'root', 'Legacy', 0, 1, 1)",
            [],
        )
        .unwrap();
        conn.execute("UPDATE metadata SET value='7' WHERE key='schema_version'", []).unwrap();
        assert!(!column_exists(&conn, "entries", "entry_type").unwrap(), "pre-state must lack entry_type");

        assert!(migrate(&conn).unwrap());

        assert!(column_exists(&conn, "entries", "entry_type").unwrap(), "migration must add entry_type");
        let t: String =
            conn.query_row("SELECT entry_type FROM entries WHERE id='e_pre'", [], |r| r.get(0)).unwrap();
        assert_eq!(t, "login", "an existing row must default to 'login'");
        let ver: String =
            conn.query_row("SELECT value FROM metadata WHERE key='schema_version'", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, SCHEMA_VERSION);
    }
}
