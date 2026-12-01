//! Bulk maintenance of the full-text index.
//!
//! `entries_fts.id` is UNINDEXED, so the index triggers look up an entry's row
//! by scanning the whole index, once per inserted field: a large import is
//! quadratic. `suspend` takes the triggers away for the length of a
//! transaction that only adds entries, and `resume` indexes the new ones in
//! one pass and puts the triggers back. Rows already in the index are left
//! alone: rewriting them would leave tombstones behind that grow the vault
//! with every import.

use rusqlite::{Connection, OptionalExtension};

use super::schema;
use crate::error::Result;

/// Inserted rows (entries and fields) from which the pass is cheaper than the
/// triggers. Each row costs the triggers a scan of the index, the pass costs
/// two or three scans in all, so the break-even (8 to 12 rows) does not depend
/// on the size of the vault.
pub(crate) const MIN_ROWS: usize = 16;

/// Suspended triggers. They come back through `resume` or by rolling back the
/// transaction; committing without `resume` would leave the vault without them.
#[must_use]
pub(crate) struct Suspended {
    /// `total_changes` when the triggers went away; `None` = they are in place.
    changes: Option<u64>,
}

/// `(name, SQL as sqlite_master keeps it)` of every index trigger.
fn expected() -> impl Iterator<Item = (&'static str, String)> {
    schema::FTS_TRIGGERS.split("CREATE TRIGGER IF NOT EXISTS ").skip(1).map(|t| {
        let body = t.trim_end().trim_end_matches(';');
        let name = body.split_whitespace().next().unwrap_or("");
        (name, format!("CREATE TRIGGER {body}"))
    })
}

/// Takes the index triggers away when about `rows` rows are coming. `tx` must
/// be inside a transaction, and until `resume` it may add entries with their
/// fields but not change existing ones. Does nothing for a few rows, or when a trigger
/// differs from the schema: putting back the schema's own would then change
/// the vault.
pub(crate) fn suspend(tx: &Connection, rows: usize) -> Result<Suspended> {
    if rows < MIN_ROWS {
        return Ok(Suspended { changes: None });
    }
    for (name, sql) in expected() {
        let found: Option<String> = tx
            .query_row("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1", [name], |r| r.get(0))
            .optional()?;
        if found.as_deref() != Some(sql.as_str()) {
            return Ok(Suspended { changes: None });
        }
    }
    for (name, _) in expected() {
        tx.execute_batch(&format!("DROP TRIGGER {name};"))?;
    }
    Ok(Suspended { changes: Some(tx.total_changes()) })
}

impl Suspended {
    /// Brings the index up to date and the triggers back, in the same
    /// transaction. An entry is new when the index does not know its id.
    pub(crate) fn resume(self, tx: &Connection) -> Result<()> {
        let Some(before) = self.changes else { return Ok(()) };
        if tx.total_changes() != before {
            tx.execute(
                "INSERT INTO entries_fts (id, title, notes, fields)
                 SELECT e.id, e.title, COALESCE(e.notes, ''),
                        COALESCE(GROUP_CONCAT(ef.name || ': ' || CASE WHEN ef.is_protected = 0 THEN COALESCE(ef.value, '') ELSE '' END, ' '), '')
                 FROM entries e
                 LEFT JOIN entry_fields ef ON ef.entry_id = e.id
                 WHERE e.is_deleted = 0
                   AND e.id NOT IN (SELECT id FROM entries_fts WHERE id IS NOT NULL)
                 GROUP BY e.id",
                [],
            )?;
        }
        tx.execute_batch(schema::FTS_TRIGGERS)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::create_fresh;

    fn master(conn: &Connection) -> Vec<(String, String, i64, Option<String>)> {
        conn.prepare("SELECT type, name, rootpage, sql FROM sqlite_master ORDER BY type, name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn triggers(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'trigger'", [], |r| r.get(0)).unwrap()
    }

    fn insert(conn: &Connection, id: &str, value: &str) {
        conn.execute(
            "INSERT INTO entries (id, folder_id, title, created_at, updated_at) VALUES (?1, 'root', ?1, 1, 1)",
            [id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO entry_fields (id, entry_id, name, value) VALUES (?1 || '-f', ?1, 'login', ?2)",
            [id, value],
        )
        .unwrap();
    }

    fn hits(conn: &Connection, word: &str) -> i64 {
        conn.query_row("SELECT count(*) FROM entries_fts WHERE entries_fts MATCH ?1", [word], |r| r.get(0)).unwrap()
    }

    #[test]
    fn suspend_and_resume_leave_the_schema_as_it_was() {
        let conn = create_fresh().unwrap();
        insert(&conn, "before", "oldvalue");
        let schema = master(&conn);

        let tx = conn.unchecked_transaction().unwrap();
        let fts = suspend(&tx, MIN_ROWS).unwrap();
        assert!(fts.changes.is_some(), "the schema's own triggers are recognised");
        assert_eq!(triggers(&tx), 0);
        insert(&tx, "bulk", "newvalue");
        assert_eq!(hits(&tx, "newvalue"), 0);
        fts.resume(&tx).unwrap();
        tx.commit().unwrap();

        assert_eq!(master(&conn), schema);
        assert_eq!((hits(&conn, "oldvalue"), hits(&conn, "newvalue")), (1, 1));
        insert(&conn, "after", "latevalue");
        conn.execute("UPDATE entry_fields SET value = 'changed' WHERE id = 'bulk-f'", []).unwrap();
        assert_eq!((hits(&conn, "latevalue"), hits(&conn, "newvalue"), hits(&conn, "changed")), (1, 0, 1));
    }

    /// Rewriting rows that are already indexed would leave tombstones, and the
    /// vault would grow with every import. A rewritten row gets another rowid:
    /// "zz" is indexed first here, but last by id.
    #[test]
    fn rows_already_indexed_are_left_alone() {
        let conn = create_fresh().unwrap();
        insert(&conn, "zz", "oldvalue");
        let rowid = || -> i64 { conn.query_row("SELECT rowid FROM entries_fts WHERE id = 'zz'", [], |r| r.get(0)).unwrap() };
        let first = rowid();
        for i in 0..3 {
            let tx = conn.unchecked_transaction().unwrap();
            let fts = suspend(&tx, MIN_ROWS).unwrap();
            insert(&tx, &format!("a{i}"), &format!("value{i}"));
            fts.resume(&tx).unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(rowid(), first);
        let rows: i64 = conn.query_row("SELECT count(*) FROM entries_fts", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 4, "each entry is indexed once");
        assert_eq!((hits(&conn, "oldvalue"), hits(&conn, "value0"), hits(&conn, "value2")), (1, 1, 1));
        conn.execute("INSERT INTO entries_fts (entries_fts) VALUES ('integrity-check')", []).unwrap();
    }

    #[test]
    fn rollback_brings_triggers_and_index_back() {
        let conn = create_fresh().unwrap();
        insert(&conn, "before", "oldvalue");
        let schema = master(&conn);
        {
            let tx = conn.unchecked_transaction().unwrap();
            let fts = suspend(&tx, MIN_ROWS).unwrap();
            insert(&tx, "bulk", "newvalue");
            drop(fts);
        }
        assert_eq!(master(&conn), schema);
        assert_eq!((hits(&conn, "oldvalue"), hits(&conn, "newvalue")), (1, 0));
        insert(&conn, "after", "latevalue");
        assert_eq!(hits(&conn, "latevalue"), 1);
    }

    #[test]
    fn a_few_rows_or_a_foreign_trigger_keep_the_triggers() {
        let conn = create_fresh().unwrap();
        let all = triggers(&conn);
        let tx = conn.unchecked_transaction().unwrap();
        let fts = suspend(&tx, MIN_ROWS - 1).unwrap();
        assert_eq!(triggers(&tx), all);
        fts.resume(&tx).unwrap();

        tx.execute_batch(
            "DROP TRIGGER entries_fts_ad;
             CREATE TRIGGER entries_fts_ad AFTER DELETE ON entries BEGIN
                 DELETE FROM entries_fts WHERE id = old.id AND 1;
             END;",
        )
        .unwrap();
        let schema = master(&tx);
        let fts = suspend(&tx, MIN_ROWS).unwrap();
        assert!(fts.changes.is_none());
        fts.resume(&tx).unwrap();
        assert_eq!(master(&tx), schema);
    }
}
