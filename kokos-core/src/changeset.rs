//! Batches of organizational changes proposed by an AI assistant: create
//! folders and tags, rename or move entries, add or remove tags, move
//! entries to the Trash. Nothing here can empty the Trash, delete for good,
//! or touch a field value.
//!
//! `validate` and `apply` share one code path: `validate` runs the batch in a
//! transaction and rolls it back, so a dry run and the real run can never
//! disagree about what is valid.

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Longest folder / tag name or entry title a batch may set.
pub const MAX_NAME: usize = 200;

/// A reference to a folder or tag: an existing id, or the `temp_id` of a
/// `create_*` op earlier in the same batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Ref {
    Id(String),
    Temp(String),
}

/// The only operations an AI client can ask for. Unknown ops and unknown
/// fields are rejected at deserialization, so nothing outside this list
/// (empty trash, permanent delete, restore, field edits) can be expressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PublicOp {
    CreateFolder { temp_id: String, name: String, parent: Option<Ref> },
    CreateTag { temp_id: String, name: String, color: Option<String> },
    RenameEntry { entry_id: String, title: String },
    MoveEntry { entry_id: String, folder: Option<Ref> },
    AddTag { entry_id: String, tag: Ref },
    RemoveTag { entry_id: String, tag_id: String },
    TrashEntry { entry_id: String },
}

/// Why one op was not applied. `index` is its position in the batch (or in
/// the inverse list, for `undo`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpError {
    pub index: usize,
    pub code: &'static str,
    pub message: String,
}

/// Steps that undo an applied batch. Opaque: only `undo` reads it, and it
/// never crosses the MCP channel.
#[derive(Debug, Clone, Default)]
pub struct Inverse(pub(crate) Vec<InvOp>);

impl Inverse {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug, Clone)]
pub(crate) enum InvOp {
    /// Put `to` back only if the title is still what the batch set.
    SetTitle { entry_id: String, expect: String, to: String },
    SetFolder { entry_id: String, expect: Option<String>, to: Option<String> },
    Tag { entry_id: String, tag_id: String, add: bool },
    /// `deleted_at` is the stamp the batch's own trash wrote; a later trash
    /// by the user has another one and is left alone.
    Restore { entry_id: String, deleted_at: i64 },
    /// Name and parent / colour as the batch created them: an object the
    /// user renamed or moved since is kept even when unused.
    DeleteFolderIfEmpty { folder_id: String, name: String, parent_id: Option<String> },
    DeleteTagIfUnused { tag_id: String, name: String, color: Option<String> },
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ApplyReport {
    pub applied: Vec<usize>,
    pub skipped: Vec<OpError>,
    /// `(temp_id, real id)` for every folder / tag the batch created.
    pub created_folders: Vec<(String, String)>,
    pub created_tags: Vec<(String, String)>,
    #[serde(skip)]
    pub inverse: Inverse,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Folder,
    Tag,
}

type Skip = (&'static str, String);

fn skip(code: &'static str, message: impl Into<String>) -> Skip {
    (code, message.into())
}

/// Every op in the batch that would be skipped right now. Runs the real
/// apply inside a transaction and rolls it back.
pub fn validate(conn: &Connection, ops: &[PublicOp]) -> Result<Vec<OpError>> {
    let all: Vec<usize> = (0..ops.len()).collect();
    let tx = conn.unchecked_transaction()?;
    let report = run(&tx, ops, &all, crate::db::now_unix())?;
    tx.rollback()?;
    Ok(report.skipped)
}

/// Applies the `selected` ops (indices into `ops`) in one transaction.
/// Each op is re-checked against the vault as it is NOW; ops that no longer
/// fit (entry trashed or deleted meanwhile, a temp whose create op was not
/// selected) are skipped and reported, the rest are applied. A database
/// error aborts the whole batch and changes nothing.
pub fn apply(conn: &Connection, ops: &[PublicOp], selected: &[usize], now: i64) -> Result<ApplyReport> {
    let tx = conn.unchecked_transaction()?;
    let report = run(&tx, ops, selected, now)?;
    tx.commit()?;
    Ok(report)
}

fn run(conn: &Connection, ops: &[PublicOp], selected: &[usize], now: i64) -> Result<ApplyReport> {
    let mut sel: Vec<usize> = selected.iter().copied().filter(|i| *i < ops.len()).collect();
    sel.sort_unstable();
    sel.dedup();
    let mut temps: HashMap<String, (Kind, String)> = HashMap::new();
    let mut seen_temps: Vec<String> = Vec::new();
    let mut rep = ApplyReport::default();
    let mut inv: Vec<InvOp> = Vec::new();
    for i in sel {
        match step(conn, &ops[i], &mut temps, &mut seen_temps, &mut rep, &mut inv, now)? {
            Ok(()) => rep.applied.push(i),
            Err((code, message)) => rep.skipped.push(OpError { index: i, code, message }),
        }
    }
    let mut inv = coalesce(inv);
    inv.reverse();
    rep.inverse = Inverse(inv);
    Ok(rep)
}

/// Folds repeated inverse steps on the same entry property into one, so
/// undo compares against the batch's FINAL value and restores the value from
/// BEFORE the batch. Without this, renaming A -> B -> C and a later user
/// rename to B would be undone to A by the step that expects B.
///
/// The folded step takes the position of the LAST op on that property: in
/// the reversed list it then runs before deleting any folder the batch
/// created earlier, so the entry leaves that folder first. A tag added and
/// removed again (or the reverse) within the batch nets to nothing and both
/// steps are dropped.
fn coalesce(inv: Vec<InvOp>) -> Vec<InvOp> {
    let mut out: Vec<Option<InvOp>> = Vec::with_capacity(inv.len());
    for op in inv {
        let prev = out.iter().rposition(|o| match (o, &op) {
            (Some(InvOp::SetTitle { entry_id: a, .. }), InvOp::SetTitle { entry_id: b, .. }) => a == b,
            (Some(InvOp::SetFolder { entry_id: a, .. }), InvOp::SetFolder { entry_id: b, .. }) => a == b,
            (Some(InvOp::Tag { entry_id: a, tag_id: ta, .. }), InvOp::Tag { entry_id: b, tag_id: tb, .. }) => {
                a == b && ta == tb
            }
            _ => false,
        });
        let Some(j) = prev else {
            out.push(Some(op));
            continue;
        };
        match (out[j].take(), op) {
            (Some(InvOp::SetTitle { to, .. }), InvOp::SetTitle { entry_id, expect, .. }) => {
                if expect != to {
                    out.push(Some(InvOp::SetTitle { entry_id, expect, to }));
                }
            }
            (Some(InvOp::SetFolder { to, .. }), InvOp::SetFolder { entry_id, expect, .. }) => {
                if expect != to {
                    out.push(Some(InvOp::SetFolder { entry_id, expect, to }));
                }
            }
            // Tag steps on one pair always alternate (add only when absent,
            // remove only when present), so two of them cancel out.
            _ => {}
        }
    }
    out.into_iter().flatten().collect()
}

fn valid_name(name: &str) -> std::result::Result<(), Skip> {
    let t = name.trim();
    if t.is_empty() || t.chars().count() > MAX_NAME || t.chars().any(char::is_control) {
        return Err(skip("name_invalid", "name must be 1-200 printable characters"));
    }
    Ok(())
}

/// Live entry check: missing -> `entry_not_found`, trashed -> `entry_in_trash`.
fn live_entry(conn: &Connection, id: &str) -> Result<std::result::Result<(), Skip>> {
    let del: Option<i64> =
        conn.query_row("SELECT is_deleted FROM entries WHERE id = ?1", [id], |r| r.get(0)).optional()?;
    Ok(match del {
        None => Err(skip("entry_not_found", format!("no entry {id}"))),
        Some(d) if d != 0 => Err(skip("entry_in_trash", format!("entry {id} is in the Trash"))),
        Some(_) => Ok(()),
    })
}

fn fav_tag_id(conn: &Connection) -> Result<Option<String>> {
    Ok(conn
        .query_row("SELECT id FROM tags WHERE name = ?1", [crate::tags::FAVORITE_TAG], |r| r.get(0))
        .optional()?)
}

fn resolve(
    conn: &Connection,
    r: &Ref,
    kind: Kind,
    temps: &HashMap<String, (Kind, String)>,
) -> Result<std::result::Result<String, Skip>> {
    match r {
        Ref::Temp(t) => Ok(match temps.get(t) {
            Some((k, id)) if *k == kind => Ok(id.clone()),
            _ => Err(skip("unknown_temp_id", format!("temp id {t} is not created earlier in this batch"))),
        }),
        Ref::Id(id) => {
            let (sql, code) = match kind {
                Kind::Folder => ("SELECT 1 FROM folders WHERE id = ?1", "folder_not_found"),
                Kind::Tag => ("SELECT 1 FROM tags WHERE id = ?1", "tag_not_found"),
            };
            let exists = conn.query_row(sql, [id], |_| Ok(())).optional()?.is_some();
            if !exists || (kind == Kind::Tag && fav_tag_id(conn)?.as_deref() == Some(id.as_str())) {
                return Ok(Err(skip(code, format!("no such id {id}"))));
            }
            Ok(Ok(id.clone()))
        }
    }
}

macro_rules! tri {
    ($e:expr) => {
        match $e? {
            Ok(v) => v,
            Err(s) => return Ok(Err(s)),
        }
    };
}

fn has_tag(conn: &Connection, entry_id: &str, tag_id: &str) -> Result<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM entry_tags WHERE entry_id = ?1 AND tag_id = ?2", [entry_id, tag_id], |_| Ok(()))
        .optional()?
        .is_some())
}

fn set_tag(conn: &Connection, entry_id: &str, tag_id: &str, add: bool, now: i64) -> Result<()> {
    if add {
        conn.execute("INSERT OR IGNORE INTO entry_tags (entry_id, tag_id) VALUES (?1, ?2)", [entry_id, tag_id])?;
    } else {
        conn.execute("DELETE FROM entry_tags WHERE entry_id = ?1 AND tag_id = ?2", [entry_id, tag_id])?;
    }
    conn.execute("UPDATE entries SET updated_at = ?1 WHERE id = ?2", rusqlite::params![now, entry_id])?;
    Ok(())
}

fn entry_folder(conn: &Connection, id: &str) -> Result<Option<String>> {
    Ok(conn.query_row("SELECT folder_id FROM entries WHERE id = ?1", [id], |r| r.get(0))?)
}

fn set_folder(conn: &Connection, id: &str, folder: Option<&str>, now: i64) -> Result<()> {
    conn.execute(
        "UPDATE entries SET folder_id = ?1, updated_at = ?2 WHERE id = ?3",
        rusqlite::params![folder, now, id],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn step(
    conn: &Connection,
    op: &PublicOp,
    temps: &mut HashMap<String, (Kind, String)>,
    seen_temps: &mut Vec<String>,
    rep: &mut ApplyReport,
    inv: &mut Vec<InvOp>,
    now: i64,
) -> Result<std::result::Result<(), Skip>> {
    let mut new_temp = |t: &str| -> std::result::Result<(), Skip> {
        if t.trim().is_empty() {
            return Err(skip("unknown_temp_id", "temp_id must not be empty"));
        }
        if seen_temps.iter().any(|s| s == t) {
            return Err(skip("duplicate_temp_id", format!("temp id {t} is used twice")));
        }
        seen_temps.push(t.to_string());
        Ok(())
    };
    match op {
        PublicOp::CreateFolder { temp_id, name, parent } => {
            if let Err(s) = new_temp(temp_id) {
                return Ok(Err(s));
            }
            if let Err(s) = valid_name(name) {
                return Ok(Err(s));
            }
            let parent_id = match parent {
                None => "root".to_string(),
                Some(r) => tri!(resolve(conn, r, Kind::Folder, temps)),
            };
            let f = crate::folders::create(conn, name.trim(), Some(&parent_id), now)?;
            temps.insert(temp_id.clone(), (Kind::Folder, f.id.clone()));
            rep.created_folders.push((temp_id.clone(), f.id.clone()));
            inv.push(InvOp::DeleteFolderIfEmpty { folder_id: f.id, name: f.name, parent_id: f.parent_id });
        }
        PublicOp::CreateTag { temp_id, name, color } => {
            if let Err(s) = new_temp(temp_id) {
                return Ok(Err(s));
            }
            if let Err(s) = valid_name(name) {
                return Ok(Err(s));
            }
            let n = name.trim();
            if n == crate::tags::FAVORITE_TAG {
                return Ok(Err(skip("name_invalid", "this tag name is reserved")));
            }
            if color.as_deref().is_some_and(|c| !crate::tags::is_valid_color(c)) {
                return Ok(Err(skip("name_invalid", "color must be #rrggbb")));
            }
            let exists = conn.query_row("SELECT 1 FROM tags WHERE name = ?1", [n], |_| Ok(())).optional()?.is_some();
            if exists {
                return Ok(Err(skip("tag_exists", format!("a tag named {n} already exists"))));
            }
            let t = crate::tags::create(conn, n, color.as_deref())?;
            temps.insert(temp_id.clone(), (Kind::Tag, t.id.clone()));
            rep.created_tags.push((temp_id.clone(), t.id.clone()));
            inv.push(InvOp::DeleteTagIfUnused { tag_id: t.id, name: t.name, color: t.color });
        }
        PublicOp::RenameEntry { entry_id, title } => {
            tri!(live_entry(conn, entry_id));
            if let Err(s) = valid_name(title) {
                return Ok(Err(s));
            }
            let old: String = conn.query_row("SELECT title FROM entries WHERE id = ?1", [entry_id], |r| r.get(0))?;
            let new = title.trim().to_string();
            conn.execute(
                "UPDATE entries SET title = ?1, updated_at = ?2 WHERE id = ?3",
                rusqlite::params![new, now, entry_id],
            )?;
            inv.push(InvOp::SetTitle { entry_id: entry_id.clone(), expect: new, to: old });
        }
        PublicOp::MoveEntry { entry_id, folder } => {
            tri!(live_entry(conn, entry_id));
            let target = match folder {
                None => "root".to_string(),
                Some(r) => tri!(resolve(conn, r, Kind::Folder, temps)),
            };
            let old = entry_folder(conn, entry_id)?;
            set_folder(conn, entry_id, Some(&target), now)?;
            inv.push(InvOp::SetFolder { entry_id: entry_id.clone(), expect: Some(target), to: old });
        }
        PublicOp::AddTag { entry_id, tag } => {
            tri!(live_entry(conn, entry_id));
            let tag_id = tri!(resolve(conn, tag, Kind::Tag, temps));
            if !has_tag(conn, entry_id, &tag_id)? {
                set_tag(conn, entry_id, &tag_id, true, now)?;
                inv.push(InvOp::Tag { entry_id: entry_id.clone(), tag_id, add: false });
            }
        }
        PublicOp::RemoveTag { entry_id, tag_id } => {
            tri!(live_entry(conn, entry_id));
            let tag_id = tri!(resolve(conn, &Ref::Id(tag_id.clone()), Kind::Tag, temps));
            if has_tag(conn, entry_id, &tag_id)? {
                set_tag(conn, entry_id, &tag_id, false, now)?;
                inv.push(InvOp::Tag { entry_id: entry_id.clone(), tag_id, add: true });
            }
        }
        PublicOp::TrashEntry { entry_id } => {
            tri!(live_entry(conn, entry_id));
            crate::entries::soft_delete(conn, entry_id, now)?;
            inv.push(InvOp::Restore { entry_id: entry_id.clone(), deleted_at: now });
        }
    }
    Ok(Ok(()))
}

/// Applies an `Inverse` in one transaction. Each step is skipped when the
/// user changed that thing after the batch was applied (`changed_since`), or
/// when a folder / tag the batch created is now in use (`not_empty`).
pub fn undo(conn: &Connection, inv: &Inverse, now: i64) -> Result<ApplyReport> {
    let tx = conn.unchecked_transaction()?;
    let mut rep = ApplyReport::default();
    for (i, op) in inv.0.iter().enumerate() {
        match undo_step(&tx, op, now)? {
            Ok(()) => rep.applied.push(i),
            Err((code, message)) => rep.skipped.push(OpError { index: i, code, message }),
        }
    }
    tx.commit()?;
    Ok(rep)
}

fn changed() -> Skip {
    skip("changed_since", "changed after the batch was applied")
}

fn undo_step(conn: &Connection, op: &InvOp, now: i64) -> Result<std::result::Result<(), Skip>> {
    match op {
        InvOp::SetTitle { entry_id, expect, to } => {
            let cur: Option<String> =
                conn.query_row("SELECT title FROM entries WHERE id = ?1", [entry_id], |r| r.get(0)).optional()?;
            if cur.as_deref() != Some(expect.as_str()) {
                return Ok(Err(changed()));
            }
            conn.execute(
                "UPDATE entries SET title = ?1, updated_at = ?2 WHERE id = ?3",
                rusqlite::params![to, now, entry_id],
            )?;
        }
        InvOp::SetFolder { entry_id, expect, to } => {
            let cur: Option<Option<String>> =
                conn.query_row("SELECT folder_id FROM entries WHERE id = ?1", [entry_id], |r| r.get(0)).optional()?;
            if cur.as_ref() != Some(expect) {
                return Ok(Err(changed()));
            }
            // The original folder may have been deleted since; writing its id
            // would fail the foreign key and abort the whole undo.
            if let Some(f) = to {
                if conn.query_row("SELECT 1 FROM folders WHERE id = ?1", [f], |_| Ok(())).optional()?.is_none() {
                    return Ok(Err(skip("folder_not_found", "the original folder no longer exists")));
                }
            }
            set_folder(conn, entry_id, to.as_deref(), now)?;
        }
        InvOp::Tag { entry_id, tag_id, add } => {
            let exists = conn.query_row("SELECT 1 FROM entries WHERE id = ?1", [entry_id], |_| Ok(())).optional()?.is_some()
                && conn.query_row("SELECT 1 FROM tags WHERE id = ?1", [tag_id], |_| Ok(())).optional()?.is_some();
            if !exists || has_tag(conn, entry_id, tag_id)? == *add {
                return Ok(Err(changed()));
            }
            set_tag(conn, entry_id, tag_id, *add, now)?;
        }
        InvOp::Restore { entry_id, deleted_at } => {
            let cur: Option<Option<i64>> = conn
                .query_row("SELECT deleted_at FROM entries WHERE id = ?1 AND is_deleted = 1", [entry_id], |r| r.get(0))
                .optional()?;
            if cur != Some(Some(*deleted_at)) || !crate::trash::restore(conn, entry_id, now)? {
                return Ok(Err(changed()));
            }
        }
        InvOp::DeleteFolderIfEmpty { folder_id, name, parent_id } => {
            let same = conn
                .query_row(
                    "SELECT 1 FROM folders WHERE id = ?1 AND name = ?2 AND parent_id IS ?3",
                    rusqlite::params![folder_id, name, parent_id],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !same {
                return Ok(Err(changed()));
            }
            let used: i64 = conn.query_row(
                "SELECT (SELECT COUNT(*) FROM entries WHERE folder_id = ?1)
                      + (SELECT COUNT(*) FROM folders WHERE parent_id = ?1)",
                [folder_id],
                |r| r.get(0),
            )?;
            if used > 0 {
                return Ok(Err(skip("not_empty", "the folder is no longer empty")));
            }
            conn.execute("DELETE FROM folders WHERE id = ?1", [folder_id])?;
        }
        InvOp::DeleteTagIfUnused { tag_id, name, color } => {
            let same = conn
                .query_row(
                    "SELECT 1 FROM tags WHERE id = ?1 AND name = ?2 AND color IS ?3",
                    rusqlite::params![tag_id, name, color],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !same {
                return Ok(Err(changed()));
            }
            let used: i64 = conn.query_row("SELECT COUNT(*) FROM entry_tags WHERE tag_id = ?1", [tag_id], |r| r.get(0))?;
            if used > 0 {
                return Ok(Err(skip("not_empty", "the tag is in use again")));
            }
            conn.execute("DELETE FROM tags WHERE id = ?1", [tag_id])?;
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use crate::entries::{self, NewEntry};
    use rusqlite::Connection;

    fn conn() -> Connection {
        db::create_fresh().unwrap()
    }

    fn entry(conn: &Connection, title: &str) -> String {
        entries::create(
            conn,
            NewEntry { title: title.into(), folder_id: None, notes: None, entry_type: "login".into(), fields: vec![] },
            db::now_unix(),
        )
        .unwrap()
        .id
    }

    fn ops(json: &str) -> Vec<PublicOp> {
        serde_json::from_str(json).unwrap()
    }

    fn all(ops: &[PublicOp]) -> Vec<usize> {
        (0..ops.len()).collect()
    }

    fn title(conn: &Connection, id: &str) -> String {
        conn.query_row("SELECT title FROM entries WHERE id = ?1", [id], |r| r.get(0)).unwrap()
    }

    fn folder_of(conn: &Connection, id: &str) -> Option<String> {
        conn.query_row("SELECT folder_id FROM entries WHERE id = ?1", [id], |r| r.get(0)).unwrap()
    }

    fn tag_names(conn: &Connection, id: &str) -> Vec<String> {
        let mut s = conn
            .prepare("SELECT t.name FROM entry_tags et JOIN tags t ON t.id = et.tag_id WHERE et.entry_id = ?1 ORDER BY t.name")
            .unwrap();
        s.query_map([id], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
    }

    fn is_deleted(conn: &Connection, id: &str) -> bool {
        conn.query_row("SELECT is_deleted FROM entries WHERE id = ?1", [id], |r| r.get::<_, i64>(0)).unwrap() != 0
    }

    fn snapshot(conn: &Connection) -> String {
        let mut out = String::new();
        let mut s = conn.prepare("SELECT id, title, folder_id, is_deleted FROM entries ORDER BY id").unwrap();
        for row in s
            .query_map([], |r| Ok(format!("{}|{}|{:?}|{}", r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, i64>(3)?)))
            .unwrap()
        {
            out.push_str(&row.unwrap());
            out.push('\n');
        }
        let mut s = conn.prepare("SELECT entry_id, tag_id FROM entry_tags ORDER BY 1, 2").unwrap();
        for row in s.query_map([], |r| Ok(format!("{}:{}", r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap() {
            out.push_str(&row.unwrap());
            out.push('\n');
        }
        let mut s = conn.prepare("SELECT id, name FROM folders ORDER BY id").unwrap();
        for row in s.query_map([], |r| Ok(format!("F{}={}", r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap() {
            out.push_str(&row.unwrap());
            out.push('\n');
        }
        let mut s = conn.prepare("SELECT id, name FROM tags ORDER BY id").unwrap();
        for row in s.query_map([], |r| Ok(format!("T{}={}", r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap() {
            out.push_str(&row.unwrap());
            out.push('\n');
        }
        out
    }

    #[test]
    fn validate_rejects_unknown_entry() {
        let c = conn();
        let errs = validate(&c, &ops(r#"[{"op":"rename_entry","entry_id":"nope","title":"x"}]"#)).unwrap();
        assert_eq!(errs.len(), 1);
        assert_eq!((errs[0].index, errs[0].code), (0, "entry_not_found"));
    }

    #[test]
    fn validate_temp_must_be_defined_earlier() {
        let c = conn();
        let e = entry(&c, "a");
        let o = ops(&format!(
            r#"[{{"op":"move_entry","entry_id":"{e}","folder":{{"temp":"f1"}}}},
                {{"op":"create_folder","temp_id":"f1","name":"Work","parent":null}}]"#
        ));
        let errs = validate(&c, &o).unwrap();
        assert_eq!(errs.len(), 1);
        assert_eq!((errs[0].index, errs[0].code), (0, "unknown_temp_id"));
    }

    #[test]
    fn validate_duplicate_temp() {
        let c = conn();
        let o = ops(
            r#"[{"op":"create_folder","temp_id":"x","name":"A","parent":null},
                {"op":"create_tag","temp_id":"x","name":"B","color":null}]"#,
        );
        let errs = validate(&c, &o).unwrap();
        assert_eq!((errs[0].index, errs[0].code), (1, "duplicate_temp_id"));
    }

    #[test]
    fn validate_name_limits() {
        let c = conn();
        let long = "a".repeat(201);
        let o = ops(&format!(
            r#"[{{"op":"create_folder","temp_id":"a","name":"   ","parent":null}},
                {{"op":"create_folder","temp_id":"b","name":"{long}","parent":null}},
                {{"op":"create_tag","temp_id":"c","name":"favorite","color":null}},
                {{"op":"create_folder","temp_id":"d","name":"ok","parent":null}}]"#
        ));
        let codes: Vec<_> = validate(&c, &o).unwrap().iter().map(|e| (e.index, e.code)).collect();
        assert_eq!(codes, vec![(0, "name_invalid"), (1, "name_invalid"), (2, "name_invalid")]);
    }

    #[test]
    fn validate_trashed_entry() {
        let c = conn();
        let e = entry(&c, "a");
        entries::soft_delete(&c, &e, db::now_unix()).unwrap();
        let errs = validate(&c, &ops(&format!(r#"[{{"op":"trash_entry","entry_id":"{e}"}}]"#))).unwrap();
        assert_eq!(errs[0].code, "entry_in_trash");
    }

    #[test]
    fn validate_writes_nothing() {
        let c = conn();
        let e = entry(&c, "a");
        let before = snapshot(&c);
        let o = ops(&format!(
            r#"[{{"op":"create_folder","temp_id":"f","name":"W","parent":null}},
                {{"op":"move_entry","entry_id":"{e}","folder":{{"temp":"f"}}}},
                {{"op":"trash_entry","entry_id":"{e}"}}]"#
        ));
        assert!(validate(&c, &o).unwrap().is_empty());
        assert_eq!(snapshot(&c), before);
    }

    #[test]
    fn apply_creates_folder_and_moves_into_it() {
        let c = conn();
        let e = entry(&c, "a");
        let o = ops(&format!(
            r#"[{{"op":"create_folder","temp_id":"f","name":"Work","parent":null}},
                {{"op":"move_entry","entry_id":"{e}","folder":{{"temp":"f"}}}},
                {{"op":"create_tag","temp_id":"t","name":"mail","color":null}},
                {{"op":"add_tag","entry_id":"{e}","tag":{{"temp":"t"}}}},
                {{"op":"rename_entry","entry_id":"{e}","title":"Renamed"}}]"#
        ));
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        assert_eq!(r.applied, vec![0, 1, 2, 3, 4]);
        assert!(r.skipped.is_empty());
        let fid = &r.created_folders[0];
        assert_eq!(fid.0, "f");
        assert_eq!(folder_of(&c, &e).as_deref(), Some(fid.1.as_str()));
        assert_eq!(tag_names(&c, &e), vec!["mail".to_string()]);
        assert_eq!(title(&c, &e), "Renamed");
    }

    #[test]
    fn apply_is_one_transaction() {
        let c = conn();
        let e = entry(&c, "a");
        c.execute_batch(
            "CREATE TEMP TRIGGER boom BEFORE UPDATE OF title ON entries WHEN NEW.title = 'boom'
             BEGIN SELECT RAISE(ABORT, 'boom'); END;",
        )
        .unwrap();
        let before = snapshot(&c);
        let o = ops(&format!(
            r#"[{{"op":"create_folder","temp_id":"f","name":"W","parent":null}},
                {{"op":"rename_entry","entry_id":"{e}","title":"boom"}}]"#
        ));
        assert!(apply(&c, &o, &all(&o), db::now_unix()).is_err());
        assert_eq!(snapshot(&c), before, "a failure mid-batch must leave the vault untouched");
    }

    #[test]
    fn apply_skips_stale_op_entry_trashed_meanwhile() {
        let c = conn();
        let a = entry(&c, "a");
        let b = entry(&c, "b");
        let o = ops(&format!(
            r#"[{{"op":"rename_entry","entry_id":"{a}","title":"A2"}},
                {{"op":"rename_entry","entry_id":"{b}","title":"B2"}}]"#
        ));
        assert!(validate(&c, &o).unwrap().is_empty());
        // The user trashes `a` in the app before approving.
        entries::soft_delete(&c, &a, db::now_unix()).unwrap();
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        assert_eq!(r.applied, vec![1]);
        assert_eq!((r.skipped[0].index, r.skipped[0].code), (0, "entry_in_trash"));
        assert_eq!(title(&c, &b), "B2");
        assert_eq!(title(&c, &a), "a");
    }

    #[test]
    fn apply_selected_subset_only() {
        let c = conn();
        let a = entry(&c, "a");
        let b = entry(&c, "b");
        let o = ops(&format!(
            r#"[{{"op":"rename_entry","entry_id":"{a}","title":"A2"}},
                {{"op":"rename_entry","entry_id":"{b}","title":"B2"}}]"#
        ));
        let r = apply(&c, &o, &[1], db::now_unix()).unwrap();
        assert_eq!(r.applied, vec![1]);
        assert!(r.skipped.is_empty());
        assert_eq!(title(&c, &a), "a");
        assert_eq!(title(&c, &b), "B2");
    }

    #[test]
    fn apply_dependent_on_unselected_temp_is_skipped() {
        let c = conn();
        let e = entry(&c, "a");
        let o = ops(&format!(
            r#"[{{"op":"create_folder","temp_id":"f","name":"W","parent":null}},
                {{"op":"move_entry","entry_id":"{e}","folder":{{"temp":"f"}}}}]"#
        ));
        let r = apply(&c, &o, &[1], db::now_unix()).unwrap();
        assert!(r.applied.is_empty());
        assert_eq!((r.skipped[0].index, r.skipped[0].code), (1, "unknown_temp_id"));
    }

    #[test]
    fn trash_entry_is_soft_delete() {
        let c = conn();
        let e = entry(&c, "a");
        let o = ops(&format!(r#"[{{"op":"trash_entry","entry_id":"{e}"}}]"#));
        apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        assert!(is_deleted(&c, &e));
        assert!(crate::trash::list_trash(&c).unwrap().iter().any(|t| t.id == e));
    }

    #[test]
    fn undo_restores_original_state() {
        let c = conn();
        let a = entry(&c, "a");
        let b = entry(&c, "b");
        let existing = crate::tags::create(&c, "old", None).unwrap();
        crate::tags::set_entry_tag(&c, &b, &existing.id, true, db::now_unix()).unwrap();
        let before = snapshot(&c);
        let o = ops(&format!(
            r#"[{{"op":"create_folder","temp_id":"f","name":"W","parent":null}},
                {{"op":"move_entry","entry_id":"{a}","folder":{{"temp":"f"}}}},
                {{"op":"create_tag","temp_id":"t","name":"new","color":null}},
                {{"op":"add_tag","entry_id":"{a}","tag":{{"temp":"t"}}}},
                {{"op":"remove_tag","entry_id":"{b}","tag_id":"{}"}},
                {{"op":"rename_entry","entry_id":"{a}","title":"A2"}},
                {{"op":"trash_entry","entry_id":"{b}"}}]"#,
            existing.id
        ));
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        assert_eq!(r.applied.len(), 7);
        let u = undo(&c, &r.inverse, db::now_unix()).unwrap();
        assert!(u.skipped.is_empty(), "{:?}", u.skipped);
        assert_eq!(snapshot(&c), before);
    }

    #[test]
    fn undo_skips_entry_user_renamed_after_apply() {
        let c = conn();
        let a = entry(&c, "a");
        let o = ops(&format!(r#"[{{"op":"rename_entry","entry_id":"{a}","title":"A2"}}]"#));
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        c.execute("UPDATE entries SET title = 'mine' WHERE id = ?1", [&a]).unwrap();
        let u = undo(&c, &r.inverse, db::now_unix()).unwrap();
        assert_eq!(u.skipped[0].code, "changed_since");
        assert_eq!(title(&c, &a), "mine");
    }

    #[test]
    fn undo_keeps_folder_user_put_entries_in() {
        let c = conn();
        let a = entry(&c, "a");
        let b = entry(&c, "b");
        let o = ops(&format!(
            r#"[{{"op":"create_folder","temp_id":"f","name":"W","parent":null}},
                {{"op":"move_entry","entry_id":"{a}","folder":{{"temp":"f"}}}}]"#
        ));
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        let fid = r.created_folders[0].1.clone();
        c.execute("UPDATE entries SET folder_id = ?1 WHERE id = ?2", [&fid, &b]).unwrap();
        let u = undo(&c, &r.inverse, db::now_unix()).unwrap();
        assert_eq!(u.skipped.len(), 1, "{:?}", u.skipped);
        assert_eq!(u.skipped[0].code, "not_empty");
        let still: i64 = c.query_row("SELECT COUNT(*) FROM folders WHERE id = ?1", [&fid], |r| r.get(0)).unwrap();
        assert_eq!(still, 1);
        assert_ne!(folder_of(&c, &a).as_deref(), Some(fid.as_str()), "a moved back");
    }

    #[test]
    fn undo_compares_against_the_final_batch_value() {
        let c = conn();
        let a = entry(&c, "A");
        let f1 = crate::folders::create(&c, "F1", None, db::now_unix()).unwrap().id;
        let f2 = crate::folders::create(&c, "F2", None, db::now_unix()).unwrap().id;
        let orig = folder_of(&c, &a);
        let o = ops(&format!(
            r#"[{{"op":"rename_entry","entry_id":"{a}","title":"B"}},
                {{"op":"move_entry","entry_id":"{a}","folder":{{"id":"{f1}"}}}},
                {{"op":"rename_entry","entry_id":"{a}","title":"C"}},
                {{"op":"move_entry","entry_id":"{a}","folder":{{"id":"{f2}"}}}}]"#
        ));
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        // The user picks the intermediate values by hand afterwards.
        c.execute("UPDATE entries SET title = 'B', folder_id = ?1 WHERE id = ?2", [&f1, &a]).unwrap();
        let u = undo(&c, &r.inverse, db::now_unix()).unwrap();
        assert!(u.applied.is_empty(), "{u:?}");
        assert_eq!(title(&c, &a), "B");
        assert_eq!(folder_of(&c, &a).as_deref(), Some(f1.as_str()));
        // Untouched, the same batch undoes to the original values.
        let b = entry(&c, "A");
        let o = ops(&format!(
            r#"[{{"op":"rename_entry","entry_id":"{b}","title":"B"}},
                {{"op":"rename_entry","entry_id":"{b}","title":"C"}},
                {{"op":"move_entry","entry_id":"{b}","folder":{{"id":"{f1}"}}}},
                {{"op":"move_entry","entry_id":"{b}","folder":{{"id":"{f2}"}}}}]"#
        ));
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        let u = undo(&c, &r.inverse, db::now_unix()).unwrap();
        assert!(u.skipped.is_empty(), "{:?}", u.skipped);
        assert_eq!(title(&c, &b), "A");
        assert_eq!(folder_of(&c, &b), orig);
    }

    #[test]
    fn undo_of_repeated_moves_still_removes_created_folders() {
        let c = conn();
        let a = entry(&c, "a");
        let before = snapshot(&c);
        let o = ops(&format!(
            r#"[{{"op":"create_folder","temp_id":"f1","name":"One","parent":null}},
                {{"op":"move_entry","entry_id":"{a}","folder":{{"temp":"f1"}}}},
                {{"op":"create_folder","temp_id":"f2","name":"Two","parent":null}},
                {{"op":"move_entry","entry_id":"{a}","folder":{{"temp":"f2"}}}},
                {{"op":"create_tag","temp_id":"t","name":"tmp","color":null}},
                {{"op":"add_tag","entry_id":"{a}","tag":{{"temp":"t"}}}}]"#
        ));
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        assert_eq!(r.applied.len(), 6);
        let u = undo(&c, &r.inverse, db::now_unix()).unwrap();
        assert!(u.skipped.is_empty(), "{:?}", u.skipped);
        assert_eq!(snapshot(&c), before);
    }

    #[test]
    fn tag_added_and_removed_in_one_batch_leaves_no_undo_step() {
        let c = conn();
        let a = entry(&c, "a");
        let t = crate::tags::create(&c, "keep", None).unwrap().id;
        let o = ops(&format!(
            r#"[{{"op":"add_tag","entry_id":"{a}","tag":{{"id":"{t}"}}}},
                {{"op":"remove_tag","entry_id":"{a}","tag_id":"{t}"}}]"#
        ));
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        assert_eq!(r.applied, vec![0, 1]);
        assert!(r.inverse.is_empty(), "{:?}", r.inverse);
        // A tag the user adds afterwards survives undo.
        crate::tags::set_entry_tag(&c, &a, &t, true, db::now_unix()).unwrap();
        undo(&c, &r.inverse, db::now_unix()).unwrap();
        assert_eq!(tag_names(&c, &a), vec!["keep".to_string()]);
    }

    #[test]
    fn undo_does_not_restore_a_later_user_trash() {
        let c = conn();
        let a = entry(&c, "a");
        let t0 = db::now_unix();
        let o = ops(&format!(r#"[{{"op":"trash_entry","entry_id":"{a}"}}]"#));
        let r = apply(&c, &o, &all(&o), t0).unwrap();
        crate::trash::restore(&c, &a, t0 + 1).unwrap();
        entries::soft_delete(&c, &a, t0 + 2).unwrap();
        let u = undo(&c, &r.inverse, t0 + 3).unwrap();
        assert_eq!(u.skipped[0].code, "changed_since");
        assert!(is_deleted(&c, &a), "the user's own trash stays");
    }

    #[test]
    fn undo_skips_move_back_to_a_deleted_folder() {
        let c = conn();
        let a = entry(&c, "a");
        let b = entry(&c, "b");
        let old = crate::folders::create(&c, "Old", None, db::now_unix()).unwrap().id;
        let new = crate::folders::create(&c, "New", None, db::now_unix()).unwrap().id;
        c.execute("UPDATE entries SET folder_id = ?1 WHERE id = ?2", [&old, &a]).unwrap();
        let o = ops(&format!(
            r#"[{{"op":"move_entry","entry_id":"{a}","folder":{{"id":"{new}"}}}},
                {{"op":"rename_entry","entry_id":"{b}","title":"B2"}}]"#
        ));
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        crate::folders::delete(&c, &old, db::now_unix()).unwrap();
        let u = undo(&c, &r.inverse, db::now_unix()).unwrap();
        assert_eq!(u.skipped.len(), 1, "{:?}", u.skipped);
        assert_eq!(u.skipped[0].code, "folder_not_found");
        assert_eq!(folder_of(&c, &a).as_deref(), Some(new.as_str()));
        assert_eq!(title(&c, &b), "b", "the other steps still undo");
    }

    #[test]
    fn undo_keeps_created_folder_and_tag_the_user_renamed() {
        let c = conn();
        let o = ops(
            r#"[{"op":"create_folder","temp_id":"f","name":"W","parent":null},
                {"op":"create_tag","temp_id":"t","name":"x","color":null},
                {"op":"create_folder","temp_id":"g","name":"Untouched","parent":null}]"#,
        );
        let r = apply(&c, &o, &all(&o), db::now_unix()).unwrap();
        let (fid, tid, gid) = (&r.created_folders[0].1, &r.created_tags[0].1, &r.created_folders[1].1);
        c.execute("UPDATE folders SET name = 'Mine' WHERE id = ?1", [fid]).unwrap();
        c.execute("UPDATE tags SET name = 'mine' WHERE id = ?1", [tid]).unwrap();
        let u = undo(&c, &r.inverse, db::now_unix()).unwrap();
        assert_eq!(u.skipped.len(), 2, "{:?}", u.skipped);
        assert!(u.skipped.iter().all(|s| s.code == "changed_since"));
        let count = |sql: &str, id: &str| -> i64 { c.query_row(sql, [id], |r| r.get(0)).unwrap() };
        assert_eq!(count("SELECT COUNT(*) FROM folders WHERE id = ?1", fid), 1);
        assert_eq!(count("SELECT COUNT(*) FROM tags WHERE id = ?1", tid), 1);
        assert_eq!(count("SELECT COUNT(*) FROM folders WHERE id = ?1", gid), 0, "an untouched one still goes");
    }

    #[test]
    fn validate_through_dry_run_leaves_the_vault_clean() {
        let dir = tempfile::tempdir().unwrap();
        let fast = crate::crypto::Argon2Params { memory_kib: 19_456, time_cost: 2, parallelism: 1 };
        let mut v = crate::vault::create(&dir.path().join("t.vault"), b"pw", "", fast, None).unwrap();
        let e = entry(&v.conn, "a");
        crate::vault::save(&mut v).unwrap();
        assert!(!v.has_unsaved_changes());
        let o = ops(&format!(
            r#"[{{"op":"create_folder","temp_id":"f","name":"W","parent":null}},
                {{"op":"move_entry","entry_id":"{e}","folder":{{"temp":"f"}}}}]"#
        ));
        let errs = v.dry_run(|c| validate(c, &o)).unwrap();
        assert!(errs.is_empty());
        assert!(!v.has_unsaved_changes(), "a rolled-back dry run must not look like an edit");
    }

    #[test]
    fn public_op_rejects_unknown_variant() {
        assert!(serde_json::from_str::<PublicOp>(r#"{"op":"empty_trash"}"#).is_err());
        assert!(serde_json::from_str::<PublicOp>(r#"{"op":"restore_entry","entry_id":"x"}"#).is_err());
        assert!(serde_json::from_str::<PublicOp>(r#"{"op":"permanent_delete","entry_id":"x"}"#).is_err());
        assert!(serde_json::from_str::<PublicOp>(r#"{"op":"trash_entry","entry_id":"x","purge":true}"#).is_err());
        assert!(serde_json::from_str::<PublicOp>(r#"{"op":"trash_entry","entry_id":"x"}"#).is_ok());
    }
}
