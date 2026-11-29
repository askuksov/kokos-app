//! AI drafts and submitted change sets, in app memory only. Nothing here is
//! persisted: a lock or an app restart drops pending sets and their undo
//! data (the vault format does not change).

use std::collections::HashMap;

use kokos_core::changeset::{self, ApplyReport, OpError, PublicOp};
use kokos_nmh::mcp_wire::codes as mcp_codes;
use kokos_nmh::protocol::codes;
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{json, Value};

use super::read::{ToolError, ToolResult};
use super::session::Clients;

/// Most ops one change set (one draft) may hold.
pub const MAX_OPS: usize = 2000;
/// Longest AI-written summary kept.
pub const MAX_SUMMARY: usize = 2000;
/// Applied change sets kept per vault for the History list / undo.
pub const HISTORY_PER_VAULT: usize = 20;
/// Rejected and expired change sets kept per vault, so a client can still
/// poll a recent one's status; older ones are dropped with their ops.
pub const TERMINAL_PER_VAULT: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    Applied,
    PartiallyApplied,
    Rejected,
    Expired,
}

/// Identity of one unlock of one vault: a lock in between changes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unlock {
    pub lock_generation: u64,
}

pub struct Changeset {
    pub id: String,
    pub vault_id: String,
    pub client_session: String,
    pub client_name: String,
    pub summary: String,
    pub ops: Vec<PublicOp>,
    pub status: Status,
    pub unlock: Unlock,
    pub report: Option<ApplyReport>,
    pub created_at: i64,
    pub undone: bool,
    /// Submission order; `created_at` has one-second resolution.
    seq: u64,
    /// Claimed by an apply or undo that is writing the vault right now. The
    /// status clients and the UI see does not change; the store just leaves
    /// the set alone (no second apply/undo, reject, expiry or trim) until
    /// the write records its outcome or gives the claim back.
    busy: bool,
    /// Access was revoked while the set was claimed: if the claim is given
    /// back without a write, the set expires instead of returning to pending.
    expire_on_release: bool,
}

impl Changeset {
    pub fn can_undo(&self) -> bool {
        !self.busy && !self.undone && self.report.as_ref().is_some_and(|r| !r.inverse.is_empty())
    }
}

#[derive(Default)]
pub struct ChangesetStore {
    by_id: HashMap<String, Changeset>,
    next_seq: u64,
}

impl ChangesetStore {
    pub fn get(&self, id: &str) -> Option<&Changeset> {
        self.by_id.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Changeset> {
        self.by_id.get_mut(id)
    }

    pub fn pending_for(&self, vault_id: &str) -> Option<&Changeset> {
        self.by_id.values().find(|c| c.vault_id == vault_id && c.status == Status::Pending)
    }

    pub fn pending_ids(&self) -> Vec<String> {
        let mut v: Vec<&Changeset> = self.by_id.values().filter(|c| c.status == Status::Pending && !c.busy).collect();
        v.sort_by_key(|c| c.seq);
        v.into_iter().map(|c| c.id.clone()).collect()
    }

    /// Applied sets of one vault, newest first.
    pub fn history(&self, vault_id: &str) -> Vec<&Changeset> {
        let mut v: Vec<&Changeset> = self
            .by_id
            .values()
            .filter(|c| c.vault_id == vault_id && matches!(c.status, Status::Applied | Status::PartiallyApplied))
            .collect();
        v.sort_by_key(|c| std::cmp::Reverse(c.seq));
        v
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &mut self,
        vault_id: &str,
        client_session: &str,
        client_name: &str,
        summary: &str,
        ops: Vec<PublicOp>,
        unlock: Unlock,
        now: i64,
    ) -> Result<String, ToolError> {
        if ops.is_empty() {
            return Err((mcp_codes::INVALID_OP, "the draft is empty; propose changes first".into()));
        }
        if self.pending_for(vault_id).is_some() {
            return Err((mcp_codes::PENDING_EXISTS, "another change set for this vault is waiting for review".into()));
        }
        self.trim_terminal(vault_id);
        let id = uuid::Uuid::new_v4().to_string();
        let seq = self.next_seq;
        self.next_seq += 1;
        self.by_id.insert(
            id.clone(),
            Changeset {
                id: id.clone(),
                vault_id: vault_id.into(),
                client_session: client_session.into(),
                client_name: client_name.into(),
                summary: summary.chars().take(MAX_SUMMARY).collect(),
                ops,
                status: Status::Pending,
                unlock,
                report: None,
                created_at: now,
                undone: false,
                seq,
                busy: false,
                expire_on_release: false,
            },
        );
        Ok(id)
    }

    /// Keeps the newest `TERMINAL_PER_VAULT` rejected or expired sets of a
    /// vault. Called on submit, the only place the store grows.
    fn trim_terminal(&mut self, vault_id: &str) {
        let mut done: Vec<(u64, String)> = self
            .by_id
            .values()
            .filter(|c| c.vault_id == vault_id && matches!(c.status, Status::Rejected | Status::Expired))
            .map(|c| (c.seq, c.id.clone()))
            .collect();
        if done.len() < TERMINAL_PER_VAULT {
            return;
        }
        done.sort_unstable();
        for (_, id) in done.iter().take(done.len() + 1 - TERMINAL_PER_VAULT) {
            self.by_id.remove(id);
        }
    }

    /// Lazily expires everything tied to an unlock that is gone:
    /// `current(vault_id)` is `Some(unlock)` only for a vault that is open
    /// now. Pending sets become `Expired`; applied ones lose their undo data.
    pub fn expire_stale(&mut self, current: impl Fn(&str) -> Option<Unlock>) {
        for c in self.by_id.values_mut() {
            // A claimed set is settled by its own write; the next pass sees it.
            if c.busy || current(&c.vault_id) == Some(c.unlock) {
                continue;
            }
            match c.status {
                Status::Pending => c.status = Status::Expired,
                Status::Applied | Status::PartiallyApplied => {
                    if let Some(r) = c.report.as_mut() {
                        r.inverse = Default::default();
                    }
                }
                _ => {}
            }
        }
    }

    /// The user revoked AI access to a vault: its pending set is dropped. A
    /// set claimed by a running apply is left to it; if that apply writes
    /// nothing, `release` expires the set.
    pub fn expire_vault(&mut self, vault_id: &str) {
        for c in self.by_id.values_mut() {
            if c.vault_id == vault_id && c.status == Status::Pending {
                if c.busy {
                    c.expire_on_release = true;
                } else {
                    c.status = Status::Expired;
                }
            }
        }
    }

    /// Claims a pending set for one apply; the error is the command's error
    /// token. Settled by `record_apply`, or `release` when nothing was written.
    pub fn claim_apply(&mut self, id: &str) -> Result<&Changeset, &'static str> {
        let c = self.by_id.get_mut(id).ok_or("not_found")?;
        match c.status {
            Status::Pending if !c.busy => {}
            Status::Expired => return Err("expired"),
            _ => return Err("not_pending"),
        }
        c.busy = true;
        Ok(c)
    }

    /// Claims an applied set for one undo. Settled by `record_undo`, or
    /// `release` when nothing was written.
    pub fn claim_undo(&mut self, id: &str) -> Result<&Changeset, &'static str> {
        let c = self.by_id.get_mut(id).ok_or("not_found")?;
        if !c.can_undo() {
            return Err("cannot_undo");
        }
        c.busy = true;
        Ok(c)
    }

    /// Gives a claim back after a write that did not happen.
    pub fn release(&mut self, id: &str) {
        if let Some(c) = self.by_id.get_mut(id) {
            c.busy = false;
            if std::mem::take(&mut c.expire_on_release) && c.status == Status::Pending {
                c.status = Status::Expired;
            }
        }
    }

    pub fn record_undo(&mut self, id: &str) {
        if let Some(c) = self.by_id.get_mut(id) {
            c.undone = true;
            c.busy = false;
        }
    }

    /// Rejects a pending set that no apply has claimed.
    pub fn reject(&mut self, id: &str) -> Result<&Changeset, &'static str> {
        let c = self.by_id.get_mut(id).ok_or("not_found")?;
        if c.status != Status::Pending || c.busy {
            return Err("not_pending");
        }
        c.status = Status::Rejected;
        Ok(c)
    }

    /// Records an apply and trims the vault's history to `HISTORY_PER_VAULT`
    /// (a set an undo has claimed is kept).
    pub fn record_apply(&mut self, id: &str, report: ApplyReport) {
        let Some(c) = self.by_id.get_mut(id) else { return };
        c.status = if report.skipped.is_empty() { Status::Applied } else { Status::PartiallyApplied };
        c.report = Some(report);
        c.expire_on_release = false;
        c.busy = false;
        let vault = c.vault_id.clone();
        let old: Vec<String> =
            self.history(&vault).iter().skip(HISTORY_PER_VAULT).filter(|c| !c.busy).map(|c| c.id.clone()).collect();
        for id in old {
            self.by_id.remove(&id);
        }
    }
}

/// Parses `ops`, validates `draft ++ ops` against the vault, appends the
/// valid new ops to the client's draft for `vault_id`.
pub fn propose(clients: &mut Clients, sid: &str, vault_id: &str, conn: &Connection, payload: &Value) -> ToolResult {
    let raw = payload.get("ops").and_then(Value::as_array).ok_or_else(|| (codes::BAD_REQUEST, "ops must be an array".to_string()))?;
    let client = clients.get_mut(sid).ok_or_else(|| (codes::DENIED, "unknown client session".to_string()))?;
    let draft = client.drafts.entry(vault_id.to_string()).or_default();
    if draft.len() + raw.len() > MAX_OPS {
        return Err((codes::TOO_LARGE, format!("a change set holds at most {MAX_OPS} ops")));
    }
    let mut results: Vec<Value> = Vec::with_capacity(raw.len());
    let mut parsed: Vec<(usize, PublicOp)> = Vec::new();
    for (i, v) in raw.iter().enumerate() {
        match serde_json::from_value::<PublicOp>(v.clone()) {
            Ok(op) => parsed.push((i, op)),
            Err(e) => results.push(json!({ "index": i, "ok": false, "code": mcp_codes::INVALID_OP, "message": e.to_string() })),
        }
    }
    let mut combined = draft.clone();
    combined.extend(parsed.iter().map(|(_, op)| op.clone()));
    let errors: Vec<OpError> =
        changeset::validate(conn, &combined).map_err(|_| (codes::INTERNAL, "failed to read the vault".to_string()))?;
    let base = draft.len();
    for (k, (i, op)) in parsed.into_iter().enumerate() {
        match errors.iter().find(|e| e.index == base + k) {
            Some(e) => results.push(json!({ "index": i, "ok": false, "code": e.code, "message": e.message })),
            None => {
                draft.push(op);
                results.push(json!({ "index": i, "ok": true }));
            }
        }
    }
    results.sort_by_key(|r| r["index"].as_u64());
    Ok(json!({ "results": results, "draft_len": draft.len() }))
}

pub fn discard(clients: &mut Clients, sid: &str, vault_id: &str) -> ToolResult {
    if let Some(c) = clients.get_mut(sid) {
        c.drafts.remove(vault_id);
    }
    Ok(json!({}))
}

/// Moves the client's draft for `vault_id` into the store as `pending`.
pub fn submit(
    store: &mut ChangesetStore,
    clients: &mut Clients,
    sid: &str,
    vault_id: &str,
    summary: &str,
    unlock: Unlock,
    now: i64,
) -> Result<String, ToolError> {
    let client = clients.get_mut(sid).ok_or_else(|| (codes::DENIED, "unknown client session".to_string()))?;
    let ops = client.drafts.get(vault_id).cloned().unwrap_or_default();
    let name = client.client_name.clone();
    let id = store.submit(vault_id, sid, &name, summary, ops, unlock, now)?;
    client.drafts.remove(vault_id);
    Ok(id)
}

pub fn status(store: &ChangesetStore, sid: &str, id: &str) -> ToolResult {
    let c = store
        .get(id)
        .filter(|c| c.client_session == sid)
        .ok_or_else(|| (mcp_codes::CHANGESET_NOT_FOUND, "no such change set".to_string()))?;
    let (applied, skipped) = match &c.report {
        Some(r) => (r.applied.clone(), r.skipped.clone()),
        None => (Vec::new(), Vec::new()),
    };
    Ok(json!({ "status": c.status, "applied": applied, "skipped": skipped, "undone": c.undone }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kokos_core::db;
    use kokos_core::entries::{self, NewEntry};
    use std::time::Instant;

    const A: &str = "00112233445566778899aabbccddeeff";
    const B: &str = "ffeeddccbbaa99887766554433221100";
    const U: Unlock = Unlock { lock_generation: 0 };

    fn entry(conn: &Connection, title: &str) -> String {
        entries::create(conn, NewEntry { title: title.into(), folder_id: None, notes: None, entry_type: "login".into(), fields: vec![] }, db::now_unix())
            .unwrap()
            .id
    }

    fn setup() -> (Connection, Clients, String) {
        let c = db::create_fresh().unwrap();
        let e = entry(&c, "a");
        let mut cl = Clients::default();
        cl.connect(A, "Claude Desktop", Instant::now());
        cl.connect(B, "Claude Code", Instant::now());
        (c, cl, e)
    }

    fn rename(e: &str, t: &str) -> Value {
        json!({ "ops": [{ "op": "rename_entry", "entry_id": e, "title": t }] })
    }

    #[test]
    fn submit_second_pending_same_vault_is_rejected() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        propose(&mut cl, B, "v1", &c, &rename(&e, "y")).unwrap();
        submit(&mut st, &mut cl, A, "v1", "first", U, 1).unwrap();
        let err = submit(&mut st, &mut cl, B, "v1", "second", U, 2).unwrap_err();
        assert_eq!(err.0, mcp_codes::PENDING_EXISTS);
        // Another vault is independent.
        propose(&mut cl, B, "v2", &c, &rename(&e, "z")).unwrap();
        assert!(submit(&mut st, &mut cl, B, "v2", "other vault", U, 3).is_ok());
    }

    #[test]
    fn drafts_isolated_between_clients() {
        let (c, mut cl, e) = setup();
        let r = propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        assert_eq!(r["draft_len"], 1);
        let r = propose(&mut cl, B, "v1", &c, &rename(&e, "y")).unwrap();
        assert_eq!(r["draft_len"], 1, "B's draft does not see A's op");
        discard(&mut cl, A, "v1").unwrap();
        assert!(!cl.get(A).unwrap().drafts.contains_key("v1"));
        assert_eq!(cl.get(B).unwrap().drafts["v1"].len(), 1);
    }

    #[test]
    fn apply_after_lock_is_expired_and_writes_nothing() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        let id = submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
        // The vault was locked and unlocked again: a new lock generation.
        st.expire_stale(|_| Some(Unlock { lock_generation: 1 }));
        assert_eq!(st.get(&id).unwrap().status, Status::Expired);
        // A locked vault (no current unlock) expires it too.
        let mut st2 = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        let id2 = submit(&mut st2, &mut cl, A, "v1", "s", U, 1).unwrap();
        st2.expire_stale(|_| None);
        assert_eq!(st2.get(&id2).unwrap().status, Status::Expired);
        let t: String = c.query_row("SELECT title FROM entries WHERE id = ?1", [&e], |r| r.get(0)).unwrap();
        assert_eq!(t, "a");
    }

    #[test]
    fn apply_partial_reports_skipped() {
        let (c, mut cl, e) = setup();
        let e2 = entry(&c, "b");
        let mut st = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &json!({ "ops": [
            { "op": "rename_entry", "entry_id": e, "title": "A2" },
            { "op": "rename_entry", "entry_id": e2, "title": "B2" },
        ]}))
        .unwrap();
        let id = submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
        entries::soft_delete(&c, &e, db::now_unix()).unwrap();
        let ops = st.get(&id).unwrap().ops.clone();
        let r = changeset::apply(&c, &ops, &[0, 1], db::now_unix()).unwrap();
        st.record_apply(&id, r);
        let s = status(&st, A, &id).unwrap();
        assert_eq!(s["status"], "partially_applied");
        assert_eq!(s["applied"], json!([1]));
        assert_eq!(s["skipped"][0]["code"], "entry_in_trash");
    }

    #[test]
    fn status_of_other_clients_changeset_not_found() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        let id = submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
        assert_eq!(status(&st, B, &id).unwrap_err().0, mcp_codes::CHANGESET_NOT_FOUND);
        assert_eq!(status(&st, A, "nope").unwrap_err().0, mcp_codes::CHANGESET_NOT_FOUND);
        assert_eq!(status(&st, A, &id).unwrap()["status"], "pending");
    }

    #[test]
    fn undo_unavailable_after_lock() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        let id = submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
        let ops = st.get(&id).unwrap().ops.clone();
        st.record_apply(&id, changeset::apply(&c, &ops, &[0], db::now_unix()).unwrap());
        assert!(st.get(&id).unwrap().can_undo());
        st.expire_stale(|_| Some(U));
        assert!(st.get(&id).unwrap().can_undo(), "same unlock keeps undo");
        st.expire_stale(|_| None);
        assert!(!st.get(&id).unwrap().can_undo());
    }

    #[test]
    fn history_capped_at_20() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        for i in 0..25 {
            propose(&mut cl, A, "v1", &c, &rename(&e, &format!("t{i}"))).unwrap();
            let id = submit(&mut st, &mut cl, A, "v1", "s", U, i).unwrap();
            let ops = st.get(&id).unwrap().ops.clone();
            st.record_apply(&id, changeset::apply(&c, &ops, &[0], db::now_unix()).unwrap());
        }
        let h = st.history("v1");
        assert_eq!(h.len(), HISTORY_PER_VAULT);
        assert_eq!(h[0].created_at, 24, "newest first");
    }

    #[test]
    fn history_keeps_submission_order_within_one_second() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        let mut ids = Vec::new();
        for i in 0..HISTORY_PER_VAULT + 5 {
            propose(&mut cl, A, "v1", &c, &rename(&e, &format!("t{i}"))).unwrap();
            let id = submit(&mut st, &mut cl, A, "v1", "s", U, 7).unwrap();
            let ops = st.get(&id).unwrap().ops.clone();
            st.record_apply(&id, changeset::apply(&c, &ops, &[0], db::now_unix()).unwrap());
            ids.push(id);
        }
        let h: Vec<&str> = st.history("v1").iter().map(|c| c.id.as_str()).collect();
        let want: Vec<&str> = ids.iter().rev().take(HISTORY_PER_VAULT).map(String::as_str).collect();
        assert_eq!(h, want, "newest submitted first, oldest trimmed");
    }

    #[test]
    fn rejected_and_expired_sets_are_bounded_per_vault() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        let mut last = String::new();
        for i in 0..TERMINAL_PER_VAULT + 5 {
            propose(&mut cl, A, "v1", &c, &rename(&e, &format!("t{i}"))).unwrap();
            last = submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
            st.get_mut(&last).unwrap().status = if i % 2 == 0 { Status::Rejected } else { Status::Expired };
        }
        // The next submit trims before inserting.
        propose(&mut cl, A, "v1", &c, &rename(&e, "next")).unwrap();
        submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
        let done = st.by_id.values().filter(|c| matches!(c.status, Status::Rejected | Status::Expired)).count();
        assert!(done < TERMINAL_PER_VAULT, "{done} terminal sets kept");
        assert!(st.get(&last).is_some(), "the newest terminal set is kept");
    }

    #[test]
    fn claimed_apply_blocks_second_apply_reject_and_expiry() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        let id = submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
        assert!(st.claim_apply(&id).is_ok());
        assert_eq!(st.claim_apply(&id).err(), Some("not_pending"), "a second apply is refused");
        assert_eq!(st.reject(&id).err(), Some("not_pending"));
        assert!(st.pending_ids().is_empty(), "a claimed set is not offered for review");
        st.expire_stale(|_| None);
        assert_eq!(st.get(&id).unwrap().status, Status::Pending, "expiry leaves a claimed set alone");
        assert_eq!(status(&st, A, &id).unwrap()["status"], "pending");
        // The write failed before touching the vault: the claim goes back.
        st.release(&id);
        assert_eq!(st.pending_ids(), vec![id.clone()]);
        st.expire_stale(|_| None);
        assert_eq!(st.get(&id).unwrap().status, Status::Expired);
        assert_eq!(st.claim_apply(&id).err(), Some("expired"));
        assert_eq!(st.claim_apply("nope").err(), Some("not_found"));
    }

    #[test]
    fn access_revoked_during_a_failed_apply_expires_the_set() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        let id = submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
        assert!(st.claim_apply(&id).is_ok());
        st.expire_vault("v1");
        assert_eq!(st.get(&id).unwrap().status, Status::Pending, "the running apply still owns the set");
        st.release(&id);
        assert_eq!(st.get(&id).unwrap().status, Status::Expired, "nothing was written: the revoke wins");
        assert!(st.pending_ids().is_empty());
        assert_eq!(st.claim_apply(&id).err(), Some("expired"));
    }

    #[test]
    fn claimed_apply_settles_on_record_and_undo_claims_once() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        let id = submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
        let ops = st.claim_apply(&id).unwrap().ops.clone();
        st.record_apply(&id, changeset::apply(&c, &ops, &[0], db::now_unix()).unwrap());
        assert_eq!(st.get(&id).unwrap().status, Status::Applied);
        assert_eq!(st.claim_apply(&id).err(), Some("not_pending"));
        assert!(st.claim_undo(&id).is_ok());
        assert_eq!(st.claim_undo(&id).err(), Some("cannot_undo"), "a second undo is refused");
        st.expire_stale(|_| None);
        st.release(&id);
        assert!(st.get(&id).unwrap().can_undo(), "expiry skipped the claimed set; undo data kept");
        assert!(st.claim_undo(&id).is_ok());
        st.record_undo(&id);
        assert!(st.get(&id).unwrap().undone);
        assert_eq!(st.claim_undo(&id).err(), Some("cannot_undo"));
    }

    #[test]
    fn flag_off_drops_pending_and_drafts() {
        let (c, mut cl, e) = setup();
        let mut st = ChangesetStore::default();
        propose(&mut cl, A, "v1", &c, &rename(&e, "x")).unwrap();
        let id = submit(&mut st, &mut cl, A, "v1", "s", U, 1).unwrap();
        propose(&mut cl, B, "v1", &c, &rename(&e, "y")).unwrap();
        st.expire_vault("v1");
        cl.drop_drafts_for("v1");
        assert_eq!(st.get(&id).unwrap().status, Status::Expired);
        assert!(!cl.get(B).unwrap().drafts.contains_key("v1"));
    }

    #[test]
    fn propose_rejects_empty_trash_op() {
        let (c, mut cl, e) = setup();
        let r = propose(&mut cl, A, "v1", &c, &json!({ "ops": [
            { "op": "empty_trash" },
            { "op": "rename_entry", "entry_id": e, "title": "ok" },
        ]}))
        .unwrap();
        assert_eq!(r["results"][0]["ok"], false);
        assert_eq!(r["results"][0]["code"], mcp_codes::INVALID_OP);
        assert_eq!(r["results"][1]["ok"], true);
        assert_eq!(r["draft_len"], 1);
    }

    #[test]
    fn propose_over_cap_is_too_large() {
        let (c, mut cl, e) = setup();
        let ops: Vec<Value> = (0..MAX_OPS + 1).map(|i| json!({ "op": "rename_entry", "entry_id": e, "title": format!("t{i}") })).collect();
        let err = propose(&mut cl, A, "v1", &c, &json!({ "ops": ops })).unwrap_err();
        assert_eq!(err.0, codes::TOO_LARGE);
        assert!(cl.get(A).unwrap().drafts.get("v1").is_none_or(|d| d.is_empty()));
    }
}
