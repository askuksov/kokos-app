//! `entry_passkeys`: passkeys stored with a login entry.
//!
//! A passkey belongs to exactly one login. Trashing the login hides its
//! passkeys from every lookup (they come back when it is restored); deleting
//! it for good removes them (`ON DELETE CASCADE`). The private key and the
//! PRF secret are read only through `private_key` and `prf_secret`, which
//! return them zeroized on drop; every other read returns `PasskeyMeta`,
//! which has no key material.
//!
//! A site can say through the WebAuthn Signal API that it no longer knows a
//! passkey (`hide_unknown`, `sync_accepted`). Such a passkey is hidden, not
//! deleted: it is offered nowhere, and it comes back when the site lists it
//! again or the user restores it (`set_hidden`).

use std::collections::HashSet;

use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroizing;

use super::{is_supported_alg, normalize_rp_id, public_of, MAX_CREDENTIAL_ID_LEN, PRF_SECRET_LEN};
use crate::error::{Result, VaultError};

/// Longest `user.id` (WebAuthn caps it at 64 bytes).
pub const MAX_USER_HANDLE_LEN: usize = 64;

/// Longest stored name (rp name, user name, display name), in bytes.
pub const MAX_NAME_LEN: usize = 1024;

/// A stored passkey without its private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyMeta {
    pub id: String,
    pub entry_id: String,
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: Option<Vec<u8>>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub algorithm: i64,
    pub discoverable: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    /// When the site said it no longer knows this passkey; `None` = shown.
    pub hidden_at: Option<i64>,
}

/// A passkey to store: a new one from `make_credential`, or one from an import.
pub struct NewPasskey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: Option<Vec<u8>>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub algorithm: i64,
    /// PKCS#8 DER.
    pub private_key: Zeroizing<Vec<u8>>,
    /// The PRF secret (`PRF_SECRET_LEN` bytes); `None` = the passkey has no
    /// PRF (made before Kokos supported it, or imported without one).
    pub prf_secret: Option<Zeroizing<Vec<u8>>>,
    pub discoverable: bool,
    /// When it was made; `None` = now (imports keep the source's date).
    pub created_at: Option<i64>,
    /// Hidden by a site's signal (copies and exports keep it).
    pub hidden_at: Option<i64>,
}

const META_COLUMNS: &str = "p.id, p.entry_id, p.credential_id, p.rp_id, p.rp_name, p.user_handle, p.user_name,
     p.user_display_name, p.algorithm, p.discoverable, p.created_at, p.last_used_at, p.hidden_at";

fn map_meta(r: &rusqlite::Row) -> rusqlite::Result<PasskeyMeta> {
    Ok(PasskeyMeta {
        id: r.get(0)?,
        entry_id: r.get(1)?,
        credential_id: r.get(2)?,
        rp_id: r.get(3)?,
        rp_name: r.get(4)?,
        user_handle: r.get(5)?,
        user_name: r.get(6)?,
        user_display_name: r.get(7)?,
        algorithm: r.get(8)?,
        discoverable: r.get::<_, i64>(9)? != 0,
        created_at: r.get(10)?,
        last_used_at: r.get(11)?,
        hidden_at: r.get(12)?,
    })
}

fn name_ok(v: &Option<String>) -> bool {
    v.as_ref().is_none_or(|s| s.len() <= MAX_NAME_LEN)
}

/// The normalized rpId of a passkey Kokos can store and use: ES256 or EdDSA
/// with a key of that algorithm that parses, a PRF secret of the right length
/// if any, a valid rpId, ids and names within bounds. `None` otherwise.
pub(crate) fn usable_rp_id(p: &NewPasskey) -> Option<String> {
    let valid = is_supported_alg(p.algorithm)
        && public_of(p.algorithm, &p.private_key).is_ok()
        && p.prf_secret.as_ref().is_none_or(|s| s.len() == PRF_SECRET_LEN)
        && !p.credential_id.is_empty()
        && p.credential_id.len() <= MAX_CREDENTIAL_ID_LEN
        && p.user_handle.as_ref().is_none_or(|h| h.len() <= MAX_USER_HANDLE_LEN)
        && name_ok(&p.rp_name)
        && name_ok(&p.user_name)
        && name_ok(&p.user_display_name);
    if !valid {
        return None;
    }
    normalize_rp_id(&p.rp_id)
}

/// Stores `p` with the live login `entry_id`. `Ok(None)` when a live entry of
/// this vault already holds a passkey with the same rpId and credential id (an
/// import seen twice, a copy brought back): nothing is written then. A holder
/// in the Trash gives the same passkey up instead, so the only usable copy never
/// goes away with it; a different key under the same id stays untouched there,
/// and the answer is `Ok(None)` too.
///
/// `PasskeyInvalid` when the entry is not a live login, the algorithm is not
/// ES256 or EdDSA, the key does not parse, the PRF secret has the wrong
/// length, or an id or name is out of bounds;
/// `EntryNotFound` when there is no such entry.
pub fn insert(conn: &Connection, entry_id: &str, p: &NewPasskey, now: i64) -> Result<Option<String>> {
    let entry: Option<(String, i64)> = conn
        .query_row("SELECT entry_type, is_deleted FROM entries WHERE id = ?1", [entry_id], |r| {
            Ok((r.get(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0)))
        })
        .optional()?;
    let (entry_type, deleted) = entry.ok_or(VaultError::EntryNotFound)?;
    if entry_type != "login" || deleted != 0 {
        return Err(VaultError::PasskeyInvalid);
    }
    let rp_id = usable_rp_id(p).ok_or(VaultError::PasskeyInvalid)?;
    conn.execute(
        "DELETE FROM entry_passkeys WHERE rp_id = ?1 AND credential_id = ?2 AND private_key = ?3
           AND entry_id IN (SELECT id FROM entries WHERE COALESCE(is_deleted, 0) <> 0)",
        params![rp_id, p.credential_id, p.private_key.as_slice()],
    )?;
    let id = uuid::Uuid::new_v4().to_string();
    let n = conn.execute(
        "INSERT INTO entry_passkeys (id, entry_id, credential_id, rp_id, rp_name, user_handle, user_name,
             user_display_name, algorithm, private_key, sign_count, discoverable, created_at, hidden_at, prf_secret)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?12, ?13, ?14)
         ON CONFLICT (rp_id, credential_id) DO NOTHING",
        params![
            id,
            entry_id,
            p.credential_id,
            rp_id,
            p.rp_name,
            p.user_handle,
            p.user_name,
            p.user_display_name,
            p.algorithm,
            p.private_key.as_slice(),
            p.discoverable as i64,
            p.created_at.unwrap_or(now),
            p.hidden_at,
            p.prf_secret.as_ref().map(|s| s.as_slice()),
        ],
    )?;
    Ok((n > 0).then_some(id))
}

/// Passkeys of one entry (trashed or not), oldest first.
pub fn list_for_entry(conn: &Connection, entry_id: &str) -> Result<Vec<PasskeyMeta>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {META_COLUMNS} FROM entry_passkeys p WHERE p.entry_id = ?1 ORDER BY p.created_at, p.rowid"
    ))?;
    let rows = stmt.query_map([entry_id], map_meta)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Passkeys for `rp_id` on live (not trashed) entries that are not hidden,
/// most recently used first. `rp_id` must already be normalized
/// (`check_rp_id`).
pub fn list_for_rp(conn: &Connection, rp_id: &str) -> Result<Vec<PasskeyMeta>> {
    Ok(list_for_rp_all(conn, rp_id)?.into_iter().filter(|p| p.hidden_at.is_none()).collect())
}

/// `list_for_rp` with the hidden passkeys too.
fn list_for_rp_all(conn: &Connection, rp_id: &str) -> Result<Vec<PasskeyMeta>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {META_COLUMNS} FROM entry_passkeys p JOIN entries e ON e.id = p.entry_id
         WHERE p.rp_id = ?1 AND COALESCE(e.is_deleted, 0) = 0
         ORDER BY COALESCE(p.last_used_at, p.created_at) DESC, p.rowid"
    ))?;
    let rows = stmt.query_map([rp_id], map_meta)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// `list_for_rp` narrowed to `allow` (a request's `allowCredentials`); an
/// empty `allow` keeps only discoverable passkeys, as for a username-less
/// sign-in.
pub fn matching(conn: &Connection, rp_id: &str, allow: &[Vec<u8>]) -> Result<Vec<PasskeyMeta>> {
    let all = list_for_rp(conn, rp_id)?;
    Ok(if allow.is_empty() {
        all.into_iter().filter(|p| p.discoverable).collect()
    } else {
        all.into_iter().filter(|p| allow.contains(&p.credential_id)).collect()
    })
}

/// True when a live entry already holds one of `ids` for `rp_id` (a
/// request's `excludeCredentials`), hidden or not: the site names it, so it
/// still knows it.
pub fn holds_any(conn: &Connection, rp_id: &str, ids: &[Vec<u8>]) -> Result<bool> {
    if ids.is_empty() {
        return Ok(false);
    }
    Ok(list_for_rp_all(conn, rp_id)?.iter().any(|p| ids.contains(&p.credential_id)))
}

/// One passkey by id, trashed entry or not.
pub fn get(conn: &Connection, id: &str) -> Result<Option<PasskeyMeta>> {
    Ok(conn
        .query_row(&format!("SELECT {META_COLUMNS} FROM entry_passkeys p WHERE p.id = ?1"), [id], map_meta)
        .optional()?)
}

/// The PKCS#8 private key of a passkey on a live entry.
pub fn private_key(conn: &Connection, id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    Ok(conn
        .query_row(
            "SELECT p.private_key FROM entry_passkeys p JOIN entries e ON e.id = p.entry_id
             WHERE p.id = ?1 AND COALESCE(e.is_deleted, 0) = 0",
            [id],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .map(Zeroizing::new))
}

/// The PRF secret of a passkey on a live entry; `None` when there is no such
/// passkey or it has no PRF. A stored value of another length than
/// `PRF_SECRET_LEN` (a vault not written by Kokos) counts as none.
pub fn prf_secret(conn: &Connection, id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    Ok(conn
        .query_row(
            "SELECT p.prf_secret FROM entry_passkeys p JOIN entries e ON e.id = p.entry_id
             WHERE p.id = ?1 AND COALESCE(e.is_deleted, 0) = 0",
            [id],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten()
        .map(Zeroizing::new)
        .filter(|s| s.len() == PRF_SECRET_LEN))
}

/// Deletes the passkeys of live entries for the same account (`rp_id` and
/// user handle): a new registration replaces them. Returns how many went.
pub fn delete_same_account(conn: &Connection, rp_id: &str, user_handle: &[u8]) -> Result<usize> {
    if user_handle.is_empty() {
        return Ok(0);
    }
    Ok(conn.execute(
        "DELETE FROM entry_passkeys WHERE rp_id = ?1 AND user_handle = ?2
           AND entry_id IN (SELECT id FROM entries WHERE COALESCE(is_deleted, 0) = 0)",
        params![rp_id, user_handle],
    )?)
}

/// True when a live entry already holds exactly this passkey: the same rpId,
/// credential id and private key.
pub fn holds_same(conn: &Connection, rp_id: &str, credential_id: &[u8], private_key: &[u8]) -> Result<bool> {
    let Some(rp_id) = normalize_rp_id(rp_id) else { return Ok(false) };
    let held: Option<Zeroizing<Vec<u8>>> = conn
        .query_row(
            "SELECT p.private_key FROM entry_passkeys p JOIN entries e ON e.id = p.entry_id
             WHERE p.rp_id = ?1 AND p.credential_id = ?2 AND COALESCE(e.is_deleted, 0) = 0",
            params![rp_id, credential_id],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .map(Zeroizing::new);
    Ok(held.is_some_and(|k| k.as_slice() == private_key))
}

/// Records a sign-in. The signature counter is not touched: it stays 0.
pub fn touch(conn: &Connection, id: &str, now: i64) -> Result<bool> {
    Ok(conn.execute("UPDATE entry_passkeys SET last_used_at = ?1 WHERE id = ?2", params![now, id])? > 0)
}

/// Hides a passkey (`Some(when)`) or shows it again (`None`). Returns whether
/// it exists.
pub fn set_hidden(conn: &Connection, id: &str, hidden_at: Option<i64>) -> Result<bool> {
    Ok(conn.execute("UPDATE entry_passkeys SET hidden_at = ?1 WHERE id = ?2", params![hidden_at, id])? > 0)
}

/// What a Signal API call changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SignalOutcome {
    pub hidden: usize,
    pub restored: usize,
    pub renamed: usize,
}

impl SignalOutcome {
    pub fn changed(&self) -> bool {
        self.hidden + self.restored + self.renamed > 0
    }
}

/// `signalUnknownCredential`: the site no longer knows this passkey. Hides it
/// on live entries. `rp_id` must already be normalized.
pub fn hide_unknown(conn: &Connection, rp_id: &str, credential_id: &[u8], now: i64) -> Result<SignalOutcome> {
    if credential_id.is_empty() {
        return Ok(SignalOutcome::default());
    }
    let hidden = conn.execute(
        "UPDATE entry_passkeys SET hidden_at = ?3
         WHERE rp_id = ?1 AND credential_id = ?2 AND hidden_at IS NULL
           AND entry_id IN (SELECT id FROM entries WHERE COALESCE(is_deleted, 0) = 0)",
        params![rp_id, credential_id, now],
    )?;
    Ok(SignalOutcome { hidden, ..Default::default() })
}

/// `signalAllAcceptedCredentials`: `accepted` is every passkey the site still
/// knows for the account `user_handle`. The account's other passkeys on live
/// entries are hidden, and hidden ones the site lists again come back.
/// `rp_id` must already be normalized.
pub fn sync_accepted(
    conn: &Connection,
    rp_id: &str,
    user_handle: &[u8],
    accepted: &[Vec<u8>],
    now: i64,
) -> Result<SignalOutcome> {
    let mut out = SignalOutcome::default();
    if user_handle.is_empty() {
        return Ok(out);
    }
    let rows: Vec<(String, Vec<u8>, Option<i64>)> = {
        let mut stmt = conn.prepare(
            "SELECT p.id, p.credential_id, p.hidden_at FROM entry_passkeys p JOIN entries e ON e.id = p.entry_id
             WHERE p.rp_id = ?1 AND p.user_handle = ?2 AND COALESCE(e.is_deleted, 0) = 0",
        )?;
        let rows = stmt.query_map(params![rp_id, user_handle], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for (id, cred, hidden_at) in rows {
        let listed = accepted.contains(&cred);
        if listed && hidden_at.is_some() {
            out.restored += usize::from(set_hidden(conn, &id, None)?);
        } else if !listed && hidden_at.is_none() {
            out.hidden += usize::from(set_hidden(conn, &id, Some(now))?);
        }
    }
    Ok(out)
}

/// `signalCurrentUserDetails`: the account's current name and display name.
/// Empty values keep what is stored. `rp_id` must already be normalized.
pub fn update_user_details(
    conn: &Connection,
    rp_id: &str,
    user_handle: &[u8],
    name: &str,
    display_name: &str,
) -> Result<SignalOutcome> {
    if user_handle.is_empty() || name.len() > MAX_NAME_LEN || display_name.len() > MAX_NAME_LEN {
        return Ok(SignalOutcome::default());
    }
    let renamed = conn.execute(
        "UPDATE entry_passkeys
         SET user_name = COALESCE(NULLIF(?3, ''), user_name),
             user_display_name = COALESCE(NULLIF(?4, ''), user_display_name)
         WHERE rp_id = ?1 AND user_handle = ?2
           AND entry_id IN (SELECT id FROM entries WHERE COALESCE(is_deleted, 0) = 0)
           AND (COALESCE(user_name, '') <> COALESCE(NULLIF(?3, ''), user_name, '')
             OR COALESCE(user_display_name, '') <> COALESCE(NULLIF(?4, ''), user_display_name, ''))",
        params![rp_id, user_handle, name, display_name],
    )?;
    Ok(SignalOutcome { renamed, ..Default::default() })
}

/// Deletes one passkey for good.
pub fn delete(conn: &Connection, id: &str) -> Result<bool> {
    Ok(conn.execute("DELETE FROM entry_passkeys WHERE id = ?1", [id])? > 0)
}

/// Whether the entry has at least one passkey.
pub fn has_passkey(conn: &Connection, entry_id: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM entry_passkeys WHERE entry_id = ?1)",
        [entry_id],
        |r| r.get(0),
    )?)
}

/// Ids of every entry that has a passkey, for list badges.
pub fn entries_with_passkeys(conn: &Connection) -> Result<HashSet<String>> {
    let mut stmt = conn.prepare("SELECT DISTINCT entry_id FROM entry_passkeys")?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// A stored passkey's secrets: the PKCS#8 private key and the PRF secret.
pub(crate) struct Secrets {
    pub private_key: Zeroizing<Vec<u8>>,
    pub prf_secret: Option<Zeroizing<Vec<u8>>>,
}

/// Every passkey of one entry with its secrets, for copying or export.
pub(crate) fn full_for_entry(conn: &Connection, entry_id: &str) -> Result<Vec<(PasskeyMeta, Secrets)>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {META_COLUMNS}, p.private_key, p.prf_secret FROM entry_passkeys p WHERE p.entry_id = ?1
         ORDER BY p.created_at, p.rowid"
    ))?;
    let rows = stmt.query_map([entry_id], |r| {
        let secrets = Secrets {
            private_key: Zeroizing::new(r.get::<_, Vec<u8>>(13)?),
            prf_secret: r.get::<_, Option<Vec<u8>>>(14)?.map(Zeroizing::new),
        };
        Ok((map_meta(r)?, secrets))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

impl NewPasskey {
    /// A copy of a stored passkey, keeping its creation date.
    pub(crate) fn from_stored(meta: &PasskeyMeta, secrets: Secrets) -> Self {
        NewPasskey {
            credential_id: meta.credential_id.clone(),
            rp_id: meta.rp_id.clone(),
            rp_name: meta.rp_name.clone(),
            user_handle: meta.user_handle.clone(),
            user_name: meta.user_name.clone(),
            user_display_name: meta.user_display_name.clone(),
            algorithm: meta.algorithm,
            private_key: secrets.private_key,
            prf_secret: secrets.prf_secret,
            discoverable: meta.discoverable,
            created_at: Some(meta.created_at),
            hidden_at: meta.hidden_at,
        }
    }
}
