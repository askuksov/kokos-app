//! Container operations: create, open, save, change password/key file.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::crypto::{self, Argon2Params, KEY_LEN};
use crate::db;
use crate::error::{Result, VaultError};
use crate::format::atomic;
use crate::format::header::{check_hint_len, Header, CURRENT_VERSION, FLAG_KEYFILE};
use crate::keyfile::key_material;

pub struct OpenVault {
    pub conn: Connection,
    pub header: Header,
    pub path: PathBuf,
    pub key: Zeroizing<[u8; KEY_LEN]>,
    pub migrated: bool,
    /// Schema version the file on disk had when `open` migrated it (`Some`
    /// for the whole session, even after the first save), `None` if `open`
    /// did not migrate. A legacy container without a version counts as 1.
    pub migrated_from: Option<u32>,
    /// Whether this session already took the pre-migration copy. Per
    /// `OpenVault`, not per file: a stale `.bak` from an earlier session must
    /// not stop a new migration cycle from taking a fresh one.
    backup_taken: bool,
    /// `conn.total_changes()` right after the last successful write of the
    /// container; any row change since then makes `has_unsaved_changes` true.
    saved_changes: u64,
    /// Row changes made by `audit` since that write. Audit rows are not
    /// content, so `has_unsaved_changes` discounts them. A `Cell` so callers
    /// holding only `&OpenVault` can audit.
    audit_changes: std::cell::Cell<u64>,
}

/// Hand-written rather than `#[derive(Debug)]`: `zeroize::Zeroizing<Z>` itself
/// derives `Debug` (it forwards straight to `Z`'s own impl), so a derived
/// `Debug` on `OpenVault` would compile cleanly and print all 32 raw key
/// bytes in `key` on every `{:?}`, panic message and log line that touches
/// this struct. This impl exists solely to redact `key` and must never be
/// replaced by `#[derive(Debug)]` — that would silently start leaking the
/// key. `Connection`'s own `Debug` only prints its file path, so it is safe
/// to include as-is.
impl std::fmt::Debug for OpenVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenVault")
            .field("conn", &self.conn)
            .field("header", &self.header)
            .field("path", &self.path)
            .field("key", &"<redacted>")
            .field("migrated", &self.migrated)
            .field("migrated_from", &self.migrated_from)
            .field("backup_taken", &self.backup_taken)
            .finish()
    }
}

impl OpenVault {
    /// Where the pre-migration copy of the file goes (`<file>.bak-schema<N>`)
    /// when `open` migrated it; `None` otherwise. Named after the old schema
    /// so the transient `.bak` of a password change, or a later migration,
    /// never overwrites it.
    ///
    /// A name that would pass the usual 255-byte file name limit keeps the
    /// start of the vault's name, cut at a character boundary, so the copy
    /// can always be written (a plain `.bak` fit where this suffix may not).
    pub fn migration_backup_path(&self) -> Option<PathBuf> {
        self.migrated_from.map(|from| migration_backup_name(&self.path, from))
    }

    /// Ordering triple for the sync core (device_id + current revision +
    /// last_modified). Read after `save` to know what to push.
    pub fn sync_meta(&self) -> Result<crate::sync::SyncMeta> {
        let device = crate::db::get_device_id(&self.conn)?;
        let rev = crate::db::get_sync_revision(&self.conn)?;
        let modified: i64 = self.conn.query_row(
            "SELECT value FROM metadata WHERE key='last_modified'", [], |r| r.get::<_, String>(0),
        ).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        Ok(crate::sync::SyncMeta { rev, modified, device })
    }

    /// True when content rows changed in memory since the container was last
    /// written (a mutation whose `save` failed or never ran, or the migration
    /// and trash cleanup `open` does before the first write). Audit rows
    /// appended through `audit` do not count; ones appended straight through
    /// `audit::append` do, which errs towards a new revision.
    pub fn has_unsaved_changes(&self) -> bool {
        self.conn
            .total_changes()
            .wrapping_sub(self.saved_changes)
            .wrapping_sub(self.audit_changes.get())
            != 0
    }

    /// `audit::append` on this vault, with its row changes (the insert and
    /// the prune) kept out of `has_unsaved_changes`. Use this, not
    /// `audit::append`, for an open vault: an audit row left unsaved must not
    /// make the next lock look like a content edit and bump the revision.
    pub fn audit(&self, event: &str, detail: Option<&str>) -> Result<()> {
        let before = self.conn.total_changes();
        let result = crate::audit::append(&self.conn, event, detail);
        let delta = self.conn.total_changes().wrapping_sub(before);
        self.audit_changes.set(self.audit_changes.get().wrapping_add(delta));
        result
    }

    /// Runs `f`, which may write inside a transaction it rolls back (a dry
    /// run), without making the vault look edited: SQLite's
    /// `total_changes()` also counts rolled-back rows, so the delta is
    /// discounted the same way `audit` discounts its own rows. The whole
    /// delta is discounted exactly once: whatever a nested `dry_run` or
    /// `audit` inside `f` already discounted is replaced, not added again.
    pub fn dry_run<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        let before = self.conn.total_changes();
        let discounted = self.audit_changes.get();
        let out = f(&self.conn);
        let delta = self.conn.total_changes().wrapping_sub(before);
        self.audit_changes.set(discounted.wrapping_add(delta));
        out
    }

    fn mark_saved(&mut self) {
        self.saved_changes = self.conn.total_changes();
        self.audit_changes.set(0);
    }
}

pub enum KeyfileAction {
    Keep,
    Set(PathBuf),
    Remove,
}

pub fn create(
    path: &Path,
    password: &[u8],
    hint: &str,
    kdf: Argon2Params,
    keyfile: Option<&Path>,
) -> Result<OpenVault> {
    if path.exists() {
        return Err(VaultError::AlreadyExists);
    }
    check_hint_len(hint)?;
    kdf.validate_for_new()?;
    let salt = crypto::random_salt();
    let nonce = crypto::random_nonce();
    let material = key_material(password, keyfile)?;
    let key = crypto::derive_key(&material, &salt, kdf)?;

    let header = Header {
        version: CURRENT_VERSION,
        flags: if keyfile.is_some() { FLAG_KEYFILE } else { 0 },
        hint: hint.to_string(),
        kdf,
        salt,
        nonce,
    };

    let mut conn = db::create_fresh()?;
    // A new vault has no older card numbers to protect: the mark alone keeps
    // its first `open` from protecting one the user has since unprotected.
    crate::entries::protect_card_numbers(&conn)?;
    write_container(&mut conn, &header, &key, path)?;
    let saved_changes = conn.total_changes();
    Ok(OpenVault { conn, header, path: path.to_path_buf(), key, migrated: false, migrated_from: None, backup_taken: false, saved_changes, audit_changes: Default::default() })
}

/// Upper bound on a vault container accepted by `open`, checked BEFORE the
/// header is parsed (the file is untrusted until the AEAD tag verifies). The
/// container is the whole SQLite DB, attachments included, each capped at
/// `MAX_ATTACHMENT_SIZE` (10 MiB) with no count limit; opening holds the
/// decrypted container and the in-memory DB at once. 1 GiB leaves room
/// for ~100 max-size attachments (far beyond real use) while refusing a
/// crafted or runaway file that would otherwise be read fully into memory.
/// Writing is held to the same bound (`check_container_size`), so a save
/// never produces a file `open` refuses.
pub const MAX_VAULT_FILE_SIZE: u64 = 1024 * 1024 * 1024;

/// Reads a vault file with a hard size cap: one handle, a metadata pre-check
/// (cheap rejection) and a `take(MAX + 1)` read (the file may grow or lie
/// about its length after the check). Oversize maps to
/// `InvalidCredentialsOrCorrupt`, the same "damaged file" answer the UI
/// already shows for any container that cannot be opened.
fn read_vault_capped(path: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    if len > max {
        return Err(VaultError::InvalidCredentialsOrCorrupt);
    }
    let mut bytes = Vec::with_capacity(len as usize);
    f.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(VaultError::InvalidCredentialsOrCorrupt);
    }
    Ok(bytes)
}

pub fn open(path: &Path, password: &[u8], keyfile: Option<&Path>) -> Result<OpenVault> {
    // Decrypted in place below, so it is wiped like any other plaintext.
    let mut bytes = Zeroizing::new(read_vault_capped(path, MAX_VAULT_FILE_SIZE)?);
    let (header, offset) = Header::parse(&bytes)?;

    if header.requires_keyfile() && keyfile.is_none() {
        return Err(VaultError::KeyfileRequired);
    }
    header.kdf.validate()?;
    if !header.kdf.within_open_budget() {
        return Err(VaultError::KdfParamsTooExpensive);
    }

    let material = key_material(password, keyfile)?;
    let key = crypto::derive_key(&material, &header.salt, header.kdf)?;
    let plain = crypto::decrypt_in_place(&key, &header.nonce, &mut bytes[offset..])?;
    let conn = db::open_in_memory(plain)?;
    drop(bytes);
    let stored_version = db::migrate::stored_schema_version(&conn)?;
    let migrated = db::migrate::migrate(&conn)?;
    let migrated_from = migrated.then(|| stored_version.unwrap_or(1));
    crate::entries::protect_card_numbers(&conn)?;

    let retention = crate::trash::trash_auto_delete_days(&conn);
    crate::trash::auto_delete_old(&conn, retention)?;

    Ok(OpenVault { conn, header, path: path.to_path_buf(), key, migrated, migrated_from, backup_taken: false, saved_changes: 0, audit_changes: Default::default() })
}

/// Saves in the container's current header version: a v1 file stays v1 until
/// the user enables a key file. The header is always written with the
/// `KOKOS` magic, so the Go version cannot read a re-saved file; the only
/// rollback after a migration is the retained pre-migration copy
/// (`OpenVault::migration_backup_path`, `<file>.bak-schema<N>`).
///
/// `v.migrated` is true from the moment `open()` migrates a legacy container
/// in memory until the next successful `save()`/`save_opened()` (or
/// `change_password`). That copy is required before "the first save after a
/// schema migration" — this is the one and only place that moment is
/// observable, since the file on disk is untouched by `migrate()` itself (it
/// runs in memory at open time). Order matters: the backup must be taken
/// before `write_container` touches the file, and `migrated` must only be
/// cleared once that write actually succeeded — otherwise a failed write
/// would falsely mark the vault as backed up.
///
/// The backup is taken at most once per `OpenVault` (`backup_taken`). A
/// failed write may still have landed on disk, so a retry in the same session
/// must not copy again: it would overwrite the good pre-migration copy with
/// the already-migrated file. A copy left over from an earlier session,
/// though, is stale and gets replaced by this cycle's pre-migration copy.
///
/// A vault too large to be opened again is refused before anything is touched:
/// the file, its `.bak`, the revision and the unsaved-changes mark.
pub fn save(v: &mut OpenVault) -> Result<()> {
    save_within(v, MAX_VAULT_FILE_SIZE)
}

fn save_within(v: &mut OpenVault, max: u64) -> Result<()> {
    ensure_fits(v, max)?;
    v.conn.execute(
        "INSERT INTO metadata (key, value) VALUES ('last_modified', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [crate::db::now_unix().to_string()],
    )?;
    let next_rev = crate::db::get_sync_revision(&v.conn)?.saturating_add(1);
    crate::db::set_sync_revision(&v.conn, next_rev)?;
    backup_before_first_migrated_save(v)?;
    v.header.nonce = crypto::random_nonce();
    write_container(&mut v.conn, &v.header, &v.key, &v.path)?;
    v.migrated = false;
    v.mark_saved();
    Ok(())
}

/// Runs `f`, a bulk change (an import, a copy from another vault), and saves.
/// When either fails, the in-memory database goes back to exactly what it was
/// before `f`: rows, audit log, revision and the unsaved-changes mark. Without
/// that the rows would wait in memory for the next unrelated save, and a retry
/// would add them twice. Edits that were unsaved before `f` stay, unsaved.
///
/// The state is kept as an image, not as an open transaction: `f` opens its
/// own transactions, and serializing a database loaded with `deserialize` does
/// not see rows that are not committed yet. So the vault is in memory twice
/// while this runs, which is accepted: it is bounded by
/// `MAX_VAULT_FILE_SIZE`, imports are rare, and a smaller record of the change
/// could not bring back pruned audit rows or schema objects.
///
/// `migrated` only changes on success. `backup_taken` is kept after a failure:
/// the pre-migration copy is on disk either way, and a retry must not
/// overwrite it.
pub fn save_or_restore<T>(v: &mut OpenVault, f: impl FnOnce(&OpenVault) -> Result<T>) -> Result<T> {
    save_or_restore_within(v, f, MAX_VAULT_FILE_SIZE)
}

fn save_or_restore_within<T>(v: &mut OpenVault, f: impl FnOnce(&OpenVault) -> Result<T>, max: u64) -> Result<T> {
    let total = v.conn.total_changes();
    let unsaved = total.wrapping_sub(v.saved_changes);
    let audit_changes = v.audit_changes.get();
    let image = db::serialize(&mut v.conn)?;

    let result = f(v).and_then(|out| save_within(v, max).map(|()| out));
    // `total_changes` also counts rolled back rows: unchanged means untouched.
    if result.is_err() && v.conn.total_changes() != total {
        // Only an allocation failure lands in `Err`; the change then stays in
        // memory, unsaved, and the caller still gets the original error.
        if let Ok(conn) = db::open_in_memory(&image) {
            // The new connection counts its changes from its own start.
            v.saved_changes = conn.total_changes().wrapping_sub(unsaved);
            v.audit_changes.set(audit_changes);
            v.conn = conn;
        }
    }
    result
}

/// Refuses a container `open` would not read back. The limit counts the whole
/// file: header, database image and AEAD tag.
fn check_container_size(header_len: usize, image_len: u64, max: u64) -> Result<()> {
    let total = image_len.saturating_add((header_len + crypto::TAG_LEN) as u64);
    if total > max {
        return Err(VaultError::VaultTooLarge);
    }
    Ok(())
}

/// `check_container_size` ahead of a save, from the page count alone. The
/// exact check on the serialized image follows in `encode_container`.
fn ensure_fits(v: &OpenVault, max: u64) -> Result<()> {
    let mut head = Vec::new();
    v.header.write(&mut head);
    let image = crate::attachments::db_image_bytes(&v.conn)?;
    check_container_size(head.len(), u64::try_from(image).unwrap_or(0), max)
}

/// `<file>.bak-schema<from>`, the file name's own bytes plus the suffix.
/// Past `MAX_FILE_NAME_BYTES` the name is cut and a short hash of the whole
/// original name keeps it apart from other vaults sharing the same start;
/// the suffix always makes it differ from the vault's own name.
fn migration_backup_name(path: &Path, from: u32) -> PathBuf {
    use sha2::{Digest, Sha256};
    const MAX_FILE_NAME_BYTES: usize = 255;
    let suffix = format!(".bak-schema{from}");
    let name = path.file_name().unwrap_or_default();
    if name.as_encoded_bytes().len() + suffix.len() <= MAX_FILE_NAME_BYTES {
        let mut bak = name.to_owned();
        bak.push(&suffix);
        return path.with_file_name(bak);
    }
    let digest = Sha256::digest(name.as_encoded_bytes());
    let tag: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
    let tail = format!("-{tag}{suffix}");
    let lossy = name.to_string_lossy();
    let mut cut = lossy.len().min(MAX_FILE_NAME_BYTES.saturating_sub(tail.len()));
    while !lossy.is_char_boundary(cut) {
        cut -= 1;
    }
    path.with_file_name(format!("{}{tail}", &lossy[..cut]))
}

/// Takes the pre-migration copy once per session; see `save`.
fn backup_before_first_migrated_save(v: &mut OpenVault) -> Result<()> {
    if v.migrated && !v.backup_taken {
        let bak = v.migration_backup_path().unwrap_or_else(|| atomic::backup_path(&v.path));
        atomic::backup_to(&v.path, &bak)?;
        v.backup_taken = true;
    }
    Ok(())
}

/// All-or-nothing: every fallible step (resolving the key file, deriving the
/// new key) runs against **local** values first. `v` is only touched after
/// the new file has actually been written to disk, so a failure at any point
/// — an unreadable key file, a bad KDF param, a disk error — leaves `v`
/// byte-for-byte as it was on entry: still usable with the old credentials,
/// safe to retry, and safe for an autosave to pick up via `save()`.
///
/// Do not reorder this back to mutating `v.header`/`v.key` up front "for
/// simplicity" — that was the exact shape of a critical bug:
/// a failed keyfile read left the in-memory header rotated to a new
/// salt/version while `v.key` still held the *old* key, and the next `save()`
/// silently wrote a file that no password or key file could ever decrypt
/// again.
///
/// The container is encoded before the transient `.bak` is taken, so a refused
/// one leaves no `.bak` behind. Once the new file is written the change has
/// happened, so a `.bak` that cannot be removed is not an error: its path is
/// returned for the caller to warn about, because that copy still opens with
/// the old credentials.
pub fn change_password(
    v: &mut OpenVault,
    new_password: &[u8],
    new_hint: Option<&str>,
    keyfile: KeyfileAction,
) -> Result<Option<PathBuf>> {
    let keyfile_path: Option<PathBuf> = match keyfile {
        KeyfileAction::Keep if v.header.requires_keyfile() => {
            return Err(VaultError::KeyfileRequired)
        }
        KeyfileAction::Keep => None,
        KeyfileAction::Set(p) => Some(p),
        KeyfileAction::Remove => None,
    };

    if let Some(h) = new_hint {
        check_hint_len(h)?;
    }

    let uses_keyfile = keyfile_path.is_some();
    let mut new_header = v.header.clone();
    new_header.salt = crypto::random_salt();
    new_header.nonce = crypto::random_nonce();
    new_header.flags = if uses_keyfile { FLAG_KEYFILE } else { 0 };
    if uses_keyfile {
        new_header.version = CURRENT_VERSION;
    }
    if let Some(h) = new_hint {
        new_header.hint = h.to_string();
    }

    let material = key_material(new_password, keyfile_path.as_deref())?;
    let new_key = crypto::derive_key(&material, &new_header.salt, new_header.kdf)?;

    let container = encode_container(&mut v.conn, &new_header, &new_key, MAX_VAULT_FILE_SIZE)?;
    // A migrated vault's first write may be this one: keep its pre-migration
    // copy apart from the transient `.bak` removed below.
    backup_before_first_migrated_save(v)?;
    atomic::backup(&v.path)?;
    atomic::write_atomic(&v.path, &container)?;
    let stale_backup = atomic::remove_backup(&v.path).err().map(|_| atomic::backup_path(&v.path));

    v.header = new_header;
    v.key = new_key;
    v.mark_saved();
    // The migrated DB is now on disk and its transient `.bak` is gone; a later
    // save must not take a "pre-migration" backup of this file.
    v.migrated = false;
    Ok(stale_backup)
}

/// Rewrite ONLY the plaintext header hint. `hint == ""` removes it.
///
/// Deliberately cheap: unlike `change_password` this derives no key and
/// rotates no salt. It re-writes the container under the vault's EXISTING
/// key (with a fresh nonce, via `save`), so a hint edit costs an ordinary
/// save instead of a full Argon2 re-derivation — and a key-file vault does
/// not have to re-supply its key file, because `key_material` is never
/// called.
///
/// Persisted through `save`, NOT `save_opened`. `save_opened` exists to skip
/// the `last_modified`/`sync_revision` bump so that a plain open cannot win
/// LWW; a hint edit is a real user modification, and leaving the revision
/// unchanged would let a later cloud pull treat this device as stale and
/// silently revert the hint.
///
/// All-or-nothing on the in-memory header, mirroring `change_password`'s
/// ordering discipline: if the write fails, `v.header.hint` is restored, so a
/// later autosave cannot persist a hint whose own write already failed. The
/// revision bump that `save` performs before writing is not unwound — that is
/// `save`'s pre-existing behaviour on any failed save, not something this
/// function introduces.
pub fn set_hint(v: &mut OpenVault, hint: &str) -> Result<()> {
    check_hint_len(hint)?;
    let previous = std::mem::replace(&mut v.header.hint, hint.to_string());
    save(v).inspect_err(|_| {
        v.header.hint = previous;
    })
}

/// Verify a candidate master password (+ the current key file, if the vault
/// uses one) against an already-open vault WITHOUT re-keying: re-derive the key
/// from the same salt/KDF the vault was opened with and constant-time-compare
/// it to the live in-memory key. Gates credential rotation (add/replace/remove
/// key file, change master password) behind proof of the current password,
/// since an open session is otherwise the sole authorization. A key-file vault
/// needs the current key file too — the stored key mixes in SHA256(keyfile), so
/// the password alone can't reproduce it — hence the (password, keyfile) shape
/// mirrors `open`.
pub fn verify_password(v: &OpenVault, password: &[u8], keyfile: Option<&Path>) -> Result<bool> {
    let material = key_material(password, keyfile)?;
    let candidate = crypto::derive_key(&material, &v.header.salt, v.header.kdf)?;
    let equal = candidate
        .iter()
        .zip(v.key.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0;
    Ok(equal)
}

/// What `verify_password` needs, copied out of an open vault so the check
/// (Argon2, seconds) can run after the vault is given back: a caller holding
/// a shared session lock must not hold it that long.
pub struct PasswordCheck {
    salt: [u8; crypto::SALT_LEN],
    kdf: Argon2Params,
    key: Zeroizing<[u8; KEY_LEN]>,
    requires_keyfile: bool,
}

impl PasswordCheck {
    pub fn of(v: &OpenVault) -> Self {
        PasswordCheck {
            salt: v.header.salt,
            kdf: v.header.kdf,
            key: Zeroizing::new(*v.key),
            requires_keyfile: v.header.requires_keyfile(),
        }
    }

    /// Whether the vault also needs its key file, which this check does not
    /// take: a password alone never verifies such a vault.
    pub fn requires_keyfile(&self) -> bool {
        self.requires_keyfile
    }

    /// `verify_password` for a password-only vault; always false for one that
    /// needs a key file.
    pub fn verify(&self, password: &[u8]) -> Result<bool> {
        if self.requires_keyfile {
            return Ok(false);
        }
        let material = key_material(password, None)?;
        let candidate = crypto::derive_key(&material, &self.salt, self.kdf)?;
        Ok(candidate.iter().zip(self.key.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0)
    }
}

/// Persist an already-open vault WITHOUT recording a modification: unlike
/// `save`, it does NOT bump `metadata.last_modified` or `sync_revision`, so a
/// plain open (which only appends an "unlock" audit row) never makes this
/// device win LWW or trigger an auto-push. Still rotates the nonce and takes
/// the one-time pre-migration copy if this open migrated the schema.
pub fn save_opened(v: &mut OpenVault) -> Result<()> {
    ensure_fits(v, MAX_VAULT_FILE_SIZE)?;
    backup_before_first_migrated_save(v)?;
    v.header.nonce = crypto::random_nonce();
    write_container(&mut v.conn, &v.header, &v.key, &v.path)?;
    v.migrated = false;
    v.mark_saved();
    Ok(())
}

/// Appends a non-content audit row (e.g. "lock") and writes the vault. The
/// row alone is not a modification, so this is `save_opened` and the sync
/// revision stays put: bumping it on lock would let a stale local copy win
/// LWW over a newer remote one. Only when content changed since the last
/// write (a mutation whose own save failed) does it take a full `save`, so
/// that change gets a new revision and is pushed like any other edit.
///
/// Both steps run even if the audit append fails; its error is returned after
/// the write.
pub fn save_with_audit(v: &mut OpenVault, event: &str, detail: Option<&str>) -> Result<()> {
    let content_changed = v.has_unsaved_changes();
    let audited = v.audit(event, detail);
    if content_changed {
        save(v)?;
    } else {
        save_opened(v)?;
    }
    audited
}

fn write_container(conn: &mut Connection, header: &Header, key: &[u8; KEY_LEN], path: &Path) -> Result<()> {
    let container = encode_container(conn, header, key, MAX_VAULT_FILE_SIZE)?;
    atomic::write_atomic(path, &container)
}

/// The container's bytes: header, encrypted database image, tag. Encrypts in
/// place, so beside the live database there is only one buffer once SQLite's
/// own image is released.
fn encode_container(conn: &mut Connection, header: &Header, key: &[u8; KEY_LEN], max: u64) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    header.write(&mut head);
    let mut out = db::with_image(conn, |image| {
        check_container_size(head.len(), image.len() as u64, max)?;
        // Full capacity up front: growing would leave an unwiped copy of the
        // plaintext behind in the freed allocation.
        let mut out = Zeroizing::new(Vec::with_capacity(head.len() + image.len() + crypto::TAG_LEN));
        out.extend_from_slice(&head);
        out.extend_from_slice(image);
        Ok(out)
    })?;
    let tag = crypto::encrypt_in_place(key, &header.nonce, &mut out[head.len()..])?;
    out.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *out))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Argon2Params = Argon2Params { memory_kib: 19_456, time_cost: 2, parallelism: 1 };

    #[test]
    fn read_vault_capped_rejects_a_file_over_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.kokos");
        std::fs::write(&path, vec![0u8; 101]).unwrap();
        assert!(matches!(read_vault_capped(&path, 100), Err(VaultError::InvalidCredentialsOrCorrupt)));
        assert_eq!(read_vault_capped(&path, 101).unwrap().len(), 101);
    }

    #[test]
    fn container_size_boundary_is_the_whole_file() {
        let overhead = (80 + crypto::TAG_LEN) as u64;
        assert!(check_container_size(80, 1000, 1000 + overhead).is_ok());
        assert!(matches!(check_container_size(80, 1001, 1000 + overhead), Err(VaultError::VaultTooLarge)));
        assert!(check_container_size(80, MAX_VAULT_FILE_SIZE - overhead, MAX_VAULT_FILE_SIZE).is_ok());
        assert!(matches!(
            check_container_size(80, MAX_VAULT_FILE_SIZE - overhead + 1, MAX_VAULT_FILE_SIZE),
            Err(VaultError::VaultTooLarge)
        ));
        assert!(check_container_size(80, u64::MAX, MAX_VAULT_FILE_SIZE).is_err(), "no overflow");
    }

    /// What the write check lets through is exactly what the read check accepts.
    #[test]
    fn encode_and_read_agree_on_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "hint", FAST, None).unwrap();
        let len = std::fs::metadata(&path).unwrap().len();

        let bytes = encode_container(&mut v.conn, &v.header, &v.key, len).unwrap();
        assert_eq!(bytes.len() as u64, len);
        assert!(read_vault_capped(&path, len).is_ok());
        assert!(matches!(
            encode_container(&mut v.conn, &v.header, &v.key, len - 1),
            Err(VaultError::VaultTooLarge)
        ));
        assert!(read_vault_capped(&path, len - 1).is_err());
    }

    #[test]
    fn a_card_number_unprotected_in_a_new_vault_stays_unprotected_after_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        v.conn
            .execute_batch(
                "INSERT INTO entries (id, folder_id, title, is_favorite, is_deleted, created_at, updated_at, entry_type)
                 VALUES ('card', 'root', 'Visa', 0, 0, 1, 1, 'card');
                 INSERT INTO entry_fields (id, entry_id, template_id, name, value, is_protected, field_type, sort_order)
                 VALUES ('num', 'card', NULL, 'Card number', '4111111111111111', 0, 'text', 0);",
            )
            .unwrap();
        save(&mut v).unwrap();
        drop(v);

        let v = open(&path, b"pw", None).unwrap();
        let protected: i64 =
            v.conn.query_row("SELECT is_protected FROM entry_fields WHERE id = 'num'", [], |r| r.get(0)).unwrap();
        assert_eq!(protected, 0, "the user's choice survives the first reopen");
    }

    #[test]
    fn refused_save_touches_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        let on_disk = std::fs::read(&path).unwrap();
        let meta = v.sync_meta().unwrap();

        assert!(matches!(save_within(&mut v, on_disk.len() as u64 - 1), Err(VaultError::VaultTooLarge)));
        assert!(!v.has_unsaved_changes(), "a refusal is not an edit");
        assert_eq!(v.sync_meta().unwrap().rev, meta.rev);
        assert_eq!(std::fs::read(&path).unwrap(), on_disk);
        assert!(!atomic::backup_path(&path).exists());

        crate::db::set_meta(&v.conn, "edit", "1").unwrap();
        assert!(save_within(&mut v, on_disk.len() as u64 - 1).is_err());
        assert!(v.has_unsaved_changes(), "the edit is still unsaved");
        save(&mut v).unwrap();
        assert!(!v.has_unsaved_changes());
    }

    /// Every table's rows and the schema, to compare two states.
    fn dump(conn: &Connection) -> Vec<String> {
        let names: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let mut out: Vec<String> = Vec::new();
        for name in names.iter().map(String::as_str).chain(["sqlite_master"]) {
            let mut stmt = conn.prepare(&format!("SELECT * FROM \"{name}\"")).unwrap();
            let cols = stmt.column_count();
            let mut rows = stmt.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                let cells: Vec<String> =
                    (0..cols).map(|i| format!("{:?}", r.get::<_, rusqlite::types::Value>(i).unwrap())).collect();
                out.push(format!("{name}: {}", cells.join("|")));
            }
        }
        out.sort();
        out
    }

    /// Makes the next save fail: the final rename cannot replace a directory.
    fn block_saves(path: &Path) {
        std::fs::remove_file(path).unwrap();
        std::fs::create_dir(path).unwrap();
    }

    fn unblock_saves(path: &Path) {
        std::fs::remove_dir(path).unwrap();
    }

    fn json_import(v: &OpenVault) -> Result<u32> {
        let bundle = crate::portable::parse(
            r##"{"format":"kokos-export","version":1,"exported_at":1,"app_version":"0","fidelity":"mid","data":{
                "folders":[{"id":"f1","parent_id":"root","name":"Imported","sort_order":0,"created_at":1,"updated_at":1}],
                "tags":[{"id":"t1","name":"new-tag","color":"#ff0000"}],
                "templates":[],"relations":[],
                "entries":[{"id":"e1","folder_id":"f1","title":"Imported","entry_type":"login","notes":null,
                    "is_favorite":true,"created_at":1,"updated_at":1,"fields":[],"tags":["t1"],"history":[]}]}}"##,
        )?;
        let report = crate::portable::import(&v.conn, &bundle, 2)?;
        v.audit("imported", Some("json:1"))?;
        Ok(report.entries)
    }

    fn count(v: &OpenVault, sql: &str) -> i64 {
        v.conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn failed_save_undoes_the_import_and_a_retry_imports_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        save(&mut v).unwrap();
        v.audit("unlock", None).unwrap();
        let (before, meta) = (dump(&v.conn), v.sync_meta().unwrap());

        block_saves(&path);
        assert!(save_or_restore(&mut v, json_import).is_err());
        assert_eq!(dump(&v.conn), before, "entries, folders, tags, audit and metadata are as before");
        assert_eq!(v.sync_meta().unwrap(), meta, "the revision is as before");
        assert!(!v.has_unsaved_changes(), "only the audit row from before is unsaved");
        let fk = v.conn.execute("INSERT INTO entry_fields (id, entry_id, name) VALUES ('f', 'no-such', 'n')", []);
        assert!(fk.is_err(), "foreign keys stay enforced on the restored database");

        unblock_saves(&path);
        assert_eq!(save_or_restore(&mut v, json_import).unwrap(), 1);
        assert_eq!(v.sync_meta().unwrap().rev, meta.rev + 1);
        assert!(!v.has_unsaved_changes());
        drop(v);
        let v = open(&path, b"pw", None).unwrap();
        assert_eq!(count(&v, "SELECT count(*) FROM entries WHERE title = 'Imported'"), 1);
        assert_eq!(count(&v, "SELECT count(*) FROM audit_log WHERE event = 'imported'"), 1);
    }

    #[test]
    fn failed_import_save_keeps_an_earlier_unsaved_edit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        block_saves(&path);
        crate::folders::create(&v.conn, "Edited", None, 1).unwrap();
        assert!(save(&mut v).is_err());
        let before = dump(&v.conn);
        assert!(v.has_unsaved_changes());

        assert!(save_or_restore(&mut v, json_import).is_err());
        assert_eq!(dump(&v.conn), before);
        assert!(v.has_unsaved_changes(), "the edit still waits for a save");

        // Again on the restored connection, whose change counter restarted.
        assert!(save_or_restore(&mut v, json_import).is_err());
        assert_eq!(dump(&v.conn), before);
        assert!(v.has_unsaved_changes());

        unblock_saves(&path);
        let rev = v.sync_meta().unwrap().rev;
        save_with_audit(&mut v, "lock", None).unwrap();
        assert_eq!(v.sync_meta().unwrap().rev, rev + 1, "the edit gets its own revision");
        drop(v);
        let v = open(&path, b"pw", None).unwrap();
        assert_eq!(count(&v, "SELECT count(*) FROM folders WHERE name = 'Edited'"), 1);
        assert_eq!(count(&v, "SELECT count(*) FROM entries"), 0);
    }

    #[test]
    fn import_that_fails_halfway_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        let before = dump(&v.conn);
        let on_disk = std::fs::read(&path).unwrap();
        let result = save_or_restore(&mut v, |v| {
            crate::folders::create(&v.conn, "Half", None, 1)?;
            Err::<(), _>(VaultError::ImportUnsupported)
        });
        assert!(matches!(result, Err(VaultError::ImportUnsupported)));
        assert_eq!(dump(&v.conn), before);
        assert!(!v.has_unsaved_changes());
        assert_eq!(std::fs::read(&path).unwrap(), on_disk, "nothing was written");
    }

    #[test]
    fn import_that_makes_the_vault_too_large_is_undone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        save(&mut v).unwrap();
        let on_disk = std::fs::read(&path).unwrap();
        let (before, meta) = (dump(&v.conn), v.sync_meta().unwrap());
        let big = |v: &OpenVault| {
            crate::db::set_meta(&v.conn, "blob", &"x".repeat(300_000))?;
            v.audit("imported", None)
        };

        let max = on_disk.len() as u64 + 100_000;
        assert!(matches!(save_or_restore_within(&mut v, big, max), Err(VaultError::VaultTooLarge)));
        assert_eq!(dump(&v.conn), before);
        assert_eq!(v.sync_meta().unwrap(), meta);
        assert!(!v.has_unsaved_changes());
        assert_eq!(std::fs::read(&path).unwrap(), on_disk);

        // Room again: the next save is not held back by what was undone.
        save_or_restore_within(&mut v, json_import, max).unwrap();
        assert_eq!(v.sync_meta().unwrap().rev, meta.rev + 1);
    }

    #[test]
    fn failed_copy_save_takes_back_entries_tags_icons_and_attachments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let src = db::create_fresh().unwrap();
        let new = crate::entries::NewEntry {
            title: "Mail".into(),
            folder_id: None,
            notes: None,
            entry_type: "login".into(),
            fields: vec![],
        };
        let id = crate::entries::create(&src, new, 1).unwrap().id;
        let tag = crate::tags::create(&src, "Work", None).unwrap();
        crate::tags::set_entry_tags(&src, &id, &[tag.id], 1).unwrap();
        crate::attachments::add(&src, &id, "a.bin", None, b"blob", 1).unwrap();
        src.execute("INSERT INTO icons (id, name, data) VALUES ('ic', 'logo', x'01')", []).unwrap();
        src.execute("UPDATE entries SET icon_id = 'ic'", []).unwrap();
        let bundle = crate::transfer::snapshot(&src, &[id]).unwrap();

        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        let before = dump(&v.conn);
        block_saves(&path);
        let copy = |v: &OpenVault| {
            let report = crate::transfer::import_bundle(&v.conn, &bundle, None, 2)?;
            v.audit("entries_copied_in", Some("count=1"))?;
            Ok(report.copied.len())
        };
        assert!(save_or_restore(&mut v, copy).is_err());
        assert_eq!(dump(&v.conn), before);
        assert!(!v.has_unsaved_changes());
    }

    /// The pre-migration copy of a failed first save is on disk: the flags that keep the
    /// retry from overwriting it survive the restore.
    #[test]
    fn failed_import_on_a_migrated_vault_stays_migrated_and_backed_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v1_favorite.vault");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("v1_favorite.vault");
        std::fs::copy(&fixture, &path).unwrap();
        let mut v = open(&path, b"fixture-password", None).unwrap();
        let before = dump(&v.conn);
        backup_before_first_migrated_save(&mut v).unwrap();
        block_saves(&path);
        assert!(save_or_restore(&mut v, json_import).is_err());
        assert_eq!(dump(&v.conn), before);
        assert!(v.migrated && v.backup_taken && v.has_unsaved_changes());
    }

    #[test]
    fn page_count_gives_the_serialized_size_before_and_after_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        for _ in 0..2 {
            crate::db::set_meta(&v.conn, "blob", &"x".repeat(300_000)).unwrap();
            let image = crate::attachments::db_image_bytes(&v.conn).unwrap();
            assert_eq!(db::serialize(&mut v.conn).unwrap().len() as i64, image);
            save(&mut v).unwrap();
            v = open(&path, b"pw", None).unwrap();
            assert_eq!(crate::db::get_meta(&v.conn, "blob").unwrap().map(|b| b.len()), Some(300_000));
        }
    }

    #[test]
    fn change_password_reports_no_stale_backup_when_it_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        assert_eq!(change_password(&mut v, b"pw2", None, KeyfileAction::Keep).unwrap(), None);
        assert!(!atomic::backup_path(&path).exists());
        drop(v);
        assert!(open(&path, b"pw2", None).is_ok());
    }

    /// A failed migrated save may still have renamed the new file into place;
    /// the retry in the same session must keep the pre-migration copy.
    #[test]
    fn migrated_save_retry_in_same_session_keeps_the_first_bak() {
        use sha2::{Digest, Sha256};

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v1_favorite.vault");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("v1_favorite.vault");
        std::fs::copy(&fixture, &p).unwrap();
        let original_hash = Sha256::digest(std::fs::read(&p).unwrap());

        let mut v = open(&p, b"fixture-password", None).unwrap();
        assert!(v.migrated, "fixture must actually migrate for this test to mean anything");

        // First attempt: backup taken, then the write lands but reports an error.
        backup_before_first_migrated_save(&mut v).unwrap();
        std::fs::write(&p, b"already-migrated bytes from the failed attempt").unwrap();
        assert!(v.migrated);

        save(&mut v).unwrap();
        let bak = v.migration_backup_path().expect("a migrated vault names its copy");
        assert_eq!(
            Sha256::digest(std::fs::read(&bak).unwrap()),
            original_hash,
            "a same-session retry must not overwrite the pre-migration copy"
        );
    }

    #[test]
    fn migration_backup_name_stays_within_the_file_name_limit() {
        let dir = Path::new("/vaults");
        assert_eq!(migration_backup_name(&dir.join("a.kokos"), 9), dir.join("a.kokos.bak-schema9"));
        let long = format!("{}.kokos", "ж".repeat(122)); // 250 bytes
        let bak = migration_backup_name(&dir.join(&long), 9);
        let name = bak.file_name().unwrap().to_str().unwrap();
        assert!(name.len() <= 255, "{} bytes", name.len());
        assert!(name.ends_with(".bak-schema9") && name.starts_with("жж"), "{name}");

        // Two long names that share their start still get their own copies.
        let other = format!("{}x.kokos", "ж".repeat(122));
        assert_ne!(bak, migration_backup_name(&dir.join(other), 9));
        // A name that already looks like a copy never maps onto itself.
        let looks_like_copy = dir.join(format!("{}.bak-schema1", "a".repeat(243)));
        assert_ne!(migration_backup_name(&looks_like_copy, 1), looks_like_copy);
    }

    #[cfg(unix)]
    #[test]
    fn migration_backup_name_keeps_non_utf8_names_apart() {
        use std::os::unix::ffi::OsStrExt;
        let dir = Path::new("/vaults");
        let a = dir.join(std::ffi::OsStr::from_bytes(b"vault\xff.kokos"));
        let b = dir.join(std::ffi::OsStr::from_bytes(b"vault\xfe.kokos"));
        assert_ne!(migration_backup_name(&a, 9), migration_backup_name(&b, 9));
        assert_eq!(
            migration_backup_name(&a, 9).file_name().unwrap().as_bytes(),
            b"vault\xff.kokos.bak-schema9"
        );
    }

    #[test]
    fn migration_copy_is_named_after_the_old_schema_and_survives_a_password_change() {
        use sha2::{Digest, Sha256};

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v1_favorite.vault");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("v1_favorite.vault");
        std::fs::copy(&fixture, &p).unwrap();
        let original_hash = Sha256::digest(std::fs::read(&p).unwrap());

        let mut v = open(&p, b"fixture-password", None).unwrap();
        let from = v.migrated_from.expect("the fixture is migrated on open");
        let bak = v.migration_backup_path().unwrap();
        assert_eq!(bak, dir.path().join(format!("v1_favorite.vault.bak-schema{from}")));
        assert!(!bak.exists(), "opening alone writes nothing");

        // The first write is a password change: it must still keep the copy,
        // and removing its own transient `.bak` must not touch it.
        change_password(&mut v, b"new-password", None, KeyfileAction::Keep).unwrap();
        assert_eq!(Sha256::digest(std::fs::read(&bak).unwrap()), original_hash);
        assert!(!atomic::backup_path(&p).exists());

        // A later save in the same session leaves it alone too.
        save(&mut v).unwrap();
        assert_eq!(Sha256::digest(std::fs::read(&bak).unwrap()), original_hash);
        assert_eq!(v.migrated_from, Some(from), "kept for the session, after the save");

        // Reopened, the file is current: no migration, no copy named.
        drop(v);
        let again = open(&p, b"new-password", None).unwrap();
        assert!(!again.migrated && again.migrated_from.is_none() && again.migration_backup_path().is_none());
    }

    /// A vault saved by 0.4.0 (schema 10) is migrated to 11 on open and keeps
    /// a `.bak-schema10` copy of the file as it was.
    #[test]
    fn a_schema_10_vault_keeps_a_bak_schema10_copy() {
        use sha2::{Digest, Sha256};

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("old.kokos");
        let mut v = create(&p, b"pw", "", FAST, None).unwrap();
        v.conn.execute_batch("DROP TABLE entry_passkeys;").unwrap();
        v.conn.execute("UPDATE metadata SET value = '10' WHERE key = 'schema_version'", []).unwrap();
        save(&mut v).unwrap();
        drop(v);
        let original_hash = Sha256::digest(std::fs::read(&p).unwrap());

        let mut v = open(&p, b"pw", None).unwrap();
        assert_eq!(v.migrated_from, Some(10));
        let bak = v.migration_backup_path().unwrap();
        assert_eq!(bak, dir.path().join("old.kokos.bak-schema10"));
        save(&mut v).unwrap();
        assert_eq!(Sha256::digest(std::fs::read(&bak).unwrap()), original_hash);
        drop(v);

        let again = open(&p, b"pw", None).unwrap();
        assert!(!again.migrated);
        let n: i64 = again.conn.query_row("SELECT COUNT(*) FROM entry_passkeys", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn nested_dry_run_discounts_rolled_back_rows_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        save(&mut v).unwrap();
        let rolled_back_write = |c: &Connection| {
            let tx = c.unchecked_transaction().unwrap();
            crate::db::set_meta(&tx, "dry_run_probe", "x").unwrap();
            tx.rollback().unwrap();
        };
        v.dry_run(|_| v.dry_run(rolled_back_write));
        assert!(!v.has_unsaved_changes(), "a nested dry run must not look like an edit");
        crate::db::set_meta(&v.conn, "real_edit", "1").unwrap();
        assert!(v.has_unsaved_changes(), "a real one-row edit afterwards must still count");
    }

    #[test]
    fn save_opened_does_not_bump_sync_revision() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let _v = create(&path, b"pw", "", FAST, None).unwrap();
        let mut v = open(&path, b"pw", None).unwrap();
        let rev_before = crate::db::get_sync_revision(&v.conn).unwrap();
        crate::audit::append(&v.conn, "unlock", None).unwrap();
        save_opened(&mut v).unwrap();
        let rev_after = crate::db::get_sync_revision(&v.conn).unwrap();
        assert_eq!(rev_before, rev_after, "open-time persist must not bump sync_revision");
    }

    #[test]
    fn save_with_audit_keeps_revision_on_a_clean_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        save(&mut v).unwrap();
        let before = v.sync_meta().unwrap();
        assert!(!v.has_unsaved_changes(), "a successful save leaves nothing unsaved");

        save_with_audit(&mut v, "lock", None).unwrap();
        assert!(!v.has_unsaved_changes(), "the audit row is written too");
        let after = v.sync_meta().unwrap();
        assert_eq!(before.rev, after.rev, "a lock audit row must not bump sync_revision");
        assert_eq!(before.modified, after.modified, "nor last_modified");

        drop(v);
        let v = open(&path, b"pw", None).unwrap();
        assert_eq!(v.sync_meta().unwrap().rev, before.rev);
        let rows = crate::audit::list(&v.conn, 10).unwrap();
        assert_eq!(rows[0].event, "lock", "the audit row must reach the file");
    }

    #[test]
    fn save_with_audit_bumps_revision_when_content_was_left_unsaved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        let rev = v.sync_meta().unwrap().rev;
        // A content change whose own save never happened.
        v.conn
            .execute("INSERT INTO metadata (key, value) VALUES ('unsaved_probe', '1')", [])
            .unwrap();
        assert!(v.has_unsaved_changes());

        save_with_audit(&mut v, "lock", None).unwrap();
        assert_eq!(v.sync_meta().unwrap().rev, rev + 1, "unsaved content must get a new revision");
        assert!(!v.has_unsaved_changes());
    }

    /// An export audits without saving; the lock after it must keep the revision.
    #[test]
    fn audit_rows_left_unsaved_are_not_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        let rev = v.sync_meta().unwrap().rev;

        v.audit("exported", Some("json:0")).unwrap();
        v.audit("exported", Some("kokos-copy")).unwrap();
        assert!(!v.has_unsaved_changes(), "audit rows alone are not an edit");

        save_with_audit(&mut v, "lock", None).unwrap();
        assert_eq!(v.sync_meta().unwrap().rev, rev, "export then lock keeps the revision");

        drop(v);
        let v = open(&path, b"pw", None).unwrap();
        let events: Vec<_> = crate::audit::list(&v.conn, 10).unwrap().into_iter().map(|r| r.event).collect();
        assert_eq!(events, ["lock", "exported", "exported"], "the export rows are written by the lock");
    }

    /// An unsaved edit stays visible through later audit rows.
    #[test]
    fn unsaved_edit_followed_by_audit_still_bumps_the_revision() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        let rev = v.sync_meta().unwrap().rev;

        v.conn
            .execute("INSERT INTO metadata (key, value) VALUES ('unsaved_probe', '1')", [])
            .unwrap();
        v.audit("exported", Some("json:1")).unwrap();
        assert!(v.has_unsaved_changes());

        save_with_audit(&mut v, "lock", None).unwrap();
        assert_eq!(v.sync_meta().unwrap().rev, rev + 1, "edit, export, lock bumps the revision");
        assert!(!v.has_unsaved_changes());
    }

    /// `save` resets the audit discount along with the saved mark.
    #[test]
    fn audit_discount_resets_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        v.audit("exported", None).unwrap();
        save_opened(&mut v).unwrap();
        v.conn
            .execute("INSERT INTO metadata (key, value) VALUES ('unsaved_probe', '1')", [])
            .unwrap();
        assert!(v.has_unsaved_changes(), "an edit after a write is not hidden by an earlier audit");
    }

    #[test]
    fn has_unsaved_changes_after_save_opened_and_change_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "", FAST, None).unwrap();
        assert!(!v.has_unsaved_changes(), "a fresh vault is fully written");
        crate::audit::append(&v.conn, "unlock", None).unwrap();
        assert!(v.has_unsaved_changes());
        save_opened(&mut v).unwrap();
        assert!(!v.has_unsaved_changes());
        crate::audit::append(&v.conn, "key_rotated", None).unwrap();
        change_password(&mut v, b"pw2", None, KeyfileAction::Keep).unwrap();
        assert!(!v.has_unsaved_changes(), "change_password writes the whole database");
    }

    #[test]
    fn password_check_verifies_without_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let v = create(&dir.path().join("pc.kokos"), b"right", "", FAST, None).unwrap();
        let check = PasswordCheck::of(&v);
        drop(v);
        assert!(!check.requires_keyfile());
        assert!(check.verify(b"right").unwrap());
        assert!(!check.verify(b"wrong").unwrap());
    }

    #[test]
    fn verify_password_password_only_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        let v = create(&path, b"correct horse", "hint", FAST, None).unwrap();

        assert!(verify_password(&v, b"correct horse", None).unwrap());
        assert!(!verify_password(&v, b"wrong", None).unwrap());
    }

    #[test]
    fn verify_password_keyfile_vault() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        let mut kf = tempfile::NamedTempFile::new().unwrap();
        kf.write_all(b"keyfile contents").unwrap();

        let v = create(&path, b"pw", "hint", FAST, Some(kf.path())).unwrap();

        assert!(verify_password(&v, b"pw", Some(kf.path())).unwrap());
        assert!(!verify_password(&v, b"pw", None).unwrap());
        assert!(!verify_password(&v, b"wrong", Some(kf.path())).unwrap());
    }

    #[test]
    fn open_rejects_kdf_cost_bomb_before_deriving() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bomb.kokos");

        let header = Header {
            version: CURRENT_VERSION,
            flags: 0,
            hint: String::new(),
            kdf: Argon2Params { memory_kib: 1_048_576, time_cost: 100, parallelism: 1 },
            salt: [0u8; crypto::SALT_LEN],
            nonce: [0u8; crypto::NONCE_LEN],
        };
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        bytes.extend_from_slice(&[0u8; 32]);

        std::fs::write(&path, &bytes).unwrap();

        let t0 = std::time::Instant::now();
        let err = open(&path, b"whatever", None).unwrap_err();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "open took {elapsed:?} -- the KDF ceiling must reject BEFORE derive_key"
        );
        assert!(
            matches!(err, VaultError::KdfParamsTooExpensive),
            "expected KdfParamsTooExpensive (early reject before Argon2), got {err:?}"
        );
    }

    #[test]
    fn save_bumps_sync_revision_and_meta_reads_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.kokos");
        let mut v = create(&path, b"pw", "hint", FAST, None).unwrap();
        assert_eq!(v.sync_meta().unwrap().rev, 0);
        save(&mut v).unwrap();
        assert_eq!(v.sync_meta().unwrap().rev, 1);
        save(&mut v).unwrap();
        let meta = v.sync_meta().unwrap();
        assert_eq!(meta.rev, 2);
        assert_eq!(meta.device.len(), 36);
        assert!(meta.modified > 0);
    }

    #[test]
    fn create_rejects_below_floor_kdf_params() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("weak.kokos");
        let weak = Argon2Params { memory_kib: 1024, time_cost: 1, parallelism: 1 };
        assert!(matches!(create(&path, b"pw", "", weak, None), Err(VaultError::InvalidKdfParams)));
        assert!(!path.exists(), "a rejected create must not leave a file behind");
    }

    #[test]
    fn open_still_accepts_below_floor_kdf_for_go_parity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.kokos");
        let weak = Argon2Params { memory_kib: 1024, time_cost: 1, parallelism: 1 };
        let salt = crypto::random_salt();
        let nonce = crypto::random_nonce();
        let material = key_material(b"pw", None).unwrap();
        let key = crypto::derive_key(&material, &salt, weak).unwrap();
        let header = Header { version: CURRENT_VERSION, flags: 0, hint: String::new(), kdf: weak, salt, nonce };
        let mut conn = db::create_fresh().unwrap();
        write_container(&mut conn, &header, &key, &path).unwrap();
        drop(conn);
        assert!(open(&path, b"pw", None).is_ok(), "open must read below-floor (Go-parity) vaults");
    }
}
