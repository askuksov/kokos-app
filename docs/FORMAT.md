# Kokos Vault File Format (`.kokos`)

**Specification version:** 4
**Covers:** container format version **3**, database schema version **12**
**Last updated:** 2026-12-22

This document specifies the on-disk format of a `.kokos` vault file as Kokos
writes and reads it. It is meant to be complete enough to parse, decrypt and
re-encrypt a vault with an independent implementation, so that your data never
depends on one application.

The format is open and versioned. The confidentiality of a vault rests only on
the strength of the master password (and the optional key file) and on the
cryptographic primitives described below, never on the secrecy of this
document. How these pieces fit into the rest of the app is explained in the
[security whitepaper](SECURITY-WHITEPAPER.md); the engineering detail is in
the [threat model](THREAT-MODEL.md).

Where this document and the code disagree, the code is authoritative. The
relevant sources are `kokos-core/src/format/header.rs`,
`kokos-core/src/crypto.rs`, `kokos-core/src/keyfile.rs`,
`kokos-core/src/vault.rs`, `kokos-core/src/db/schema.rs` and
`kokos-core/src/db/migrate.rs`. Please report a disagreement as a GitHub issue.

The key words **MUST**, **MUST NOT**, **SHOULD** and **MAY** are used as in
RFC 2119. Sections marked *informative* describe what Kokos does without
requiring it of other implementations.

---

## 1. Overview

A `.kokos` file is one self-describing container:

```
┌──────────────────────────────────────────┐
│ Header  (plaintext, little-endian)       │  magic, version, flags, hint,
│                                          │  KDF parameters, salt, nonce
├──────────────────────────────────────────┤
│ Ciphertext  (AEAD)                       │  XChaCha20-Poly1305 over a
│   … encrypted SQLite image …             │  complete SQLite database image
│   16-byte Poly1305 tag                   │  appended; runs to end of file
└──────────────────────────────────────────┘
```

- The **header** is not encrypted. It carries everything a reader needs to
  derive the key: the key-derivation parameters, the salt and the nonce. It
  holds no secret material.
- The **payload**, once decrypted, is a complete **SQLite database image** (the
  byte image produced by `sqlite3_serialize`, beginning with
  `SQLite format 3\0`). All vault data lives in this one database: entries,
  fields, folders, tags, attachments, passkeys, password history, browser-extension
  grants and the activity log.

There are **two independent version numbers**. Do not conflate them:

| Version | What it describes | Current value | Where it is stored |
|---|---|---|---|
| Container format version | The binary layout of the header | `3` | Header, offset 8 (`u32` LE) |
| Database schema version | The SQLite schema inside the payload | `12` | `metadata` row `schema_version` in the decrypted database |

---

## 2. Conventions

- All multi-byte integers in the header are **little-endian**.
- Byte strings are shown as hex or as C-style escaped ASCII (`\0` = `0x00`).
- `‖` denotes byte concatenation.
- Sizes are exact byte counts. KiB = 1024 bytes, MiB = 1024 KiB.
- Timestamps in the database are Unix time in **seconds** (`INTEGER`).
- Row identifiers in the database are `TEXT` (except `audit_log.id`, an
  integer, and the composite key of `nmh_grants`). Kokos uses random UUID v4
  strings for new rows, plus a few fixed identifiers (§7.4). Readers MUST treat
  them as opaque.

---

## 3. Header

### 3.1 Constants

| Name | Value | Bytes |
|---|---|---|
| Magic (current) | `"KOKOS\0\0\0"` | `4B 4F 4B 4F 53 00 00 00` |
| Magic (legacy, read only) | `"VAULTDB\0"` | `56 41 55 4C 54 44 42 00` |
| Container version (current) | `3` | `03 00 00 00` |
| `FLAG_KEYFILE` | `0x01` | bit 0 of the flags byte |

A writer MUST always emit the `KOKOS\0\0\0` magic. A reader MUST accept either
magic. Vaults written by early versions of Kokos carry `VAULTDB\0`; those
versions cannot open a file with the new magic, which is what keeps them from
misreading a vault a newer Kokos has changed.

The magic and the version are independent. The **version field alone** decides
the layout; the magic does not. A file with the `KOKOS` magic and version `1`
is valid (see §3.4).

### 3.2 Layout — versions 2 and 3

Let `L` be the length of the password hint in bytes (`L` may be `0`).

| Offset | Size | Field | Type and notes |
|---|---|---|---|
| `0`      | `8`  | `magic`           | `KOKOS\0\0\0` or `VAULTDB\0` |
| `8`      | `4`  | `version`         | `u32` LE |
| `12`     | `1`  | `flags`           | `u8`; bit 0 = `FLAG_KEYFILE`; other bits reserved (§3.4) |
| `13`     | `2`  | `hint_len` (`L`)  | `u16` LE |
| `15`     | `L`  | `hint`            | UTF-8 password hint, may be empty |
| `15 + L` | `4`  | `memory_kib`      | `u32` LE, Argon2 memory cost in KiB |
| `19 + L` | `4`  | `time_cost`       | `u32` LE, Argon2 iterations |
| `23 + L` | `1`  | `parallelism`     | `u8`, Argon2 lanes |
| `24 + L` | `32` | `salt`            | random bytes |
| `56 + L` | `24` | `nonce`           | random bytes (XChaCha20 extended nonce) |
| `80 + L` | …    | `ciphertext`      | AEAD output ‖ 16-byte tag, to end of file |

With an empty hint the header is exactly **80 bytes** and the ciphertext begins
at offset 80.

### 3.3 Layout — version 1

Version 1 has **no flags byte**; every later field moves down by one byte and
`flags` is taken as `0`.

| Offset | Size | Field |
|---|---|---|
| `0`      | `8`  | `magic` |
| `8`      | `4`  | `version` (`= 1`) |
| `12`     | `2`  | `hint_len` (`L`) |
| `14`     | `L`  | `hint` |
| `14 + L` | `4`  | `memory_kib` |
| `18 + L` | `4`  | `time_cost` |
| `22 + L` | `1`  | `parallelism` |
| `23 + L` | `32` | `salt` |
| `55 + L` | `24` | `nonce` |
| `79 + L` | …    | `ciphertext` |

### 3.4 Version history and how versions change

- **v1** — the original layout, no flags byte.
- **v2** — adds the flags byte, which enables key files.
- **v3** — the current version. Same layout as v2; introduced together with the
  `KOKOS` magic.

A new vault is created as version 3. A save keeps the version the file already
has: a version 1 or 2 vault stays at its version, written with the `KOKOS`
magic. Changing the master password or the key file while a key file is in use
always writes version 3. Removing the key file keeps the current version. A
writer MUST NOT emit version 1 with a key file, because version 1 has nowhere
to store the flag.

The reserved flag bits (1 to 7) MUST be written as `0`. Kokos ignores them on
read, keeps them across ordinary saves and clears them on a change of password
or key file.

### 3.5 Hint

The hint is shown before unlock, so it is **not secret** and is stored in the
clear. It MUST be valid UTF-8; a reader MUST reject a header whose hint is not.
Kokos writes at most **255 bytes** of hint. Files written before that cap may
hold up to 65 535 bytes (the `u16` limit), and a reader MUST accept them.

### 3.6 Reader validation rules

A reader MUST reject the file:

- if the first 8 bytes match neither magic (*not a vault file*);
- if `version == 0` or `version > 3` (*unsupported version*);
- if the header is shorter than its own fields say (*malformed header*);
- if the hint is not valid UTF-8 (*malformed header*);
- if the KDF parameters fail the checks in §4.2, before running Argon2;
- if `FLAG_KEYFILE` is set and no key file was supplied.

Limits a reader SHOULD apply (Kokos does):

- Read at most `80 + 65 535` bytes when it needs the header alone (for
  example, to show the hint before unlock).
- Refuse files larger than **1 GiB**. Kokos never writes a larger file.

---

## 4. Key derivation

### 4.1 Argon2id

The 32-byte vault key is derived from the master password, and the optional
key-file digest, with **Argon2id**.

| Parameter | Value |
|---|---|
| Algorithm | Argon2id |
| Argon2 version | `0x13` (v1.3, decimal 19) |
| Memory cost `m` | `memory_kib` from the header |
| Iterations `t` | `time_cost` from the header |
| Parallelism `p` | `parallelism` from the header |
| Salt | the 32-byte `salt` from the header |
| Secret / associated data | none |
| Output length | 32 bytes |

The parameters are stored in the header, so a vault stays readable whatever
cost it was created with.

### 4.2 Parameter bounds

The header is not authenticated (§6.3), so a hostile file can ask for any cost.

**When opening**, a reader MUST check the parameters before running Argon2
and reject the file, without clamping, unless all of these hold:

| Parameter | Accepted when opening |
|---|---|
| `memory_kib` | `1024 ..= 262144` (1 to 256 MiB) |
| `time_cost` | `1 ..= 10` |
| `parallelism` | `>= 1` |

Argon2 itself also requires `memory_kib >= 8 × parallelism`; a header that
breaks this is rejected like any other invalid parameter.

**When writing** a vault, a writer MUST stay within the open bounds above, or
Kokos refuses the file. It SHOULD use at least the floor Kokos itself enforces
for new vaults:

| Parameter | Accepted by Kokos when creating |
|---|---|
| `memory_kib` | `19456 ..= 262144` (19 to 256 MiB) |
| `time_cost` | `2 ..= 10` |
| `parallelism` | `>= 1` |

Kokos keeps a vault's existing parameters when the password changes.

*Informative.* Kokos creates every new vault with `memory_kib = 65536`
(64 MiB), `time_cost = 3`, `parallelism = 4`. It does not let the user choose
other values. Older vaults may carry lower costs, which the open bounds still
accept.

### 4.3 Key material and the key file

Without a key file, the Argon2 input is the master password as UTF-8 bytes:

```
material = password_utf8
```

When `flags & FLAG_KEYFILE` is set, the SHA-256 digest of the key file's raw
contents is appended:

```
material = password_utf8 ‖ SHA-256(keyfile_bytes)      (32 more bytes)
```

The key file is hashed as-is: any regular file, no parsing, no encoding
assumptions. Kokos refuses key files larger than 16 MiB. The flag tells a
reader that a key file is needed; Kokos appends the digest whenever the user
supplies a key file.

### 4.4 When the salt and nonce change

- The **salt** is drawn from a CSPRNG when a vault is created and on every
  change of the master password or of the key file. Nothing else changes it;
  editing the hint keeps the salt and the key.
- The **nonce** is drawn from a CSPRNG on **every** write of the file (§5).

---

## 5. Encryption

| Property | Value |
|---|---|
| Cipher | **XChaCha20-Poly1305** (the IETF ChaCha20-Poly1305 construction with the 24-byte HChaCha20 extended nonce) |
| Key | the 32-byte Argon2id output |
| Nonce | the 24-byte `nonce` from the header |
| Associated data | **none** (empty) |
| Tag | 16 bytes, appended after the ciphertext |

- The plaintext is the whole SQLite image. The ciphertext is
  `plaintext_len + 16` bytes long and runs from the end of the header to the
  end of the file; there is no length prefix.
- A writer MUST generate a fresh random 24-byte nonce for every write and MUST
  NOT reuse or derive one. With a 192-bit nonce, random generation is safe.
- A reader MUST verify the tag before it parses any of the plaintext. A failed
  tag means a wrong password, a wrong key file or a damaged file; these cannot
  be told apart, and a reader SHOULD NOT try.

---

## 6. Security model

### 6.1 What protects the data

Every secret in a vault (passwords, TOTP seeds, card numbers, PINs, SSH private
keys, passkey private keys, notes, attachments and earlier values in the
password history) is
protected by **one AEAD layer** over the whole SQLite image. There is no
per-field encryption. Once that layer is removed, the whole database is
readable.

The `is_protected` flag on a field (§7) is a **display and indexing rule
only**: the app masks the value until the user reveals it and keeps it out of
the search index. It adds no encryption; inside the decrypted database the
value is plain text.

### 6.2 What the file does not contain

None of these is ever written into a `.kokos` file:

- the master password (Kokos keeps it only in the operating system's keychain
  on macOS, or sealed under Windows Hello on Windows, and only when the user
  turns on fast unlock);
- the key file or its digest;
- Google Drive tokens (the operating system's keychain only);
- app settings and per-device state (sync settings, the list of recent vaults,
  the failed-unlock counter), kept in separate files in the app's configuration
  folder;
- the local AI search index and an unfinished AI text import, kept in separate
  files and encrypted under subkeys derived from the vault key.

The browser-extension grants (`nmh_grants`) and the activity log (`audit_log`)
**are** inside the encrypted database and travel with the file.

### 6.3 Properties an implementer must keep in mind

- **The header is not authenticated.** No associated data binds it to the
  ciphertext. Changing the KDF parameters, the salt, the nonce or the key-file
  bit makes the tag check fail, but only after the reader has done the work of
  deriving a key; that is why the bounds in §4.2 MUST be applied before Argon2
  runs. Changing the magic, the hint, the version between 2 and 3 or the
  reserved flag bits goes unnoticed: the file still opens. An attacker who can
  write the file can therefore change the hint the user sees.
- **The payload is untrusted until the tag verifies.** Parse the SQLite image
  only after a successful decryption. Even then, treat it as input from a file
  someone else may have made: the database can contain unexpected rows, values
  or schema objects.
- **The file reveals its approximate size** and therefore roughly how much the
  vault holds. It reveals nothing else about its contents.

---

## 7. Decrypted payload: SQLite schema (version 12)

The decrypted payload is an ordinary SQLite 3 database that uses the **FTS5**
extension. The image MUST be in rollback-journal mode (header bytes 18 and 19
equal to `1`), not WAL: Kokos loads it with `sqlite3_deserialize`, which cannot
open a WAL database.

**The DDL below is that of a vault Kokos created.** A vault migrated from an
older version (§8) can carry `schema_version = 12` with different DDL: another
column order, and tables without some of the `FOREIGN KEY`, `ON DELETE` and
`CHECK` clauses shown here. So:

- address columns by name, never by position;
- do not rely on cascades: when deleting an entry, delete its fields, history,
  tags, attachments, passkeys and relations yourself, and likewise for a folder's child
  folders;
- validate enumerated values yourself;
- do not add columns to Kokos's tables.

Kokos enables foreign keys (`PRAGMA foreign_keys = ON`) on every connection; a
writer SHOULD do the same.

### 7.1 Tables

```sql
-- Folder tree. A folder with id 'root' always exists (§7.4).
CREATE TABLE folders (
    id TEXT PRIMARY KEY,
    parent_id TEXT REFERENCES folders(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    icon_id TEXT REFERENCES icons(id) ON DELETE SET NULL,
    sort_order INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE icons (
    id TEXT PRIMARY KEY,
    name TEXT,
    data BLOB NOT NULL,
    mime_type TEXT DEFAULT 'image/png'
);

-- Reusable field definitions; eight built-in rows are seeded (§7.4).
CREATE TABLE field_templates (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    field_type TEXT NOT NULL
        CHECK (field_type IN ('text','secret','url','email','otp','date','phone')),
    is_protected INTEGER DEFAULT 0,
    sort_order INTEGER DEFAULT 0
);

CREATE TABLE tags (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    color TEXT
);

-- One row per item. Trash is is_deleted = 1 with deleted_at set.
CREATE TABLE entries (
    id TEXT PRIMARY KEY,
    folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    entry_type TEXT NOT NULL DEFAULT 'login'
        CHECK (entry_type IN ('login','card','secure_note','wifi','ssh_key')),
    icon_id TEXT REFERENCES icons(id) ON DELETE SET NULL,
    notes TEXT,
    is_favorite INTEGER DEFAULT 0,
    is_deleted INTEGER DEFAULT 0,
    deleted_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- The fields of an entry. `value` is plain text inside the database (§6.1).
CREATE TABLE entry_fields (
    id TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    template_id TEXT REFERENCES field_templates(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    value TEXT,
    is_protected INTEGER DEFAULT 0,
    field_type TEXT DEFAULT 'text'
        CHECK (field_type IN ('text','secret','url','email','otp','date','phone')),
    sort_order INTEGER DEFAULT 0
);

-- Earlier values of secret fields (§7.6).
CREATE TABLE entry_field_history (
    id TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    field_name TEXT NOT NULL,
    value TEXT,
    changed_at INTEGER NOT NULL
);

CREATE TABLE entry_tags (
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    tag_id TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (entry_id, tag_id)
);

-- Attachment bytes are stored inline, inside the encrypted image.
CREATE TABLE attachments (
    id TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    mime_type TEXT,
    data BLOB NOT NULL,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE entry_relations (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    target_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    relation_type TEXT NOT NULL
        CHECK (relation_type IN ('related','parent','child','duplicate','see-also')),
    created_at INTEGER NOT NULL,
    UNIQUE(source_id, target_id, relation_type)
);

-- Vault-level key/value settings (§7.5).
CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value TEXT
);

-- Activity log (§7.7).
CREATE TABLE audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event      TEXT NOT NULL,
    detail     TEXT,
    created_at INTEGER NOT NULL
);

-- Sites the browser extension may fill on (§7.8).
CREATE TABLE nmh_grants (
    origin       TEXT NOT NULL,
    domain       TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER,
    PRIMARY KEY (origin, domain)
);

-- Passkeys (WebAuthn credentials) of login entries (§7.10). Schema 11;
-- hidden_at since schema 12.
CREATE TABLE entry_passkeys (
    id                TEXT PRIMARY KEY,
    entry_id          TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    credential_id     BLOB NOT NULL,
    rp_id             TEXT NOT NULL,
    rp_name           TEXT,
    user_handle       BLOB,
    user_name         TEXT,
    user_display_name TEXT,
    algorithm         INTEGER NOT NULL,
    private_key       BLOB NOT NULL,
    sign_count        INTEGER NOT NULL DEFAULT 0,
    discoverable      INTEGER NOT NULL DEFAULT 1,
    prf_secret        BLOB,
    created_at        INTEGER NOT NULL,
    last_used_at      INTEGER,
    hidden_at         INTEGER,
    UNIQUE (rp_id, credential_id)
);
```

Indexes:

```sql
CREATE INDEX idx_folders_parent      ON folders(parent_id);
CREATE INDEX idx_entries_folder      ON entries(folder_id);
CREATE INDEX idx_entries_deleted     ON entries(is_deleted);
CREATE INDEX idx_entries_title       ON entries(title);
CREATE INDEX idx_entry_fields_entry  ON entry_fields(entry_id);
CREATE INDEX idx_field_history_entry ON entry_field_history(entry_id);
CREATE INDEX idx_entry_tags_tag      ON entry_tags(tag_id);
CREATE INDEX idx_attachments_entry   ON attachments(entry_id);
CREATE INDEX idx_relations_source    ON entry_relations(source_id);
CREATE INDEX idx_relations_target    ON entry_relations(target_id);
CREATE INDEX idx_entry_passkeys_rp    ON entry_passkeys(rp_id);
CREATE INDEX idx_entry_passkeys_entry ON entry_passkeys(entry_id);
```

Kokos creates every object with `IF NOT EXISTS`; the exact statements are in
`kokos-core/src/db/schema.rs`.

### 7.2 Full-text search index

```sql
CREATE VIRTUAL TABLE entries_fts USING fts5(
    id UNINDEXED, title, notes, fields, tokenize = 'unicode61'
);
```

- The index holds **live entries only** (`is_deleted = 0`). Moving an entry to
  the trash removes it from the index; restoring it puts it back.
- `fields` is the entry's fields joined into one string: for each field,
  `name || ': ' || value`, separated by spaces. The value of a **protected**
  field (`is_protected = 1`) is replaced by an empty string, so protected values
  never enter the index.
- Six triggers keep the index current: `entries_fts_ai`, `entries_fts_ad`,
  `entries_fts_au` on `entries`, and `entry_fields_fts_ai`,
  `entry_fields_fts_au`, `entry_fields_fts_ad` on `entry_fields`. Their full
  text is in `kokos-core/src/db/schema.rs` (`FTS_TRIGGERS`).

The index is derived data, and Kokos's own search does not read it (it scans
the tables). It is kept so that older versions can still search a vault. A
writer that cannot maintain it MAY leave the triggers in place to do it, or
drop the index and the triggers; Kokos recreates them only when it migrates a
vault (§8). A writer MUST NOT put a protected value into the index.

### 7.3 Enumerations

- **`entries.entry_type`**: `login`, `card`, `secure_note`, `wifi`, `ssh_key`.
  Default `login`.
- **`field_type`** (on `field_templates` and `entry_fields`): `text`, `secret`,
  `url`, `email`, `otp`, `date`, `phone`. Default `text`.
- **`entry_relations.relation_type`**: `related`, `parent`, `child`,
  `duplicate`, `see-also`.
- Boolean columns (`is_favorite`, `is_deleted`, `is_protected`) hold `0` or `1`.

`secret` marks a value that is a password or similar: the app offers the
password generator for it and keeps its history (§7.6). Most secret fields also
get the strength meter and the password health check; card secrets, PINs and
security answers do not. `otp` holds a TOTP seed, either an
`otpauth://totp/…` URI or a bare Base32 secret; TOTP has no table of its own.

### 7.4 Seed data

Every vault contains:

- the folder `id = 'root'`, `parent_id = NULL`, `name = 'Root'`. Entries with
  `folder_id = 'root'` or `NULL` are at the top level;
- eight built-in field templates with fixed identifiers:

| `id` | `name` | `field_type` | `is_protected` | `sort_order` |
|---|---|---|---|---|
| `tpl_username` | Username | `text` | 0 | 1 |
| `tpl_password` | Password | `secret` | 1 | 2 |
| `tpl_url` | URL | `url` | 0 | 3 |
| `tpl_email` | Email | `email` | 0 | 4 |
| `tpl_totp` | TOTP | `otp` | 1 | 5 |
| `tpl_pin` | PIN | `secret` | 1 | 6 |
| `tpl_security_question` | Security Question | `text` | 0 | 7 |
| `tpl_security_answer` | Security Answer | `secret` | 1 | 8 |

A field created from a template carries its `template_id`. *Informative:* the
entry list shows as the user name the first non-blank, unprotected field with
`template_id = 'tpl_username'`, or failing that the first such field with
`template_id = 'tpl_email'` or `field_type = 'email'`, in `sort_order`.

**Reserved tag.** The tag name `favorite` is reserved. Kokos links that tag
(colour `#FFD700`) to every entry with `is_favorite = 1`, for the benefit of
older versions, and hides it from tag lists. `entries.is_favorite` is
authoritative; on migration a legacy `favorite` tag sets it.

### 7.5 `metadata` rows

Values are text. A writer MUST keep rows it does not understand.

| Key | Meaning | Value at creation |
|---|---|---|
| `schema_version` | Database schema version, a decimal integer (§8) | `"12"` |
| `db_name` | Vault display name | `"My Vault"` |
| `db_description` | Free-text description | `""` |
| `trash_auto_delete_days` | At every open, delete trashed entries whose `deleted_at` is more than N days old; `0` or an unreadable value = never | `"0"` |
| `device_id` | Stable identity of this vault for sync and for the AI index file names. MUST be a hyphenated 36-character UUID (Kokos mints v4); any other value disables sync | random |
| `sync_revision` | Counter, increased by one on every save that records a change | `"0"` |
| `created_at` | Unix seconds when the vault was created | creation time |
| `last_modified` | Unix seconds of the last save that recorded a change | creation time |
| `card_numbers_protected` | Present once every card number has been marked protected; see below | `"1"` |
| `mcp_enabled` | `"1"` if AI clients may reach this vault through Kokos's MCP server | absent (off) |
| `mcp_share_notes` | `"1"` if those clients may see entry notes | absent (off) |
| `mcp_share_logins` | `"1"` if those clients may see real user names and e-mail addresses instead of pseudonyms | absent (off) |

- For the three `mcp_*` keys, anything other than `"1"`, including an absent
  row, means **off**. Kokos writes `"0"` when the user turns one off.
- `card_numbers_protected`: when Kokos opens a vault without this row, it sets
  `is_protected = 1` on the *Card number* field of every card and writes the row
  (value `"1"`). A new vault gets the row at creation. So this happens at most
  once per vault, and a number the user later unprotects stays unprotected. It
  needed no schema change.
- `device_id` and `sync_revision` drive sync conflict resolution. A writer
  that changes the content SHOULD increase `sync_revision` by one and set
  `last_modified`; otherwise another copy of the vault may win and overwrite
  the change.

The KDF parameters, salt, nonce, container version, key-file flag and password
hint are in the **header** (§3), not in the database.

### 7.6 Password history

When the value of a `secret` field changes and the old value was not empty, the
old value is written to `entry_field_history` with the field's current name and
the time of the change. History is keyed by name, so renaming a field starts a
new history. Kokos keeps the **10** most recent values per entry and field name
(by `changed_at`, then insertion order) and deletes older ones. History values are plain text inside the
database, like every other value.

### 7.7 Activity log (*informative*)

`audit_log` records security-relevant events with Unix-second timestamps and
keeps the **500** newest rows. Kokos writes, among others: `unlock`, `lock`,
`master_password_changed`, `keyfile_changed`, `hint_changed`,
`keychain_enabled`, `keychain_disabled`, `sync_connected`, `sync_disconnected`,
`imported`, `exported`, `entries_copied_in`, `entries_copied_out`, a family of
`extension_*` events for the browser extension (connections, grants, filled
secrets, saved logins), a family of `passkey_*` events (`passkey_created`,
`passkey_used`, `passkey_deleted`, `passkey_hidden`, `passkey_restored`,
`passkey_renamed`; the detail is the site's rpId) and a family of `mcp_*`
events for AI clients. `detail`
is optional free text and never contains a secret. Other implementations MAY
add events.

### 7.8 Browser-extension grants (*informative*)

Each `nmh_grants` row lets the browser extension identified by `origin` (for
example `chrome-extension://<id>/`) read the stored passwords and one-time
codes for `domain`, and sign in to it with a stored passkey, without asking the
user again. `domain` is a registrable
domain (eTLD+1) and is compared as exact text. `last_used_at` is set when the
grant is used. Removing a row withdraws the permission.

### 7.9 Default fields per entry type (*informative*)

A new entry of each type starts with these fields. The user can rename, add
and remove fields freely, so a reader MUST NOT depend on this layout.

| Type | Fields (`name`, `field_type`, protected) |
|---|---|
| `login` | Username (`text`, `tpl_username`); Password (`secret`, protected, `tpl_password`); URL (`url`, `tpl_url`) |
| `card` | Cardholder name (`text`); Card number (`text`, protected); Expiry (MM/YY) (`text`); Security code (CVV) (`secret`, protected) |
| `secure_note` | Note (`text`) |
| `wifi` | Network name (SSID) (`text`); Password (`secret`, protected, `tpl_password`); Security (`text`, default `WPA2`) |
| `ssh_key` | Private key (`text`, protected); Public key (`text`); Fingerprint (`text`); Passphrase (`secret`, protected); Host (`text`); Comment (`text`) |

An SSH private key is protected `text`, not `secret`, because it is not a
password: the strength meter and the health check leave it alone.

### 7.10 Passkeys

Each `entry_passkeys` row is one WebAuthn credential (a passkey) that Kokos
can use to sign in to a website. It belongs to one entry, which MUST be a
`login`; an entry can hold several. A login that has only a passkey keeps its
default fields with an empty password.

| Column | Meaning |
|---|---|
| `credential_id` | The credential id as raw bytes, 1 to 1023 bytes |
| `rp_id` | The relying party id: a domain in lowercase ASCII (an internationalized name in its `xn--` form), no scheme, port or trailing dot |
| `rp_name` | The site's display name, as the site gave it at registration |
| `user_handle` | The site's user id (`user.id`) as raw bytes, at most 64 bytes |
| `user_name`, `user_display_name` | The account name and display name, as the site gave them |
| `algorithm` | COSE algorithm id: `-7` (ES256: ECDSA on P-256 with SHA-256) or `-8` (EdDSA, with Ed25519 only). A reader MUST skip a row with any other value, or whose key is not of that algorithm |
| `private_key` | The private key, a DER-encoded PKCS#8 `PrivateKeyInfo` (the format Bitwarden and KeePassXC export): a P-256 key for `-7`, an Ed25519 key (RFC 8410, version 1 or 2) for `-8` |
| `sign_count` | Always `0`; Kokos never increases it (see below) |
| `discoverable` | `1` if the passkey may be offered without the site naming it (a username-less sign-in), `0` otherwise |
| `prf_secret` | The passkey's secret for the WebAuthn PRF extension, exactly 32 bytes; `NULL` = the passkey has no PRF (see below) |
| `created_at`, `last_used_at` | Unix seconds of creation and of the last sign-in (`NULL` if never used) |
| `hidden_at` | Unix seconds when the site said it no longer knows this passkey (WebAuthn Signal API); `NULL` = shown. Schema 12 |

- `(rp_id, credential_id)` is unique within a vault. Copying a passkey into
  another vault keeps both values, so the same passkey then works from both
  files; this is intended.
- A passkey of a trashed entry (`is_deleted = 1`) MUST NOT be used to sign;
  restoring the entry brings it back.
- A hidden passkey (`hidden_at` not `NULL`) MUST NOT be offered for a sign-in.
  It is kept, not deleted: the site may list it again
  (`signalAllAcceptedCredentials`), or the user may show it again, which sets
  `hidden_at` back to `NULL`. It still counts as held when a site names it in
  `excludeCredentials`.
- `private_key` and `prf_secret` are as sensitive as a password. Like every
  other value they are plain inside the decrypted database (§6.1).
- PRF: for an input `x` the site gives (`prf.eval.first` or `.second`, or the
  entry of `prf.evalByCredential` for this passkey), the result is
  `HMAC-SHA-256(prf_secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ x))`: the salt a
  browser sends a security key's `hmac-secret` extension, with one secret
  for every request, so a synced copy always gives a site the same result.
  Kokos gives PRF results only to a verified user (UV). Kokos gives every passkey it makes a `prf_secret`; passkeys
  made by Kokos 0.5.0 and imported ones have none and answer without PRF
  results. A reader MUST NOT invent a secret for a row that has none: the site
  would get results it never saw before.
- *Informative.* Kokos answers as a synced passkey would: signature counter
  `0` and the backup flags BE and BS set, because the same file can sit on
  several devices. Its attestation format is `none` and its AAGUID is
  `6470bb45-cf1c-4242-80d0-91a94da2d70e`.

---

## 8. Schema migration

A reader that supports schema version `N` handles the stored
`metadata.schema_version` as follows:

- **equal to `N`**: open as is;
- **greater than `N`**: MUST refuse; never downgrade a newer vault;
- **lower than `N`, or the row is absent**: migrate (an absent row means a
  version-1 database);
- **present but not an unsigned 32-bit decimal integer** (`NULL` included):
  MUST refuse, because nothing says which layout the data is in.

Kokos migrates **in memory, at open**, in a single idempotent step to the
current schema, not version by version. It adds missing columns and tables,
rebuilds a table where a `CHECK` constraint must be widened (SQLite cannot
alter one), drops and rebuilds the search index and its triggers, adds missing
seed data and metadata rows, and finally sets `schema_version`. The full
procedure is `kokos-core/src/db/migrate.rs`. Details that matter to other
implementations:

- a legacy `favorite` tag sets `entries.is_favorite` (§7.4);
- the `entries` rebuild sets a `folder_id` or `icon_id` that points at a missing
  row to `NULL`, and refuses a table with a column it does not know;
- the `entry_fields` and `field_templates` rebuilds keep only the columns in
  §7.1;
- tables that need no rebuild keep their old DDL (§7).

**A vault already at the current version is neither checked nor repaired.** A
writer MUST NOT set `schema_version` to `12` unless every table in §7.1 exists
with at least those columns, the seed rows of §7.4 exist and `device_id` is
valid.

*Informative.* The app writes the vault right after every unlock: it adds an
`unlock` row to the activity log and saves with a fresh nonce, without changing
`sync_revision` or `last_modified`. A migrated vault is therefore written at
schema 12, and its pre-migration copy taken, as soon as it is unlocked.

Schema milestones:

| Version | Change |
|---|---|
| 5 | `device_id` and `sync_revision` metadata rows (sync) |
| 6 | `nmh_grants` table |
| 7 | `CHECK` constraint on `entry_fields.field_type` |
| 8 | `entries.entry_type` column with its `CHECK` (`login`, `card`, `secure_note`, `wifi`) |
| 9 | `phone` added to `field_type` on `entry_fields` and `field_templates` |
| 10 | `ssh_key` added to `entries.entry_type` |
| 11 | `entry_passkeys` table and its two indexes; no other table changes |
| 12 | `entry_passkeys.hidden_at` column; no other table changes |

Versions 1 to 4 are early layouts (the `audit_log` and `entry_field_history`
tables appeared among them); the migration handles them too. A table
rebuild maps a value the new `CHECK` would reject to the column's default
(`text` or `login`).

**Pre-migration copy.** Before the first write of a migrated vault, Kokos copies
the file as it was to `<file>.bak-schema<M>`, where `M` is the old schema
version (`1` if the row was absent). An older version of Kokos can still open
that copy. If the name would exceed 255 bytes, Kokos shortens it and adds part
of a SHA-256 hash of the original name.

Changing the master password also writes a temporary `<file>.bak` copy and
removes it once the new file is in place.

---

## 9. Reference algorithm

### 9.1 Decrypt

```
1.  Read 8 bytes → magic. Reject unless magic ∈ { "KOKOS\0\0\0", "VAULTDB\0" }.
2.  Read u32 LE → version. Reject unless 1 ≤ version ≤ 3.
3.  If version ≥ 2: read u8 → flags. Else flags = 0.
4.  Read u16 LE → hint_len; read hint_len bytes → hint (reject if not UTF-8).
5.  Read u32 LE → memory_kib; u32 LE → time_cost; u8 → parallelism.
6.  Reject unless 1024 ≤ memory_kib ≤ 262144, 1 ≤ time_cost ≤ 10,
    parallelism ≥ 1 and memory_kib ≥ 8 × parallelism.
7.  Read 32 bytes → salt; 24 bytes → nonce.
8.  The rest of the file, to EOF → ciphertext (includes the 16-byte tag).
    Reject if shorter than 16 bytes.
9.  material = password_utf8
    if flags & 0x01: require a key file;
                     material = material ‖ SHA-256(keyfile_bytes)
10. key = Argon2id(v=0x13, m=memory_kib, t=time_cost, p=parallelism,
                   salt=salt, out_len=32, password=material)
11. image = XChaCha20-Poly1305-Decrypt(key, nonce, ciphertext, aad = empty)
        → tag failure: wrong credentials or damaged file.
12. Load image as a SQLite database (sqlite3_deserialize).
13. Read metadata.schema_version and apply §8.
```

### 9.2 Encrypt (save)

```
1.  image = sqlite3_serialize(database).
2.  nonce = 24 random bytes.
    On create, or on a change of master password or key file, also:
    salt = 32 random bytes; key = Argon2id(…) as in 9.1 step 10.
3.  ciphertext = XChaCha20-Poly1305-Encrypt(key, nonce, image, aad = empty)
                 (tag appended).
4.  Write header (magic KOKOS\0\0\0, version, flags if version ≥ 2, hint,
    KDF parameters, salt, nonce) ‖ ciphertext.
5.  Replace the file atomically: write a temporary file in the same folder,
    flush it to disk, rename it over the vault.
```

*Informative.* Kokos also flushes the folder after the rename on macOS and
Linux, creates the temporary file with permissions `0600` there, and keeps the
vault's existing permissions.

### 9.3 Primitives in Kokos 0.5.0 (*informative*)

| Primitive | Implementation |
|---|---|
| Argon2id | `argon2` 0.5.3 (RustCrypto) |
| XChaCha20-Poly1305 | `chacha20poly1305` 0.10.1 (RustCrypto) |
| SHA-256 | `sha2` 0.10.9 (RustCrypto) |
| ECDSA P-256 (passkeys) | `p256` 0.14.0 (RustCrypto) |
| Ed25519 (passkeys, from the release after 0.5.0) | `ed25519-dalek` 3.0.0 |
| HMAC-SHA-256 (passkey PRF, from the release after 0.5.0) | `hmac` 0.12.1 (RustCrypto) |
| SQLite | bundled SQLite 3.54.1 with FTS5, through `rusqlite` 0.43.0 (`serialize` feature) |

---

## 10. Test vectors

Both vectors are checked by the Kokos test suite (`kokos-core/src/crypto.rs`)
and were generated by an independent implementation.

### 10.1 Key derivation

```
password    = "fixture-password"     (UTF-8, no key file)
salt        = 01 02 03 … 1f 20       (32 bytes: 0x01 through 0x20)
memory_kib  = 1024
time_cost   = 1
parallelism = 1

key = 2df009912d93ad360ef68ce481fd6b7d
      867fe0daaba8ee227f05090f4f12ca5d
```

### 10.2 Encryption

```
key        = the key from 10.1
nonce      = 01 02 03 … 17 18        (24 bytes: 0x01 through 0x18)
aad        = empty
plaintext  = "kokos known answer test"   (23 bytes, ASCII)

ciphertext = 33c22994648fa3667d63baa8bcaa09e8325c41e6b82ae40a
             0fc83a1e9b4a56e14d696cbc851d29
             (39 bytes: 23 of ciphertext, then the 16-byte tag)
```

### 10.3 Sample vaults

`kokos-core/fixtures/` holds small vaults the test suite opens, all with the
password `fixture-password`. They are **version 1** containers from an early
version of Kokos (magic `VAULTDB\0`, no `schema_version` row, so database
schema 1 under §8), useful for testing the legacy layout and the migration.
`v1_default_kdf.vault` uses 64 MiB, 3 iterations, parallelism 4; the others use
the minimum cost (1 MiB, 1 iteration, 1 lane) to keep the tests fast. `v1_corrupt.vault` and
`v1_truncated.vault` are damaged on purpose: their headers parse, but
decryption must fail. `not_a_vault.bin` must be rejected as not a vault.

---

## 11. Related formats (not `.kokos`)

- **Portable JSON export**: an **unencrypted** JSON bundle
  (`"format": "kokos-export"`, `"version": 1`) with entries, fields, folders,
  tags, custom templates, relations and password history. It leaves out
  attachments, and import always creates new identifiers. It is not a vault.
- **KeePass `.kdbx`** and the export formats of other password managers and
  browsers: Kokos imports them. They are not Kokos formats.

---

## 12. File association

| Property | Value |
|---|---|
| Extension | `.kokos` (the open dialog also accepts the legacy `.vault`) |
| Type name | Kokos Vault |
| Description | Kokos password vault |

---

## 13. Versioning of this document

This document has its own version number. It changes when the format changes
or when the description of an unchanged format is corrected.

- A backwards-incompatible change to the header raises the **container
  format version** (§3.4).
- A change to the database raises the **database schema version** (§8).

A reader MUST honour both version fields and the rules in §3.6, §4.2 and §8.

| Document version | Date | Covers |
|---|---|---|
| 4 | 2026-12-22 | Container 3, schema 12: hidden passkeys, EdDSA passkeys and the PRF secret (§7.10). |
| 3 | 2026-12-18 | Container 3, schema 11: passkeys (§7.10). |
| 2 | 2026-12-13 | Container 3, schema 10. First version published in this repository. |
| 1 | — | Container 3, schema 8 (not published). |
