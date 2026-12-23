# Kokos Password Manager — Threat Model

## Scope & assumptions

Kokos Password Manager is a local-first, offline-capable password manager
(Rust/Tauri desktop app, workspace crates `kokos-core`, `kokos-nmh`,
`src-tauri`). It stores an
encrypted vault file on disk and optionally syncs the ciphertext through a
folder (iCloud/Dropbox/etc.) or Google Drive, and optionally exposes a
read/write interface to a companion browser extension via a native-messaging
host.

Adversaries considered in scope:

- **Malware running as the same OS user.** Kokos does not attempt to defend
  the decrypted vault (in-memory key/plaintext) against a process with the
  same OS-user privileges as itself — that is the OS's job, not the app's.
  What it does defend: secrets at rest, secrets in logs/Debug output, and
  narrowing what a same-user process can *reach* without also having the
  master password (e.g. the vault file's ciphertext is useless without it).
- **A network attacker on the sync transport** (folder-sync client or the
  Google Drive API channel).
- **A malicious or compromised browser extension** talking to the native
  messaging host.
- **A malicious import file** (KDBX, JSON, or a crafted `otpauth://` URI).
- **Someone with the encrypted vault file at rest**, or a stolen locked
  device.

Out of scope: OS-level compromise (kernel exploits, root access), physical
keyloggers, and — by a deliberate scope decision — code signing/notarization
and an auto-updater (no Apple/Windows signing infrastructure is available to
the project).

## Assets

| Asset | Where it lives | Protection |
|---|---|---|
| Master password | Never persisted in plaintext; typed by the user or retrieved via keychain/Touch ID (macOS) or Windows Hello (Windows) | Argon2id-derived key stands in for it everywhere else; the stored copies are OS-protected (see boundaries 7 and 10) |
| Argon2id-derived key | In memory only, while a vault is open (`OpenVault.key`, `kokos-core/src/vault.rs`) | `Zeroizing<[u8; 32]>` — wiped on drop/lock/close (`kokos-core/src/session.rs`); redacted in `Debug` (`OpenVault`'s hand-written `impl Debug`) |
| Decrypted vault data (SQLite image) | In memory only, inside the `rusqlite::Connection` held by `OpenVault` | Never written to disk in plaintext (SQLite keeps its temporary data in memory too); re-encrypted and written atomically on every save (`kokos-core/src/format/atomic.rs`). SQLite's heap blocks are zeroed before they are freed (`kokos-core/src/db/wipe_alloc.rs`); for the limits see "Memory remnants after lock" under "Accepted / deferred risks" |
| Optional key file | User-supplied file on disk; only its SHA-256 digest is mixed into the KDF input (`kokos-core/src/keyfile.rs`) | The file's raw bytes are read into a `Zeroizing<Vec<u8>>` and never stored by Kokos |
| Passkey private keys and PRF secrets | Inside the encrypted vault (`entry_passkeys`: P-256 or Ed25519 PKCS#8 DER, and a 32-byte PRF secret per new passkey), read only by `kokos-core/src/passkey/store.rs::private_key` and `::prf_secret` | `Zeroizing` on every read; never sent to the WebView, the extension or an AI client; the extension receives signatures and PRF results for the site's own inputs only (boundary 11) |
| TOTP seeds | Inside the encrypted vault; decoded only in `kokos-core/src/totp.rs` | Display uses `totp_code`, which returns only the current 6/8-digit code, the remaining seconds and the period. The seed itself crosses the Rust↔JS IPC boundary when the user enters or saves it, and on an explicit "Reveal to edit" through `reveal_field` (protected fields of an unlocked vault only; see "Frontend XSS surface" under "Accepted / deferred risks") |
| Saved master password (fast unlock, macOS only) | macOS Keychain, service `Kokos` (`src-tauri/src/keyring_store.rs`) | OS Keychain ACL, pinned to the calling binary's code signature (see boundary 7). Not offered on Windows and Linux, where the credential store has no per-app binding; copies saved there by older versions are deleted at startup (`src-tauri/src/legacy_fast_unlock.rs`) |
| Google Drive refresh token | macOS Keychain / Windows Credential Manager / Linux Secret Service, service `Kokos`, account `gdrive:<vault path>` | macOS as above. Windows and Linux: readable by any process of the same user (accepted, see "Drive refresh token in the credential store" under "Accepted / deferred risks") |
| Touch-ID-gated secret | A separate macOS Keychain item, service `Kokos-Biometric` (`src-tauri/src/biometric_macos.rs`) | `SecAccessControl` with `BIOMETRY_CURRENT_SET`, protection class `AccessibleWhenPasscodeSetThisDeviceOnly` (device-bound, no iCloud sync) |
| Windows-Hello-sealed secret | Windows Credential Manager, service `Kokos-Hello` (`src-tauri/src/hello_windows.rs`, `src-tauri/src/hello_blob.rs`) | Sealed (XChaCha20-Poly1305) under a key derived from a Windows Hello signature; the blob alone opens nothing (see boundary 10) |

## Trust boundaries

### 1. Rust ↔ JS IPC

Enforced in `src-tauri/src/commands.rs`. The frontend (WebView/JS) is treated
as untrusted for authorization: every `#[tauri::command]` re-checks state
itself (e.g. `crate::paths::is_allowed(&state.allowed_paths, &path)` before
`create_vault`/`open_vault`/`get_vault_header_info` will touch a path) rather
than trusting anything the caller claims. All decryption, KDF, and session
state live in Rust; the frontend only ever sees derived data (`VaultInfo`,
decrypted field values it's authorized to read, etc.).

The allowlist authorises a pathname, so the I/O behind it is bound to what was
authorised (`src-tauri/src/safe_io.rs`). A save destination keeps its directory
open from the moment it is picked, and the write (temp file, fsync, rename)
happens relative to that handle: a parent swapped for a symlink afterwards, for
example during a Drive download, cannot redirect it. A symlink at the file name
is replaced, not followed. On Windows the held handle stops the directory and
its parents from being renamed and the write itself goes by path. A picked file
(import, attachment, AI text import) is opened as the exact path that was
checked, refusing a symlink in any component; on Windows the final path of the
open handle must equal it. Residual, accepted: opening, creating and syncing a
vault, and reading a key file, go by pathname after the check; a regular file,
a hard link or a whole directory put in place of the picked one is taken for it
on a read; a directory that cannot be held open (no read permission, or on
Windows another process holding it for deletion) is written by path after a
check that it still resolves to itself; and on Windows an empty
destination directory can still be turned into a junction between that check
and the write. All of these need write access to a directory on the path.

Tauri v2's IPC layer does auto-convert a command's **outer argument keys**
from JS camelCase to the Rust parameter's snake_case name. For example, the
frontend calls
`invoke("create_vault", { path, password, hint, kdf, keyfilePath })`
(`src/ipc/commands.ts`) against a Rust signature
`create_vault(..., keyfile_path: Option<String>)` (`commands.rs`), and this
is the mechanism the whole command surface relies on. This does **not**
extend to fields nested one level down inside a single JSON payload argument
— those are plain serde and must already be snake_case on the wire. Two
tests pin this exact failure mode as a deliberate wire contract:
`search_filters_camelcase_multiword_key_is_silently_ignored` and
`gen_opts_camelcase_min_key_is_silently_ignored` (`commands.rs`) assert that
a camelCase key inside a nested payload (`favoritesOnly`, `minUpper`) is
**silently ignored** by serde, not converted — the field quietly keeps its
`#[serde(default)]` value. In short: camelCase → snake_case conversion holds
for outer command arguments only. The nested-payload behavior is the opposite
and an easy trap for anyone adding a new command.

### 2. Crypto core

- `kokos-core/src/crypto.rs`: Argon2id KDF (default params: 65536 KiB
  memory, time cost 3, parallelism 4 — validated range 1024–1,048,576 KiB /
  1–100 iterations / parallelism ≥1 for reading a header, narrowed to
  19,456–262,144 KiB / 2–10 iterations for a new vault by `validate_for_new`)
  and XChaCha20-Poly1305 AEAD, no AAD.
  Keys are `Zeroizing<[u8; 32]>`. Known-answer tests cross-check both the KDF
  and the AEAD against independently-generated Go reference vectors, so a
  silent drift in algorithm, parameter mapping, or version would fail these
  specific tests (not just the round-trip tests, which would stay green even
  under a self-consistent regression).
- Nonce handling: a fresh random 24-byte XChaCha20 nonce is generated at
  vault creation and again on **every** `vault::save` call
  (`v.header.nonce = crypto::random_nonce()` — comment: "never reuse a
  nonce") and on `change_password`. Nonces are never derived or reused
  across saves.
- `kokos-core/src/format/header.rs`: unencrypted header (magic, version,
  flags, hint, KDF params, salt, nonce); `CURRENT_VERSION = 3`, dual-accepts
  the legacy `VAULTDB\0` magic on read for backward compatibility.
- `kokos-core/src/format/atomic.rs`: save = write to a temp file in the same
  directory, harden its permission bits to match (or 0600 for a new file),
  `sync_all`, rename, then `sync_all` the containing directory — so a crash
  between temp-write and rename leaves the original file intact, and a save
  never widens a vault's file permissions.
- `kokos-core/src/keyfile.rs`: KDF input material is `password || SHA256(keyfile bytes)`.
- `kokos-core/src/vault.rs`: `OpenVault`'s `Debug` impl is **hand-written**,
  not derived, specifically to redact the key field (`"<redacted>"`) —
  the doc comment explicitly warns never to replace it with
  `#[derive(Debug)]`. `verify_password` re-derives the candidate key and
  compares it to the live key with a constant-time XOR-fold (not `==`),
  used to gate credential rotation without re-opening the vault.
- `kokos-core/src/session.rs`: the session holds the only live copy of the
  key/decrypted DB; `lock()`/`close()` drop `OpenVault`, wiping the
  `Zeroizing` key on drop. A `begin_borrow`/`end_borrow` pair (needed
  because `spawn_blocking` requires an owned `OpenVault`) tracks a
  lock/close requested while the vault is temporarily "on loan," so a
  race can't resurrect a vault the user just told the app to lock.

### 3. NMH (browser native messaging)

A 2-hop bridge with no network loopback: browser extension → stdio →
`kokos-nmh` host binary → a local IPC channel → the app. The channel is a
Unix-domain socket on macOS/Linux
(`~/Library/Application Support/dev.kuksov.kokos/nmh.sock`) and a named pipe
on Windows (`\\.\pipe\dev.kuksov.kokos`). Everything above the transport —
framing, origin authentication, the whitelist gate, grants, the token
handshake — is literally the same code on both platforms; only the transport
and the access-control primitives it can use differ.

- `kokos-nmh/src/main.rs` is a dumb proxy: it does no crypto,
  vault, or policy work, and its own doc comment states it deliberately does
  **no logging** because stdout is the protocol channel. It frames/deframes
  JSON (`kokos-nmh/src/framing.rs`, 1 MiB cap enforced on the length prefix
  *before* allocating, in both directions) and forwards to the socket.
- Origin authentication: `kokos-nmh/src/origin.rs::from_args` derives the
  caller's identity from the **launch arguments** the browser supplies
  (`chrome-extension://<id>/` for Chrome; a manifest path + extension id for
  Firefox) — an extension itself cannot pass these; only the browser can.
  This is sent to the app in a `Hello` frame (`kokos-nmh/src/protocol.rs`)
  over the socket, *not* as part of the stdio protocol the extension speaks,
  so an extension cannot forge it via a crafted message.
- The app-side gate is `canonical_origin`/`is_allowed_origin`
  (`src-tauri/src/nmh/mod.rs`): both the stored whitelist entry and the
  incoming origin are reduced to a canonical key before comparing (never a
  raw-string compare) — this specifically prevents an extension from
  impersonating a whitelisted id by appending it as a trailing path
  segment (e.g. `chrome-extension://evil/<whitelisted-id>`). An unparsable
  or absent origin yields `None` → denied; this is fail-closed by
  construction, not by a fallback branch.
- Domain matching is strict eTLD+1 equality via a compiled-in public suffix
  list (`kokos-core/src/url_match.rs::etld_plus_one`/`same_site`) — it is not a "last two labels" heuristic (handles `co.uk`, `github.io`
  correctly per its own tests) and that it treats a backslash as an
  authority terminator (blocks a `evil.com\@example.com` userinfo spoof).
- Within a site, `get_logins` leaves out logins of other subdomains once the
  page's own host has one (`logins::order_for_page`). This only shortens the
  list; the release check (`anchored`) stays at eTLD+1.
- No scheme downgrade (`url_match::fill_allowed`): a login stored for
  `https://` (or stored without a scheme) is never offered or released on a
  plain-`http://` page of the same site; an `http://` login may still fill
  on `https://`. Loopback hosts (`localhost`, `*.localhost`, `127.0.0.0/8`,
  `[::1]`) are exempt. On private-network IP literals (`10/8`, `172.16/12`,
  `192.168/16`, `169.254/16`, IPv6 `fc00::/7`, `fe80::/10`) a login stored
  without a scheme still fills over plain http (routers and NAS boxes rarely
  serve TLS, and that traffic is readable only from the local network); one
  stored explicitly as `https://` does not. Host names (e.g. `*.local`) are
  not exempt.
- Per-site grants: `kokos-core/src/nmh_grants.rs` is the **persistent**
  tier (`origin`, `domain`) surviving app restart, keyed by exact
  `(origin, domain)` — a different origin on the same domain does
  NOT inherit a grant (dedicated negative-control test).
  `src-tauri/src/nmh/grants.rs` is the **session** tier
  ("once per site per session"). Both are gated behind a native
  confirmation dialog (`handlers::confirm`) for anything not already
  granted; `save_login`/`update_login` always confirm regardless of any
  grant, per that module's doc comment.
- Vault scope: the extension sees every **unlocked** open vault, not only the
  active tab. `get_logins` reads them active-first and records which vault
  each offered entry came from (`handlers::ConnScope::entry_vaults`); a later
  `get_secret`/`get_totp`/`update_login` on that entry acts on that vault
  only. A locked vault is never read, and a vault that is momentarily busy
  makes the lookup answer `locked` rather than return a partial list. Grants
  stay per vault (both tiers are keyed by vault). `save_login` writes to the
  vault picked in the confirmation dialog (default: the active vault when it
  is unlocked); the pick is accepted only when it names a vault the dialog
  offered as unlocked (`handlers::save_target`). Vault names and paths never
  reach the extension.
- Password-match check: `login_password_matches`
  (`handlers::login_password_matches`) answers only `{ "matches": bool }`:
  does a password the user just submitted equal the stored password of an
  entry. The extension uses it to stay quiet instead of offering to "update"
  a login to the value it already has. Same gates as `update_login` (entry
  anchored to the connection or the url, vault unlocked) but no confirmation
  dialog. The stored value never leaves `kokos-core`
  (`entries::field_value_matches`: constant-time compare, value wiped
  afterwards). The yes/no answer is still a guessing oracle, and not only for
  a hostile extension: the extension captures scripted form submits too, and
  a page can tell a match (no save prompt) from a mismatch (the prompt or its
  in-page hint appears), so a script on the site (XSS, a hostile page) can
  test guesses for the login of that site. Caps, as defence in depth
  (`handlers::MatchBudget`): at most 10 answers per minute across all
  connections, and at most 3 answers per entry in any 10 minutes; refusals
  answer `denied` and are audited as `extension_denied`. The extension adds
  its own cap of 3 checks per site per 10 minutes and, past it, skips the
  check and offers Update as before, so an exhausted budget gives the page no
  extra signal. Residual: about 3 guesses per login per 10 minutes (~430 a
  day) for a page script, which stops only weak, guessable passwords from
  being confirmed; the check is never offered by the page-facing request
  bridge, only by the background's save flow.
- Unlock requests: when every open vault is locked, `request_unlock`
  (`handlers::request_unlock`) brings the window forward with an unlock
  dialog. The master password, Touch ID and the saved password are used in
  the app only; the extension gets back no more than "a vault is readable now"
  (re-checked server-side, the WebView's answer is not trusted). One dialog
  at a time (`nmh/unlock.rs`): a second request joins the open one, and after
  a Cancel new requests are refused for 30 s, so a site cannot keep pulling
  the window to the front. The extension sends it only on a user action (the
  key icon, the popup, the fill shortcut) on a site Kokos is enabled on, and
  its generic request bridge refuses the action.
- The socket directory is created `0700` and the socket file `0600`
  (`src-tauri/src/nmh/mod.rs`). Two defense-in-depth peer checks sit on top of
  those permissions: a `getpeereid(2)` same-uid gate at accept, and
  a rotating shared-secret token the host must echo in `Hello`. See the
  UDS peer-auth entry under "Accepted / deferred risks" for exactly what these
  do and do not buy against a same-user attacker.
- **Windows has no file permissions to set here**, so the equivalent controls
  live on the pipe itself (`kokos-nmh/src/transport/named_pipe.rs`): an
  explicit *protected* security descriptor whose DACL is a single ACE granting
  only the current user's SID (never a NULL DACL, which would grant everyone),
  `PIPE_REJECT_REMOTE_CLIENTS` so the name is not reachable over SMB, and an
  explicit owner, the same SID. Pipe names are machine-wide, so another local
  account can create this one before the app starts; two checks keep that a
  denial of service. `FILE_FLAG_FIRST_PIPE_INSTANCE` makes the app refuse an
  occupied name instead of joining a stranger's pipe (Settings then says the
  name is taken), and both clients, the native-messaging host and the MCP
  sidecar, compare the owner of the pipe they opened with their own user
  before the first write: on a mismatch they close it and answer
  `app_not_running`, with no token or request sent. The kernel enforces the DACL on every
  open, before any of our code runs, which makes it the structural counterpart
  of the `0600` socket. The rotating token is unchanged and platform-neutral.
  What has NO counterpart today is the `getpeereid(2)` gate — see the Windows
  peer-auth entry under "Accepted / deferred risks".

### 4. Sync providers

`kokos-core/src/sync.rs` holds only the ordering logic (`resolve_lww`) and a
`SyncRemote` trait; its own doc comment states the trait "never sees
plaintext." The same holds in the Google Drive client
(`src-tauri/src/gdrive/api.rs`): `DriveClient::create`/`update`/`download`
take/return raw `bytes: &[u8]` and build a `multipart/related` body around
them with no encryption or decryption step in that file — the bytes handed
to `reqwest` are exactly the ciphertext blob `vault::save` already produced.
Reconciliation (`resolve_lww`, tie-broken by `rev` → `modified` →
`device`, lexicographically) compares the local ordering triple
(`OpenVault::sync_meta`, read from the decrypted vault) with the Drive copy's
triple, which is read from the file's Drive `appProperties` before anything is
downloaded. The comparison never touches plaintext, but the remote triple is
plaintext metadata that nothing authenticates: someone with write access to the
Drive app folder can raise `rev` and make a device pull an older copy. The
replaced local file is kept as `<vault>.conflict-r<rev>-<ts>.bak`
(`commands.rs::backup_conflict_copy`), so the change is recoverable but not
flagged.
`src-tauri/src/sync_config.rs` persists only a Drive file id, revision
number, and last-sync timestamp per vault (`sync.json`, 0600) — its own
comment states it "never holds secrets"; OAuth tokens live in the OS
keyring instead. `src-tauri/src/synced_folder.rs` only detects sibling
conflict-copy files and whether a path looks like it's under a known
synced folder — it has no encryption/decryption logic to check.

### 5. Untrusted-input parsers

- `kokos-core/src/kdbx.rs`: KeePass import via `keepass 0.8.7`. Confirmed
  the panic-safety wrap: `open()` calls `std::panic::catch_unwind` around
  the library's own database-open call, with a comment explaining exactly
  why — `keepass` 0.8.7 indexes the header unchecked in places, so a
  truncated-but-magic-valid file can panic mid-parse; since the input is
  untrusted and no profile sets `panic = "abort"`, the panic is caught and
  mapped to `VaultError::KdbxCorrupt` (fail closed) rather than aborting the
  process. `KdbxEntry`/`KdbxField` have hand-written `Debug` impls that
  redact `password`/`totp_raw`/`value` fields. A dedicated test
  (`import_is_additive_and_never_touches_nmh_grants`) confirms KDBX import
  never writes to the grants table. The KeePass Recycle Bin's entries are
  explicitly skipped at import (treated as user-deleted, not live) — this
  closes a previously-known gap (recycle-bin entries importing as live).
- `kokos-core/src/portable.rs`: JSON import/export. `portable.rs` never
  references `nmh_grants` at all — import only touches vault entries,
  folders, and tags, so it cannot mint or restore a browser-extension
  grant either. Real file attachments are intentionally excluded from the
  export bundle (only live in the encrypted `.kokos` file).
- `kokos-core/src/format/header.rs`: vault-file header parse — bounded reads
  via a `Reader` that checks slice bounds with `checked_add`/`.get(..)`
  (no panics on a truncated/hostile header). `read_header_only` reads at
  most `HEADER_READ_LIMIT` bytes (the 80 fixed header bytes plus the largest
  hint the `u16` length allows), so showing a hint never reads the whole
  file; a full open is capped at 1 GiB (`MAX_VAULT_FILE_SIZE`).
- `kokos-core/src/totp.rs`: `otpauth://` URI / bare-base32 parsing. Bad
  base32 is a typed `VaultError::TotpParse`, not a panic;
  `code_at` explicitly guards `period=0` (would divide by zero) and
  `digits≥10` (would overflow `10u32.pow`) — both are pinned by tests
  (`code_at_survives_zero_period`, `code_at_survives_large_digits`).

### 6. Multivault per-tab isolation

`src-tauri/src/session_registry.rs::SessionRegistry` holds N `Session`s
keyed by canonical absolute path (`VaultId = String`); `resolve()` fails
closed on an unknown explicit id (returns `None` rather than silently
falling back to the active vault). `src-tauri/src/state.rs::AppState` holds
one such registry behind a single `Mutex`. `src-tauri/src/autolock.rs`
itself is a small pure decision function (`should_lock`); the registry's
own `lock_all()` iterates every entry and locks each one — this
is an all-vaults operation, not per-tab, so the global idle watcher that
calls it locks every open vault together. `src-tauri/src/settings.rs`'s
`Settings.open_vaults: Vec<String>` / `active_vault: Option<String>` are the
only restore-related fields — both are plain path strings; there is no key
or password field anywhere in `Settings`, so a restored tab always reopens **locked**.

Residual risk named here: cross-vault leakage between tabs is bounded by
`SessionRegistry` being keyed and resolved per-id everywhere sampled
(`create_vault`/`open_vault` in `commands.rs` re-check state scoped to the
one path/id in question) — but the full command surface (`commands.rs` is
~5,000 lines) was not re-checked command-by-command when this section was
written; the later audits listed under "Audit history" covered multi-vault
session isolation and the full IPC surface.

### 7. macOS platform

- The keychain item (service `Kokos`, `src-tauri/src/keyring_store.rs`,
  backed by the `keyring` crate) has its "Always Allow" ACL pinned to the
  calling binary's code signature. As a consequence, an unsigned/ad-hoc dev
  rebuild re-prompts on every launch (each rebuild has a fresh signature),
  while a build signed with a stable identity does not.
- Touch ID: `src-tauri/src/biometric_macos.rs` stores the master password
  behind a **separate** Keychain service, `Kokos-Biometric`, gated by a
  `SecAccessControl` created with `BIOMETRY_CURRENT_SET` (requires the
  *currently* enrolled fingerprint set — re-enrolling invalidates the item)
  and protection class `AccessibleWhenPasscodeSetThisDeviceOnly` (excluded
  from iCloud Keychain sync/backup; destroyed if the device login password
  is removed). Reading the item's data is what makes the OS itself present
  the Touch ID sheet (`SecItemCopyMatching` with `kSecReturnData`) — the
  gate is OS-enforced, not an app-level check. Every failure mode (no
  entry, wrong finger, cancelled, biometry locked out) collapses to one
  generic error message via `unlock_biometric`'s single `map_err`
  arm — no oracle for which failure occurred.

### 8. Local AI (model download, embedding, text import)

The `kokos-ai` crate holds the local-AI features: semantic search over entry
metadata, and an optional generative text-file import. It depends on `ort`
(ONNX Runtime) and `tokenizers` for embeddings, and on `candle-core` /
`candle-transformers` for pure-Rust CPU inference of a quantized GGUF model
for text import. **Crate isolation:** `kokos-ai` is a dependency of the app
(`src-tauri`) only; none of these runtimes is a dependency of `kokos-core` or
of the native-messaging host `kokos-nmh`, so the heavy/native surface never
enters the tiny NMH binary or the crypto core (checkable with
`cargo tree -e no-dev -i ort` / `-i tokenizers`).

- **Network egress (the only one besides sync).** The only network calls in
  these features are the model downloads, all of which go through
  `kokos-ai/src/download.rs::download_verified` (blocking `reqwest`). The
  embedding model is fetched only by the `ai_model_download` command, which
  the user reaches through a button naming the size, not through the feature
  switch. Downloading and enabling are deliberately separate: consent is given
  to a specific transfer, and `ai_enable` performs no network call at all (it
  refuses with `model_missing` unless the files are already on disk). The
  text-import model is downloaded the same way, by its own opt-in command in
  `src-tauri/src/text_import.rs`, and additionally requires AI to be enabled.
  Every download streams a URL **pinned to a specific Hugging Face commit**,
  hashing as the bytes arrive, and is **SHA-256-verified before the file is
  accepted**: bytes go to a `.part` temp that is renamed onto the destination
  only on a digest match and deleted otherwise, so a mismatch never lands at
  the destination and leaves no temp behind — fail-closed. A ceiling (3 GiB)
  is enforced against both the advertised `Content-Length` and the bytes
  actually received. An empty URL or empty expected hash would also fail
  closed (HTTP error before any write; a 64-char digest can never equal
  `""`), and a test (`every_model_is_fully_pinned`) enforces that every
  registry entry is fully pinned. After download the features are **fully
  offline** — no per-query network, no telemetry. Inference is **CPU-only**.
- **Build-time supply chain.** On macOS and Linux, `ort`'s default
  `download-binaries` feature fetches the ONNX Runtime **native library at
  build time** and links it statically (not pinned by us; `ort-sys`
  self-verifies the download against a baked hmac-sha256). On Windows, ONNX
  Runtime is instead loaded dynamically at runtime from `onnxruntime.dll`
  when an embedding session is first built; a missing or too-old DLL degrades
  to a failing embedder, not a crashing app. Either way this is a
  build/packaging surface rather than a runtime network one, and correct
  bundling of the runtime library is checked at release packaging, not here.
- **Opt-in + audited.** `Settings.ai_enabled` defaults **false** (a
  backward-compat test confirms a pre-existing `settings.json` loads with AI
  off). Enabling, disabling, and model downloads are audited into the active
  vault (`ai_enabled` / `ai_disabled` / `ai_model_downloaded` /
  `ai_gen_model_downloaded`); audit is best-effort and never fails the
  command. `commands::set_settings` accepts a full `Settings` object from the
  frontend, but `settings::preserve_backend_managed` overwrites `ai_enabled`
  and `ai_model` (along with `open_vaults`/`active_vault`) with the backend's
  cached values before saving, so the WebView cannot flip AI on or change the
  model by that route — toggles go only through the audited
  `ai_enable`/`ai_disable` commands. A unit test pins this.
- **Embedding input chokepoint.** `kokos-ai/src/meta.rs::embedding_input` is a
  whitelist: it can only emit the entry title, URL domain, folder name, tag
  names, and entry type — never a password, an `is_protected` value, `notes`,
  a TOTP seed, a PIN, or a card number. A boundary test
  (`embedding_input_whitelists_metadata_and_never_leaks_a_secret`) feeds an
  entry carrying each of those and asserts none reaches the output.
- **Vector storage.** Embeddings live in a per-vault, per-machine sidecar
  (`kokos-ai/src/store.rs`) sealed with XChaCha20-Poly1305 under a subkey
  derived from the vault key (`crypto::derive_subkey` with a domain-separation
  label). It is **not** synced and **not** part of the `.kokos` container. A
  corrupt, truncated, or wrong-key sidecar fails authentication and degrades
  to an empty store that is rebuilt, rather than an error.
- **Generative text import.** Unlike embeddings, text import necessarily feeds
  the full content of a user-chosen plaintext file (up to 4 MiB) to the local
  model, since that file is the credentials being imported. The model's output
  is never trusted as data: every proposed field value must be a **verbatim
  span of the source text**, and `kokos-ai/src/text_import/integrity.rs::validate`
  rejects any span that is out of bounds, off a character boundary, or whose
  echoed value disagrees with the source. The deterministic (LLM-free)
  heuristic importer goes through the same guard. Proposals are shown for
  review before anything is written to the vault. File contents, names, and
  paths are never logged; the audit trail records counts only.

MSRV note: adding local AI raised the workspace `rust-version` from 1.77 to
1.85 (`ort`/`tokenizers` pull `edition2024` transitive deps, e.g.
`rand_pcg 0.10`), later dependency updates raised it to 1.88 (`ort`
2.0.0-rc.13, `image`, `time`, `plist`, `darling`), `rusqlite` 0.43 raised
it to 1.89, and `candle-core` 0.11 raised it to 1.94 (x86_64). The workspace crates are not
published to crates.io (`publish = false`), so there are no external MSRV
consumers.

### 9. AI assistant (MCP)

An external AI client (Claude Desktop, Claude Code, Cursor, ...) spawns the
`kokos-mcp` sidecar over stdio. The sidecar is a proxy only: it links neither
`kokos-core` nor tauri and cannot open a vault. It reaches the app over its
own local endpoint (`mcp.sock` / `\\.\pipe\dev.kuksov.kokos.mcp`), separate
from the extension channel, with the same Layer A (peer uid / pipe client)
and Layer B (token file, rotated per start; mode `0600` on unix, on Windows
it inherits the ACL of the user profile directory) checks.

- **Off by default, twice.** The listener is bound only while Settings →
  "AI assistant (MCP)" is on, and each vault must additionally be marked
  "Available to AI" (stored in the vault's `metadata` table; absent = off).
  A vault that is not opted in answers exactly like a vault that does not
  exist.
- **Protected and secret fields never leave the app.** Every response is built in
  `kokos_core::mcp_view`: a field value is dropped when it is protected, a
  `secret`/`otp` field, or belongs to a card entry (card notes are never
  sent either); of a Wi-Fi entry only the SSID and security mode go out
  without the sharing switch; of an SSH key entry only the host does, and its
  key material (private and public key, fingerprint, passphrase) never does,
  whatever the switch says. Logins and emails become
  HMAC-SHA256 pseudonyms keyed per sidecar process (`acct-<10 hex>`, email
  domain kept) unless the per-vault "Show logins as they are" switch is on
  (off by default; logins then become searchable too); vaults are named to the AI by an opaque per-sidecar id
  (`vault-<10 hex>`) and their file name, never their path; of a URL only the host goes out (no scheme, userinfo, port,
  path, query or fragment), and a value whose host is not a plausible
  hostname is dropped. Notes and custom field values (custom URL fields
  included) are sent only when the per-vault "Share notes" switch is on,
  capped at 4000 characters each. The secret-field filter does not inspect
  free text: a note a user filled with a password or recovery code is sent
  as written when sharing is on. Search
  matches only what the AI could already see. Duplicate detection compares
  passwords inside the app and returns only entry ids and a boolean.
- **No change without a click.** The AI can only add operations to a draft:
  create folder or tag, rename or move an entry, add or remove a tag, move an
  entry to the Trash. The op set is a closed enum (`deny_unknown_fields`);
  empty-trash, permanent delete, restore and field edits cannot be expressed.
  A submitted set is applied only from the in-app review dialog, in one SQLite
  transaction, re-validated against the vault at that moment. A lock of the
  vault expires pending sets and drops undo data (`Session::lock_generation`
  is a process-unique unlock id, so a re-unlock never matches an old one).
  The dry-run validation is rolled back without marking the vault edited.
- **Auto-lock is not defeated.** MCP calls do not count as user activity.
- **Residual risks (accepted).** Titles, website hosts, folder and tag
  names, pseudonymized logins (and notes, if shared) go to the AI provider.
  Text a user stored in their own entries can steer the AI (prompt
  injection); the review dialog is the control. Any process running as the
  same user can read the token file, as for the extension channel. A locked
  vault answers `locked` rather than `vault_not_found`, which reveals that a
  vault at that path is open in the app.

### 10. Windows Hello (Windows fast unlock)

- Each vault with fast unlock on gets its own Windows Hello key
  (`KeyCredentialManager`, name `kokos-` + 16 hex of SHA-256 of the vault
  path), held by Windows: in the TPM where there is one, otherwise a software
  key protected by Windows.
- Enabling signs a fresh 32-byte random salt with that key. The signature
  (RSA PKCS#1 v1.5, deterministic) goes through
  `HKDF-SHA256(salt, info = "kokos-hello-v1")` into a 32-byte key that seals
  the master password with XChaCha20-Poly1305; version and salt are
  associated data (`src-tauri/src/hello_blob.rs`). Only
  `version | salt | nonce | ciphertext` is stored, in Credential Manager under
  service `Kokos-Hello`.
- Windows produces a signature only after the user passes Windows Hello
  (face, fingerprint or the Windows PIN), so a process that reads the blob
  from Credential Manager gets nothing it can open. Unlocking signs the salt
  again, derives the same key and opens the blob, all inside one
  `spawn_blocking` closure together with `vault::open`; Kokos's copies of the
  signature, the key and the password are `Zeroizing`. The WinRT buffer
  Windows returns the signature in cannot be wiped by the app.
- Every unlock failure (no blob, key gone, cancelled, wrong PIN, damaged
  blob) collapses to one generic error. The setting reads as off when the key
  is gone (Hello or PIN reset), checked without a prompt
  (`KeyCredentialManager::OpenAsync`).
- Windows Hello does not work in a Remote Desktop session; the setting then
  shows as unavailable.
- Uninstall (`--uninstall-purge`) removes the `Kokos-Hello` credentials and
  their Windows Hello keys.

### 11. Passkeys (WebAuthn through the browser extension, beta)

Kokos can act as a passkey provider for websites, opt-in from the extension's
settings (off by default). The path is page → MAIN-world hook → ISOLATED
content script → extension background → `kokos-nmh` → app
(`src-tauri/src/nmh/passkey.rs`, `kokos-core/src/passkey/`).

- **The page owns the MAIN world.** The hook (`passkey-main.content.ts`)
  replaces `navigator.credentials.create/get` on sites where Kokos is enabled
  and passkeys are on, in the top frame only. Nothing in that world is
  trusted, and neither is the MAIN ↔ ISOLATED channel (DOM events the page
  can read and send). A page can only ask for its own origin.
- **Origin binding.** The background sets the request's origin from the
  browser-supplied `sender.origin` (or the origin of `sender.url`) and refuses
  anything that is not the top frame of a tab, not https (localhost aside), not
  an enabled site with its host permission, or arrives while passkeys are off
  (`lib/passkey-bridge.ts`, fail closed on any error). The app checks again:
  the rpId must be the origin's host or a registrable parent domain of it,
  never a public suffix (`passkey::check_rp_id`, public suffix list), and
  `clientDataJSON` is built by the app from the origin, not by the page.
  Cross-origin frames and Related Origin Requests are refused; the browser's
  own WebAuthn then runs. The generic extension bridge refuses passkey
  actions, so they cannot bypass these checks.
- **User consent.** Nothing is registered without the passkey prompt in the
  app, one prompt at a time per tab, with a 10-second refusal after a denial
  (`nmh/passkey.rs::ask`). A sign-in is approved there too, unless the
  extension confirmation mode covers the site (`nmh_confirm_mode`, the same
  grants as `get_secret`: one per vault, extension and registrable domain,
  `grants::needs_confirm` whitelists `passkey_get`), only when exactly one
  passkey answers (or the user picked it in the page), and only for a vault
  that verifies the user without the prompt (`granted_pick`): Touch ID /
  Windows Hello still runs, and a site that requires verification from a
  vault without it always gets the prompt (with the password field unless its
  verification window is open, below). The user still picks
  Kokos in the page; a grant release is audited
  (`extension_passkey_granted`). When the page aborts a request, navigates away or
  its tab closes, the extension takes the request back (`passkey_cancel`, on a
  connection of its own): the prompt closes and nothing is signed or stored.
  A cancel can only stop a request, never approve one. `passkey_probe` (no prompt) answers only whether a
  vault could answer, so the extension knows whether to offer Kokos; it never
  signs. `passkey_list` (no prompt, same budget of 10 per tab per minute) gives
  the extension the account names of the site's passkeys for its list in the
  account field (conditional UI); the list is drawn in a closed shadow DOM in
  the extension's world, and the page learns nothing until the user picks a
  passkey, which then goes through `passkey_get` with its id.
- **Signal API.** `passkey_signal` lets a site hide its own passkeys that it
  no longer knows (`signalUnknownCredential`, `signalAllAcceptedCredentials`),
  bring back hidden ones it lists again, and rename the account
  (`signalCurrentUserDetails`). Same origin and rpId checks as every passkey
  request, no prompt, 10 per tab per minute in the extension and at most 20
  changes per site per hour in the app (across tabs and browsers), unlocked
  vaults only, one audit row per kind of change (`passkey_hidden`,
  `passkey_restored`, `passkey_renamed`), so a page cannot flood the activity
  log. Nothing is
  deleted or signed: a hidden passkey stays in the vault (`hidden_at`) and the
  user can show it again; a malformed accepted list is refused whole.
- **User verification.** The UV flag is set only after Touch ID / Windows Hello (when the vault
  has it) or the vault password typed in the prompt and checked by the backend
  (`vault::PasswordCheck`); the WebView cannot claim it. A click alone is user
  presence (UP) only. Once the password was checked in a passkey prompt and the
  request signed, that vault counts as verified for the same site (eTLD+1) and
  extension for the confirmation session length (`nmh_session_minutes`,
  `Grants::verify_if`): later requests from them that require UV are answered
  with UV = 1 without the password field, but always after the user's click in
  the prompt; a site grant never skips the prompt for them. A password typed
  for one site never verifies another. The window is never extended by its
  use, is re-checked after the prompt, and ends with every grant on a lock,
  close, integration toggle, confirmation-mode change or new master password /
  key file (`invalidate_confirms`). A window is offered only when it stays
  open for the whole prompt, so it never ends under an open prompt that
  skipped the password field. Accepted residual: within that window, a
  person at the unlocked computer who clicks the prompt for that site gets
  UV = 1 (and PRF results) without the password.
- **Authenticator properties.** ES256 or EdDSA (Ed25519), the first the site
  lists; RS256 is not made. Attestation `none`, signature
  counter always 0, backup flags BE=1/BS=1 (the vault file is a synced copy).
- **PRF.** Every new passkey gets a random 32-byte `prf_secret`; a `prf`
  request is answered with `HMAC-SHA-256(prf_secret, SHA-256("WebAuthn PRF"
  ‖ 0x00 ‖ input))`, computed in the app after the same approval and
  verification as the signature, bound to the passkey used and so to its
  rpId. The secret never leaves the app; the page gets the results for its
  own inputs only, as from a security key's `hmac-secret`. One secret serves
  every request, so results are given only with UV: a request carrying PRF
  inputs is handled as `userVerification: "required"` (Touch ID / Windows
  Hello, else the vault password; a remembered site does not skip that), and
  the results are computed only when the user was verified. A click alone, or
  a page that asks without verification, never gets them. Passkeys without a secret (made before PRF, imported)
  answer with no results; none is created later, so a site never sees a
  passkey's PRF change. The JSON export carries the secret like the private
  key.
- **Other boundaries.** A passkey on a trashed entry never signs. Passkeys never reach an AI client
  (`mcp_view`: a `has_passkey` flag at most).

## Risks & mitigations

| Risk | Boundary | Likelihood / impact | Mitigation | Status |
|---|---|---|---|---|
| Master-password brute force | Crypto core | Low likelihood (requires the vault file) / high impact | Argon2id, 64 MiB memory / 3 iterations / parallelism 4 for new vaults (the app sends the defaults; `validate_for_new` accepts 19–256 MiB and 2–10 iterations) | Mitigated |
| Crafted `.kokos` KDF cost bomb (DoS on open) | Crypto core / file format | Low likelihood (victim must open a hostile file) / low (transient hang, not compromise) | Open-time ceiling rejects an unauthenticated header asking for >256 MiB or >10 iterations *before* Argon2 runs (`Argon2Params::within_open_budget`), on top of `validate()`'s wider general bounds; a new vault must also pass `validate_for_new` (at least 19 MiB and 2 iterations, at most the open ceiling). The format is specified in [FORMAT.md](FORMAT.md) | Mitigated |
| Nonce reuse (AEAD) | Crypto core | Very low / high (nonce reuse breaks XChaCha20-Poly1305 confidentiality) | Fresh random 24-byte nonce generated on every `save`/`change_password`, never reused or derived | Mitigated |
| Secret in logs/Debug output | Crypto core, KDBX parser, sync | Low / high | Hand-written redacting `Debug` impls on `OpenVault`, `PendingRestore`, `KdbxEntry`, `KdbxField`; TOTP/NMH host explicitly never logs | Mitigated |
| Phishing via loose domain match | NMH | Medium / medium | Strict eTLD+1 equality (public suffix list), not a "last two labels" heuristic; backslash-authority spoof blocked; no https-to-http downgrade | Mitigated |
| Malicious extension origin spoof | NMH | Medium / high | Origin comes from the browser's launch args, not the extension's messages; canonicalized whitelist compare closes the trailing-path impersonation gap | Mitigated |
| Malicious import file crash/DoS | Untrusted-input parsers | Medium / low (crash, not compromise) | `catch_unwind` around the KeePass parser; bounds-checked header reader; guarded TOTP math (no div-by-zero/overflow panics); capped file sizes, and item counts for browser, Bitwarden, LastPass, Proton Pass and 1Password imports; ZIP exports read in memory only, with caps on entry count, inflated size and compression ratio; a failed import leaves nothing in memory | Mitigated |
| Compromised WebView reading secrets of an unlocked vault | N/A (IPC surface) | Low / high | `reveal_field` returns one protected field per call; non-protected fields are refused | Accepted residual: no second authentication on `reveal_field` or on JSON export (see "Frontend XSS surface" under "Accepted / deferred risks") |
| Cross-vault leak (multivault) | Multivault isolation | Low / medium | Per-id `SessionRegistry` keyed by canonical path; fail-closed `resolve()` on unknown id | Mitigated (partially verified — see boundary 6 residual note) |
| Tampered or substituted AI model download | Local AI | Low / medium | Opt-in download from commit-pinned URLs; SHA-256 verified before the file is accepted, fail-closed with no temp left behind; 3 GiB size ceiling | Mitigated |
| Vault secrets reaching the embedding index | Local AI | Low / high | Whitelist-only `embedding_input` (title, domain, folder, tags, entry type), pinned by a boundary test; vector sidecar AEAD-encrypted under a vault-key subkey, never synced | Mitigated |
| AI output injecting values not present in an imported text file | Local AI | Medium / medium | Integrity guard accepts only verbatim spans of the source text; proposals are reviewed before being committed to the vault | Mitigated |
| Sync server sees plaintext | Sync providers | Low / high | Only ciphertext bytes are ever handed to the Drive/folder transport; LWW reconcile runs locally and never on plaintext | Mitigated |
| Rollback through forged Drive metadata | Sync providers | Low / medium (an older genuine copy replaces a newer one) | The replaced local file is kept as a `.conflict-…bak` copy; the remote revision in `appProperties` is not authenticated | Accepted residual |
| Clipboard exposure | N/A (OS clipboard) | Medium / medium | Auto-clear after `clipboard_seconds` (default 30s, user-configurable), plus clear-on-exit; unconditional clear on read failure | Accepted residual |
| Vault file stolen at rest | Crypto core / file format | Medium / high | File is fully AEAD-encrypted; header carries no secret material; atomic-save file permissions never widen (0600 for a new vault) | Mitigated |
| Keychain re-prompt / ACL | macOS platform | High (dev builds) / low (annoyance, not a break) | Keychain ACL is pinned to the binary's code signature (see boundary 7); a stable code-signing identity for release builds avoids the re-prompt | Mitigated (dev-mode limitation documented, not fixed) |
| Vaults left unlocked in a background process | N/A (app lifecycle) | Medium / medium | Closing the window to the tray locks every vault by default (`lock_on_close`); idle auto-lock and lock-on-sleep keep running while the window is hidden, and a hidden window produces no input that would reset the idle timer | Accepted residual (when the user turns `lock_on_close` off) |
| Extension raising the unlock dialog over and over (focus stealing / password-prompt fatigue) | NMH | Low / low (annoyance; the password is never typed outside the app) | User-action-only and enabled-site-only on the extension side; one dialog at a time and a 30 s refusal after Cancel in the app (`nmh/unlock.rs`) | Mitigated |
| Guessing a stored password through the match check | NMH | Low / medium (one yes/no per guess, for the login of the site the guesses are typed on; a page script can drive it through scripted submits) | Anchored entry and unlocked vault required; app caps of 10 answers per minute overall and 3 per entry per 10 minutes, refusals audited; extension cap of 3 checks per site per 10 minutes with a fallback that looks the same to the page; not reachable from the extension's page-facing bridge | Accepted residual (rate-limited: ~430 guesses per login per day) |
| Phishing site asking for another site's passkey | Passkeys | Medium / high | Origin from the browser, rpId checked against it with the public suffix list, `clientDataJSON` built by the app; top frame only; refused otherwise | Mitigated |
| Silent signature by a page script (XSS on the relying party) | Passkeys | Low / high | Every create, and every get the confirmation mode does not cover, needs approval in the app prompt (outside the page, no clickjacking); one request per tab, cooldown after a denial; UV only after Touch ID / Windows Hello / vault password | Accepted residual (an approved request from an XSS-compromised page signs, as with any authenticator; with a site grant, a click on the in-page card is the only gesture, as for a password fill under the same grant) |
| Site script hiding the user's passkeys (Signal API) | Passkeys | Low / low (a passkey stops being offered on its own site) | Own rpId only, never deleted, shown in the login with "Show again", comes back when the site lists it, audited, rate-limited | Accepted residual |
| UDS peer-auth gap | NMH | Low / low (same-user access already compromises the vault) | `getpeereid(2)` same-uid gate + rotating shared-secret token in `Hello`; both defense-in-depth over the `0600` socket — see below | Mitigated (defense-in-depth) |

## Accepted / deferred risks

- **Passkey private keys in exports and copies (ACCEPTED):** the portable
  JSON export carries passkey private keys in the clear, like passwords, and
  the export warning says so. A passkey copied to another vault, or present in
  several copies of a synced file, works from each of them; that is how synced
  passkeys behave (counter 0, BE/BS set).
- **Passkey prompt fatigue and the page-side chooser (ACCEPTED):** the "Kokos /
  another device" card is drawn in the page (closed shadow DOM) so the tab
  keeps its focus; a page can cover or imitate it, but only on its own origin,
  and the real decision is the app prompt. If the browser or the extension
  stops while the prompt is open, nothing takes the request back: the prompt
  stays until it times out (60 s), and approving it then stores a passkey the
  site never received.
- **A site can learn whether Kokos holds a passkey for it (ACCEPTED):**
  before showing the "Kokos / another device" card, the extension asks the
  app, without a prompt, whether any passkey exists for the page's rpId
  (`passkey_probe`). The page can tell the card from the browser's own dialog,
  so it learns one bit about its own site, never about another one. The probe
  does not carry the page's `allowCredentials`, so a page cannot test its
  account ids to find out which account the visitor has, and it is capped at
  10 per tab per minute.
- **Conditional UI next to the browser's (ACCEPTED, beta):** a conditional
  request runs the browser's own one and Kokos's side by side; Kokos's
  passkeys are offered in its own list (the field's key icon), not inside the
  browser's autofill, which extensions cannot add to. The first credential
  picked answers, and the other side is aborted.
- **Passkey sign-ins under a site grant (ACCEPTED):** with "once per site per
  session", "remember" or "trust the extension", a sign-in on a granted site
  needs only the click on the in-page card or list, which a page can cover or
  imitate on its own origin. The signature is still bound to that origin, and
  the grant is the one the user already gave for the site's passwords, which
  that same page could read through a fill.

- **Windows Hello prompt raised by another program (ACCEPTED):** any process
  of the user can open the vault's Windows Hello key by name and ask for a
  signature. Windows then shows its own Hello prompt, which does not say which
  program asked. A user who confirms an unexpected prompt hands that process
  the key to the sealed master password. Mitigation is the user: Kokos asks
  only when the user unlocks a vault with Windows Hello, turns it on, or
  changes the master password, so a prompt at any other time is a warning
  sign. Same trade-off as other password managers using Windows Hello.
- **Windows Hello without a TPM (ACCEPTED):** on a machine without a TPM the
  Hello key is a software key protected by Windows, not by hardware. The gate
  still needs the user's face, fingerprint or PIN.
- **Drive refresh token in the credential store (ACCEPTED):** on Windows and
  Linux the Google Drive refresh token stays in Credential Manager / the
  Secret Service, readable by any process of the user. It gives access to the
  encrypted vault file on Drive, never to its contents.
- **Leftover saved passwords on Linux (ACCEPTED):** the startup purge cannot
  delete an entry in a locked keyring, or one the Secret Service wants
  confirmed (KeePassXC can ask); it retries at every launch, and in the second
  case tells the user to remove the entry. Until then the old copy stays
  readable whenever the keyring is unlocked. Kokos itself never reads it.

- **UDS peer-auth gap (MITIGATED — defense-in-depth):** `nmh.sock`
  is reachable by filesystem permissions alone (directory `0700`, socket file
  `0600`), so any process running as the same user can connect and present a
  whitelisted origin in `Hello` — the origin is proven only at the *host's*
  launch-args, never to the app across the socket. Two peer checks now sit on
  the handshake (`src-tauri/src/nmh/mod.rs`):
    1. **`getpeereid(2)` same-uid gate** — `serve()` rejects, before reading a
       byte, any peer whose effective uid is not the app's own. The `0600`
       socket already blocks *other* users from connecting at all; this
       additionally rejects a same-path peer with a *different* euid, the only
       realistic instance of which is a `root` process that bypassed the file
       permissions.
    2. **Rotating shared-secret token** — the app writes a random token to a
       `0600` `nmh.token` file at each listener start (rotated per generation),
       the host reads it (same-user FS access) and echoes it in `Hello`, and
       the app rejects any peer that cannot present the current token
       (`token_matches`).
  **What this does NOT buy (stated plainly, so the mitigation is not
  oversold):** both layers are defense-in-depth *redundant with the `0600`
  socket permission* against the original same-user threat. A same-user
  attacker has the same FS access as the host, so it reads the `0600`
  `nmh.token` file exactly as the host does — and, more to the point, a process
  already running as this user can read the encrypted vault file and may read
  the app's own memory. What it gets from the OS credential store depends on
  the platform: on macOS the `Kokos` keychain item is ACL-pinned to the app's
  code signature and `Kokos-Biometric` needs Touch ID (see boundary 7); on
  Windows the `Kokos-Hello` blob opens only with a Windows Hello signature (see
  boundary 10); on Linux no master password is stored. Windows Credential
  Manager and the Linux Secret Service themselves have no per-app binding. No
  application-level mechanism defends against
  same-user code execution; only OS-level process isolation would. The token
  binds a connection to the current listener generation and raises the bar a
  step; the uid gate closes the narrow root-bypass case. Plain
  (non-constant-time) token comparison is deliberate: a same-user attacker can
  read the token outright, so a timing side channel here would defend nothing.
  Contrast: KeePassXC uses a libsodium `crypto_box` handshake + key-pinned
  association — a higher bar, but likewise no defense against same-user code
  execution on a single-user account.
- **Windows peer-auth is one notch weaker than unix (ACCEPTED; follow-ups
  named in the code):** the pipe DACL restricts connections to this user's SID
  and the rotating token still binds a connection to the current listener
  generation. The server side is authenticated: clients talk only to a pipe
  owned by their own user, so another account that holds the name first gets
  nothing. An app from before the pipe had an explicit owner fails that check
  when it runs elevated, because Windows then defaults the owner to the
  Administrators group; it shows as not running until it is restarted at the
  current version. Two unix protections have no Windows counterpart yet:
    1. **No peer-SID comparison.** `serve` refuses only a peer it cannot
       identify at all (`peer_is_identifiable`, via
       `GetNamedPipeClientProcessId`); it does not compare the client's user
       against its own. A process holding an elevated token — the rough
       analogue of `root` here — therefore reaches the listener where the
       `getpeereid(2)` gate would have stopped it. Closing it needs
       `OpenProcessToken`/`GetTokenInformation` or
       `ImpersonateNamedPipeClient`; the intended home is named in the code as
       `client_is_same_user()` beside `client_process_id`.
    2. **The token file is not `0600`.**
       `%APPDATA%\dev.kuksov.kokos\nmh.token` inherits the roaming-profile
       ACL, which grants the user, SYSTEM *and* Administrators — strictly
       wider than the unix `0600`. Tightening it with `SetNamedSecurityInfoW`
       is the named follow-up.
  Both sit inside the same concession as the UDS entry above: a process
  running with the user's own rights can read the vault, the credential store
  or the app's memory directly, and no application-level mechanism changes
  that. The honest difference is that unix closes the narrow elevated-bypass
  case and Windows currently does not — a real gap in defense-in-depth rather
  than a cosmetic one.
- **Clipboard exposure:** copying a secret places it on the OS clipboard;
  mitigated by auto-clear after `clipboard_seconds` (default 30s,
  `src-tauri/src/settings.rs`) and an unconditional clear on read failure
  (`commands.rs::clear_clipboard_if_unchanged`). Accepted residual — no OS
  API lets an app fully prevent another app from having already read the
  clipboard in that window.
- **Background process after the window closes (close-to-tray):** with
  `close_to_tray` on (the default), closing the main window hides it and the
  process keeps running so the native-messaging host stays reachable
  (`src-tauri/src/tray.rs`). With `lock_on_close` on (also the default) every
  vault is locked right after the window hides: the lock runs on a background
  thread (it saves each vault) and normally completes within a fraction of a
  second. An extension request that already holds a grant and arrives in that
  interval can still be answered; after it the extension sees "locked", not
  "unlocked". One more nuance: a vault that is out on loan to a running
  operation (a save, an import) when the lock runs is marked locked at once,
  but its key is dropped only when that operation returns it, so the key can
  stay in memory for the rest of that operation. A user who turns
  `lock_on_close` off keeps vaults unlocked for longer than before: until the
  idle auto-lock (`auto_lock_minutes`, which still runs while hidden — only
  input in the window or an unlock resets the idle timer, extension requests
  do not), lock-on-sleep, Lock All in
  the tray menu, or Quit. Accepted residual of that opt-out. On Linux without a
  tray host (or without the appindicator library) the window is never hidden:
  closing quits as before.
- **Memory remnants after lock:** locking or closing a vault wipes the key and,
  through a wrapper around SQLite's allocator
  (`kokos-core/src/db/wipe_alloc.rs`), every heap block SQLite frees: the
  database image, its earlier reallocated copies, page cache and journals. Not
  covered: values already copied out of SQLite into ordinary Rust strings, IPC
  messages or the WebView; memory SQLite recycles internally (lookaside slots,
  page-cache slots), which is wiped only when the connection closes; stack
  copies; and anything the OS swapped out while the vault was open. The wrapper
  can only be installed before SQLite is first used in the process, so it goes
  in first thing at startup. If other code still initialises the same SQLite
  library earlier (on Linux the system
  WebKitGTK can resolve its SQLite calls to the copy bundled in the Kokos
  executable), the default allocator stays and freed blocks keep their content
  until reused, as before.
- **Frontend XSS surface:** limited — no remote content is loaded; CSP is
  `default-src 'self'; script-src 'self'; ...; img-src 'self' data:; ...;
  object-src 'none'; form-action 'none'` (`src-tauri/tauri.conf.json`). Code
  that still got to run inside the WebView could read the protected fields of
  an unlocked vault one by one through `reveal_field`, which has no second
  authentication. JSON export has none either, but writes only to a path the
  user picked in a native dialog. Accepted residual: the editor needs the
  value on demand, and a prompt per reveal would not stop code that can draw
  the prompt itself.

## Audit history

**2026-08 — deep adversarial audit.** Scope: the crypto core, the
native-messaging protocol, multi-vault session isolation, the secret boundary,
and the untrusted parsers. Method: an independent finder pass per surface, with
every candidate finding refuted by a separate reviewer before it was accepted.
Five findings:

- Session grants issued to the browser extension leaked across open vaults.
  Fixed by invalidating in-memory grants on every active-vault change — switch,
  open and create — rather than on an explicit switch alone.
- An out-of-set template field type aborted an entire portable import. Fixed.
- Attacker-controlled KDF parameters were accepted from an unauthenticated
  vault header at open time, allowing resource exhaustion via a crafted file.
  Closed by an open-time ceiling of 256 MiB and 10 iterations, enforced before
  key derivation (see the risk table above).
- The vault header is not AEAD-authenticated. **Accepted** — this matches the
  reference implementation and is not exploitable for disclosure or for
  authentication bypass; the hint field is silently rewritable. The flags, KDF
  parameters, salt and nonce are also read before the AEAD tag is checked, so tampering with them can make a
  valid vault fail to open or ask for a key file: an availability problem, not
  a disclosure.
- The Unix-domain socket had no peer authentication. **Mitigated** with two
  defence-in-depth checks: a `getpeereid(2)` same-uid gate, and a rotating
  shared-secret token echoed in the handshake. Both are redundant with the
  `0600` socket mode against a same-user attacker, and are documented as such.

The secret-boundary surface came back clean.

**2026-08 — static application security testing.** Scope: the crypto core; the
backend and its full IPC surface (121 commands at the time); the native-messaging
boundary; sync and the untrusted parsers (OAuth, portable import and export,
KDBX, HIBP); and the frontend. The browser extension was covered separately, as
a requirements specification checked against its own source. Method: audit
only, a finder pass followed by an independent refute-by-default verification
pass, with dismissed candidates recorded alongside the reason for dismissal.

As found: **15 findings — 0 critical, 4 high, 6 medium, 4 low, 1
informational.** The four high-severity findings were a TOTP seed and live code
leaking through a derived debug implementation; a password-change backup that
remained decryptable under the rotated-away password; an uncatchable native
stack overflow on a deeply nested KDBX group, which defeated the documented
fail-closed parser boundary and terminated every open vault; and a clipboard
force-clear on lock that could be starved, letting a copied secret outlive a
lock.

All four high findings, all six medium findings and all four low findings have
been remediated. The KDBX parser is vendored and patched with an in-parser
depth guard covering entry and history recursion. Each backend fix carries a
regression test written failing-first. Three minor trade-offs introduced by the
remediation itself are accepted and recorded: an interaction between the
password-change fix and a pre-migration backup, a best-effort unlink that is
non-fatal when it fails, and a generator bound that is now slightly
over-strict at the class-minimum edge.

**Current posture: low.** No finding from either audit remains open. The one
accepted risk — the unauthenticated vault header — is described above.
