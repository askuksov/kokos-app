# Kokos Password Manager — Security Whitepaper

_Last updated: 2026-12-22. Describes Kokos 0.5.0 and the passkey changes after it._

This document explains how Kokos protects your vault: which keys exist, where
they live, what is encrypted and with what, what can leave your device, and
where the protection stops. It is written for a technically curious user. The
engineering detail, with every check traced to the code that performs it, is in
the [threat model](THREAT-MODEL.md); where the two differ, the threat model and
the code are authoritative.

Section 10 lists the known limitations. Read it before you rely on Kokos for
anything that matters.

## 1. Principles

- **Your vault is a file you own.** There is no Kokos account and no Kokos
  server. The developer never receives your data, because there is nowhere for
  it to be sent.
- **Everything secret is encrypted at rest.** The vault file is one encrypted
  container. The master password is never stored by Kokos in plaintext.
- **Offline by default.** Kokos opens and works without a network connection.
  Every feature that talks to the network is off until you turn it on
  (section 7).
- **The desktop app is the only authority.** The browser extension and AI
  clients ask the app; they never hold the vault or its key.
- **No security through obscurity.** The code is public under the MIT License,
  and the vault's protection rests only on your master password and standard
  primitives, never on the secrecy of the file format. The format itself is
  [published](FORMAT.md).

## 2. Architecture

| Component | What it does | What it holds |
| --- | --- | --- |
| Desktop app (macOS, Windows, Linux) | Creates, opens, edits and saves vaults; runs every cryptographic operation | The decrypted vault, in memory, while it is unlocked |
| Vault file (`.kokos`) | Stores one vault on disk | A small plaintext header and an encrypted body |
| Browser extension (Chrome and Chromium browsers, Firefox) | Fills and saves logins on sites you enable | No secrets; three lists of sites and a few settings |
| Native-messaging host | Relays messages between the browser and the app on the same computer | Nothing; it has no network code and no access to the vault |
| Sync (optional) | Copies the encrypted vault file to a folder you choose or to your Google Drive | Only the encrypted file |
| Local AI (optional) | Semantic search and text-file import, run on your CPU | A model file and an encrypted search index |
| AI assistant sidecar (optional) | Lets an AI client you run propose folder and tag changes | Nothing; it is a relay and cannot open a vault |

All decryption, key derivation and session state live in the app's Rust core.
The app's user interface runs in a WebView that loads no remote content and is
treated as untrusted: every command it sends is checked again in Rust.

## 3. Cryptography

| Purpose | Primitive | Parameters |
| --- | --- | --- |
| Key derivation from the master password | Argon2id (version 1.3) | 64 MiB memory, 3 iterations, parallelism 4 for every new vault. A fresh random salt per vault. Produces a 256-bit key |
| Optional key file | SHA-256 | The KDF input is the master password followed by the SHA-256 digest of the key file |
| Vault encryption | XChaCha20-Poly1305 (AEAD) | 256-bit key, a fresh random 192-bit nonce on every save and every password change; a nonce is never reused or derived |
| Breach check | SHA-1, k-anonymity | Only the first 5 hex characters of the hash leave the device (section 7) |
| Search index sealing | XChaCha20-Poly1305 | Under a subkey derived from the vault key with a separate label |
| Passkeys (beta) | ECDSA P-256 with SHA-256 (WebAuthn ES256) or Ed25519 (WebAuthn EdDSA), whichever the site lists first | One fresh key pair per passkey; the private key is stored in the encrypted vault and used only inside the app |
| Passkey PRF (beta) | HMAC-SHA-256 over the WebAuthn PRF salt | A random 256-bit secret per new passkey, stored in the encrypted vault; the site receives only the HMAC results for its own inputs |

Both the key derivation and the encryption are checked against independently
generated reference vectors, so a silent change of algorithm or parameters
would fail the test suite, not only a round trip.

**The vault file.** A `.kokos` file is a plaintext header followed by the
ciphertext of a complete SQLite database, to the end of the file. The header
holds what the app needs before it can decrypt: a magic value, the format
version, flags (for example "a key file is required"), the optional password
hint, the Argon2id parameters, the salt and the nonce. It contains no secret
material. Everything else — every entry, field, folder, tag, attachment,
passkey, password history and the vault's activity log — is in the encrypted
body.
The [file format specification](FORMAT.md) describes every byte of the header,
the key derivation, the encryption and the database inside, with test vectors,
so a vault can be read and written without Kokos.

**Saving.** Each save encrypts the whole database again with a new nonce and
writes it to a temporary file in the same folder, flushes it to disk, renames
it over the old file and, on macOS and Linux, flushes the folder. A crash at any moment leaves
either the old vault or the new one, never a half-written file. A save never
widens the file's permissions; a new vault is created readable by your user
only (on macOS and Linux).

**Opening a hostile file.** The header is read with bounds checks and a size
limit. Before running Argon2id on parameters taken from an unauthenticated
header, the app refuses anything above 256 MiB or 10 iterations, so a crafted
file cannot make it hang or exhaust memory. A new vault can never be created
below 19 MiB and 2 iterations or above that ceiling.

## 4. Keys and secrets in memory

- **Master password.** Typed into the app, used to derive the key, then not
  kept. It is stored only if you turn on convenience unlock (below).
- **Vault key.** Exists only in memory while the vault is unlocked, in a buffer
  that is wiped when it is dropped. It is redacted from every debug output.
- **Decrypted data.** Lives inside the in-memory SQLite database. SQLite keeps
  its temporary data in memory, never on disk. When a vault is locked or closed,
  the key is wiped and every heap block SQLite frees is overwritten (section 10
  lists what this does not reach, and when it does not apply).
- **Locking.** By default a vault locks after 15 minutes without input, when you
  close the window to the tray and, on macOS, when the computer sleeps. Several vaults
  can be open at once; each has its own key and session, and a restored tab
  always reopens locked.
- **Clipboard.** A copied secret is cleared from the clipboard after 30 seconds
  by default, and when the app quits normally (not after a crash).
- **Failed unlocks.** The app counts failed attempts on each vault and writes
  the count into the vault's activity log at the next successful unlock.

**Convenience unlock.** If you turn it on, the master password is stored on
this device, protected by the operating system:

- **macOS:** the Keychain, with access tied to the app's code signature. With
  Touch ID, a separate Keychain item that the system releases only after a
  fingerprint match with the currently enrolled fingers; it never syncs to
  iCloud and is destroyed if the Mac's login password is removed. Every Touch ID
  failure looks the same to the caller.
- **Windows:** Windows Hello. Each vault gets its own Windows Hello key, held
  by Windows (in the TPM where there is one). The master password is sealed
  with a key derived from that key's signature, which Windows gives out only
  after you pass Windows Hello (face, fingerprint or PIN); Credential Manager
  holds only the sealed copy. Windows Hello does not work over Remote Desktop.
- **Linux:** not available. The Secret Service (for example GNOME Keyring or
  KWallet) lets any program running as your user read a stored item while the
  keyring is unlocked, so Kokos does not store the master password there.
  Copies saved by older versions are deleted at startup, on Windows too.

## 5. The browser extension

The extension never talks to the network. It reaches the vault through a chain
that stays on your computer:

```
browser extension  →  native-messaging host  →  local socket or pipe  →  Kokos app
```

- **Who is calling.** The browser itself starts the native-messaging host and
  tells it which extension is calling. The extension cannot forge that, and the
  app compares it against the list of extension ids you approved, after
  normalising both, so a look-alike id is refused.
- **The local channel.** On macOS and Linux it is a socket that only your user
  can open; the app additionally checks the connecting process's user id. On
  Windows it is a named pipe whose access list admits only your user and which
  cannot be reached over the network. On every platform the host must also
  present a random token that the app replaces each time it starts listening.
- **Which site gets which login.** Logins are matched by registrable domain
  using the public suffix list (so `example.co.uk` and `evil.co.uk` are
  different sites), and a login saved for `https://` is never sent to a plain
  `http://` page.
- **Permission.** The extension works only on sites you enable, one at a time.
  By default the app asks you every time it releases a password or one-time
  code; in Settings you can relax this to once per session or once per site, or
  turn the prompts off. The titles and usernames of the logins for the current
  site are listed without asking. Every save or update of a login is confirmed
  in the app's own window.
- **Unlock.** If every vault is locked, the extension can ask the app to show
  its unlock dialog. You type the master password (or use Touch ID) in the app,
  never in the browser; the extension only learns that a vault is now readable.
- **Passkeys (beta, off by default).** Turned on in the extension's
  settings, Kokos can save a website's passkey and sign in with it, on the
  sites you enabled. The page asks first in a small card whether to use Kokos
  or another device; with Kokos, the app shows its own prompt, where you pick
  the vault and the login and approve. Nothing is signed without that approval,
  unless you allowed the site for passkey sign-ins the way you allow it for
  passwords ("once per site per session", "remember", or "trust the
  extension"); even then you pick Kokos in the page, and the vault password or
  Touch ID is still asked where the site requires verification. Kokos also
  lists its passkeys for a site in the account field's Kokos list; picking one
  is the same sign-in. A site can tell Kokos that it no longer knows one of
  its passkeys (the WebAuthn Signal API): Kokos then hides it rather than
  deleting it, and you can show it again in the login.
  The website's address comes from the browser, not from the page, and the app
  checks that the site may use the passkey (its own domain or a parent domain,
  never a shared suffix like `co.uk` or `github.io`), so a phishing page cannot
  get a signature for another site. When the site asks Kokos to verify you,
  the app uses Touch ID or Windows Hello if the vault has it, otherwise your
  vault password typed in the prompt. The private key never leaves the app:
  the extension and the page receive only signatures, and, when the site asks
  through the PRF extension, keys derived from the passkey's own secret for
  that site. Cross-origin frames, security-key requests and algorithms other
  than ES256 and EdDSA are left to the browser's own passkeys.
- **What the extension keeps.** Only non-secret preferences: the sites you
  enabled, the sites where you turned off save offers or the icon, whether
  passkeys are on, and your data consent choice. No password, username or other secret is written to the
  browser's storage.

## 6. Sync

Kokos has no cloud of its own. Sync moves the encrypted vault file, never its
contents:

- **A synced folder** (iCloud Drive, Dropbox, OneDrive, Syncthing, a USB
  drive): Kokos writes the encrypted file into the folder, and whatever service
  syncs it sees only ciphertext.
- **Google Drive:** built in, using the `drive.appdata` scope, which gives Kokos
  access to its own hidden folder and nothing else in your Drive. Kokos uploads
  the same encrypted bytes it writes to disk. The Drive refresh token lives in
  the operating system's credential store. Stored as plaintext Drive metadata
  next to the file: its name, an optional backup note you type, a revision
  number, the time of the last change and a random id of the device.

Deciding which copy is newer happens on your device. The local revision comes
from the decrypted vault; the revision of the Drive copy is read from its Drive
metadata, which is not authenticated (section 10). When a sync replaces the
local file with the Drive copy, the replaced file is kept beside the vault as a
`.conflict-…bak` copy.

## 7. What can leave your device

Nothing leaves the device unless you turn on the feature that sends it. Kokos
has no telemetry, analytics, crash reporting or update check.

| Feature | What is sent | To whom |
| --- | --- | --- |
| Google Drive sync | The encrypted vault file, its name, an optional backup note, its revision number, change time and device id, OAuth tokens | Your Google account |
| Breach check | The first 5 characters of a password's SHA-1 hash | Have I Been Pwned (`api.pwnedpasswords.com`) |
| AI model download | A download request | Hugging Face; the file is pinned to a fixed revision and checked against a SHA-256 hash before use |
| AI assistant (MCP) | Entry titles, website hosts, folder and tag names, Wi-Fi network names, SSH host names, logins replaced by pseudonyms (or as they are, if you allow it), notes and non-secret custom fields only if you allow it; never passwords, protected fields, one-time codes, card data or key material | The AI client you connect, and through it its provider |

The full list, with every detail, is in the [privacy policy](../PRIVACY.md).

**Local AI.** Search and text import run on your CPU after the one-time model
download; no query goes to the network. The search index is built only from
non-secret metadata (title, website domain, folder, tags, entry type), is
encrypted with a key derived from the vault key, and is never synced. When a
model reads a text file you import, every value it proposes must appear word for
word in that file, and you review the result before anything is saved.

**AI assistant.** Off by default, and each vault must also be marked as
available to AI. The AI can only propose changes — create folders and tags,
rename or move entries, add or remove tags, move entries to the Trash — and
nothing is applied until you approve the set in the app. It cannot edit
fields, empty the Trash or delete anything permanently.

## 8. Releases

- Every release publishes `SHA256SUMS` and its detached GPG signature
  (`SHA256SUMS.asc`); [SECURITY.md](../SECURITY.md#verifying-a-release)
  shows how to check them.
- **macOS:** signed with an Apple Developer ID and notarized by Apple.
- **Linux:** the apt and dnf repositories are signed with their own key; the
  `.deb`, `.rpm` and AppImage files are covered by the signed checksums.
- **Windows:** the installer is **not code-signed** yet (section 10).

The source code of the app and the extension is public, and the extension
listed in the Chrome Web Store and on Firefox Add-ons is built from it.

## 9. How the code is checked

Every change reaches the main branch through a pull request, and code changes
are normally reviewed by an automated reviewer first. Dependencies are checked for known
advisories (`cargo deny`, `npm audit`) when a release is prepared, and the
repository is scanned by a static analysis service. The project has also run its own
in-depth security reviews of the crypto core, the browser channel, multi-vault
isolation and the file parsers; their findings and fixes are summarised in the
[threat model](THREAT-MODEL.md#audit-history). These are the maintainer's own
reviews, not an independent audit (section 10).

## 10. Known limitations

These are real, and they are stated here so you can decide with full
information.

1. **No protection against malware running as you.** While a vault is
   unlocked, its key and contents are in the app's memory. A program running
   under your user account can read that memory and the vault file, and on
   Windows it can raise a Windows Hello prompt for the Kokos key: if you confirm
   a prompt you did not expect, it gets the master password.
   Kokos's protections are for the vault at rest, a stolen locked device and a
   copy of the file; a compromised account is the operating system's problem,
   and no application can fully solve it.
2. **A copy of the vault file can be attacked offline.** Anyone who gets the
   file can try passwords on their own hardware, as fast as Argon2id lets them,
   and the failed-attempt counter does not apply to them. A strong master
   password, or a key file kept elsewhere, is what protects you.
3. **No password recovery.** If you forget the master password (or lose a
   required key file), the vault cannot be opened, by you or by the developer.
4. **The header is readable and not authenticated.** Anyone with the file can
   read the password hint, if you set one, and the Argon2id parameters.
   Changing header bytes cannot reveal anything or bypass the password, but it
   can make a valid vault fail to open or change the hint shown to you. Treat
   the hint as public.
5. **An older copy of the vault cannot be told from the current one.** The file
   carries no outside proof of being the latest version. Someone who can write
   to your sync folder or Drive can put back an older, genuine copy of your
   vault — for example one from before you changed a password — and the app
   will open it. With Google Drive sync, the revision that decides which copy
   is newer is read from Drive metadata that is not authenticated, so someone
   with access to your Drive can make a device replace its newer copy with an
   older one. The replaced copy is kept beside the vault as a `.conflict-…bak`
   file, so nothing is lost, but the switch is not flagged as suspicious.
6. **Sync works on the whole file.** If two devices change the vault before
   either syncs, one set of changes wins. For synced folders Kokos detects the
   conflict copies that sync services create and tells you about them; merging
   them is up to you.
7. **Memory after lock is cleaned, not guaranteed clean.** Locking wipes the
   key and the memory SQLite frees. Copies that already left SQLite — values
   shown in the window, values sent to the extension, stack copies, memory the
   system swapped to disk — are not reached. On Linux the wipe can be missing
   altogether when the system WebKitGTK starts SQLite before Kokos does; freed
   memory then keeps its content until it is reused.
8. **The clipboard is shared.** Another program can read a copied secret before
   it is cleared, and clipboard history (Windows Win+V, clipboard managers) or
   cloud clipboard sync can keep a copy after it. Clearing happens only while
   the app runs: a crash leaves the last copied value in place.
9. **The user interface can read what it shows.** Code that managed to run
   inside the app's WebView could request the protected fields of an unlocked
   vault one by one. The WebView loads no remote content and has a strict
   content security policy, which is the defence.
10. **A web page can test a few password guesses.** To avoid offering to update
    a login with the value it already has, the extension asks the app whether a
    submitted password matches the stored one. A script on that site could use
    this to test guesses; it is capped at about 3 guesses per login per 10
    minutes.
11. **Windows is a step behind.** The installer is not code-signed, so Windows
    SmartScreen warns about it; verify the GPG-signed checksums instead. The
    local channel's token file is readable by administrators as well as by you,
    and the app does not yet check which user a connecting process runs as.
12. **The AI assistant sends metadata to an AI provider.** When it is on, entry
    titles, website hosts and folder and tag names reach the provider of the AI
    client you use, and text stored in your entries could try to steer that AI.
    Nothing it proposes is applied without your approval.
13. **No independent audit.** The reviews in section 9 were carried out by the
    project itself. No third party has audited Kokos.
14. **Build-time supply chain.** Some dependencies download their own native
    libraries while the app is built (for example the ONNX Runtime used by
    local AI). This is reviewed when a release is packaged, not checked at
    runtime.
15. **Lock on sleep is macOS only.** On Windows and Linux a vault stays unlocked
    while the computer sleeps, until the idle timer or another lock trigger
    runs.
16. **Older encrypted copies stay on disk.** A schema upgrade keeps the
    previous file as `<vault>.bak-schema<N>`, and a Drive sync that replaces
    the local file keeps it as `<vault>.conflict-…bak`. Kokos does not delete
    them. Each one opens with the master password that was current when it
    was made, even after you change the password; delete them yourself once
    they are no longer needed.
17. **A login can be offered on other subdomains of its site.** Matching is by
    registrable domain, so a login saved for `example.com` is also offered on
    `shop.example.com`. Once a page has a login saved for its own address,
    logins saved for other subdomains are no longer listed there; those of a
    parent domain still are. This narrows the list only: the check before a
    password is released stays by registrable domain. Shared hosting that
    gives users their own subdomains and is not on the public suffix list is
    treated as one site.
18. **Passkeys are a beta.** They work in Chrome and Firefox on the sites you
    enabled, in the top frame only. In the account field Kokos offers its
    passkeys in its own list, next to the browser's autofill, not inside it.
    Sites that only accept certified authenticators
    (attestation, AAGUID allow lists) refuse Kokos. A passkey sits in the vault
    file like a password: a portable JSON export holds its private key in the
    clear, and every copy of the vault can sign in with it. Websites cannot tell
    that a passkey was deleted in Kokos; remove it on the site too. Keep another
    way to sign in to every site where you use a Kokos passkey.

## 11. Reporting a vulnerability

Do not open a public issue. Use the repository's **Security** tab → **Report a
vulnerability**, as [SECURITY.md](../SECURITY.md) describes.
