# Passkeys (beta)

A passkey lets you sign in to a website without a password: the site keeps a
public key, and your device proves it holds the matching private key. Kokos can
keep passkeys in your vault, next to the login they belong to, and use them
through the browser extension. This is a beta: keep another way to sign in to
every site where you use a Kokos passkey.

## Turn it on

You need Kokos 0.5.0 and the browser extension 0.3.0 or later, in Chrome or
Firefox.

1. In the extension's settings, turn on **Use Kokos for passkeys on the sites
   where Kokos is enabled**. The toolbar popup has the same switch on a site
   where Kokos is enabled.
2. Kokos answers passkey requests only on sites you enabled the extension on.
   On every other site, and while the switch is off, the browser's own passkeys
   work as before.
3. Reload pages that were already open.

## Save a passkey

When a site offers to create a passkey (usually under security settings, or
during sign-up):

1. A small card appears in the top-right corner of the page: **Save a passkey
   for example.com?** Choose **Save in Kokos**, or **Another device** to use
   the browser's own passkeys, your phone or a security key instead.
2. The Kokos window shows **Save a passkey**. Pick the vault and the login to
   add it to: one of the logins saved for this site, or a new login named after
   the site. Click **Save passkey**.
3. If the site asks Kokos to verify you, Kokos uses Touch ID or Windows Hello
   when the vault has it turned on; otherwise it asks for the vault password in
   the same window.

The login now shows a **Passkeys** section and a "passkey" badge in the list.

Creating a passkey again for the same account on the same site replaces the
old one in Kokos, as a site expects. A new login made for a passkey has no
password field; add one with **Edit** if the site also uses a password.

## Sign in with a passkey

When a site asks for a passkey and Kokos holds one for it, the card offers
**Use Kokos** or **Another device**. The card does not tell accounts apart (so
that a site cannot learn which of its accounts you have): if Kokos holds a
passkey for the site but not for the account being signed in, **Use Kokos**
hands the request to the browser instead. With Kokos, the app shows **Sign in with a
passkey**: pick one if there are several, and click **Sign in**. If Kokos holds
no passkey for the site, nothing appears and the browser handles the request
as usual.

If Kokos is locked, the card offers **Unlock Kokos**: unlock in the Kokos
window, then approve the sign-in.

## Manage passkeys

Open the login in Kokos. The **Passkeys** section lists each passkey with its
site, account, creation date and last use. The private key is never shown.

To delete one, click the bin icon and confirm. The website still lists the
passkey until you remove it there too.

A passkey moves with its login: to the Trash and back, and to another vault
with **Copy to vault** (the passkey then works from both vaults).

## Import and export

- **Bitwarden** (unencrypted `.json` export): passkeys come with their logins.
- **KeePassXC** (`.kdbx`): passkeys come with their entries.
- **1Password** and **Proton Pass**: their exports do not carry passkeys Kokos
  can use; the import report says how many were left behind. Keep them in the
  other app until you have set up another way to sign in.
- **Kokos JSON export** includes passkeys, with their private keys in plain
  text like your passwords. Treat the file accordingly.

## Limitations

- Only ES256 passkeys (the kind almost every site uses). Sites that require
  a security key, or a certified authenticator, keep using the browser.
- Only the page itself, not frames from other sites embedded in it.
- No passkeys in the browser's autofill drop-down yet (conditional UI). While
  the switch is on, sites where Kokos is enabled show their regular "Sign in
  with a passkey" button instead.
- The vault format changed for passkeys: Kokos 0.4.0 and earlier can no longer
  open a vault after Kokos 0.5.0 opened it. Update Kokos on every device that
  syncs the vault.
- Websites show the passkey under a generic name until Kokos is registered in
  the public list of passkey providers.

## Troubleshooting

- **No card appears.** Check that the extension is enabled on the site, the
  passkeys switch is on, and the page was reloaded after turning it on.
- **"Another device" does nothing in Firefox after the Kokos window opened.**
  Firefox refuses passkey requests from a tab that lost focus; click the page
  and try again.
- **The site rejects the passkey.** Some sites accept only certified
  authenticators. Use another device for that site.
