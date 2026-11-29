# AI assistant (MCP)

Kokos can let an AI app on your computer help you tidy a vault: sort entries
into folders, add tags, fix titles, and move junk to the Trash. It works with
any client that speaks the [Model Context Protocol](https://modelcontextprotocol.io)
over stdio, for example Claude Desktop, Claude Code or Cursor.

## What the AI can and cannot see

The AI sees:

- entry titles and types, folders and tags;
- the host of each website address only (for example `example.com`), never the
  path, query or fragment;
- logins and emails replaced by pseudonyms such as `acct-1a2b3c4d5e@gmail.com`.
  Within one session the same login gets the same pseudonym, so the AI can
  still spot duplicates; the pseudonyms change when the AI app restarts its
  helper. A plain username (no `@`) tells the AI nothing about whose
  account it is; turn on "Show logins as they are" for the vault if you want
  the AI to tell your personal and work accounts apart;
- field names (so it can tell that an entry has a one-time code);
- notes and the values of your own non-secret fields, **only** if you turn on
  "Share notes and custom fields" for that vault. Kokos cannot tell whether a
  note contains a password or a recovery code, so such text is sent too.

The AI never sees passwords, one-time codes, protected fields, card data,
attachments, field history or anything in the Trash. The filter covers
protected and secret fields; it does not scan the text of shared notes.

Whatever the AI sees is sent to the company that runs it. Keep sharing notes
off unless you need it.

## What the AI can do

It can only *propose* changes: create folders and tags, rename an entry, move
an entry to another folder, add or remove a tag, and move an entry to the
Trash. Kokos shows every proposal in a review dialog, and nothing changes
until you click **Apply**. Untick anything you do not want.

The AI cannot empty the Trash, delete anything for good, restore from the
Trash, or change passwords, URLs or notes.

## Turn it on

1. Settings → **AI** → "MCP server for AI assistants" → **On**.
2. For each vault the AI may work on, turn on "Available to AI: <vault>".
   A vault with this off is invisible to the AI.
3. Click **Connect to Claude Desktop** and restart Claude Desktop, or click
   **Copy config** and paste the snippet into your MCP client's config:

   ```json
   {
     "mcpServers": {
       "kokos": { "command": "/path/to/kokos-mcp", "args": [] }
     }
   }
   ```

### Claude Code

Register the helper once for all your projects:

```bash
claude mcp add --scope user kokos -- /Applications/Kokos.app/Contents/MacOS/kokos-mcp
```

(On Windows and Linux use the path shown by **Copy config**.) Run `/mcp`
inside Claude Code to check that `kokos` is connected. Claude Code asks
before each tool call; to stop the prompts for Kokos, allow `mcp__kokos__*`
in its permission settings.

Kokos must be running and the vault unlocked while the AI works. While an AI
client is connected, a small "AI connected" chip appears in the window.

## Using it

Ask, for example: *"Sort the unfiled logins in my Personal vault into folders
and tag work accounts with `work`."* If you do not name a vault, the AI should
ask which one. When it is done, Kokos brings its window forward with the
proposal. Review, untick what you do not want, and click **Apply**.

## Undo

Settings → **AI** lists the change sets applied in this session; **Undo**
reverts one as a whole. Anything you edited after applying is left as it is.
Undo is available until the vault is locked or Kokos quits; entries moved to
the Trash can always be restored from the Trash.

Locking the vault also cancels any proposal still waiting for review.

## Platforms

macOS, Windows and the Linux `.deb`, `.rpm` and AUR packages include the
`kokos-mcp` helper. The AppImage, Snap and Flatpak builds do not support the
AI assistant yet (an AppImage's path changes on every launch, and the
sandboxed builds cannot be started by another app).
