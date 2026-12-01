import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { useT } from "../state/LangContext";
import { useTabs } from "../state/TabsContext";
import { formatDateTimeSec } from "../lib/format";
import { VAULT_CHANGED, VAULT_LOCKED, VAULT_UNLOCKED } from "../lib/events";
import {
  MCP_CLIENTS_CHANGED,
  mcpConfigSnippet,
  mcpHistory,
  mcpInstallClaudeDesktop,
  mcpSetEnabled,
  mcpStatus,
  mcpChangesetUndo,
  mcpVaultFlagsGet,
  mcpVaultFlagsSet,
  type McpHistoryItem,
  type McpStatus,
  type VaultFlags,
  mcpErrText,
} from "../ipc/mcp";

type VaultRow = { vaultId: string; name: string; flags: VaultFlags | null };

function OnOff({ value, disabled, label, onChange }: { value: boolean; disabled?: boolean; label: string; onChange: (v: boolean) => void }) {
  const t = useT();
  return (
    <div className="kv-settings-segmented" role="group" aria-label={label}>
      <button type="button" className={"kv-settings-seg-btn" + (value ? " is-active" : "")} aria-pressed={value} disabled={disabled} onClick={() => onChange(true)}>
        {t("common.on")}
      </button>
      <button type="button" className={"kv-settings-seg-btn" + (!value ? " is-active" : "")} aria-pressed={!value} disabled={disabled} onClick={() => onChange(false)}>
        {t("common.off")}
      </button>
    </div>
  );
}

/** Settings → "AI assistant (MCP)". */
export function McpSettings() {
  const t = useT();
  const { tabs } = useTabs();
  const [status, setStatus] = useState<McpStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [rows, setRows] = useState<VaultRow[]>([]);
  const [history, setHistory] = useState<Record<string, McpHistoryItem[]>>({});
  const [notice, setNotice] = useState<string | null>(null);
  const [snippet, setSnippet] = useState<string | null>(null);

  const unlocked = tabs.filter((tab) => !tab.locked);
  const unlockedKey = unlocked.map((tab) => tab.vaultId).join("|");

  const refresh = useCallback(async () => {
    try {
      setStatus(await mcpStatus());
    } catch (e) {
      console.error("mcp_status failed:", e);
    }
    const next: VaultRow[] = [];
    const hist: Record<string, McpHistoryItem[]> = {};
    for (const tab of unlocked) {
      let flags: VaultFlags | null = null;
      try {
        flags = await mcpVaultFlagsGet(tab.vaultId);
        hist[tab.vaultId] = await mcpHistory(tab.vaultId);
      } catch {
        flags = null;
      }
      next.push({ vaultId: tab.vaultId, name: tab.name, flags });
    }
    setRows(next);
    setHistory(hist);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [unlockedKey]);

  useEffect(() => {
    void refresh();
    const offs = [MCP_CLIENTS_CHANGED, VAULT_CHANGED, VAULT_LOCKED, VAULT_UNLOCKED].map((ev) => listen(ev, () => void refresh()));
    return () => {
      offs.forEach((p) => void p.then((off) => off()));
    };
  }, [refresh]);

  async function toggleServer(on: boolean) {
    setBusy(true);
    try {
      await mcpSetEnabled(on);
    } catch (e) {
      console.error("mcp_set_enabled failed:", e);
    } finally {
      setBusy(false);
      void refresh();
    }
  }

  async function setFlags(vaultId: string, flags: VaultFlags) {
    setBusy(true);
    try {
      await mcpVaultFlagsSet(vaultId, flags);
    } catch (e) {
      console.error("mcp_vault_flags_set failed:", e);
    } finally {
      // Keep the switches disabled until the stored flags are shown again.
      try {
        await refresh();
      } finally {
        setBusy(false);
      }
    }
  }

  async function installClaude() {
    try {
      const path = await mcpInstallClaudeDesktop();
      setNotice(t("mcp.settings.installed", { path }));
    } catch (e) {
      setNotice(mcpErrText(t, "mcp.settings.err", e));
    }
  }

  async function showSnippet() {
    try {
      const s = await mcpConfigSnippet();
      setSnippet(s);
      try {
        await navigator.clipboard.writeText(s);
        setNotice(t("mcp.settings.copied"));
      } catch {
        setNotice(null);
      }
    } catch (e) {
      setNotice(mcpErrText(t, "mcp.settings.err", e));
    }
  }

  async function undo(id: string) {
    setBusy(true);
    try {
      const r = await mcpChangesetUndo(id);
      setNotice(r.skipped.length ? t("mcp.settings.undonePartial", { n: r.applied, m: r.skipped.length }) : t("mcp.settings.undone"));
    } catch (e) {
      setNotice(mcpErrText(t, "mcp.settings.err", e));
    } finally {
      setBusy(false);
      void refresh();
    }
  }

  // Applied changes stay undoable even while the server is switched off.
  function renderHistory(vaultId: string) {
    const items = history[vaultId] ?? [];
    if (items.length === 0) return null;
    return (
      <ul className="kv-mcp-history" aria-label={t("mcp.settings.history")}>
        {items.map((h) => (
          <li key={h.id} className="kv-mcp-history-item">
            <div className="kv-mcp-history-text">
              <span className="kv-mcp-history-summary">{h.summary || t("mcp.settings.noSummary")}</span>
              <span className="kv-settings-row-hint">
                {t("mcp.settings.historyMeta", {
                  client: h.client_name,
                  date: formatDateTimeSec(h.created_at),
                  applied: h.applied,
                  skipped: h.skipped,
                })}
              </span>
            </div>
            <button type="button" className="kv-btn is-ghost" disabled={busy || !h.can_undo} onClick={() => void undo(h.id)}>
              {h.undone ? t("mcp.settings.undoneBadge") : t("mcp.settings.undo")}
            </button>
          </li>
        ))}
      </ul>
    );
  }

  const enabled = status?.enabled ?? false;
  const offRowsWithHistory = enabled ? [] : rows.filter((r) => (history[r.vaultId] ?? []).length > 0);

  return (
    <section className="kv-settings-section" aria-busy={busy}>
      <h2>{t("mcp.settings.title")}</h2>
      <div className="kv-settings-row">
        <div className="kv-settings-row-text">
          <span className="kv-settings-row-label">{t("mcp.settings.enabledLabel")}</span>
          <span className="kv-settings-row-hint">{t("mcp.settings.enabledHint")}</span>
        </div>
        <OnOff value={enabled} disabled={busy || !status} label={t("mcp.settings.enabledLabel")} onChange={(v) => void toggleServer(v)} />
      </div>
      <p className="kv-settings-row-hint kv-mcp-privacy">{t("mcp.settings.privacy")}</p>

      {enabled && status && !status.running && (
        <p className="kv-settings-warn" role="alert">
          {t(status.name_taken ? "mcp.settings.nameTaken" : "mcp.settings.listenerDown")}
        </p>
      )}

      {enabled && (
        <>
          <div className="kv-settings-row">
            <div className="kv-settings-row-text">
              <span className="kv-settings-row-label">{t("mcp.settings.connectLabel")}</span>
              <span className="kv-settings-row-hint">
                {status && status.clients.length > 0
                  ? t("mcp.settings.connectedNow", { clients: status.clients.join(", ") })
                  : t("mcp.settings.connectHint")}
              </span>
            </div>
            <div className="kv-mcp-actions">
              <button type="button" className="kv-btn is-ghost" onClick={() => void installClaude()}>
                {t("mcp.settings.installClaude")}
              </button>
              <button type="button" className="kv-btn is-ghost" onClick={() => void showSnippet()}>
                {t("mcp.settings.copyConfig")}
              </button>
            </div>
          </div>
          {notice && <p className="kv-settings-row-hint" role="status">{notice}</p>}
          {snippet && <textarea className="kv-input kv-mcp-snippet" aria-label={t("mcp.settings.snippetLabel")} readOnly value={snippet} rows={6} onFocus={(e) => e.currentTarget.select()} />}

          {rows.length === 0 && <p className="kv-settings-row-hint">{t("mcp.settings.noVaults")}</p>}
          {rows.map((row) => (
            <div key={row.vaultId} className="kv-mcp-vault">
              <div className="kv-settings-row">
                <div className="kv-settings-row-text">
                  <span className="kv-settings-row-label">{t("mcp.settings.vaultAvailable", { name: row.name })}</span>
                  <span className="kv-settings-row-hint">{t("mcp.settings.vaultAvailableHint")}</span>
                </div>
                <OnOff
                  value={row.flags?.enabled ?? false}
                  disabled={busy || !row.flags}
                  label={t("mcp.settings.vaultAvailable", { name: row.name })}
                  onChange={(v) =>
                    void setFlags(row.vaultId, {
                      enabled: v,
                      share_notes: v && (row.flags?.share_notes ?? false),
                      share_logins: v && (row.flags?.share_logins ?? false),
                    })
                  }
                />
              </div>
              <div className="kv-settings-row">
                <div className="kv-settings-row-text">
                  <span className="kv-settings-row-label">{t("mcp.settings.shareNotes")}</span>
                  <span className="kv-settings-row-hint">{t("mcp.settings.shareNotesHint")}</span>
                </div>
                <OnOff
                  value={row.flags?.share_notes ?? false}
                  disabled={busy || !row.flags?.enabled}
                  label={t("mcp.settings.shareNotes")}
                  onChange={(v) => void setFlags(row.vaultId, { enabled: true, share_notes: v, share_logins: row.flags?.share_logins ?? false })}
                />
              </div>
              <div className="kv-settings-row">
                <div className="kv-settings-row-text">
                  <span className="kv-settings-row-label">{t("mcp.settings.shareLogins")}</span>
                  <span className="kv-settings-row-hint">{t("mcp.settings.shareLoginsHint")}</span>
                </div>
                <OnOff
                  value={row.flags?.share_logins ?? false}
                  disabled={busy || !row.flags?.enabled}
                  label={t("mcp.settings.shareLogins")}
                  onChange={(v) => void setFlags(row.vaultId, { enabled: true, share_notes: row.flags?.share_notes ?? false, share_logins: v })}
                />
              </div>
              {renderHistory(row.vaultId)}
            </div>
          ))}
          <p className="kv-settings-row-hint">{t("mcp.settings.undoNote")}</p>
        </>
      )}

      {offRowsWithHistory.length > 0 && (
        <>
          {offRowsWithHistory.map((row) => (
            <div key={row.vaultId} className="kv-mcp-vault">
              <span className="kv-settings-row-label">{row.name}</span>
              {renderHistory(row.vaultId)}
            </div>
          ))}
          <p className="kv-settings-row-hint">{t("mcp.settings.undoNote")}</p>
        </>
      )}
    </section>
  );
}
