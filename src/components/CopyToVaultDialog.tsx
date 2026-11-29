import { useEffect, useId, useRef, useState } from "react";
import { copyEntriesToVault, listFolders } from "../ipc/commands";
import type { CopyResult, FolderNode } from "../ipc/types";
import { useTabs, type Tab } from "../state/TabsContext";
import { useT, useTn } from "../state/LangContext";
import type { TFn } from "../lib/i18n";
import { errorMessage } from "../lib/errors";
import { useModalFocus } from "../hooks/useModalFocus";
import "./CopyToVaultDialog.css";
import "./TextImportReview.css";

const ROOT_ID = "root";
const TOAST_MS = 8000;
// Two no-break spaces per level: <option> ignores CSS padding.
const INDENT = String.fromCharCode(0xa0, 0xa0);

// Copy-specific backend tokens first; `no_vault` here means the target tab
// was closed while the dialog was open.
const COPY_ERRORS: ReadonlyArray<readonly [string, string]> = [
  ["copy_target_locked", "copy.err.targetLocked"],
  ["copy_source_locked", "copy.err.sourceLocked"],
  ["copy_same_vault", "copy.err.sameVault"],
  ["copy_entry_missing", "copy.err.entryMissing"],
  ["copy_folder_missing", "copy.err.folderMissing"],
  ["copy_too_large", "copy.err.tooLarge"],
  ["copy_invalid_selection", "copy.err.invalidSelection"],
  ["vault_busy", "copy.err.busy"],
  ["no_vault", "copy.err.notOpen"],
];

function copyErrorMessage(err: unknown, t: TFn): string {
  const raw = String(err);
  for (const [token, key] of COPY_ERRORS) {
    if (raw.includes(token)) return t(key);
  }
  return errorMessage(err, t);
}

type FolderOption = { id: string; name: string; depth: number };

function flattenFolders(nodes: FolderNode[], depth = 0, out: FolderOption[] = []): FolderOption[] {
  for (const n of nodes) {
    out.push({ id: n.id, name: n.name, depth });
    flattenFolders(n.children, depth + 1, out);
  }
  return out;
}

const usable = (tab: Tab) => !tab.locked && tab.registered;

/** Other open vaults a copy can go to: unlocked first, then locked (shown disabled). */
export function copyTargets(tabs: Tab[], sourceVaultId: string | undefined): Tab[] {
  const others = tabs.filter((tab) => tab.vaultId !== sourceVaultId);
  return [...others.filter(usable), ...others.filter((tab) => !usable(tab))];
}

/**
 * "Copy to vault…": pick another open, unlocked vault and a folder in it,
 * then copy `ids` there. The entries are copied in memory by the backend,
 * never through a file. On success the dialog turns into a toast with an
 * "Open" action that switches to the target tab; `onClose` unmounts it.
 */
export function CopyToVaultDialog({
  sourceVaultId,
  ids,
  hasRelations = false,
  onClose,
  onDone,
}: {
  sourceVaultId: string;
  ids: string[];
  /** The caller already knows some entry has links: warn before copying. */
  hasRelations?: boolean;
  onClose: () => void;
  onDone?: (result: CopyResult, targetVaultId: string) => void;
}) {
  const t = useT();
  const tn = useTn();
  const { tabs, activate } = useTabs();
  const titleId = useId();
  const folderSelectId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);

  const targets = copyTargets(tabs, sourceVaultId);
  const [targetId, setTargetId] = useState<string | null>(() => {
    const open = targets.filter(usable);
    return open.length === 1 ? open[0].vaultId : null;
  });
  const [folders, setFolders] = useState<FolderOption[]>([]);
  const [folderId, setFolderId] = useState(ROOT_ID);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ result: CopyResult; targetId: string; targetName: string } | null>(null);
  const [folderReload, setFolderReload] = useState(0);

  useModalFocus(dialogRef, { open: done === null });

  const target = targets.find((tab) => tab.vaultId === targetId) ?? null;
  const targetUsable = target !== null && usable(target);

  useEffect(() => {
    setFolders([]);
    setFolderId(ROOT_ID);
    if (!targetId || !targetUsable) return;
    let cancelled = false;
    listFolders(targetId)
      .then((tree) => {
        if (!cancelled) setFolders(flattenFolders(tree));
      })
      .catch((e) => {
        console.error("list_folders (copy target) failed:", e);
        if (!cancelled) setError(copyErrorMessage(e, t));
      });
    return () => {
      cancelled = true;
    };
    // `t` only formats the error; a language switch need not refetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetId, targetUsable, folderReload]);

  useEffect(() => {
    if (!done) return;
    const id = window.setTimeout(onClose, TOAST_MS);
    return () => window.clearTimeout(id);
  }, [done, onClose]);

  async function confirm() {
    if (!target || !targetUsable || busy) return;
    setBusy(true);
    setError(null);
    try {
      const result = await copyEntriesToVault(
        sourceVaultId,
        ids,
        target.vaultId,
        folderId === ROOT_ID ? null : folderId,
      );
      setDone({ result, targetId: target.vaultId, targetName: target.name });
      onDone?.(result, target.vaultId);
    } catch (e) {
      console.error("copy_entries_to_vault failed:", e);
      setError(copyErrorMessage(e, t));
      // The chosen folder was removed meanwhile: offer the current tree.
      if (String(e).includes("copy_folder_missing")) setFolderReload((n) => n + 1);
    } finally {
      setBusy(false);
    }
  }

  function openTarget() {
    if (!done) return;
    const idx = tabs.findIndex((tab) => tab.vaultId === done.targetId);
    onClose();
    if (idx >= 0) activate(idx);
  }

  if (done) {
    const linksNote = done.result.relations_dropped > 0 && !hasRelations ? " " + t("copy.linksDropped") : "";
    return (
      <div className="kv-import-toast" role="status">
        <span className="kv-import-toast-msg">
          {tn("copy.done", done.result.copied, { vault: done.targetName })}
          {linksNote}
        </span>
        <button type="button" className="kv-btn is-ghost" onClick={openTarget}>
          {t("copy.open")}
        </button>
        <button
          type="button"
          className="kv-btn is-ghost kv-import-toast-x"
          onClick={onClose}
          aria-label={t("copy.dismiss")}
        >
          ✕
        </button>
      </div>
    );
  }

  return (
    <div className="kv-modal-scrim" role="presentation" onMouseDown={() => !busy && onClose()}>
      <div
        ref={dialogRef}
        className="kv-modal kv-copy-vault"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        onMouseDown={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key !== "Escape") return;
          e.preventDefault();
          e.stopPropagation();
          if (!busy) onClose();
        }}
      >
        <div className="kv-modal-header">
          <h2 id={titleId}>{tn("copy.title", ids.length)}</h2>
        </div>
        <div className="kv-modal-body kv-copy-vault-body">
          <div className="kv-copy-vault-label">{t("copy.chooseVault")}</div>
          {targets.length === 0 ? (
            <p className="kv-copy-vault-hint">{t("copy.noTargets")}</p>
          ) : (
            <div className="kv-copy-vault-list" role="radiogroup" aria-label={t("copy.chooseVault")}>
              {targets.map((tab) => {
                const ok = usable(tab);
                return (
                  <label
                    key={tab.vaultId}
                    className={
                      "kv-copy-vault-opt" + (ok ? "" : " is-disabled") + (targetId === tab.vaultId ? " is-selected" : "")
                    }
                  >
                    <input
                      type="radio"
                      name="copy-target"
                      value={tab.vaultId}
                      checked={targetId === tab.vaultId}
                      disabled={!ok || busy}
                      onChange={() => {
                        setError(null);
                        setTargetId(tab.vaultId);
                      }}
                    />
                    <span className="kv-copy-vault-dot" aria-hidden="true" />
                    <span className="kv-copy-vault-name">{tab.name}</span>
                    {!ok ? <span className="kv-copy-vault-hint">{t("copy.unlockFirst")}</span> : null}
                  </label>
                );
              })}
            </div>
          )}
          {target && targetUsable ? (
            <>
              <label className="kv-copy-vault-label" htmlFor={folderSelectId}>
                {t("copy.chooseFolder")}
              </label>
              <span className="kv-copy-vault-select-wrap">
                <select
                  id={folderSelectId}
                  className="kv-input kv-copy-vault-folder"
                  value={folderId}
                  disabled={busy}
                  onChange={(e) => setFolderId(e.target.value)}
                >
                  {folders.length === 0 ? <option value={ROOT_ID}>{t("copy.root")}</option> : null}
                  {folders.map((f) => (
                    <option key={f.id} value={f.id}>
                      {INDENT.repeat(f.depth) + (f.id === ROOT_ID ? t("copy.root") : f.name)}
                    </option>
                  ))}
                </select>
              </span>
            </>
          ) : null}
          {hasRelations ? <p className="kv-copy-vault-warn">{t("copy.linksWarning")}</p> : null}
          {error ? (
            <p className="kv-copy-vault-error" role="alert">
              {error}
            </p>
          ) : null}
        </div>
        <div className="kv-modal-footer">
          <button type="button" className="kv-btn is-ghost" disabled={busy} onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button
            type="button"
            className="kv-btn is-primary"
            disabled={busy || !targetUsable}
            onClick={() => void confirm()}
          >
            {busy ? t("copy.copying") : t("copy.confirm")}
          </button>
        </div>
      </div>
    </div>
  );
}
