import { useId, useRef, useState } from "react";
import { useModalFocus } from "../hooks/useModalFocus";
import { useT } from "../state/LangContext";
import { useVault } from "../state/VaultContext";
import "./MigrationNotice.css";

// Backup paths already shown in this app session, so switching tabs or
// remounting the vault screen does not repeat the notice.
const shown = new Set<string>();

/**
 * Tells the user, once, that opening the vault upgraded its storage format:
 * older app versions can no longer open it, and a copy of the file as it was
 * is kept next to it (`vault_status.migration_backup`).
 */
export function MigrationNotice() {
  const t = useT();
  const { status } = useVault();
  const backup = status?.migration_backup ?? null;
  const [closed, setClosed] = useState<string | null>(null);
  const open = backup !== null && closed !== backup && !shown.has(backup);
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  useModalFocus(dialogRef, { open });

  if (!open || backup === null) return null;
  const close = () => {
    shown.add(backup);
    setClosed(backup);
  };

  return (
    <div className="kv-modal-scrim" role="presentation" onMouseDown={close}>
      <div
        ref={dialogRef}
        className="kv-modal"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        onMouseDown={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key !== "Escape") return;
          e.preventDefault();
          e.stopPropagation();
          close();
        }}
      >
        <div className="kv-modal-header">
          <h2 id={titleId}>{t("migration.title")}</h2>
        </div>
        <div className="kv-modal-body is-text">
          <p>{t("migration.olderVersions")}</p>
          <p>{t("migration.backupAt")}</p>
          <p className="kv-migration-path">{backup}</p>
          <p className="kv-settings-row-hint">{t("migration.backupPassword")}</p>
        </div>
        <div className="kv-modal-footer">
          <button type="button" className="kv-btn is-primary" onClick={close}>
            {t("migration.ok")}
          </button>
        </div>
      </div>
    </div>
  );
}
