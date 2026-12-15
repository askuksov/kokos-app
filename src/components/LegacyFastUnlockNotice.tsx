import { useEffect, useId, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { useModalFocus } from "../hooks/useModalFocus";
import { useT } from "../state/LangContext";
import { useSettings } from "../state/SettingsContext";
import { biometricAvailable, dismissLegacyFastUnlockNotice } from "../ipc/commands";
import { LEGACY_FAST_UNLOCK_NOTICE } from "../lib/events";
import { IS_WINDOWS } from "../lib/platform";
import "./LegacyFastUnlockNotice.css";

/**
 * Tells the user, once, that the master passwords an older version saved for
 * fast unlock on Windows or Linux were removed. The backend sets the flag on
 * startup; it stays set until this dialog is closed.
 */
export function LegacyFastUnlockNotice() {
  const t = useT();
  const { settings, refresh } = useSettings();
  const [hello, setHello] = useState(false);
  const [closing, setClosing] = useState(false);
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const open = settings.legacy_fast_unlock_notice && !closing;
  useModalFocus(dialogRef, { open });

  useEffect(() => {
    const un = listen(LEGACY_FAST_UNLOCK_NOTICE, () => void refresh());
    return () => {
      void un.then((f) => f());
    };
  }, [refresh]);

  useEffect(() => {
    if (!open || !IS_WINDOWS) return;
    let ignore = false;
    biometricAvailable()
      .then((v) => {
        if (!ignore) setHello(v);
      })
      .catch(() => {});
    return () => {
      ignore = true;
    };
  }, [open]);

  if (!open) return null;
  const close = () => {
    setClosing(true);
    void dismissLegacyFastUnlockNotice()
      .catch(() => {})
      .then(() => refresh())
      .finally(() => setClosing(false));
  };
  const next = !IS_WINDOWS
    ? "legacyFastUnlock.linux"
    : hello
      ? "legacyFastUnlock.windowsHello"
      : "legacyFastUnlock.windowsNoHello";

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
          <h2 id={titleId}>{t("legacyFastUnlock.title")}</h2>
        </div>
        <div className="kv-modal-body">
          <p className="kv-legacy-notice-line">
            {t(settings.legacy_fast_unlock_blocked ? "legacyFastUnlock.blocked" : "legacyFastUnlock.removed")}
          </p>
          <p className="kv-legacy-notice-line">{t(next)}</p>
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
