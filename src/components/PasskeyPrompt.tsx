import { useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { useT } from "../state/LangContext";
import { nmhPasskeyReply } from "../ipc/commands";
import { NMH_PASSKEY_CANCEL, NMH_PASSKEY_REQUEST } from "../lib/events";
import { formatDateTimeSec } from "../lib/format";
import { CountdownRing } from "./CountdownRing";
import { isTopPrompt, vaultLabels } from "./NmhConfirm";
import { useModalFocus } from "../hooks/useModalFocus";
import "./NmhConfirm.css";

// How a vault verifies the user for this request (backend `UvMode`).
type Uv = "none" | "gate" | "password" | "recent" | "unavailable";

type PasskeyVault = { id: string; locked: boolean; uv: Uv };

type EntryOption = { vault_id: string; id: string; title: string; username: string | null };

type PasskeyOption = {
  vault_id: string;
  id: string;
  user_name: string | null;
  user_display_name: string | null;
  entry_title: string;
  last_used_at: number | null;
};

type PasskeyRequest = {
  req_id: string;
  kind: "create" | "get";
  rp_id: string;
  vaults: PasskeyVault[];
  default_vault: string;
  timeout_secs: number;
  expires_at_ms: number;
  // create
  rp_name?: string;
  user_name?: string;
  user_display_name?: string;
  entries?: EntryOption[];
  default_entry?: string | null;
  // get
  passkeys?: PasskeyOption[];
  /** The extension confirmation mode and the site a grant would cover. */
  mode?: string;
  session_minutes?: number;
  domain?: string;
};

// Allow stays disabled this long after a prompt is shown, so a click aimed at
// whatever was there before cannot approve one the user has not read.
const ARM_DELAY_MS = 700;

// The value of the "new login" choice in the entry list.
const NEW_ENTRY = "";

// The tray intro renders above this dialog and owns the keyboard while open.
function trayIntroOpen(): boolean {
  return document.querySelector(".kv-tray-intro-scrim") != null;
}

/**
 * The app side of a website's passkey request, forwarded by the browser
 * extension: save a new passkey (pick the vault and the login it goes with)
 * or sign in with one (pick the passkey). Nothing is signed until Allow; the
 * private key never leaves the backend.
 */
export function PasskeyPrompt() {
  const t = useT();
  const [req, setReq] = useState<PasskeyRequest | null>(null);
  const reqRef = useRef<PasskeyRequest | null>(null);
  const [vault, setVault] = useState("");
  const [entry, setEntry] = useState(NEW_ENTRY);
  const [passkey, setPasskey] = useState("");
  const [password, setPassword] = useState("");
  const [wrongPassword, setWrongPassword] = useState(false);
  // Keyed by request, like the confirm prompt: a newer prompt never inherits it.
  const [rememberFor, setRememberFor] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [armedId, setArmedId] = useState<string | null>(null);
  const [secondsLeft, setSecondsLeft] = useState(60);
  const denyRef = useRef<HTMLButtonElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);

  const reqId = req?.req_id ?? null;
  const armed = reqId != null && armedId === reqId;
  const remember = reqId != null && rememberFor === reqId;

  function show(next: PasskeyRequest | null) {
    reqRef.current = next;
    setReq(next);
    setPassword("");
    setWrongPassword(false);
    setBusy(false);
    if (!next) return;
    if (next.kind === "get") {
      const first = next.passkeys?.[0];
      setPasskey(first?.id ?? "");
      setVault(first?.vault_id ?? next.default_vault);
    } else {
      setVault(next.default_vault);
      setEntry(next.default_entry ?? NEW_ENTRY);
    }
  }

  useEffect(() => {
    const uns = [
      listen<PasskeyRequest>(NMH_PASSKEY_REQUEST, (ev) => {
        const current = reqRef.current;
        if (current && current.req_id !== ev.payload.req_id) {
          void nmhPasskeyReply(current.req_id, false);
        }
        if (ev.payload.expires_at_ms <= Date.now()) return;
        show(ev.payload);
      }),
      listen<{ req_id: string | null }>(NMH_PASSKEY_CANCEL, (ev) => {
        const current = reqRef.current;
        if (current && (ev.payload.req_id === null || ev.payload.req_id === current.req_id)) show(null);
      }),
    ];
    return () => {
      uns.forEach((p) => void p.then((u) => u()));
    };
  }, []);

  useEffect(() => {
    if (reqId == null) return;
    const timer = window.setTimeout(() => setArmedId(reqId), ARM_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [reqId]);

  useEffect(() => {
    if (!req) return;
    const deadline = Math.min(req.expires_at_ms, Date.now() + req.timeout_secs * 1000);
    const tick = () => setSecondsLeft(Math.max(0, Math.ceil((deadline - Date.now()) / 1000)));
    tick();
    const timer = window.setInterval(tick, 250);
    return () => window.clearInterval(timer);
  }, [reqId]);

  useModalFocus(dialogRef, { open: req != null, initialFocus: false, blocked: trayIntroOpen });

  useEffect(() => {
    if (req && !trayIntroOpen()) denyRef.current?.focus({ preventScroll: true });
  }, [reqId]);

  const currentVault = req?.vaults.find((v) => v.id === vault) ?? null;
  const needsPassword = currentVault?.uv === "password";

  function deny(shownId: string | null) {
    const current = reqRef.current;
    if (!current || current.req_id !== shownId) return;
    show(null);
    void nmhPasskeyReply(current.req_id, false);
  }

  async function allow(shownId: string) {
    const current = reqRef.current;
    if (!current || current.req_id !== shownId || !armed || busy) return;
    if (needsPassword && password === "") return;
    const choice = current.kind === "get" ? passkey : entry === NEW_ENTRY ? null : entry;
    setBusy(true);
    setWrongPassword(false);
    try {
      await nmhPasskeyReply(
        current.req_id,
        true,
        vault,
        choice,
        needsPassword ? password : null,
        current.kind === "get" && remember,
      );
      if (reqRef.current?.req_id === shownId) show(null);
    } catch (e) {
      if (reqRef.current?.req_id !== shownId) return;
      setBusy(false);
      if (String(e).includes("wrong_password")) {
        setWrongPassword(true);
        setPassword("");
      } else {
        // The answer did not get through (the vault locked meanwhile): deny,
        // so the waiting request ends now instead of at its timeout.
        show(null);
        void nmhPasskeyReply(current.req_id, false).catch(() => undefined);
      }
    }
  }

  useEffect(() => {
    if (!req) return;
    function onDocKeyDown(ev: KeyboardEvent) {
      if (trayIntroOpen()) return;
      if (ev.key === "Escape" && isTopPrompt(dialogRef.current)) {
        ev.stopImmediatePropagation();
        deny(reqId);
      }
    }
    document.addEventListener("keydown", onDocKeyDown, true);
    return () => document.removeEventListener("keydown", onDocKeyDown, true);
  }, [reqId]);

  if (!req) return null;

  const labels = vaultLabels(req.vaults.map((v) => ({ id: v.id, locked: v.locked })));
  const vaultName = (id: string) => labels.get(id) ?? id;
  const usable = (v: PasskeyVault) => !v.locked && v.uv !== "unavailable";
  const headingId = "kv-passkey-heading";
  const isCreate = req.kind === "create";
  const entries = (req.entries ?? []).filter((e) => e.vault_id === vault);
  const passkeys = req.passkeys ?? [];
  const manyVaults = new Set(passkeys.map((p) => p.vault_id)).size > 1;
  const account = req.user_display_name && req.user_display_name !== req.user_name
    ? `${req.user_display_name} (${req.user_name})`
    : req.user_name;

  return (
    <div className="kv-modal-scrim kv-nmh-scrim">
      <div
        ref={dialogRef}
        className="kv-modal kv-passkey"
        role="dialog"
        aria-modal="true"
        aria-labelledby={headingId}
        tabIndex={-1}
      >
        <div className="kv-modal-header">
          <h2 id={headingId}>{t(isCreate ? "passkey.createTitle" : "passkey.getTitle")}</h2>
        </div>
        <div className="kv-modal-body">
          <p className="kv-nmh-line kv-nmh-site">{t("nmh.forSite", { domain: req.rp_id })}</p>
          {isCreate && account && <p className="kv-nmh-line">{t("passkey.account", { name: account })}</p>}

          {isCreate && req.vaults.length >= 2 && (
            <label className="kv-nmh-vault">
              <span>{t("nmh.saveTo")}</span>
              <span className="kv-nmh-vault-wrap">
                <select
                  className="kv-nmh-vault-select"
                  value={vault}
                  disabled={busy}
                  onChange={(ev) => {
                    setVault(ev.target.value);
                    setEntry(NEW_ENTRY);
                    setPassword("");
                    setWrongPassword(false);
                  }}
                >
                  {req.vaults.map((v) => (
                    <option key={v.id} value={v.id} disabled={!usable(v)}>
                      {v.locked
                        ? t("nmh.vaultLocked", { name: vaultName(v.id) })
                        : v.uv === "unavailable"
                          ? t("passkey.vaultCannotVerify", { name: vaultName(v.id) })
                          : vaultName(v.id)}
                    </option>
                  ))}
                </select>
              </span>
            </label>
          )}

          {isCreate && (
            <label className="kv-nmh-vault">
              <span>{t("passkey.addTo")}</span>
              <span className="kv-nmh-vault-wrap">
                <select className="kv-nmh-vault-select" value={entry} disabled={busy} onChange={(ev) => setEntry(ev.target.value)}>
                  <option value={NEW_ENTRY}>{t("passkey.newEntry", { title: req.rp_name ?? req.rp_id })}</option>
                  {entries.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.username ? t("passkey.entryOption", { title: e.title, username: e.username }) : e.title}
                    </option>
                  ))}
                </select>
              </span>
            </label>
          )}

          {!isCreate && (
            <div className="kv-passkey-list" role="radiogroup" aria-label={t("passkey.choose")}>
              {passkeys.map((p) => (
                <label key={`${p.vault_id}\n${p.id}`} className="kv-passkey-option">
                  <input
                    type="radio"
                    name={`passkey-${req.req_id}`}
                    checked={passkey === p.id && vault === p.vault_id}
                    disabled={busy}
                    onChange={() => {
                      setPasskey(p.id);
                      setVault(p.vault_id);
                      setPassword("");
                      setWrongPassword(false);
                    }}
                  />
                  <span className="kv-passkey-option-text">
                    <span className="kv-passkey-user">
                      {p.user_display_name || p.user_name || p.entry_title}
                    </span>
                    <span className="kv-passkey-meta">
                      {[
                        p.user_display_name && p.user_name ? p.user_name : null,
                        p.entry_title,
                        manyVaults ? vaultName(p.vault_id) : null,
                        p.last_used_at != null
                          ? t("passkey.lastUsed", { date: formatDateTimeSec(p.last_used_at) })
                          : t("passkey.neverUsed"),
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </span>
                  </span>
                </label>
              ))}
            </div>
          )}

          {needsPassword && (
            <div className="kv-passkey-password">
              <p className="kv-nmh-hint">{t("passkey.passwordHint", { domain: req.rp_id })}</p>
              <input
                type="password"
                className="kv-input"
                aria-label={t("passkey.passwordLabel")}
                placeholder={t("passkey.passwordLabel")}
                value={password}
                disabled={busy}
                autoComplete="off"
                onChange={(ev) => {
                  setPassword(ev.target.value);
                  setWrongPassword(false);
                }}
                onKeyDown={(ev) => {
                  if (ev.key === "Enter") {
                    ev.preventDefault();
                    void allow(req.req_id);
                  }
                }}
              />
              {wrongPassword && (
                <p className="kv-passkey-error" role="alert">
                  {t("passkey.wrongPassword")}
                </p>
              )}
            </div>
          )}
          {currentVault?.uv === "gate" && <p className="kv-nmh-hint">{t("passkey.gateHint")}</p>}
          {currentVault?.uv === "recent" && <p className="kv-nmh-hint">{t("passkey.recentHint")}</p>}
          {!isCreate && req.mode === "session_domain" && (
            <p className="kv-nmh-hint">
              {t("passkey.grantHint", { domain: req.domain ?? req.rp_id, minutes: req.session_minutes ?? 0 })}
            </p>
          )}
          {!isCreate && req.mode === "remember_site" && (
            <>
              <label key={req.req_id} className="kv-nmh-remember">
                <input
                  type="checkbox"
                  checked={remember}
                  disabled={!armed || busy}
                  onChange={(ev) => setRememberFor(ev.target.checked ? req.req_id : null)}
                />
                {t("nmh.rememberSite")}
              </label>
              <p className="kv-nmh-hint">{t("passkey.rememberHint", { domain: req.domain ?? req.rp_id })}</p>
            </>
          )}
          <p className="kv-nmh-hint">{t("passkey.betaHint")}</p>
          <p className="kv-nmh-hint kv-nmh-expires">
            <span>{t("nmh.expiresIn")}</span>
            <span role="timer" aria-label={t("nmh.secondsLeft", { seconds: secondsLeft })}>
              <CountdownRing remaining={secondsLeft} total={req.timeout_secs} />
            </span>
          </p>
        </div>
        <div className="kv-modal-footer">
          <button type="button" className="kv-btn is-ghost" ref={denyRef} onClick={() => deny(req.req_id)}>
            {t("nmh.deny")}
          </button>
          <button
            key={req.req_id}
            type="button"
            className="kv-btn is-primary"
            disabled={!armed || busy || (needsPassword && password === "") || !currentVault || !usable(currentVault)}
            onClick={() => void allow(req.req_id)}
          >
            {t(isCreate ? "passkey.save" : "passkey.signIn")}
          </button>
        </div>
      </div>
    </div>
  );
}
