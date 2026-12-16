import { useEffect, useRef, useState } from "react";
import {
  openVault,
  keychainHas,
  keychainUnlock,
  biometricAvailable,
  biometricHas,
  touchidUnlock,
  getVaultHeaderInfo,
  pickAnyFile,
  switchVault,
} from "../ipc/commands";
import { useT } from "../state/LangContext";
import { PasswordField } from "./PasswordField";
import { KeyfileField } from "./KeyfileField";
import { errorMessage, keepsSavedPassword } from "../lib/errors";
import { IS_WINDOWS } from "../lib/platform";

// The unlock controls for one vault: hint, Touch ID, saved password, master
// password (+ key file). Shared by the locked tab screen and the extension
// unlock dialog. Renders a fragment so the lock screen's own layout rules
// still apply to the buttons.
export function UnlockForm({
  path,
  onUnlocked,
  onMissing,
}: {
  path: string;
  onUnlocked?: () => void;
  /** The vault file is gone from `path`; without it the error text is shown. */
  onMissing?: () => void;
}) {
  const t = useT();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  // The saved password was asked for. Kept apart from `busy`: the system may
  // wait on a prompt the user lost, and typing the password must stay possible.
  const [asking, setAsking] = useState(false);
  // Bumped by every unlock attempt, so a saved-password request that fails
  // after a newer one is not reported.
  const attemptRef = useRef(0);
  const [error, setError] = useState<string | null>(null);
  const [hint, setHint] = useState<string | null>(null);
  const [hasSaved, setHasSaved] = useState(false);
  const [hasBiometric, setHasBiometric] = useState(false);
  const [requiresKeyfile, setRequiresKeyfile] = useState(false);
  const [keyfile, setKeyfile] = useState<string | null>(null);

  // True when the error means the file is gone and the parent took over.
  function handledMissing(err: unknown): boolean {
    if (!onMissing || !String(err).includes("vault_not_found")) return false;
    onMissing();
    return true;
  }

  useEffect(() => {
    setKeyfile(null);
    let ignore = false;
    getVaultHeaderInfo(path)
      .then((h) => {
        if (ignore) return;
        setHint(h.hint || null);
        setRequiresKeyfile(h.requires_keyfile);
      })
      .catch((err) => {
        if (ignore) return;
        setHint(null);
        setRequiresKeyfile(false);
        handledMissing(err);
      });
    return () => { ignore = true; };
  }, [path]);

  useEffect(() => {
    let ignore = false;
    keychainHas(path).then((h) => { if (!ignore) setHasSaved(h); }).catch(() => { if (!ignore) setHasSaved(false); });
    return () => { ignore = true; };
  }, [path]);

  useEffect(() => {
    let ignore = false;
    Promise.all([biometricAvailable(), biometricHas(path)])
      .then(([a, h]) => { if (!ignore) setHasBiometric(a && h); })
      .catch(() => { if (!ignore) setHasBiometric(false); });
    return () => { ignore = true; };
  }, [path]);

  async function pickKeyfile() {
    const p = await pickAnyFile();
    if (p) setKeyfile(p);
  }

  async function afterOpen() {
    await switchVault(path).catch(() => {});
    onUnlocked?.();
  }

  async function onFastUnlock() {
    const attempt = ++attemptRef.current;
    setError(null); setAsking(true);
    try {
      await keychainUnlock(path);
      await afterOpen();
    } catch (err) {
      if (attempt !== attemptRef.current) return;
      if (handledMissing(err)) return;
      if (!keepsSavedPassword(err)) setHasSaved(false);
      setError(errorMessage(err, t));
    }
    finally { setAsking(false); }
  }

  async function onTouchIdUnlock() {
    setError(null); setBusy(true);
    try {
      await touchidUnlock(path);
      await afterOpen();
    } catch (err) {
      if (!handledMissing(err)) setError(errorMessage(err, t));
    }
    finally { setBusy(false); }
  }

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    attemptRef.current += 1;
    setError(null); setBusy(true);
    try {
      await openVault(path, password, keyfile);
      await afterOpen();
    } catch (err) {
      if (!handledMissing(err)) setError(errorMessage(err, t));
    } finally { setBusy(false); }
  }

  return (
    <>
      {hint && <p className="kv-lock-hint">{t("common.hint", { hint })}</p>}
      {hasBiometric && !requiresKeyfile && (
        <button type="button" className="kv-btn is-primary is-lg is-block" onClick={onTouchIdUnlock} disabled={busy || asking}>
          {t(IS_WINDOWS ? "common.unlockHello" : "common.unlockTouchId")}
        </button>
      )}
      {hasSaved && !requiresKeyfile && (
        <button type="button" className={`kv-btn is-lg is-block ${hasBiometric ? "is-ghost" : "is-primary"}`} onClick={onFastUnlock} disabled={busy || asking}>
          {asking ? t("lock.unlocking") : t("common.unlockSavedPassword")}
        </button>
      )}
      <form className="kv-lock-form" onSubmit={onSubmit}>
        <PasswordField value={password} onChange={setPassword} placeholder={t("common.masterPasswordPlaceholder")} autoFocus autoComplete="current-password" disabled={busy} />
        {requiresKeyfile && (
          <KeyfileField
            value={keyfile}
            onPick={() => void pickKeyfile()}
            onClear={() => setKeyfile(null)}
            disabled={busy}
            pickClassName="kv-btn is-lg is-block"
          />
        )}
        {error && <p className="kv-error">{error}</p>}
        <button type="submit" className={`kv-btn is-lg is-block ${hasBiometric || hasSaved ? "is-ghost" : "is-primary"}`} disabled={busy}>
          {busy ? t("lock.unlocking") : t("lock.unlock")}
        </button>
      </form>
    </>
  );
}
