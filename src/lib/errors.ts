import type { TFn } from "./i18n";

const ERROR_TOKENS: ReadonlyArray<readonly [string, string]> = [
  ["biometric_unsupported_build", "settings.touchIdUnsupportedBuild"],
  ["biometric_store_failed", "errors.biometricStoreFailed"],
  ["fast_unlock_keyfile_unsupported", "errors.fastUnlockKeyfileUnsupported"],
  ["fast_unlock_store_failed", "errors.fastUnlockStoreFailed"],
  ["schema_version_invalid", "errors.schemaVersionInvalid"],
  ["unlock_superseded", "errors.unlockSuperseded"],
  ["vault_not_found", "errors.vaultNotFound"],
  ["vault_too_large", "errors.vaultTooLarge"],
];

/**
 * The vault was locked (Lock All, auto-lock, sleep, closing to the tray) while
 * this unlock was still running. Not a credential problem: a saved password
 * is still good, so callers keep offering it.
 */
export function isUnlockSuperseded(err: unknown): boolean {
  return String(err).includes("unlock_superseded");
}

/** Translate a known backend error token, else show the raw error verbatim. */
export function errorMessage(err: unknown, t: TFn): string {
  const raw = String(err);
  for (const [token, key] of ERROR_TOKENS) {
    if (raw.includes(token)) return t(key);
  }
  return raw;
}
