import type { TFn } from "./i18n";
import { IS_WINDOWS } from "./platform";

const ERROR_TOKENS: ReadonlyArray<readonly [string, string]> = [
  ["biometric_unsupported_build", "settings.touchIdUnsupportedBuild"],
  ["biometric_store_failed", IS_WINDOWS ? "errors.helloStoreFailed" : "errors.biometricStoreFailed"],
  ["biometric_unlock_failed", IS_WINDOWS ? "errors.helloUnlockFailed" : "errors.touchIdUnlockFailed"],
  ["fast_unlock_keyfile_unsupported", "errors.fastUnlockKeyfileUnsupported"],
  ["fast_unlock_store_failed", "errors.fastUnlockStoreFailed"],
  ["fast_unlock_unsupported_platform", "errors.fastUnlockUnsupportedPlatform"],
  ["fast_unlock_read_failed", "errors.fastUnlockReadFailed"],
  ["gdrive_token_store_failed", "errors.gdriveTokenStoreFailed"],
  ["schema_version_invalid", "errors.schemaVersionInvalid"],
  ["unlock_superseded", "errors.unlockSuperseded"],
  ["vault_not_found", "errors.vaultNotFound"],
  ["vault_too_large", "errors.vaultTooLarge"],
];

/**
 * The vault was locked (Lock All, auto-lock, sleep, closing to the tray) while
 * this unlock was still running. Not a credential problem.
 */
export function isUnlockSuperseded(err: unknown): boolean {
  return String(err).includes("unlock_superseded");
}

/**
 * The unlock failed without the saved password itself being tried (locked
 * meanwhile, or the system keyring did not hand it over), so callers keep
 * offering it.
 */
export function keepsSavedPassword(err: unknown): boolean {
  return isUnlockSuperseded(err) || String(err).includes("fast_unlock_read_failed");
}

/** Translate a known backend error token, else show the raw error verbatim. */
export function errorMessage(err: unknown, t: TFn): string {
  const raw = String(err);
  for (const [token, key] of ERROR_TOKENS) {
    if (raw.includes(token)) return t(key);
  }
  return raw;
}
