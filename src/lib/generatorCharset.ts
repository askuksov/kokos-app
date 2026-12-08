// Mirror of the character classes in kokos-core/src/generator.rs and of the
// defaults in src-tauri/src/settings.rs. Used only to validate options
// client-side (so the popover never sends a request that is certain to
// fail) — the backend stays the authority and re-checks.

import type { GeneratorSettings } from "../ipc/types";

export type ClassKey = "upper" | "lower" | "digits" | "symbols";

export const CLASS_CHARS: Record<ClassKey, string> = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()_+-=[]{}|;:,.<>?",
};

/** Look-alike characters, same set as `generator::SIMILAR`. */
export const SIMILAR_CHARS = "0Oo1lI|";

/** Same cap as `generator::MAX_EXCLUDE_LEN` (counted in code points). */
export const MAX_EXCLUDE_LEN = 256;

/** Characters of `key` left after the exclusions. */
export function remainingChars(key: ClassKey, excludeSimilar: boolean, exclude: string): string {
  return [...CLASS_CHARS[key]]
    .filter((c) => !(excludeSimilar && SIMILAR_CHARS.includes(c)) && !exclude.includes(c))
    .join("");
}

/** Same as `GeneratorSettings::default()` in src-tauri/src/settings.rs. */
export const GENERATOR_DEFAULTS: GeneratorSettings = {
  mode: "password",
  length: 20,
  upper: true,
  lower: true,
  digits: true,
  symbols: true,
  min_upper: 1,
  min_lower: 1,
  min_digits: 1,
  min_symbols: 1,
  exclude_similar: false,
  exclude: "",
  words: 5,
  separator: "-",
  capitalize: false,
  include_digit: false,
};

/** Popover ranges (the backend accepts wider ones). */
export const MIN_LENGTH = 8;
export const MAX_LENGTH = 64;
export const MIN_WORDS = 3;
/** Same as `generator::MAX_WORDS`, so a saved value is never cut down. */
export const MAX_WORDS = 20;
/** Same cap as `generator::MAX_SEPARATOR_LEN` (code points). */
export const MAX_SEPARATOR_LEN = 8;

const clampInt = (v: unknown, lo: number, hi: number, fallback: number) =>
  typeof v === "number" && Number.isFinite(v) ? Math.min(hi, Math.max(lo, Math.trunc(v))) : fallback;

/** Saved options brought into the popover's ranges, so a hand-edited
 * settings file can't put a control out of its own bounds. */
export function normalizeGenerator(g: Partial<GeneratorSettings> | undefined): GeneratorSettings {
  const d = GENERATOR_DEFAULTS;
  const src = { ...d, ...(g ?? {}) };
  const length = clampInt(src.length, MIN_LENGTH, MAX_LENGTH, d.length);
  const bool = (v: unknown, fallback: boolean) => (typeof v === "boolean" ? v : fallback);
  const str = (v: unknown, fallback: string, max: number) =>
    typeof v === "string" ? [...v].slice(0, max).join("") : fallback;
  return {
    mode: src.mode === "passphrase" ? "passphrase" : "password",
    length,
    upper: bool(src.upper, d.upper),
    lower: bool(src.lower, d.lower),
    digits: bool(src.digits, d.digits),
    symbols: bool(src.symbols, d.symbols),
    min_upper: clampInt(src.min_upper, 0, length, d.min_upper),
    min_lower: clampInt(src.min_lower, 0, length, d.min_lower),
    min_digits: clampInt(src.min_digits, 0, length, d.min_digits),
    min_symbols: clampInt(src.min_symbols, 0, length, d.min_symbols),
    exclude_similar: bool(src.exclude_similar, d.exclude_similar),
    exclude: str(src.exclude, d.exclude, MAX_EXCLUDE_LEN),
    words: clampInt(src.words, MIN_WORDS, MAX_WORDS, d.words),
    separator: str(src.separator, d.separator, MAX_SEPARATOR_LEN).replace(/\p{Cc}/gu, ""),
    capitalize: bool(src.capitalize, d.capitalize),
    include_digit: bool(src.include_digit, d.include_digit),
  };
}
