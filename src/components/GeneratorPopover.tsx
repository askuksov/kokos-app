import { useEffect, useRef, useState } from "react";
import { generatePassword } from "../ipc/commands";
import type { GeneratorMode, GeneratorSettings } from "../ipc/types";
import {
  type ClassKey,
  MAX_EXCLUDE_LEN,
  MAX_LENGTH,
  MAX_SEPARATOR_LEN,
  MAX_WORDS,
  MIN_LENGTH,
  MIN_WORDS,
  SIMILAR_CHARS,
  normalizeGenerator,
  remainingChars,
} from "../lib/generatorCharset";
import { useSettings } from "../state/SettingsContext";
import { useClipboard } from "../state/ClipboardContext";
import { useT, useTn } from "../state/LangContext";
import "./GeneratorPopover.css";

const CLASS_KEYS: ClassKey[] = ["upper", "lower", "digits", "symbols"];
const CLASS_LABEL_KEYS: Record<ClassKey, string> = {
  upper: "generator.uppercase",
  lower: "generator.lowercase",
  digits: "generator.digits",
  symbols: "generator.symbols",
};
const CLASS_MIN_ARIA_KEYS: Record<ClassKey, string> = {
  upper: "generator.uppercaseMin",
  lower: "generator.lowercaseMin",
  digits: "generator.digitsMin",
  symbols: "generator.symbolsMin",
};
const CLASS_SAMPLES: Record<ClassKey, string> = {
  upper: "A-Z",
  lower: "a-z",
  digits: "0-9",
  symbols: "#$%",
};

const MIN_KEY: Record<ClassKey, "min_upper" | "min_lower" | "min_digits" | "min_symbols"> = {
  upper: "min_upper",
  lower: "min_lower",
  digits: "min_digits",
  symbols: "min_symbols",
};
const MODES: GeneratorMode[] = ["password", "passphrase"];

export interface GeneratorPopoverProps {
  /** Called with the generated password when the user clicks "Use". The
   * caller (EntryEditor.tsx) owns writing it into the target field row's
   * `value`/`dirty`/`revealed` — this component never touches entry/field
   * state itself, only "generate a password from these options". */
  onUse: (password: string) => void;
  onClose: () => void;
  /** Mirrors the editor's own `saving` flag — freezes every control here
   * the same way the rest of the entry form does while a save is in flight. */
  disabled?: boolean;
}

/**
 * Anchored popover: dice-triggered CSPRNG password
 * generator for the entry editor's `field_type === "secret"` rows.
 * EntryEditor.tsx decides WHERE this mounts and owns the `field_type`
 * gate — this component knows nothing about entries/fields at all.
 * Template: ManageTags.tsx's `ColorPopover`/`.kv-color-pop` (position:
 * absolute, icon-button-anchored, z-index 30).
 *
 * Two modes: a character password or a passphrase (EFF word list). Both
 * modes' options live in one `GeneratorSettings` object, seeded from the
 * saved `settings.generator` and written back there on "Use" — the browser
 * extension's generator reads the same saved options.
 *
 * Backend contract:
 * `generate_password(opts: GeneratorSettings) -> Result<{ value, entropy_bits }>`
 * (src-tauri/src/commands.rs) wraps `kokos_core::generator` — a
 * pure CSPRNG draw, no session/vault/save involved, same "pure, returns
 * only the final value" shape as `reveal_field`. The returned string is a
 * secret: it flows generate -> this component's own `value` state ->
 * `onUse` -> the caller's field row, and nowhere else (never logged, never
 * a second IPC argument, never persisted here).
 *
 * Generation re-runs on EVERY option change (length/class toggle/min
 * stepper) via the effect below, not just on mount/Regenerate — so the
 * shown value is always a live preview of the CURRENT options rather than
 * something that silently goes stale the moment a control changes.
 *
 * Invalid-options guard: the two states `generate_password` itself rejects
 * (no class enabled; enabled minimums sum past the length) are checked
 * CLIENT-SIDE first (`invalidReason` below) so the happy path never sends a
 * request that's certain to fail — Regenerate/Use disable themselves and a
 * one-line hint takes the value line's place instead. A real rejection from
 * the IPC call itself (defensive fallback only — every path the UI can
 * reach is already covered by the client guard) is caught locally and shown
 * the same way; it deliberately never reaches EntryEditor's `setSaveError`
 * banner, since nothing here is a save (mirrors EntryEditor.tsx's own
 * `handleCreateTag` — a local catch + `console.error`).
 *
 * Async guard: `closedRef` mirrors EntryEditor.tsx's own `handleReveal`
 * guard — flips true only on unmount, checked before every `setState` in
 * `runGenerate`/the copy-reset timer, so a slow `generate_password`
 * response (or a stray timer) can never write into a popover that's
 * already gone. Generation is not entry- or field-scoped (no id crosses
 * this boundary), so post-unmount setState is the only thing the guard
 * needs to protect against — no cross-entry/cross-field leak is possible
 * even without it.
 */
export function GeneratorPopover({ onUse, onClose, disabled }: GeneratorPopoverProps) {
  const { copySecret } = useClipboard();
  const t = useT();
  const tn = useTn();
  const { settings, update } = useSettings();
  // Seeded once from the saved options; later saves (ours, on Use) must not
  // reset what the user is editing.
  const [opts, setOpts] = useState<GeneratorSettings>(() => normalizeGenerator(settings.generator));
  const set = <K extends keyof GeneratorSettings>(key: K, v: GeneratorSettings[K]) =>
    setOpts((cur) => ({ ...cur, [key]: v }));
  const { length, exclude_similar: excludeSimilar, exclude } = opts;
  const enabled: Record<ClassKey, boolean> = {
    upper: opts.upper,
    lower: opts.lower,
    digits: opts.digits,
    symbols: opts.symbols,
  };
  const mins: Record<ClassKey, number> = {
    upper: opts.min_upper,
    lower: opts.min_lower,
    digits: opts.min_digits,
    symbols: opts.min_symbols,
  };
  const isPhrase = opts.mode === "passphrase";
  const [value, setValue] = useState("");
  const [entropyBits, setEntropyBits] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  // Options key the current `value` was generated with. Compared with the
  // current options during render (see `stale` below), so no click can land
  // between an options change and an effect-driven flag.
  const [valueKey, setValueKey] = useState<string | null>(null);

  const closedRef = useRef(false);
  useEffect(() => {
    closedRef.current = false;
    return () => {
      closedRef.current = true;
    };
  }, []);

  // Bumped for every request and when the options become invalid, so a late
  // answer to an older request can never overwrite the current state.
  const genSeqRef = useRef(0);

  const anyClassEnabled = enabled.upper || enabled.lower || enabled.digits || enabled.symbols;
  const enabledMinSum =
    (enabled.upper ? mins.upper : 0) +
    (enabled.lower ? mins.lower : 0) +
    (enabled.digits ? mins.digits : 0) +
    (enabled.symbols ? mins.symbols : 0);
  // An enabled class with a minimum but no characters left after the
  // exclusions: the backend rejects it, so name the class here.
  const starvedClass = CLASS_KEYS.find(
    (key) => enabled[key] && mins[key] > 0 && remainingChars(key, excludeSimilar, exclude) === "",
  );
  const anyCharLeft = CLASS_KEYS.some(
    (key) => enabled[key] && remainingChars(key, excludeSimilar, exclude) !== "",
  );
  const invalidReason = isPhrase
    ? null
    : !anyClassEnabled
    ? t("generator.enableAtLeastOneClass")
    : enabledMinSum > length
      ? t("generator.minimumsExceedLength")
      : [...exclude].length > MAX_EXCLUDE_LEN
        ? t("generator.excludeTooLong", { n: MAX_EXCLUDE_LEN })
        : starvedClass
          ? t("generator.classExcluded", { class: t(CLASS_LABEL_KEYS[starvedClass]) })
          : !anyCharLeft
            ? t("generator.allExcluded")
            : null;

  // Disabled classes carry no minimum (the backend rejects one).
  const currentOpts: GeneratorSettings = {
    ...opts,
    min_upper: opts.upper ? opts.min_upper : 0,
    min_lower: opts.lower ? opts.min_lower : 0,
    min_digits: opts.digits ? opts.min_digits : 0,
    min_symbols: opts.symbols ? opts.min_symbols : 0,
  };
  const currentKey = JSON.stringify(currentOpts);
  // The shown value was generated with other options than the current ones
  // (new answer still pending). It stays visible to avoid flicker, but Use
  // and Copy are blocked so it can't leave the popover.
  const stale = value !== "" && valueKey !== currentKey;

  async function runGenerate() {
    if (invalidReason) return;
    const seq = ++genSeqRef.current;
    setError(null);
    const opts = currentOpts;
    const key = currentKey;
    try {
      const generated = await generatePassword(opts);
      if (closedRef.current || seq !== genSeqRef.current) return;
      setValue(generated.value);
      setEntropyBits(generated.entropy_bits);
      setValueKey(key);
    } catch (e) {
      if (closedRef.current || seq !== genSeqRef.current) return;
      console.error("generate_password failed:", e);
      setError(String(e));
    }
  }

  useEffect(() => {
    if (invalidReason) {
      genSeqRef.current++;
      setValue("");
      setEntropyBits(null);
      setError(null);
      setValueKey(null);
      return;
    }
    void runGenerate();
  }, [currentKey]);

  function toggleClass(key: ClassKey) {
    setOpts((cur) => {
      const turningOff = cur[key];
      return { ...cur, [key]: !cur[key], ...(turningOff ? { [MIN_KEY[key]]: 0 } : {}) };
    });
  }

  function setMin(key: ClassKey, raw: number) {
    const v = Number.isFinite(raw) ? Math.min(length, Math.max(0, Math.trunc(raw))) : 0;
    set(MIN_KEY[key], v);
  }

  function handleUse() {
    if (invalidReason || stale || !value) return;
    onUse(value);
    // Remember these options as the default (here and for the browser
    // extension). `update` never rejects; a failed write shows the app's
    // settings-save banner.
    void update({ generator: currentOpts });
    onClose();
  }

  async function handleCopy() {
    if (!value || stale) return;
    try {
      await copySecret(value);
      if (!closedRef.current) setCopied(true);
      setTimeout(() => {
        if (!closedRef.current) setCopied(false);
      }, 1400);
    } catch (e) {
      console.error("clipboard write failed:", e);
    }
  }

  const composition: Record<ClassKey, boolean> = {
    upper: /[A-Z]/.test(value),
    lower: /[a-z]/.test(value),
    digits: /[0-9]/.test(value),
    symbols: /[^A-Za-z0-9]/.test(value),
  };

  const wordCount = isPhrase && value ? opts.words : 0;

  return (
    <div
      className="kv-generator-pop"
      role="group"
      aria-label={t("generator.ariaLabel")}
    >
      <div className="kv-generator-modes" role="radiogroup" aria-label={t("generator.modeAriaLabel")}>
        {MODES.map((mode) => (
          <button
            key={mode}
            type="button"
            role="radio"
            aria-checked={opts.mode === mode}
            className={`kv-generator-mode${opts.mode === mode ? " is-on" : ""}`}
            disabled={disabled}
            onClick={() => set("mode", mode)}
          >
            {t(mode === "password" ? "generator.modePassword" : "generator.modePassphrase")}
          </button>
        ))}
      </div>

      {isPhrase ? (
        <>
          <div className="kv-generator-length">
            <span className="kv-generator-length-label">{t("generator.words")}</span>
            <input
              type="range"
              className="kv-generator-range"
              min={MIN_WORDS}
              max={MAX_WORDS}
              value={opts.words}
              disabled={disabled}
              aria-label={t("generator.wordsAriaLabel")}
              onChange={(e) => set("words", Number(e.target.value))}
            />
            <span className="kv-generator-length-value">{opts.words}</span>
          </div>

          <div className="kv-generator-classes">
            <div className="kv-generator-class-row">
              <span className="kv-generator-field-label">{t("generator.separator")}</span>
              <input
                type="text"
                className="kv-generator-text is-short"
                value={opts.separator}
                maxLength={MAX_SEPARATOR_LEN}
                disabled={disabled}
                aria-label={t("generator.separatorAriaLabel")}
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                onChange={(e) =>
                  set("separator", [...e.target.value.replace(/\p{Cc}/gu, "")].slice(0, MAX_SEPARATOR_LEN).join(""))
                }
              />
            </div>
            <label className="kv-generator-check">
              <input
                type="checkbox"
                checked={opts.capitalize}
                disabled={disabled}
                onChange={() => set("capitalize", !opts.capitalize)}
              />
              {t("generator.capitalize")}
            </label>
            <label className="kv-generator-check">
              <input
                type="checkbox"
                checked={opts.include_digit}
                disabled={disabled}
                onChange={() => set("include_digit", !opts.include_digit)}
              />
              {t("generator.includeDigit")}
            </label>
          </div>
        </>
      ) : (
        <>
          <div className="kv-generator-length">
            <span className="kv-generator-length-label">{t("generator.length")}</span>
            <input
              type="range"
              className="kv-generator-range"
              min={MIN_LENGTH}
              max={MAX_LENGTH}
              value={length}
              disabled={disabled}
              aria-label={t("generator.passwordLengthAriaLabel")}
              onChange={(e) => set("length", Number(e.target.value))}
            />
            <span className="kv-generator-length-value">{length}</span>
          </div>

          <div className="kv-generator-classes">
            {CLASS_KEYS.map((key) => (
              <div key={key} className="kv-generator-class-row">
                <label className="kv-generator-check">
                  <input
                    type="checkbox"
                    checked={enabled[key]}
                    disabled={disabled}
                    onChange={() => toggleClass(key)}
                  />
                  {t(CLASS_LABEL_KEYS[key])}
                </label>
                <div className="kv-generator-min">
                  <span className="kv-generator-min-label">{t("generator.minAbbrev")}</span>
                  <input
                    type="number"
                    className="kv-generator-number"
                    min={0}
                    max={length}
                    value={mins[key]}
                    disabled={disabled || !enabled[key]}
                    aria-label={t(CLASS_MIN_ARIA_KEYS[key])}
                    onChange={(e) => setMin(key, Number(e.target.value))}
                  />
                </div>
              </div>
            ))}
          </div>

          <div className="kv-generator-exclude">
            <label className="kv-generator-check">
              <input
                type="checkbox"
                checked={excludeSimilar}
                disabled={disabled}
                onChange={() => set("exclude_similar", !excludeSimilar)}
              />
              {t("generator.excludeSimilar")}
              <span className="kv-generator-sample">{SIMILAR_CHARS.split("").join(" ")}</span>
            </label>
            <input
              type="text"
              className="kv-generator-text"
              value={exclude}
              disabled={disabled}
              placeholder={t("generator.excludePlaceholder")}
              aria-label={t("generator.excludeAriaLabel")}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              onChange={(e) => set("exclude", e.target.value)}
            />
          </div>
        </>
      )}

      {invalidReason ? (
        <p className="kv-generator-hint">{invalidReason}</p>
      ) : error ? (
        <p className="kv-generator-hint is-error">{error}</p>
      ) : (
        <div className="kv-generator-value">
          <span className="kv-generator-value-text">{value}</span>
          <button
            type="button"
            className="kv-btn is-icon"
            title={copied ? t("generator.copied") : t("generator.copy")}
            aria-label={t("generator.copyAriaLabel")}
            disabled={disabled || stale || !value}
            style={copied ? { color: "var(--ok)" } : undefined}
            onClick={() => void handleCopy()}
          >
            {copied ? t("generator.copied") : t("generator.copy")}
          </button>
        </div>
      )}

      <div className="kv-generator-meta">
        <span>
          {isPhrase
            ? tn("generator.wordsCount", wordCount)
            : tn("generator.charactersCount", value.length)}
          {entropyBits !== null && !stale && (
            <> · {t("generator.entropyBits", { n: Math.floor(entropyBits) })}</>
          )}
        </span>
        {!isPhrase && (
          <span className="kv-generator-comp">
            {CLASS_KEYS.map((key) => (
              <span key={key} className={composition[key] ? "is-on" : ""}>
                {CLASS_SAMPLES[key]}
              </span>
            ))}
          </span>
        )}
      </div>

      <div className="kv-generator-actions">
        <button
          type="button"
          className="kv-btn is-ghost"
          disabled={disabled || !!invalidReason}
          onClick={() => void runGenerate()}
        >
          {t("generator.regenerate")}
        </button>
        <button
          type="button"
          className="kv-btn is-primary"
          disabled={disabled || !!invalidReason || stale || !value}
          onClick={handleUse}
        >
          {t("generator.use")}
        </button>
      </div>
    </div>
  );
}
