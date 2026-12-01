import { useId, useRef, useState } from "react";
import { useListbox } from "../hooks/useListbox";
import { ENTRY_TYPES, entryTypeMeta, type EntryType } from "../lib/entryTypes";
import { useT } from "../state/LangContext";
import "./EntryTypeSelect.css";

export function EntryTypeSelect({
  value,
  onChange,
  disabled,
  hideLabel,
}: {
  value: EntryType;
  onChange: (t: EntryType) => void;
  disabled?: boolean;
  hideLabel?: boolean;
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const labelId = useId();

  const listbox = useListbox({
    open,
    onOpen: () => setOpen(true),
    onClose: () => setOpen(false),
    rootRef,
    triggerRef,
    count: ENTRY_TYPES.length,
    selected: ENTRY_TYPES.indexOf(value),
    onChoose: (i) => onChange(ENTRY_TYPES[i]),
  });

  const current = entryTypeMeta(value);

  return (
    <div className={(hideLabel ? "" : "kv-float has-value ") + "kv-typeselect"} ref={rootRef} {...listbox.rootProps}>
      <button
        type="button"
        ref={triggerRef}
        id={hideLabel ? undefined : labelId}
        className="kv-input kv-typeselect-trigger"
        disabled={disabled}
        aria-label={hideLabel ? t("editor.type") : undefined}
        {...listbox.triggerProps}
      >
        <span className="kv-typeselect-dot" style={{ background: current.color }} aria-hidden="true" />
        <span className="kv-typeselect-current">{t(current.labelKey)}</span>
        <span className="kv-typeselect-caret" aria-hidden="true">▾</span>
      </button>
      {hideLabel ? null : <label htmlFor={labelId}>{t("editor.type")}</label>}
      {open ? (
        <div className="kv-typeselect-pop" aria-label={t("editor.type")} {...listbox.listProps}>
          {ENTRY_TYPES.map((et, i) => {
            const meta = entryTypeMeta(et);
            return (
              <button
                key={et}
                aria-selected={et === value}
                className={"kv-typeselect-option" + (et === value ? " is-active" : "")}
                {...listbox.optionProps(i)}
              >
                <span className="kv-typeselect-dot" style={{ background: meta.color }} aria-hidden="true" />
                {t(meta.labelKey)}
              </button>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}
