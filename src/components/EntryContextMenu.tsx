import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import "./EntryContextMenu.css";

export type ContextMenuItem = {
  label: string;
  onSelect: () => void;
  disabled?: boolean;
};

const EDGE = 8;

/**
 * A small right-click menu at viewport point (`x`, `y`). Focus moves to the
 * first enabled item; arrow keys, Home and End move between items. It closes
 * on Escape, Tab, a click outside, scrolling, resizing, or picking an item
 * (`onClose` runs first, then the item's `onSelect`). Where focus goes back
 * to is the caller's job, in `onClose`.
 */
export function EntryContextMenu({
  x,
  y,
  items,
  label,
  onClose,
}: {
  x: number;
  y: number;
  items: ContextMenuItem[];
  label?: string;
  onClose: () => void;
}) {
  const menuRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: x, top: y });
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  // Keep the whole menu inside the window.
  useLayoutEffect(() => {
    const el = menuRef.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    const left = Math.max(EDGE, Math.min(x, window.innerWidth - r.width - EDGE));
    const top = Math.max(EDGE, Math.min(y, window.innerHeight - r.height - EDGE));
    setPos({ left, top });
  }, [x, y]);

  useEffect(() => {
    menuRef.current?.querySelector<HTMLButtonElement>("button:not([disabled])")?.focus({ preventScroll: true });
  }, []);

  useEffect(() => {
    const close = () => onCloseRef.current();
    function onDown(ev: PointerEvent) {
      if (menuRef.current && !menuRef.current.contains(ev.target as Node)) close();
    }
    function onScroll(ev: Event) {
      if (menuRef.current && ev.target instanceof Node && menuRef.current.contains(ev.target)) return;
      close();
    }
    document.addEventListener("pointerdown", onDown, true);
    document.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", close);
    window.addEventListener("blur", close);
    return () => {
      document.removeEventListener("pointerdown", onDown, true);
      document.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", close);
      window.removeEventListener("blur", close);
    };
  }, []);

  function move(ev: ReactKeyboardEvent<HTMLDivElement>, to: "next" | "prev" | "first" | "last") {
    ev.preventDefault();
    const buttons = Array.from(menuRef.current?.querySelectorAll<HTMLButtonElement>("button:not([disabled])") ?? []);
    if (buttons.length === 0) return;
    const at = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const next =
      to === "first"
        ? 0
        : to === "last"
          ? buttons.length - 1
          : to === "next"
            ? (at + 1) % buttons.length
            : (at - 1 + buttons.length) % buttons.length;
    buttons[next].focus({ preventScroll: true });
  }

  function onKeyDown(ev: ReactKeyboardEvent<HTMLDivElement>) {
    switch (ev.key) {
      case "ArrowDown":
        return move(ev, "next");
      case "ArrowUp":
        return move(ev, "prev");
      case "Home":
        return move(ev, "first");
      case "End":
        return move(ev, "last");
      case "Escape":
        ev.preventDefault();
        ev.stopPropagation();
        onClose();
        return;
      case "Tab":
        ev.preventDefault();
        onClose();
        return;
    }
  }

  return (
    <div
      ref={menuRef}
      className="kv-ctx-menu"
      role="menu"
      aria-label={label}
      style={{ left: pos.left, top: pos.top }}
      onKeyDown={onKeyDown}
      onContextMenu={(ev) => ev.preventDefault()}
    >
      {items.map((item, i) => (
        <button
          key={i}
          type="button"
          role="menuitem"
          className="kv-ctx-menu-item"
          disabled={item.disabled}
          tabIndex={-1}
          onClick={() => {
            onClose();
            item.onSelect();
          }}
        >
          {item.label}
        </button>
      ))}
    </div>
  );
}
