import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent, RefObject } from "react";
import { flushSync } from "react-dom";

export type ListboxOptions = {
  open: boolean;
  /** Asked for by the trigger. The caller may measure first, then sets `open`. */
  onOpen: () => void;
  onClose: () => void;
  /** Holds the trigger and the popup. */
  rootRef: RefObject<HTMLElement | null>;
  triggerRef: RefObject<HTMLElement | null>;
  /** Number of options shown now. */
  count: number;
  /** Index of the chosen option, -1 when it is not shown. */
  selected: number;
  onChoose: (index: number) => void;
  /**
   * With a search input in the popup, the input keeps focus and points at the
   * active option through aria-activedescendant; without one each option takes
   * focus in turn. The value is the input's text.
   */
  search?: string;
  /** The popup is positioned from a measured rect: close it when that goes stale. */
  closeOnScroll?: boolean;
};

/**
 * Keyboard side of a trigger button with a listbox popup: arrows, Home and End
 * move between options, Enter (and Space, on a focused option) chooses, Escape
 * closes and returns focus to the trigger, Tab or focus leaving closes.
 */
export function useListbox(options: ListboxOptions) {
  const { open, rootRef, triggerRef, count, search } = options;
  const searchable = search !== undefined;
  const listId = useId();
  const [active, setActive] = useState(-1);
  const optionId = (i: number) => `${listId}-${i}`;

  const latest = useRef({ ...options, active });
  latest.current = { ...options, active };

  function close(returnFocus: boolean) {
    latest.current.onClose();
    if (returnFocus) triggerRef.current?.focus({ preventScroll: true });
  }
  function choose(i: number) {
    latest.current.onChoose(i);
    close(true);
  }

  useLayoutEffect(() => {
    if (!open) return;
    const { selected } = latest.current;
    setActive(searchable ? selected : Math.max(selected, 0));
    return () => setActive(-1);
  }, [open, searchable]);

  // Typing narrows the options: the first match is next in line.
  const firstSearch = useRef(search);
  useEffect(() => {
    if (!open) firstSearch.current = search;
    else if (firstSearch.current !== search) {
      firstSearch.current = search;
      setActive(search?.trim() ? 0 : latest.current.selected);
    }
  }, [open, search]);

  useLayoutEffect(() => {
    if (!open || active < 0) return;
    const option = document.getElementById(optionId(active));
    if (!option) return;
    if (!searchable) {
      option.focus({ preventScroll: latest.current.closeOnScroll });
      return;
    }
    // Scrolled by hand: scrollIntoView could also scroll what is behind.
    const list = option.closest('[role="listbox"]');
    if (!list) return;
    const o = option.getBoundingClientRect();
    const l = list.getBoundingClientRect();
    if (o.top < l.top) list.scrollTop -= l.top - o.top;
    else if (o.bottom > l.bottom) list.scrollTop += o.bottom - l.bottom;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, active, searchable, count]);

  useEffect(() => {
    if (!open) return;
    const inside = (target: EventTarget | null) => target instanceof Node && !!rootRef.current?.contains(target);

    function onKeyDown(ev: KeyboardEvent) {
      if (ev.key === "Escape") {
        ev.stopPropagation();
        close(true);
        return;
      }
      if (!inside(ev.target) || ev.isComposing || ev.altKey || ev.ctrlKey || ev.metaKey) return;
      const { count, active, search } = latest.current;
      if (ev.key === "Tab") {
        // Leave from the trigger, with the popup already gone, so Tab lands on
        // the control next to it.
        flushSync(() => close(true));
        return;
      }
      if (ev.key === "Enter") {
        // Without a search input the focused option is a button and clicks itself.
        if (search === undefined || ev.target === triggerRef.current) return;
        ev.preventDefault();
        if (active >= 0 && active < count) choose(active);
        return;
      }
      let next: number;
      if (ev.key === "ArrowDown") next = active + 1;
      else if (ev.key === "ArrowUp") next = active < 0 ? count - 1 : active - 1;
      // In a search text Home and End belong to the caret.
      else if (ev.key === "Home" && !search) next = 0;
      else if (ev.key === "End" && !search) next = count - 1;
      else return;
      ev.preventDefault();
      if (count > 0) setActive(Math.max(0, Math.min(next, count - 1)));
    }
    function onPointerDown(ev: PointerEvent) {
      if (!inside(ev.target)) close(false);
    }
    function onFocusIn(ev: FocusEvent) {
      if (!inside(ev.target)) close(false);
    }
    function onScroll(ev: Event) {
      if (!inside(ev.target)) close(inside(document.activeElement));
    }
    function onResize() {
      close(inside(document.activeElement));
    }
    // On window, ahead of the dialogs' own Tab and Escape handling.
    window.addEventListener("keydown", onKeyDown, true);
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("focusin", onFocusIn);
    const { closeOnScroll } = latest.current;
    if (closeOnScroll) {
      document.addEventListener("scroll", onScroll, true);
      window.addEventListener("resize", onResize);
    }
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("focusin", onFocusIn);
      if (closeOnScroll) {
        document.removeEventListener("scroll", onScroll, true);
        window.removeEventListener("resize", onResize);
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  return {
    rootProps: {
      // WebKit does not focus a clicked button: the press would move focus to
      // whatever is around the list, closing it before the click arrives.
      onMouseDown: (ev: ReactMouseEvent<HTMLElement>) => {
        if (open && !(ev.target instanceof HTMLInputElement)) ev.preventDefault();
      },
    },
    triggerProps: {
      "aria-haspopup": "listbox" as const,
      "aria-expanded": open,
      "aria-controls": open ? listId : undefined,
      onClick: () => (open ? close(true) : latest.current.onOpen()),
      onKeyDown: (ev: ReactKeyboardEvent<HTMLElement>) => {
        if (open || (ev.key !== "ArrowDown" && ev.key !== "ArrowUp")) return;
        if (ev.altKey || ev.ctrlKey || ev.metaKey) return;
        ev.preventDefault();
        latest.current.onOpen();
      },
    },
    inputProps: {
      role: "combobox" as const,
      "aria-expanded": open,
      "aria-autocomplete": "list" as const,
      "aria-controls": listId,
      "aria-activedescendant": active >= 0 && active < count ? optionId(active) : undefined,
    },
    listProps: { id: listId, role: "listbox" as const },
    optionProps: (i: number) => ({
      id: optionId(i),
      type: "button" as const,
      role: "option" as const,
      tabIndex: -1,
      onClick: () => choose(i),
    }),
    active,
  };
}
