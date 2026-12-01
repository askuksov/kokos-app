import { useEffect, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import { moveFolder, reorderFolder } from "../ipc/commands";
import type { FolderNode } from "../ipc/types";
import { locateFolder } from "../lib/folders";
import { useT } from "../state/LangContext";

/** For aria-keyshortcuts on the control that takes the keys. */
export const FOLDER_MOVE_KEYS = "Alt+ArrowUp Alt+ArrowDown Alt+ArrowLeft Alt+ArrowRight";

type Step =
  | { kind: "reorder"; targetId: string; place: "before" | "after" }
  | { kind: "nest"; parentId: string }
  | { kind: "blocked"; reasonKey: string };

// The same moves drag and drop can make. Siblings and the parent are never
// inside the moved folder's own subtree, so none of them can form a cycle.
function stepFor(folders: FolderNode[], id: string, key: string): Step | null {
  const at = locateFolder(folders, id);
  // Root (and a folder that is gone) has no parent here: it does not move.
  if (!at || !at.parent) return null;
  const { parent, siblings, index } = at;
  switch (key) {
    case "ArrowUp":
      return index > 0
        ? { kind: "reorder", targetId: siblings[index - 1].id, place: "before" }
        : { kind: "blocked", reasonKey: "folders.moveAlreadyFirst" };
    case "ArrowDown":
      return index < siblings.length - 1
        ? { kind: "reorder", targetId: siblings[index + 1].id, place: "after" }
        : { kind: "blocked", reasonKey: "folders.moveAlreadyLast" };
    case "ArrowRight":
      return index > 0
        ? { kind: "nest", parentId: siblings[index - 1].id }
        : { kind: "blocked", reasonKey: "folders.moveNoFolderAbove" };
    case "ArrowLeft":
      return parent.id !== "root"
        ? { kind: "reorder", targetId: parent.id, place: "after" }
        : { kind: "blocked", reasonKey: "folders.moveAlreadyTop" };
    default:
      return null;
  }
}

/**
 * Moves the focused folder with Alt+arrows: up and down among its siblings,
 * right into the sibling above, left out to after its parent. Focus stays on
 * the folder's control, and `announcement` is the result for a live region.
 */
export function useFolderKeyMove({
  folders,
  refreshFolders,
  findControl,
  onNest,
}: {
  folders: FolderNode[];
  refreshFolders: () => Promise<void>;
  /** The control that takes the keys for this folder, once it is rendered. */
  findControl: (id: string) => HTMLElement | null;
  /** Called before a folder moves into `parentId`, which may be collapsed. */
  onNest?: (parentId: string) => void;
}) {
  const t = useT();
  const [announcement, setAnnouncement] = useState("");
  const busyRef = useRef(false);
  const movedRef = useRef<string | null>(null);
  const findControlRef = useRef(findControl);
  findControlRef.current = findControl;

  // The tree after the move: a folder under another parent is a new element,
  // and the one that had focus is gone.
  useEffect(() => {
    const id = movedRef.current;
    if (id === null) return;
    movedRef.current = null;
    const at = locateFolder(folders, id);
    if (!at) return;
    const active = document.activeElement;
    if (!active || active === document.body) findControlRef.current(id)?.focus();
    setAnnouncement(
      t("folders.moved", {
        name: at.siblings[at.index].name,
        pos: at.index + 1,
        total: at.siblings.length,
        parent: at.parent?.name ?? "",
      }),
    );
    // Only a reloaded tree completes a move.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [folders]);

  async function move(node: FolderNode, step: Exclude<Step, { kind: "blocked" }>) {
    busyRef.current = true;
    try {
      if (step.kind === "nest") {
        await moveFolder(node.id, step.parentId);
        onNest?.(step.parentId);
      } else {
        await reorderFolder(node.id, step.targetId, step.place);
      }
      movedRef.current = node.id;
      await refreshFolders();
    } catch (e) {
      movedRef.current = null;
      console.error("folder move/reorder failed:", e);
      setAnnouncement(t("folders.moveFailed", { name: node.name }));
    } finally {
      busyRef.current = false;
    }
  }

  function onKeyDown(ev: ReactKeyboardEvent<HTMLElement>, node: FolderNode) {
    if (!ev.altKey || ev.ctrlKey || ev.metaKey || ev.shiftKey) return;
    const step = stepFor(folders, node.id, ev.key);
    if (!step) return;
    // Also keeps Alt+Left from going back in the webview's history.
    ev.preventDefault();
    if (busyRef.current) return;
    if (step.kind === "blocked") setAnnouncement(t(step.reasonKey, { name: node.name }));
    else void move(node, step);
  }

  return { onKeyDown, announcement };
}
