import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { useT } from "../state/LangContext";
import { useModalFocus } from "../hooks/useModalFocus";
import { VAULT_LOCKED } from "../lib/events";
import {
  MCP_CHANGESET_PENDING,
  mcpChangesetApply,
  mcpChangesetGet,
  mcpChangesetReject,
  mcpPending,
  type McpApplyResult,
  type McpChangeset,
  type McpOp,
  type McpOpView,
  mcpErrText,
} from "../ipc/mcp";
import "./McpReview.css";

type GroupKey = "folders" | "tags" | "moves" | "renames" | "tagChanges" | "trash";
const ORDER: GroupKey[] = ["folders", "tags", "moves", "renames", "tagChanges", "trash"];

function groupOf(op: McpOp): GroupKey {
  switch (op.op) {
    case "create_folder":
      return "folders";
    case "create_tag":
      return "tags";
    case "move_entry":
      return "moves";
    case "rename_entry":
      return "renames";
    case "add_tag":
    case "remove_tag":
      return "tagChanges";
    case "trash_entry":
      return "trash";
  }
}

/** Temp ids an op depends on (its folder / tag / parent created in this set). */
function tempsUsed(op: McpOp): string[] {
  const out: string[] = [];
  const push = (r: unknown) => {
    if (r && typeof r === "object" && "temp" in r) out.push((r as { temp: string }).temp);
  };
  if (op.op === "create_folder") push(op.parent);
  if (op.op === "move_entry") push(op.folder);
  if (op.op === "add_tag") push(op.tag);
  return out;
}

/** Review dialog for AI-proposed change sets. Mounted once, app-wide. */
export function McpReview() {
  const t = useT();
  const [queue, setQueue] = useState<string[]>([]);
  const [cs, setCs] = useState<McpChangeset | null>(null);
  const [checked, setChecked] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<McpApplyResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  // Id of the changeset on screen, so a late apply response can tell it is stale.
  const shownIdRef = useRef<string | null>(null);
  shownIdRef.current = cs?.id ?? null;

  const enqueue = useCallback((ids: string[]) => {
    setQueue((q) => [...q, ...ids.filter((id) => !q.includes(id))]);
  }, []);

  useEffect(() => {
    void mcpPending().then(enqueue).catch(() => {});
    const un1 = listen<{ changeset_id: string }>(MCP_CHANGESET_PENDING, (e) => enqueue([e.payload.changeset_id]));
    const un2 = listen<{ vault_id?: string | null }>(VAULT_LOCKED, (e) => {
      setCs((cur) => {
        if (cur && (!e.payload?.vault_id || e.payload.vault_id === cur.vault_id)) {
          setQueue((q) => q.filter((id) => id !== cur.id));
          return null;
        }
        return cur;
      });
    });
    return () => {
      void un1.then((f) => f());
      void un2.then((f) => f());
    };
  }, [enqueue]);

  // Load the head of the queue.
  useEffect(() => {
    if (cs || queue.length === 0) return;
    let ignore = false;
    const id = queue[0];
    mcpChangesetGet(id)
      .then((c) => {
        if (ignore) return;
        if (c.status !== "pending") {
          setQueue((q) => q.slice(1));
          return;
        }
        setCs(c);
        setChecked(new Set(c.ops.map((o) => o.index)));
        setResult(null);
        setError(null);
        setBusy(false);
      })
      .catch(() => {
        if (!ignore) setQueue((q) => q.slice(1));
      });
    return () => {
      ignore = true;
    };
  }, [queue, cs]);

  const groups = useMemo(() => {
    const m = new Map<GroupKey, McpOpView[]>();
    for (const o of cs?.ops ?? []) {
      const g = groupOf(o.op);
      m.set(g, [...(m.get(g) ?? []), o]);
    }
    return ORDER.filter((k) => m.has(k)).map((k) => ({ key: k, ops: m.get(k)! }));
  }, [cs]);

  // Ops whose temp folder/tag will not be created because its create op is unchecked.
  const orphaned = useMemo(() => {
    const created = new Map<string, number>();
    for (const o of cs?.ops ?? []) {
      if (o.op.op === "create_folder" || o.op.op === "create_tag") created.set(o.op.temp_id, o.index);
    }
    const out = new Set<number>();
    // A skipped create also skips what depends on it, directly or through another create.
    // Ops are ordered so a temp is created before it is used: one pass is enough.
    for (const o of cs?.ops ?? []) {
      const blocked = tempsUsed(o.op).some((tmp) => {
        const idx = created.get(tmp) ?? -1;
        return !checked.has(idx) || out.has(idx);
      });
      if (blocked) out.add(o.index);
    }
    return out;
  }, [cs, checked]);

  useModalFocus(panelRef, { open: cs !== null, initialFocus: panelRef });

  if (!cs) return null;

  function close() {
    setQueue((q) => q.filter((id) => id !== cs!.id));
    setCs(null);
    setResult(null);
  }

  function toggle(i: number) {
    setChecked((s) => {
      const n = new Set(s);
      if (n.has(i)) n.delete(i);
      else n.add(i);
      return n;
    });
  }

  function toggleGroup(ops: McpOpView[]) {
    setChecked((s) => {
      const n = new Set(s);
      const all = ops.every((o) => n.has(o.index));
      for (const o of ops) {
        if (all) n.delete(o.index);
        else n.add(o.index);
      }
      return n;
    });
  }

  async function apply() {
    const id = cs!.id;
    // Ignore a completion once another changeset (or none) is on screen.
    const stillShown = () => shownIdRef.current === id;
    setBusy(true);
    setError(null);
    try {
      const r = await mcpChangesetApply(id, [...checked].sort((a, b) => a - b));
      if (stillShown()) setResult(r);
    } catch (e) {
      if (stillShown()) setError(mcpErrText(t, "mcp.review.err", e));
    } finally {
      if (stillShown()) setBusy(false);
    }
  }

  async function reject() {
    setBusy(true);
    try {
      await mcpChangesetReject(cs!.id);
    } catch {
      /* already gone */
    } finally {
      setBusy(false);
      close();
    }
  }

  function line(o: McpOpView): string {
    const op = o.op;
    const entry = o.entry_title ?? t("mcp.review.unknownEntry");
    const top = t("mcp.review.topLevel");
    switch (op.op) {
      case "create_folder":
        return o.to_folder ? t("mcp.review.op.createFolderIn", { name: op.name, parent: o.to_folder }) : t("mcp.review.op.createFolder", { name: op.name });
      case "create_tag":
        return t("mcp.review.op.createTag", { name: op.name });
      case "move_entry":
        return t("mcp.review.op.move", { entry, from: o.from_folder ?? top, to: o.to_folder ?? top });
      case "rename_entry":
        return t("mcp.review.op.rename", { entry, title: op.title });
      case "add_tag":
        return t("mcp.review.op.addTag", { entry, tag: o.tag_name ?? "?" });
      case "remove_tag":
        return t("mcp.review.op.removeTag", { entry, tag: o.tag_name ?? "?" });
      case "trash_entry":
        return t("mcp.review.op.trash", { entry });
    }
  }

  const count = [...checked].filter((i) => !orphaned.has(i)).length;

  return (
    <div className="kv-modal-scrim kv-mcp-scrim">
      <div className="kv-modal kv-mcp-review" role="dialog" aria-modal="true" aria-label={t("mcp.review.title")} tabIndex={-1} ref={panelRef}>
        <div className="kv-modal-header">
          <h2>{t("mcp.review.heading", { client: cs.client_name, vault: cs.vault_name })}</h2>
        </div>
        <div className="kv-modal-body">
          {result ? (
            <div className="kv-mcp-result" role="status">
              <p>{t("mcp.review.resultApplied", { n: result.applied })}</p>
              {result.skipped.length > 0 && (
                <>
                  <p>{t("mcp.review.resultSkipped", { n: result.skipped.length })}</p>
                  <ul className="kv-mcp-skipped">
                    {result.skipped.map((s) => (
                      <li key={s.index}>
                        {line(cs.ops[s.index] ?? cs.ops[0])} — {t(`mcp.review.skip.${s.code}`)}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          ) : (
            <>
              {cs.summary && <p className="kv-mcp-summary">{cs.summary}</p>}
              <p className="kv-mcp-note">{t("mcp.review.note")}</p>
              {groups.map((g) => {
                const all = g.ops.every((o) => checked.has(o.index));
                return (
                  <div key={g.key} className={"kv-mcp-group" + (g.key === "trash" ? " is-trash" : "")}>
                    <label className="kv-mcp-group-head">
                      <input type="checkbox" checked={all} onChange={() => toggleGroup(g.ops)} />
                      <span>{t(`mcp.review.group.${g.key}`)}</span>
                      <span className="kv-mcp-count">{g.ops.length}</span>
                    </label>
                    <ul className="kv-mcp-ops">
                      {g.ops.map((o) => (
                        <li key={o.index} className={orphaned.has(o.index) && checked.has(o.index) ? "is-orphaned" : undefined}>
                          <label>
                            <input type="checkbox" checked={checked.has(o.index)} onChange={() => toggle(o.index)} />
                            <span>{line(o)}</span>
                          </label>
                          {orphaned.has(o.index) && checked.has(o.index) && <span className="kv-mcp-orphan-hint">{t("mcp.review.willSkip")}</span>}
                        </li>
                      ))}
                    </ul>
                  </div>
                );
              })}
            </>
          )}
          {error && (
            <p className="kv-settings-warn" role="alert">
              {error}
            </p>
          )}
        </div>
        <div className="kv-modal-footer">
          {result ? (
            <button type="button" className="kv-btn is-primary" onClick={close}>
              {t("mcp.review.done")}
            </button>
          ) : (
            <>
              <button type="button" className="kv-btn is-ghost" onClick={() => void reject()} disabled={busy}>
                {t("mcp.review.reject")}
              </button>
              <button type="button" className="kv-btn is-primary" onClick={() => void apply()} disabled={busy || count === 0}>
                {busy ? t("mcp.review.applying") : t("mcp.review.apply", { n: count })}
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
