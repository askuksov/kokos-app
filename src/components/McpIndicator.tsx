import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { useT } from "../state/LangContext";
import { MCP_CLIENTS_CHANGED, mcpStatus } from "../ipc/mcp";
import "./McpReview.css";

/** Small chip shown while an AI client is connected over MCP. */
export function McpIndicator() {
  const t = useT();
  const [clients, setClients] = useState<string[]>([]);
  useEffect(() => {
    let alive = true;
    // Set once an event has delivered a newer list than any snapshot in flight.
    let superseded = false;
    let off: (() => void) | null = null;
    // Register the listener first so no change slips between snapshot and listen.
    listen<{ clients: string[] }>(MCP_CLIENTS_CHANGED, (e) => {
      superseded = true;
      setClients(e.payload.clients ?? []);
    })
      .then((f) => {
        if (!alive) {
          f();
          return;
        }
        off = f;
        return mcpStatus().then((s) => {
          if (alive && !superseded) setClients(s.clients);
        });
      })
      .catch(() => {});
    return () => {
      alive = false;
      off?.();
    };
  }, []);
  if (clients.length === 0) return null;
  return (
    <div className="kv-mcp-indicator" role="status" title={t("mcp.indicator.title")}>
      <span className="kv-mcp-dot" aria-hidden="true" />
      {t("mcp.indicator.label", { clients: clients.join(", ") })}
    </div>
  );
}
