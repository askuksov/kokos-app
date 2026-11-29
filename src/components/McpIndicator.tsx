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
    void mcpStatus().then((s) => setClients(s.clients)).catch(() => {});
    const un = listen<{ clients: string[] }>(MCP_CLIENTS_CHANGED, (e) => setClients(e.payload.clients ?? []));
    return () => void un.then((f) => f());
  }, []);
  if (clients.length === 0) return null;
  return (
    <div className="kv-mcp-indicator" role="status" title={t("mcp.indicator.title")}>
      <span className="kv-mcp-dot" aria-hidden="true" />
      {t("mcp.indicator.label", { clients: clients.join(", ") })}
    </div>
  );
}
