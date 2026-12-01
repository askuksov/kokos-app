import { invoke } from "@tauri-apps/api/core";

// AI assistant (MCP) channel. Kept apart from commands.ts: every call here
// is about what an external AI client may see or change.

export type McpStatus = { enabled: boolean; running: boolean; name_taken: boolean; clients: string[] };

export const mcpStatus = () => invoke<McpStatus>("mcp_status");
export const mcpSetEnabled = (enabled: boolean) => invoke<void>("mcp_set_enabled", { enabled });

export type VaultFlags = { enabled: boolean; share_notes: boolean; share_logins: boolean };

export type McpRef = { id: string } | { temp: string };
export type McpOp =
  | { op: "create_folder"; temp_id: string; name: string; parent: McpRef | null }
  | { op: "create_tag"; temp_id: string; name: string; color: string | null }
  | { op: "rename_entry"; entry_id: string; title: string }
  | { op: "move_entry"; entry_id: string; folder: McpRef | null }
  | { op: "add_tag"; entry_id: string; tag: McpRef }
  | { op: "remove_tag"; entry_id: string; tag_id: string }
  | { op: "trash_entry"; entry_id: string };

export type McpOpView = {
  index: number;
  op: McpOp;
  entry_title: string | null;
  from_folder: string | null;
  to_folder: string | null;
  tag_name: string | null;
};

export type McpStatusName = "pending" | "applied" | "partially_applied" | "rejected" | "expired";

export type McpChangeset = {
  id: string;
  vault_id: string;
  vault_name: string;
  client_name: string;
  summary: string;
  status: McpStatusName;
  created_at: number;
  ops: McpOpView[];
};

export type McpOpError = { index: number; code: string; message: string };
export type McpApplyResult = { status: McpStatusName; applied: number; skipped: McpOpError[] };

export type McpHistoryItem = {
  id: string;
  client_name: string;
  summary: string;
  created_at: number;
  applied: number;
  skipped: number;
  undone: boolean;
  can_undo: boolean;
};

export const MCP_CHANGESET_PENDING = "mcp-changeset-pending";
export const MCP_CLIENTS_CHANGED = "mcp-clients-changed";

export const mcpPending = () => invoke<string[]>("mcp_pending");
export const mcpChangesetGet = (id: string) => invoke<McpChangeset>("mcp_changeset_get", { id });
export const mcpChangesetApply = (id: string, selected: number[]) =>
  invoke<McpApplyResult>("mcp_changeset_apply", { id, selected });
export const mcpChangesetReject = (id: string) => invoke<void>("mcp_changeset_reject", { id });
export const mcpChangesetUndo = (id: string) => invoke<McpApplyResult>("mcp_changeset_undo", { id });
export const mcpHistory = (vaultId: string) => invoke<McpHistoryItem[]>("mcp_history", { vaultId });
export const mcpVaultFlagsGet = (vaultId: string) => invoke<VaultFlags>("mcp_vault_flags_get", { vaultId });
export const mcpVaultFlagsSet = (vaultId: string, flags: VaultFlags) =>
  invoke<void>("mcp_vault_flags_set", { vaultId, flags });
export const mcpInstallClaudeDesktop = () => invoke<string>("mcp_install_claude_desktop");
export const mcpConfigSnippet = () => invoke<string>("mcp_config_snippet");

/** Localized error for a command rejection, with a generic fallback. */
export function mcpErrText(t: (k: string, v?: Record<string, string | number>) => string, base: string, e: unknown): string {
  const key = `${base}.${String(e)}`;
  const s = t(key);
  return s === key ? t(`${base}.generic`) : s;
}
