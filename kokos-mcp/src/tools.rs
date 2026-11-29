//! The tool list the AI client sees. Names match the app's MCP actions.

use serde_json::{json, Value};

pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: fn() -> Value,
}

/// Server-level guidance sent in `initialize`.
pub const INSTRUCTIONS: &str = "Kokos is a local password manager. These tools let you help the user \
organize a vault: folders, tags, entry titles, moving entries to the Trash. You never see passwords, \
one-time codes or card data, and you must not ask the user for them. Every tool except list_vaults \
and get_changeset_status needs a vault_id. If the user did not name a vault, call list_vaults and ask \
the user which one to use -- never guess. Changes are only proposals: collect them with \
propose_changes, then submit_changeset; the user reviews and must approve them in the Kokos app. After \
submitting, poll get_changeset_status about every 5 seconds until the status is no longer \"pending\". \
Logins appear as pseudonyms like acct-1a2b3c4d5e@example.com (equal pseudonyms mean equal logins) \
unless the user chose to show them as they are for that vault.";

fn vault_only() -> Value {
    json!({ "type": "object", "properties": { "vault_id": { "type": "string" } }, "required": ["vault_id"], "additionalProperties": false })
}

fn vault_entry() -> Value {
    json!({
        "type": "object",
        "properties": { "vault_id": { "type": "string" }, "entry_id": { "type": "string" } },
        "required": ["vault_id", "entry_id"], "additionalProperties": false
    })
}

fn ref_schema(what: &str) -> Value {
    json!({
        "description": format!("An existing {what} as {{\"id\": \"...\"}}, or one created earlier in the same batch as {{\"temp\": \"<temp_id>\"}}"),
        "type": "object",
        "properties": { "id": { "type": "string" }, "temp": { "type": "string" } },
        "minProperties": 1, "maxProperties": 1, "additionalProperties": false
    })
}

fn op_schema() -> Value {
    let s = |props: Value, req: &[&str]| {
        let mut required = vec!["op"];
        required.extend_from_slice(req);
        json!({ "type": "object", "properties": props, "required": required, "additionalProperties": false })
    };
    json!({ "oneOf": [
        s(json!({ "op": { "const": "create_folder" }, "temp_id": { "type": "string" }, "name": { "type": "string" }, "parent": { "anyOf": [ref_schema("folder"), { "type": "null" }] } }), &["temp_id", "name"]),
        s(json!({ "op": { "const": "create_tag" }, "temp_id": { "type": "string" }, "name": { "type": "string" }, "color": { "type": ["string", "null"], "description": "#rrggbb" } }), &["temp_id", "name"]),
        s(json!({ "op": { "const": "rename_entry" }, "entry_id": { "type": "string" }, "title": { "type": "string" } }), &["entry_id", "title"]),
        s(json!({ "op": { "const": "move_entry" }, "entry_id": { "type": "string" }, "folder": { "anyOf": [ref_schema("folder"), { "type": "null" }], "description": "null = top level" } }), &["entry_id"]),
        s(json!({ "op": { "const": "add_tag" }, "entry_id": { "type": "string" }, "tag": ref_schema("tag") }), &["entry_id", "tag"]),
        s(json!({ "op": { "const": "remove_tag" }, "entry_id": { "type": "string" }, "tag_id": { "type": "string" } }), &["entry_id", "tag_id"]),
        s(json!({ "op": { "const": "trash_entry" }, "entry_id": { "type": "string" } }), &["entry_id"]),
    ]})
}

pub const TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "list_vaults",
        description: "List the open Kokos vaults the user made available to AI. If the user did not say which vault to work on, call this and ask the user which one -- never pick one yourself.",
        input_schema: || json!({ "type": "object", "properties": {}, "additionalProperties": false }),
    },
    ToolDef {
        name: "list_folders",
        description: "List a vault's folders (id, name, parent_id, direct and total entry counts).",
        input_schema: vault_only,
    },
    ToolDef {
        name: "list_tags",
        description: "List a vault's tags (id, name, color, usage count).",
        input_schema: vault_only,
    },
    ToolDef {
        name: "list_entries",
        description: "List entries, paged (limit up to 200; pass next_cursor back as cursor). Filter by folder_id, tag_id, or unfiled=true for entries not in any folder. Entries carry titles, URLs without query strings, pseudonymized logins, tags and field names -- never secrets.",
        input_schema: || json!({
            "type": "object",
            "properties": {
                "vault_id": { "type": "string" }, "folder_id": { "type": "string" }, "tag_id": { "type": "string" },
                "unfiled": { "type": "boolean" }, "cursor": { "type": "string" }, "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
            },
            "required": ["vault_id"], "additionalProperties": false
        }),
    },
    ToolDef { name: "get_entry", description: "Get one entry (no secrets).", input_schema: vault_entry },
    ToolDef {
        name: "search_entries",
        description: "Search entries by title and website (and notes, if the user shares notes with AI).",
        input_schema: || json!({
            "type": "object", "properties": { "vault_id": { "type": "string" }, "query": { "type": "string" } },
            "required": ["vault_id", "query"], "additionalProperties": false
        }),
    },
    ToolDef {
        name: "find_duplicates",
        description: "Groups of login entries with the same website and login. same_password tells whether they also share a password (compared inside the app).",
        input_schema: vault_only,
    },
    ToolDef {
        name: "suggest_folder",
        description: "Ask the app's local AI model which existing folders fit an entry. Returns {unavailable: true} when the local model is not installed.",
        input_schema: vault_entry,
    },
    ToolDef {
        name: "propose_changes",
        description: "Add operations to your draft change set for a vault. Nothing changes until the user approves it in the app. Ops: create_folder, create_tag (give each a temp_id to reference later in the same draft), rename_entry, move_entry, add_tag, remove_tag, trash_entry (moves to the Trash; it cannot be emptied from here). Returns per-op ok/error; only valid ops are added.",
        input_schema: || json!({
            "type": "object",
            "properties": { "vault_id": { "type": "string" }, "ops": { "type": "array", "items": op_schema(), "maxItems": 2000 } },
            "required": ["vault_id", "ops"], "additionalProperties": false
        }),
    },
    ToolDef { name: "discard_draft", description: "Throw away your unsubmitted draft for a vault.", input_schema: vault_only },
    ToolDef {
        name: "submit_changeset",
        description: "Send your draft to the user for review in the Kokos app. summary explains the plan in a few sentences. Then poll get_changeset_status.",
        input_schema: || json!({
            "type": "object", "properties": { "vault_id": { "type": "string" }, "summary": { "type": "string", "maxLength": 2000 } },
            "required": ["vault_id", "summary"], "additionalProperties": false
        }),
    },
    ToolDef {
        name: "get_changeset_status",
        description: "Status of a submitted change set: pending, applied, partially_applied (with skipped ops and reasons), rejected or expired (the vault was locked).",
        input_schema: || json!({
            "type": "object", "properties": { "changeset_id": { "type": "string" } },
            "required": ["changeset_id"], "additionalProperties": false
        }),
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_set_is_exact() {
        let mut names: Vec<&str> = TOOLS.iter().map(|t| t.name).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec![
                "discard_draft", "find_duplicates", "get_changeset_status", "get_entry", "list_entries",
                "list_folders", "list_tags", "list_vaults", "propose_changes", "search_entries",
                "submit_changeset", "suggest_folder",
            ]
        );
    }

    #[test]
    fn no_destructive_tool_names() {
        for t in TOOLS {
            for bad in ["empty", "purge", "permanent", "restore", "delete"] {
                assert!(!t.name.contains(bad), "{}", t.name);
            }
        }
    }

    #[test]
    fn every_vault_tool_requires_vault_id() {
        for t in TOOLS {
            let schema = (t.input_schema)();
            let required: Vec<&str> =
                schema["required"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
            let exempt = matches!(t.name, "list_vaults" | "get_changeset_status");
            assert_eq!(required.contains(&"vault_id"), !exempt, "{}", t.name);
            assert_eq!(schema["type"], "object", "{}", t.name);
        }
    }

    #[test]
    fn descriptions_carry_the_vault_rule() {
        let lv = TOOLS.iter().find(|t| t.name == "list_vaults").unwrap();
        assert!(lv.description.contains("ask the user"), "{}", lv.description);
        assert!(INSTRUCTIONS.contains("never guess"));
        assert!(INSTRUCTIONS.contains("approve"));
    }
}
