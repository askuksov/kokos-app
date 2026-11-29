//! Registers the `kokos-mcp` sidecar with MCP clients. Claude Desktop gets a
//! one-click merge into its config file; any other client gets a JSON
//! snippet to paste.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

#[derive(Debug)]
pub enum ConfigError {
    /// The existing file is not a JSON object (or `mcpServers` is not an
    /// object). We refuse to overwrite it rather than lose the user's config.
    Invalid,
}

/// `claude_desktop_config.json` for the current user.
pub fn claude_desktop_config_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join("Library/Application Support/Claude/claude_desktop_config.json"))
    }
    #[cfg(windows)]
    {
        let appdata = std::env::var_os("APPDATA")?;
        Some(PathBuf::from(appdata).join("Claude").join("claude_desktop_config.json"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("Claude").join("claude_desktop_config.json"))
    }
}

#[cfg(windows)]
const SIDECAR_NAME: &str = "kokos-mcp.exe";
#[cfg(not(windows))]
const SIDECAR_NAME: &str = "kokos-mcp";

/// The installed sidecar next to the app executable. An AppImage mounts at
/// a new `/tmp/.mount_*` path on every launch, so a path written into a
/// client config would be dead after the next restart: refused instead.
pub fn sidecar_path() -> Result<PathBuf, &'static str> {
    let exe = std::env::current_exe().map_err(|_| "sidecar_missing")?;
    sidecar_path_from(&exe, std::env::var_os("APPIMAGE").is_some(), |p| p.is_file())
}

pub fn sidecar_path_from(exe: &Path, appimage: bool, exists: impl Fn(&Path) -> bool) -> Result<PathBuf, &'static str> {
    if appimage {
        return Err("appimage");
    }
    let p = exe.parent().ok_or("sidecar_missing")?.join(SIDECAR_NAME);
    if p.is_absolute() && exists(&p) {
        Ok(p)
    } else {
        Err("sidecar_missing")
    }
}

fn kokos_entry(sidecar: &Path) -> Value {
    json!({ "command": sidecar.to_string_lossy(), "args": [] })
}

/// Sets `mcpServers.kokos` in an existing config (or a new one), keeping
/// every other key and server untouched.
pub fn merge_server(existing: Option<&str>, sidecar: &Path) -> Result<String, ConfigError> {
    let text = existing.map(|s| s.trim_start_matches('\u{feff}')).filter(|s| !s.trim().is_empty());
    let mut root: Map<String, Value> = match text {
        None => Map::new(),
        Some(t) => match serde_json::from_str::<Value>(t) {
            Ok(Value::Object(m)) => m,
            _ => return Err(ConfigError::Invalid),
        },
    };
    let servers = root.entry("mcpServers").or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(servers) = servers else {
        return Err(ConfigError::Invalid);
    };
    servers.insert("kokos".into(), kokos_entry(sidecar));
    serde_json::to_string_pretty(&Value::Object(root)).map_err(|_| ConfigError::Invalid)
}

/// The block to paste into any other MCP client's config.
pub fn snippet(sidecar: &Path) -> String {
    serde_json::to_string_pretty(&json!({ "mcpServers": { "kokos": kokos_entry(sidecar) } })).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn sidecar() -> std::path::PathBuf {
        std::path::PathBuf::from("/Applications/Kokos.app/Contents/MacOS/kokos-mcp")
    }

    fn parse(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn appimage_is_refused_and_missing_sidecar_reported() {
        let exe = std::path::Path::new("/tmp/.mount_KokosAb12/usr/bin/kokos");
        assert_eq!(sidecar_path_from(exe, true, |_| true).unwrap_err(), "appimage");
        assert_eq!(sidecar_path_from(exe, false, |_| false).unwrap_err(), "sidecar_missing");
        // Absolute on the platform under test: a drive-less path is relative on Windows.
        #[cfg(windows)]
        let installed = std::path::Path::new(r"C:\Program Files\Kokos\kokos.exe");
        #[cfg(not(windows))]
        let installed = std::path::Path::new("/usr/bin/kokos");
        let ok = sidecar_path_from(installed, false, |_| true).unwrap();
        assert!(ok.ends_with(SIDECAR_NAME));
    }

    #[test]
    fn merge_into_missing_file() {
        let v = parse(&merge_server(None, &sidecar()).unwrap());
        assert_eq!(v["mcpServers"]["kokos"]["command"], sidecar().to_string_lossy().as_ref());
        assert_eq!(v["mcpServers"]["kokos"]["args"], json!([]));
    }

    #[test]
    fn merge_preserves_other_servers_and_keys() {
        let existing = r#"{"globalShortcut":"Ctrl+Space","mcpServers":{"fs":{"command":"npx","args":["fs"]}}}"#;
        let v = parse(&merge_server(Some(existing), &sidecar()).unwrap());
        assert_eq!(v["globalShortcut"], "Ctrl+Space");
        assert_eq!(v["mcpServers"]["fs"]["command"], "npx");
        assert!(v["mcpServers"]["kokos"].is_object());
    }

    #[test]
    fn merge_replaces_old_kokos_entry() {
        let existing = r#"{"mcpServers":{"kokos":{"command":"/old/path","args":["x"],"env":{"A":"1"}}}}"#;
        let v = parse(&merge_server(Some(existing), &sidecar()).unwrap());
        assert_eq!(v["mcpServers"]["kokos"], json!({ "command": sidecar().to_string_lossy(), "args": [] }));
    }

    #[test]
    fn invalid_json_is_refused() {
        assert!(matches!(merge_server(Some("{not json"), &sidecar()), Err(ConfigError::Invalid)));
        assert!(matches!(merge_server(Some("[1,2]"), &sidecar()), Err(ConfigError::Invalid)));
        assert!(matches!(merge_server(Some(r#"{"mcpServers":[]}"#), &sidecar()), Err(ConfigError::Invalid)));
    }

    #[test]
    fn bom_is_tolerated() {
        let existing = "\u{feff}{\"mcpServers\":{}}";
        let out = merge_server(Some(existing), &sidecar()).unwrap();
        assert!(!out.starts_with('\u{feff}'));
        assert!(parse(&out)["mcpServers"]["kokos"].is_object());
    }

    #[test]
    fn empty_file_counts_as_missing() {
        assert!(parse(&merge_server(Some("  \n"), &sidecar()).unwrap())["mcpServers"]["kokos"].is_object());
    }
}
