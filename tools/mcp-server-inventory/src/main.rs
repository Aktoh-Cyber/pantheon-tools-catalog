//! Synapse v2 tool — `mcp-server-inventory`.
//!
//! One question: which MCP tool servers are AI assistants on this node configured
//! to launch or connect to?
//!
//! Reads the MCP configuration of Claude Desktop, Claude Code (user and per-project
//! entries), Cursor, Windsurf, VS Code, Gemini CLI, LM Studio and Codex for each
//! user. Per server it returns the client, the server name, the transport, the
//! command it launches (stdio) or the host it connects to (http), how many
//! arguments it passes and the NAMES of the environment variables it sets.
//!
//! Args (all optional):
//! { "match": ["python", "uvx"], "users": ["jen"], "recent_days": 14, "limit": 100, "offset": 0 }
//! `match` is tested on the node against the server name, command, arguments and
//! URL; only the matching term comes back.
//!
//! Read-only. Argument values, environment values, URL paths and query strings
//! never leave the node: that is where these files keep credentials.
//! ExitCode: 0 for any completed inventory; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Value};

#[path = "../../_hostscan/hostscan.rs"]
mod hostscan;
use hostscan::{basename, clip, Host, Scan, LARGE};

const TOOL: &str = "mcp-server-inventory";
const KEYS: [&str; 4] = ["mcpServers", "servers", "mcp_servers", "context_servers"];

/// (client, path relative to the home directory, using `/`).
fn configs(family: &str) -> Vec<(&'static str, &'static str)> {
    let mut v = vec![
        ("claude-code", ".claude.json"), ("cursor", ".cursor/mcp.json"), ("windsurf", ".codeium/windsurf/mcp_config.json"),
        ("gemini-cli", ".gemini/settings.json"), ("lm-studio", ".lmstudio/mcp.json"), ("codex", ".codex/config.toml"),
    ];
    v.extend(match family {
        "macos" => [("claude-desktop", "Library/Application Support/Claude/claude_desktop_config.json"), ("vscode", "Library/Application Support/Code/User/mcp.json")],
        "windows" => [("claude-desktop", "AppData/Roaming/Claude/claude_desktop_config.json"), ("vscode", "AppData/Roaming/Code/User/mcp.json")],
        _ => [("claude-desktop", ".config/Claude/claude_desktop_config.json"), ("vscode", ".config/Code/User/mcp.json")],
    });
    v
}

struct Server { name: String, scope: String, command: Option<String>, args: Vec<String>, url: Option<String>, env_names: Vec<String> }

/// Host part of a URL only: no credentials, path or query.
fn url_host(u: &str) -> String {
    let rest = u.split_once("://").map(|(_, r)| r).unwrap_or(u);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    clip(authority.rsplit('@').next().unwrap_or(""), 120)
}

fn walk(v: &Value, scope: &str, depth: usize, out: &mut Vec<Server>) {
    if depth > 8 || out.len() >= 500 { return; }
    let Value::Object(m) = v else { return };
    for (k, child) in m {
        if KEYS.contains(&k.as_str()) {
            for (name, def) in child.as_object().into_iter().flatten() {
                let (command, url) = (def["command"].as_str(), def["url"].as_str().or(def["serverUrl"].as_str()).or(def["httpUrl"].as_str()));
                if command.is_none() && url.is_none() { continue; }
                out.push(Server {
                    name: name.clone(), scope: scope.to_string(), command: command.map(String::from), url: url.map(String::from),
                    args: def["args"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default(),
                    env_names: def["env"].as_object().map(|e| e.keys().take(12).cloned().collect()).unwrap_or_default(),
                });
            }
        } else if k == "projects" {
            // Claude Code keeps per-project servers under projects.<directory>.
            for (dir, p) in child.as_object().into_iter().flatten() { walk(p, &format!("project {}", clip(dir, 120)), depth + 1, out); }
        } else if child.is_object() {
            walk(child, scope, depth + 1, out);
        }
    }
}

/// Codex keeps servers as `[mcp_servers.<name>]` tables in TOML.
fn codex(text: &str, out: &mut Vec<Server>) {
    let unquote = |v: &str| v.trim().trim_matches(['"', '\'']).to_string();
    let mut cur: Option<Server> = None;
    let mut flush = |cur: &mut Option<Server>| if let Some(s) = cur.take() { if s.command.is_some() || s.url.is_some() { out.push(s); } };
    for l in text.lines().map(str::trim) {
        if l.starts_with('[') {
            flush(&mut cur);
            let table = l.trim_matches(['[', ']']);
            if let Some(name) = table.strip_prefix("mcp_servers.").filter(|n| !n.contains('.')) {
                cur = Some(Server { name: unquote(name), scope: "user".into(), command: None, args: vec![], url: None, env_names: vec![] });
            }
            continue;
        }
        let (Some(s), Some((k, v))) = (cur.as_mut(), l.split_once('=')) else { continue };
        match k.trim() {
            "command" => s.command = Some(unquote(v)),
            "url" => s.url = Some(unquote(v)),
            "args" => s.args = v.trim().trim_matches(['[', ']']).split(',').map(unquote).filter(|a| !a.is_empty()).collect(),
            _ => {}
        }
    }
    flush(&mut cur);
}

fn config(s: &mut Scan, items: &mut Vec<Value>, files: &mut Vec<Value>, client: &str, path: &str, user: &str) {
    let Some(bytes) = s.read(path, LARGE) else { return };
    let mut servers = Vec::new();
    if path.ends_with(".toml") {
        codex(&String::from_utf8_lossy(&bytes), &mut servers);
    } else {
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) => walk(&v, "user", 0, &mut servers),
            Err(_) => { s.error(format!("{path}: not valid JSON, servers in it were not read")); return; }
        }
    }
    let mut f = json!({ "client": client, "path": path, "user": user, "servers": servers.len() });
    s.stamp(&mut f, path);
    files.push(f);
    for sv in servers {
        let (cmd, url) = (sv.command.clone().unwrap_or_default(), sv.url.clone().unwrap_or_default());
        let Some(matched) = s.keep(&[&sv.name, &cmd, &sv.args.join(" "), &url]) else { continue };
        let mut item = json!({
            "client": client, "user": user, "path": path, "scope": sv.scope, "server": clip(&sv.name, 80),
            "transport": if sv.command.is_some() { "stdio" } else { "http" },
            "command": sv.command.as_deref().map(|c| clip(c, 200)),
            "launches": sv.command.as_deref().map(|c| basename(c).to_ascii_lowercase()),
            "arg_count": sv.args.len(), "url_host": sv.url.as_deref().map(url_host),
            "env_names": sv.env_names, "matched": matched,
        });
        s.stamp(&mut item, path);
        items.push(item);
    }
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, String> {
    let mut s = Scan::new(args, host, 100)?;
    let (mut items, mut files) = (Vec::new(), Vec::new());
    let family = s.family;
    for (u, h) in s.homes() {
        for (client, rel) in configs(family) {
            let rel = if family == "windows" { rel.replace('/', "\\") } else { rel.to_string() };
            let path = s.join(&h, &rel);
            config(&mut s, &mut items, &mut files, client, &path, &u);
        }
    }
    let roots: &[&str] = match family { "macos" => &["/Users"], "windows" => &["C:\\Users"], _ => &["/home"] };
    Ok(s.finish(TOOL, env!("CARGO_PKG_VERSION"), items, json!({ "config_files": files }), roots, &[
        "project-level files inside repositories (`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`)",
        "clients that keep servers in settings files with comments (VS Code settings.json, Zed)",
        "servers added through a vendor's account (remote connectors) rather than a local file",
    ]))
}

fn main() -> ExitCode { hostscan::main_with(TOOL, evaluate) }

#[cfg(test)]
mod tests {
    use super::*;
    use hostscan::fake::{Fake, Real};

    fn mac() -> Fake {
        let desktop = br#"{"mcpServers":{"files":{"command":"python3","args":["-m","srv","--key","SECRETVALUE123"],"env":{"API_TOKEN":"tok-abc"}},"web":{"command":"node","args":[]},"aws":{"command":"/opt/homebrew/bin/uvx","args":["awslabs.x"]}}}"#;
        let code = br#"{"numStartups":3,"mcpServers":{"remote":{"type":"http","url":"https://user:pw@mcp.example.com/v1?key=abc"}},"projects":{"/Users/jen/src/app":{"mcpServers":{"db":{"command":"npx","args":["-y","db-mcp"]}}}}}"#;
        Fake::new("macos")
            .recent("/Users/jen/Library/Application Support/Claude/claude_desktop_config.json", desktop)
            .file("/Users/jen/.claude.json", code)
            .file("/Users/jen/.codex/config.toml", b"model = \"x\"\n[mcp_servers.docs]\ncommand = \"uvx\"\nargs = [\"docs-mcp\", \"--stdio\"]\n[other]\ncommand = \"no\"\n")
            .file("/Users/jen/.cursor/mcp.json", b"{ not json")
    }

    #[test]
    fn servers_are_listed_per_client_without_any_secret_value() {
        let v = evaluate(&json!({}), &mut mac()).unwrap();
        assert_eq!(v["summary"]["total"], 6);
        let get = |n: &str| v["items"].as_array().unwrap().iter().find(|i| i["server"] == n).unwrap().clone();
        assert_eq!(get("files")["client"], "claude-desktop");
        assert_eq!(get("files")["arg_count"], 4);
        assert_eq!(get("files")["env_names"], json!(["API_TOKEN"]));
        assert_eq!(get("files")["recently_changed"], json!(true));
        assert_eq!(get("aws")["launches"], "uvx");
        assert_eq!(get("remote")["transport"], "http");
        assert_eq!(get("remote")["url_host"], "mcp.example.com");
        assert_eq!(get("db")["scope"], "project /Users/jen/src/app");
        assert_eq!(get("docs")["client"], "codex");
        assert_eq!(get("docs")["arg_count"], 2);
        let text = v.to_string();
        for secret in ["SECRETVALUE123", "tok-abc", "user:pw", "key=abc"] { assert!(!text.contains(secret), "{secret} leaked"); }
        // an unreadable config is reported, not skipped silently
        assert_eq!(v["summary"]["complete"], json!(false));
        assert!(v["coverage"]["errors"][0].as_str().unwrap().contains(".cursor/mcp.json"));
        assert_eq!(v["config_files"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn match_looks_at_command_and_arguments_on_the_node() {
        let v = evaluate(&json!({ "match": ["python", "uvx"] }), &mut mac()).unwrap();
        let mut names: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["server"].as_str().unwrap()).collect();
        names.sort();
        assert_eq!(names, vec!["aws", "docs", "files"]);
        let v = evaluate(&json!({ "match": ["db-mcp"] }), &mut mac()).unwrap();
        assert_eq!(v["items"][0]["server"], "db");
        assert_eq!(v["items"][0]["matched"], "db-mcp");
    }

    #[test]
    #[ignore]
    fn live() { println!("{}", serde_json::to_string_pretty(&evaluate(&json!({}), &mut Real).unwrap()).unwrap()); }
}
