//! Synapse v2 tool — `editor-extension-inventory`.
//!
//! One question: which editor extensions are installed for each user on this node?
//!
//! Lists the extensions of VS Code, VS Code Insiders, VSCodium, Cursor and
//! Windsurf from each user's extensions directory: editor, extension id
//! (`publisher.name`), version, target platform when present, and when the
//! extension folder last changed.
//!
//! Args (all optional):
//! { "match": ["python", "jupyter"], "users": ["jen"], "recent_days": 14, "limit": 250, "offset": 0 }
//! With `match`, only extensions whose id contains a term are returned.
//!
//! Read-only: it reads directory names, not extension contents.
//! ExitCode: 0 for any completed inventory; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Value};

#[path = "../../_hostscan/hostscan.rs"]
mod hostscan;
use hostscan::{Host, Scan};

const TOOL: &str = "editor-extension-inventory";
const EDITORS: [(&str, &str); 5] = [
    ("vscode", ".vscode"), ("vscode-insiders", ".vscode-insiders"), ("vscodium", ".vscode-oss"), ("cursor", ".cursor"), ("windsurf", ".windsurf"),
];

/// `ms-python.python-2026.1.0-darwin-arm64` -> (id, version, platform).
fn parse(dir: &str) -> (String, Option<String>, Option<String>) {
    let b = dir.as_bytes();
    for (i, c) in b.iter().enumerate() {
        if *c != b'-' { continue; }
        let rest = &dir[i + 1..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || rest.as_bytes().get(digits) != Some(&b'.') { continue; }
        let end = rest.find('-').unwrap_or(rest.len());
        let platform = rest.get(end + 1..).filter(|p| !p.is_empty() && p.chars().next().is_some_and(|c| c.is_ascii_alphabetic()));
        let version = if platform.is_some() { &rest[..end] } else { rest };
        return (dir[..i].to_string(), Some(version.to_string()), platform.map(String::from));
    }
    (dir.to_string(), None, None)
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, String> {
    let mut s = Scan::new(args, host, 250)?;
    let mut items = Vec::new();
    let mut found_dirs = Vec::new();
    for (u, h) in s.homes() {
        for (editor, base) in EDITORS {
            let dir = s.join(&s.join(&h, base), "extensions");
            let Some(entries) = s.list(&dir) else { continue };
            found_dirs.push(json!({ "editor": editor, "user": u, "path": dir, "extensions": entries.iter().filter(|e| e.is_dir && !e.name.starts_with('.')).count() }));
            for e in entries.into_iter().filter(|e| e.is_dir && !e.name.starts_with('.')) {
                let (id, version, platform) = parse(&e.name);
                let Some(matched) = s.keep(&[&id]) else { continue };
                let path = s.join(&dir, &e.name);
                let (publisher, name) = id.split_once('.').map(|(p, n)| (Some(p), n)).unwrap_or((None, &id));
                let mut item = json!({ "editor": editor, "user": u, "id": id, "publisher": publisher, "name": name,
                    "version": version, "platform": platform, "path": path, "matched": matched });
                s.stamp(&mut item, &path);
                items.push(item);
            }
        }
    }
    let roots: &[&str] = match s.family { "macos" => &["/Users"], "windows" => &["C:\\Users"], _ => &["/home"] };
    Ok(s.finish(TOOL, env!("CARGO_PKG_VERSION"), items, json!({ "extension_directories": found_dirs }), roots,
        &["extensions of JetBrains IDEs, Zed, Sublime Text and browser extensions", "extensions installed in remote or container workspaces"]))
}

fn main() -> ExitCode { hostscan::main_with(TOOL, evaluate) }

#[cfg(test)]
mod tests {
    use super::*;
    use hostscan::fake::{Fake, Real};

    #[test]
    fn directory_names_parse_into_id_version_platform() {
        assert_eq!(parse("ms-python.python-2026.1.0-darwin-arm64"), ("ms-python.python".into(), Some("2026.1.0".into()), Some("darwin-arm64".into())));
        assert_eq!(parse("vscode-icons-team.vscode-icons-12.0.0"), ("vscode-icons-team.vscode-icons".into(), Some("12.0.0".into()), None));
        assert_eq!(parse("x.theme-2077-1.0.0"), ("x.theme-2077".into(), Some("1.0.0".into()), None));
        assert_eq!(parse("anysphere.pyright-1.2.3-universal"), ("anysphere.pyright".into(), Some("1.2.3".into()), Some("universal".into())));
        assert_eq!(parse("weird"), ("weird".into(), None, None));
    }

    fn host() -> Fake {
        Fake::new("macos")
            .recent("/Users/jen/.vscode/extensions/ms-python.python-2026.1.0-darwin-arm64/package.json", b"{}")
            .file("/Users/jen/.vscode/extensions/dbaeumer.vscode-eslint-3.0.10/package.json", b"{}")
            .file("/Users/jen/.vscode/extensions/extensions.json", b"[]")
            .file("/Users/jen/.cursor/extensions/ms-toolsai.jupyter-2025.9.0/package.json", b"{}")
    }

    #[test]
    fn extensions_are_listed_per_editor_and_user() {
        let v = evaluate(&json!({}), &mut host()).unwrap();
        assert_eq!(v["summary"]["total"], 3);
        assert_eq!(v["summary"]["complete"], json!(true));
        assert_eq!(v["extension_directories"].as_array().unwrap().len(), 2);
        let py = v["items"].as_array().unwrap().iter().find(|i| i["id"] == "ms-python.python").unwrap();
        assert_eq!((py["editor"].as_str(), py["publisher"].as_str(), py["version"].as_str()), (Some("vscode"), Some("ms-python"), Some("2026.1.0")));
        assert_eq!(py["recently_changed"], json!(true));
    }

    #[test]
    fn match_and_refusal() {
        let v = evaluate(&json!({ "match": ["python", "jupyter"] }), &mut host()).unwrap();
        let ids: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec!["ms-python.python", "ms-toolsai.jupyter"]);
        let v = evaluate(&json!({ "users": ["jen"] }), &mut host().deny(&["/Users"])).unwrap();
        assert_eq!(v["summary"]["complete"], json!(false));
        assert_eq!(v["coverage"]["nothing_granted"], json!(true));
    }

    #[test]
    #[ignore]
    fn live() { println!("{}", serde_json::to_string_pretty(&evaluate(&json!({ "match": ["python", "jupyter", "pylance"] }), &mut Real).unwrap()).unwrap()); }
}
