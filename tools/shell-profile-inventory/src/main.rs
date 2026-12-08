//! Synapse v2 tool — `shell-profile-inventory`.
//!
//! One question: what do the shell start-up files on this node do?
//!
//! Reads each user's zsh, bash and fish start-up files (PowerShell profiles on
//! Windows) and the system-wide ones, and returns their active lines: comments and
//! blank lines are dropped, each line gets a `category` (`path`, `env`, `alias`,
//! `source`, `eval`, `function`, `command`). `files` lists every file found with
//! its modification time, whether or not any line is returned.
//!
//! Args (all optional):
//! { "match": ["python"], "users": ["jen"], "recent_days": 14, "limit": 200, "offset": 0 }
//! With `match`, only lines containing a term are returned.
//!
//! Read-only. The value of a secret-looking variable is never returned (only its
//! name), and long tokens are masked.
//! ExitCode: 0 for any completed inventory; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Value};

#[path = "../../_hostscan/hostscan.rs"]
mod hostscan;
use hostscan::{clip, redact, redact_args, Host, Scan, SMALL};

const TOOL: &str = "shell-profile-inventory";
const USER_FILES: [&str; 11] = [".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout", ".bash_profile", ".bash_login", ".bashrc", ".profile", ".bash_logout", ".config/fish/config.fish"];
const SYSTEM_FILES: [&str; 7] = ["/etc/zshenv", "/etc/zprofile", "/etc/zshrc", "/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/zsh/zshrc"];
const PS_FILES: [&str; 2] = ["Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1", "Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1"];

fn roots(family: &str) -> Vec<&'static str> {
    match family {
        "macos" => vec!["/Users", "/etc"],
        "windows" => vec!["C:\\Users"],
        _ => vec!["/home", "/etc"],
    }
}

/// (category, text safe to return) for one active line.
fn classify(line: &str) -> (&'static str, String) {
    let l = line.trim();
    let body = l.strip_prefix("export ").or_else(|| l.strip_prefix("set -gx ")).or_else(|| l.strip_prefix("$env:")).unwrap_or(l).trim_start();
    let first = body.split_whitespace().next().unwrap_or("");
    let assigned = first.split_once('=').map(|(k, _)| k).filter(|k| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    let safe = || clip(&redact_args(&l.split_whitespace().map(String::from).collect::<Vec<_>>()), 240);
    if let Some(name) = assigned {
        return if name.to_ascii_uppercase().ends_with("PATH") { ("path", clip(&redact(l), 240)) } else { ("env", safe()) };
    }
    let cat = match first {
        "alias" => "alias",
        "source" | "." => "source",
        "eval" => "eval",
        "function" => "function",
        "path" | "fish_add_path" => "path",
        _ if l.contains("eval \"$(") || l.contains("eval $(") => "eval",
        _ if first.ends_with("()") || l.contains("() {") => "function",
        _ => "command",
    };
    (cat, safe())
}

fn file(s: &mut Scan, items: &mut Vec<Value>, files: &mut Vec<Value>, path: &str, user: Option<&str>) {
    let Some(text) = s.read_text(path, SMALL) else { return };
    let mut active = 0usize;
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') { continue; }
        active += 1;
        let Some(matched) = s.keep(&[t]) else { continue };
        let (category, shown) = classify(t);
        items.push(json!({ "path": path, "user": user, "line": n + 1, "category": category, "text": shown, "matched": matched }));
    }
    let mut f = json!({ "path": path, "user": user, "active_lines": active });
    s.stamp(&mut f, path);
    files.push(f);
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, String> {
    let mut s = Scan::new(args, host, 200)?;
    let (mut items, mut files) = (Vec::new(), Vec::new());
    let homes = s.homes();
    match s.family {
        "macos" | "linux" => {
            for p in SYSTEM_FILES { file(&mut s, &mut items, &mut files, p, None); }
            for e in s.list("/etc/profile.d").unwrap_or_default().into_iter().filter(|e| !e.is_dir) {
                file(&mut s, &mut items, &mut files, &format!("/etc/profile.d/{}", e.name), None);
            }
            for (u, h) in &homes { for f in USER_FILES { file(&mut s, &mut items, &mut files, &format!("{h}/{f}"), Some(u)); } }
        }
        "windows" => for (u, h) in &homes { for f in PS_FILES { file(&mut s, &mut items, &mut files, &format!("{h}\\{f}"), Some(u)); } },
        _ => {}
    }
    let family = s.family;
    Ok(s.finish(TOOL, env!("CARGO_PKG_VERSION"), items, json!({ "files": files }), &roots(family),
        &["files pulled in with `source` from outside the standard start-up files", "shells other than zsh, bash, fish and PowerShell"]))
}

fn main() -> ExitCode { hostscan::main_with(TOOL, evaluate) }

#[cfg(test)]
mod tests {
    use super::*;
    use hostscan::fake::{Fake, Real};

    fn mac() -> Fake {
        Fake::new("macos")
            .recent("/Users/jen/.zshrc", b"# python3 in a comment\nexport PATH=\"$HOME/.pyenv/shims:$PATH\"\nalias py='python3 -q'\nexport OPENAI_API_KEY=sk-short\nexport EDITOR=vim\neval \"$(pyenv init -)\"\nsource ~/.aliases\n\nnvm use default\n")
            .file("/etc/zprofile", b"eval `/usr/libexec/path_helper -s`\n")
    }

    #[test]
    fn active_lines_are_categorised_and_secret_values_are_hidden() {
        let v = evaluate(&json!({}), &mut mac()).unwrap();
        let cats: Vec<(&str, &str)> = v["items"].as_array().unwrap().iter().filter(|i| i["user"] == "jen")
            .map(|i| (i["category"].as_str().unwrap(), i["text"].as_str().unwrap())).collect();
        assert_eq!(cats[0], ("path", "export PATH=\"$HOME/.pyenv/shims:$PATH\""));
        assert_eq!(cats[1].0, "alias");
        assert_eq!(cats[2], ("env", "export OPENAI_API_KEY=<redacted>"));
        assert_eq!(cats[3], ("env", "export EDITOR=vim"));
        assert_eq!(cats[4].0, "eval");
        assert_eq!(cats[5].0, "source");
        assert_eq!(cats[6].0, "command");
        assert!(!v.to_string().contains("sk-short"));
        assert_eq!(v["files"].as_array().unwrap().len(), 2);
        assert_eq!(v["files"][1]["active_lines"], 7);
        assert_eq!(v["files"][1]["recently_changed"], json!(true));
    }

    #[test]
    fn match_returns_only_matching_lines_and_ignores_comments() {
        let v = evaluate(&json!({ "match": ["python"] }), &mut mac()).unwrap();
        assert_eq!(v["summary"]["total"], 1);
        assert_eq!(v["items"][0]["line"], 3);
        assert_eq!(v["files"].as_array().unwrap().len(), 2, "files are listed even when no line matches");
    }

    #[test]
    fn refused_home_is_not_a_clean_result() {
        let mut h = mac().deny(&["/Users"]);
        let v = evaluate(&json!({ "users": ["jen"] }), &mut h).unwrap();
        assert_eq!(v["summary"]["complete"], json!(false));
        assert!(v["coverage"]["denied_count"].as_u64().unwrap() >= 11);
    }

    #[test]
    #[ignore]
    fn live() { println!("{}", serde_json::to_string_pretty(&evaluate(&json!({ "match": ["python", "conda", "pyenv"] }), &mut Real).unwrap()).unwrap()); }
}
