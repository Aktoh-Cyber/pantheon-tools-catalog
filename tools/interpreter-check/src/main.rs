//! Synapse v2 tool — `interpreter-check`.
//!
//! One question: if a program on this node runs `<command>` (default `python3`),
//! does the OS answer with an install prompt instead of an interpreter?
//!
//!   - macOS: `/usr/bin/python3` is Apple's placeholder. Without the Command Line
//!     Tools (or Xcode) every caller gets the "requires the command line developer
//!     tools" dialog.
//!   - Windows: only the Microsoft Store alias exists.
//!   - Linux: the interpreter is absent ("command not found").
//!
//! It does not look for callers. Sequence it with the inventory tools
//! (`autostart-inventory`, `scheduled-job-inventory`, `shell-profile-inventory`,
//! `native-host-inventory`, `mcp-server-inventory`, `editor-extension-inventory`,
//! `app-inventory`) using `match`, and `install-history` for the timeline.
//!
//! Args (optional): { "command": "python3", "users": ["jen"] }
//! ExitCode: 0 for any completed check; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Value};

#[path = "../../_hostscan/hostscan.rs"]
mod hostscan;
use hostscan::{Host, Scan};

const TOOL: &str = "interpreter-check";

fn roots(family: &str) -> Vec<&'static str> {
    match family {
        "macos" => vec!["/usr/bin", "/Library/Developer", "/Library/Frameworks", "/Applications/Xcode.app", "/opt/homebrew/bin", "/usr/local/bin", "/Users"],
        "windows" => vec!["C:\\Users", "C:\\Program Files"],
        _ => vec!["/usr/bin", "/usr/local/bin", "/bin", "/snap/bin", "/home"],
    }
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, String> {
    let cmd = args.get("command").and_then(Value::as_str).unwrap_or("python3").to_string();
    if cmd.is_empty() || cmd.len() > 32 || !cmd.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-')) {
        return Err("command must be a bare program name, e.g. \"python3\"".into());
    }
    let mut s = Scan::new(args, host, 100)?;
    let homes = s.homes();
    let mut found: Vec<Value> = Vec::new();
    let mut add = |s: &mut Scan, path: String, kind: &str, user: Option<&str>| -> Option<bool> {
        let e = s.exists(&path);
        if e == Some(true) { found.push(json!({ "path": path, "kind": kind, "user": user })); }
        e
    };

    let (would_prompt, explanation, detail) = match s.family {
        "macos" => {
            let stub = format!("/usr/bin/{cmd}");
            let stub_present = s.exists(&stub);
            let clt = add(&mut s, format!("/Library/Developer/CommandLineTools/usr/bin/{cmd}"), "command-line-tools", None);
            let xcode = s.exists("/Applications/Xcode.app");
            let tools = match (clt, xcode) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            };
            for (p, k) in [(format!("/opt/homebrew/bin/{cmd}"), "homebrew"), (format!("/usr/local/bin/{cmd}"), "local"),
                           (format!("/Library/Frameworks/Python.framework/Versions/Current/bin/{cmd}"), "framework")] {
                add(&mut s, p, k, None);
            }
            for (u, h) in &homes {
                for rel in [".pyenv/shims", "miniconda3/bin", "anaconda3/bin", ".local/bin"] {
                    add(&mut s, format!("{h}/{rel}/{cmd}"), "user-install", Some(u));
                }
            }
            // The dialog appears when the placeholder exists and Apple's tools do not.
            let prompt = match (stub_present, tools) {
                (Some(true), Some(false)) => Some(true),
                (Some(false), _) | (_, Some(true)) => Some(false),
                _ => None,
            };
            let why = match prompt {
                Some(true) => format!("{stub} is Apple's placeholder and the Command Line Tools are not installed: any program that runs it shows the \"requires the command line developer tools\" dialog. Other installs listed in `items` only help callers that use their full path or have them first on PATH."),
                Some(false) if stub_present == Some(false) => format!("{stub} does not exist, so there is no placeholder to prompt."),
                Some(false) => "Developer tools are installed, so the placeholder resolves to a real interpreter now. If they were installed from the dialog, `install-history` shows when.".to_string(),
                None => "Could not determine: the paths that decide it were not granted (see coverage).".to_string(),
            };
            (prompt, why, json!({ "placeholder": stub, "placeholder_present": stub_present, "developer_tools_present": tools }))
        }
        "windows" => {
            let mut aliases = Vec::new();
            for d in ["C:\\Program Files", "C:\\Program Files (x86)"] {
                for e in s.list(d).unwrap_or_default() {
                    if e.is_dir && e.name.to_ascii_lowercase().starts_with("python") { found.push(json!({ "path": s.join(d, &e.name), "kind": "system-install", "user": null })); }
                }
            }
            for (u, h) in &homes {
                // The Store "app execution alias": running it opens the Microsoft Store.
                let alias = format!("{h}\\AppData\\Local\\Microsoft\\WindowsApps\\{cmd}.exe");
                if s.exists(&alias) == Some(true) { aliases.push(alias); }
                let dir = format!("{h}\\AppData\\Local\\Programs\\Python");
                for e in s.list(&dir).unwrap_or_default() {
                    if e.is_dir { found.push(json!({ "path": s.join(&dir, &e.name), "kind": "user-install", "user": u })); }
                }
            }
            let prompt = if !found.is_empty() { Some(false) } else if !aliases.is_empty() { Some(true) } else { None };
            let why = match prompt {
                Some(true) => format!("{cmd}.exe is only the Microsoft Store alias: a caller gets \"Python was not found\" or the Store opens."),
                Some(false) => "A real install is present.".to_string(),
                None => "Could not determine: no Store alias and no install found in the standard locations (see coverage).".to_string(),
            };
            (prompt, why, json!({ "store_aliases": aliases }))
        }
        "linux" => {
            let mut unchecked = false;
            for d in ["/usr/bin", "/usr/local/bin", "/bin", "/snap/bin"] { unchecked |= add(&mut s, format!("{d}/{cmd}"), "system-install", None).is_none(); }
            for (u, h) in &homes {
                for rel in [".pyenv/shims", "miniconda3/bin", ".local/bin"] { add(&mut s, format!("{h}/{rel}/{cmd}"), "user-install", Some(u)); }
            }
            let system = found.iter().any(|f| f["kind"] == "system-install");
            let why = if system { format!("{cmd} is installed.") } else { format!("No {cmd} in the standard directories: a caller gets \"command not found\" (some desktops then offer to install it).") };
            // "Absent" is only a finding when every standard directory could be checked.
            (if system { Some(false) } else if unchecked { None } else { Some(true) }, why, json!({}))
        }
        _ => (None, format!("OS kind `{}` is not supported (is inventory.os-info granted?).", s.os.0), json!({})),
    };

    let family = s.family;
    let mut extra = json!({ "command": cmd, "would_prompt": would_prompt, "explanation": explanation });
    if let (Value::Object(e), Value::Object(d)) = (&mut extra, detail) { e.extend(d); }
    // `would_prompt` is null whenever a path that decides it could not be checked.
    // An unreadable home directory only makes the list of installs incomplete.
    Ok(s.finish(TOOL, env!("CARGO_PKG_VERSION"), found, extra, &roots(family),
        &["what calls the interpreter: run the inventory tools with `match`"]))
}

fn main() -> ExitCode { hostscan::main_with(TOOL, evaluate) }

#[cfg(test)]
mod tests {
    use super::*;
    use hostscan::fake::{Fake, Real};

    fn stock_mac() -> Fake {
        Fake::new("macos").file("/usr/bin/python3", b"\xcf\xfa\xed\xfe stub").file("/Users/jen/.zshrc", b"")
    }

    #[test]
    fn stock_mac_without_tools_prompts() {
        let v = evaluate(&json!({}), &mut stock_mac()).unwrap();
        assert_eq!(v["would_prompt"], json!(true));
        assert_eq!(v["developer_tools_present"], json!(false));
        assert_eq!(v["users_checked"], json!(["jen"]));
        assert_eq!(v["summary"]["complete"], json!(true));
    }

    #[test]
    fn installed_tools_or_a_missing_placeholder_do_not_prompt() {
        let mut h = stock_mac().file("/Library/Developer/CommandLineTools/usr/bin/python3", b"real");
        let v = evaluate(&json!({}), &mut h).unwrap();
        assert_eq!(v["would_prompt"], json!(false));
        assert_eq!(v["items"][0]["kind"], "command-line-tools");
        let mut h = Fake::new("macos").file("/Users/jen/x", b"");
        assert_eq!(evaluate(&json!({ "command": "ruby9" }), &mut h).unwrap()["would_prompt"], json!(false));
    }

    #[test]
    fn a_homebrew_install_is_listed_but_the_placeholder_still_prompts() {
        let mut h = stock_mac().file("/opt/homebrew/bin/python3", b"real").file("/Users/jen/.pyenv/shims/python3", b"x");
        let v = evaluate(&json!({}), &mut h).unwrap();
        assert_eq!(v["would_prompt"], json!(true));
        let kinds: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, vec!["homebrew", "user-install"]);
    }

    #[test]
    fn an_unreadable_home_does_not_erase_the_verdict() {
        let mut h = stock_mac().file("/Users/adm/x", b"").deny(&["/Users/adm"]);
        let v = evaluate(&json!({}), &mut h).unwrap();
        assert_eq!(v["would_prompt"], json!(true));
        assert_eq!(v["summary"]["complete"], json!(false), "the install list is still partial");
    }

    #[test]
    fn refused_paths_give_no_verdict() {
        let mut h = stock_mac().deny(&["/usr/bin", "/Library", "/Applications", "/Users", "/opt", "/usr/local"]);
        let v = evaluate(&json!({ "users": ["jen"] }), &mut h).unwrap();
        assert_eq!(v["would_prompt"], Value::Null);
        assert_eq!(v["summary"]["complete"], json!(false));
        assert_eq!(v["coverage"]["nothing_granted"], json!(true));
    }

    #[test]
    fn linux_windows_and_bad_args() {
        let mut l = Fake::new("linux-debian").file("/home/sam/.bashrc", b"");
        assert_eq!(evaluate(&json!({}), &mut l).unwrap()["would_prompt"], json!(true));
        let mut l = Fake::new("linux-debian").file("/home/sam/.bashrc", b"").deny(&["/usr/bin"]);
        assert_eq!(evaluate(&json!({}), &mut l).unwrap()["would_prompt"], Value::Null, "an unchecked directory is not an absent interpreter");
        let mut l = Fake::new("linux-rhel").file("/usr/bin/python3", b"elf");
        assert_eq!(evaluate(&json!({}), &mut l).unwrap()["would_prompt"], json!(false));
        let mut w = Fake::new("windows").file("C:\\Users\\sam\\AppData\\Local\\Microsoft\\WindowsApps\\python3.exe", b"");
        let v = evaluate(&json!({}), &mut w).unwrap();
        assert_eq!(v["would_prompt"], json!(true));
        assert_eq!(v["store_aliases"].as_array().unwrap().len(), 1);
        assert!(evaluate(&json!({ "command": "../../bin/sh" }), &mut stock_mac()).is_err());
    }

    #[test]
    #[ignore]
    fn live() { println!("{}", serde_json::to_string_pretty(&evaluate(&json!({}), &mut Real).unwrap()).unwrap()); }
}
