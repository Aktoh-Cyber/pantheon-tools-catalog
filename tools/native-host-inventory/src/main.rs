//! Synapse v2 tool — `native-host-inventory`.
//!
//! One question: which helper programs can the browsers on this node launch?
//!
//! A native-messaging host is a manifest that lets a browser extension start a
//! local program and talk to it. This lists every manifest registered for Chrome,
//! Chromium, Edge, Brave, Vivaldi, Arc and Firefox (system-wide and per user),
//! with the helper it points at, whether that helper exists, the interpreter on
//! its `#!` line when it is a script, and which extensions may use it.
//!
//! Args (all optional):
//! { "match": ["python"], "users": ["jen"], "recent_days": 14, "limit": 100, "offset": 0 }
//!
//! Read-only. macOS and Linux; on Windows hosts are registered in the registry,
//! which the node cannot read, and the result says so.
//! ExitCode: 0 for any completed inventory; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Value};

#[path = "../../_hostscan/hostscan.rs"]
mod hostscan;
use hostscan::{clip, Host, Scan, SMALL};

const TOOL: &str = "native-host-inventory";

const MAC_USER: [(&str, &str); 8] = [
    ("chrome", "Google/Chrome"), ("chrome-beta", "Google/Chrome Beta"), ("chromium", "Chromium"), ("edge", "Microsoft Edge"),
    ("brave", "BraveSoftware/Brave-Browser"), ("vivaldi", "Vivaldi"), ("arc", "Arc/User Data"), ("firefox", "Mozilla"),
];
const MAC_SYSTEM: [(&str, &str); 4] = [
    ("chrome", "/Library/Google/Chrome/NativeMessagingHosts"), ("edge", "/Library/Microsoft/Edge/NativeMessagingHosts"),
    ("chromium", "/Library/Application Support/Chromium/NativeMessagingHosts"), ("firefox", "/Library/Application Support/Mozilla/NativeMessagingHosts"),
];
const LINUX_USER: [(&str, &str); 5] = [
    ("chrome", ".config/google-chrome/NativeMessagingHosts"), ("chromium", ".config/chromium/NativeMessagingHosts"),
    ("edge", ".config/microsoft-edge/NativeMessagingHosts"), ("brave", ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
    ("firefox", ".mozilla/native-messaging-hosts"),
];
const LINUX_SYSTEM: [(&str, &str); 5] = [
    ("chrome", "/etc/opt/chrome/native-messaging-hosts"), ("chromium", "/etc/chromium/native-messaging-hosts"),
    ("edge", "/etc/opt/edge/native-messaging-hosts"), ("firefox", "/usr/lib/mozilla/native-messaging-hosts"),
    ("firefox", "/usr/lib64/mozilla/native-messaging-hosts"),
];

fn roots(family: &str) -> Vec<&'static str> {
    match family {
        "macos" => vec!["/Users", "/Library/Google", "/Library/Microsoft", "/Library/Application Support/Chromium", "/Library/Application Support/Mozilla"],
        "windows" => vec![],
        _ => vec!["/home", "/etc/opt", "/etc/chromium", "/usr/lib/mozilla", "/usr/lib64/mozilla"],
    }
}

fn dir(s: &mut Scan, items: &mut Vec<Value>, browser: &str, dir: &str, user: Option<&str>) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| e.name.ends_with(".json")) {
        let path = s.join(dir, &e.name);
        let Some(bytes) = s.read(&path, SMALL) else { continue };
        let Ok(v) = serde_json::from_slice::<Value>(&bytes) else { s.error(format!("{path}: not valid JSON")); continue };
        let name = v["name"].as_str().unwrap_or(e.name.trim_end_matches(".json"));
        let program = v["path"].as_str().unwrap_or("");
        let (interp, found) = s.interpreter_of(program);
        let allowed: Vec<&str> = ["allowed_origins", "allowed_extensions"].iter()
            .flat_map(|k| v[*k].as_array().into_iter().flatten()).filter_map(Value::as_str).collect();
        let Some(matched) = s.keep(&[&path, name, program, interp.as_deref().unwrap_or("")]) else { continue };
        let mut item = json!({
            "browser": browser, "scope": if user.is_some() { "user" } else { "system" }, "user": user, "path": path,
            "name": name, "description": v["description"].as_str().map(|d| clip(d, 100)),
            "program": program, "program_found": found, "interpreter": interp,
            "allowed": allowed.iter().take(5).collect::<Vec<_>>(), "allowed_count": allowed.len(), "matched": matched,
        });
        s.stamp(&mut item, &path);
        items.push(item);
    }
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, String> {
    let mut s = Scan::new(args, host, 100)?;
    let mut items = Vec::new();
    let not_covered: &[&str] = match s.family {
        "macos" => {
            for (b, d) in MAC_SYSTEM { dir(&mut s, &mut items, b, d, None); }
            for (u, h) in s.homes() {
                for (b, d) in MAC_USER { dir(&mut s, &mut items, b, &format!("{h}/Library/Application Support/{d}/NativeMessagingHosts"), Some(&u)); }
            }
            &["Safari (its extensions are app extensions, not native-messaging hosts)"]
        }
        "linux" => {
            for (b, d) in LINUX_SYSTEM { dir(&mut s, &mut items, b, d, None); }
            for (u, h) in s.homes() { for (b, d) in LINUX_USER { dir(&mut s, &mut items, b, &format!("{h}/{d}"), Some(&u)); } }
            &["browsers installed as snap or flatpak keep hosts inside their sandbox directories"]
        }
        "windows" => {
            s.error("Windows registers native-messaging hosts in the registry, which the node cannot read: nothing was checked".into());
            &["all of it on Windows"]
        }
        _ => &[],
    };
    let family = s.family;
    Ok(s.finish(TOOL, env!("CARGO_PKG_VERSION"), items, json!({}), &roots(family), not_covered))
}

fn main() -> ExitCode { hostscan::main_with(TOOL, evaluate) }

#[cfg(test)]
mod tests {
    use super::*;
    use hostscan::fake::{Fake, Real};

    fn mac() -> Fake {
        Fake::new("macos")
            .file("/Users/jen/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.acme.clip.json",
                br#"{"name":"com.acme.clip","description":"Clipper","path":"/opt/acme/host","type":"stdio","allowed_origins":["chrome-extension://abc/","chrome-extension://def/"]}"#)
            .file("/opt/acme/host", b"#!/usr/bin/python3\nimport sys\n")
            .file("/Library/Application Support/Mozilla/NativeMessagingHosts/pw.json", br#"{"name":"pw","path":"/Applications/PW.app/Contents/MacOS/pw-host","allowed_extensions":["pw@example"]}"#)
    }

    #[test]
    fn hosts_are_listed_with_helper_and_interpreter() {
        let v = evaluate(&json!({}), &mut mac()).unwrap();
        assert_eq!(v["summary"]["total"], 2);
        let clip = v["items"].as_array().unwrap().iter().find(|i| i["name"] == "com.acme.clip").unwrap();
        assert_eq!(clip["browser"], "chrome");
        assert_eq!(clip["user"], "jen");
        assert_eq!(clip["interpreter"], "/usr/bin/python3");
        assert_eq!(clip["program_found"], json!(true));
        assert_eq!(clip["allowed_count"], 2);
        let pw = v["items"].as_array().unwrap().iter().find(|i| i["name"] == "pw").unwrap();
        assert_eq!(pw["scope"], "system");
        assert_eq!(pw["program_found"], json!(false));
    }

    #[test]
    fn match_filters_on_the_helper_interpreter() {
        let v = evaluate(&json!({ "match": ["python"] }), &mut mac()).unwrap();
        assert_eq!(v["summary"]["total"], 1);
        assert_eq!(v["items"][0]["name"], "com.acme.clip");
    }

    #[test]
    fn windows_says_it_checked_nothing() {
        let v = evaluate(&json!({}), &mut Fake::new("windows")).unwrap();
        assert_eq!(v["summary"]["complete"], json!(false));
        assert!(v["coverage"]["errors"][0].as_str().unwrap().contains("registry"));
    }

    #[test]
    #[ignore]
    fn live() { println!("{}", serde_json::to_string_pretty(&evaluate(&json!({}), &mut Real).unwrap()).unwrap()); }
}
