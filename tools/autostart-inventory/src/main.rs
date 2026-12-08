//! Synapse v2 tool — `autostart-inventory`.
//!
//! One question: what is configured to start by itself on this node?
//!
//!   - macOS: launchd agents and daemons (`/Library/LaunchAgents`,
//!     `/Library/LaunchDaemons`, each user's `~/Library/LaunchAgents`).
//!   - Linux: systemd service units (system and per user, with whether each is
//!     enabled) and XDG autostart entries.
//!   - Windows: Startup-folder items.
//!
//! `service-status` says what is running now; this says what is set up to start.
//! Each item names the program it launches and, when that program is a script, the
//! interpreter on its `#!` line. Time-based jobs are `scheduled-job-inventory`.
//!
//! Args (all optional):
//! { "match": ["python"], "users": ["jen"], "recent_days": 14, "limit": 100, "offset": 0 }
//! With `match`, only items whose path, label, program, arguments or interpreter
//! contain a term are returned.
//!
//! Read-only; arguments are returned with secret-looking values masked.
//! ExitCode: 0 for any completed inventory; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Value};

#[path = "../../_hostscan/hostscan.rs"]
mod hostscan;
use hostscan::{basename, clip, ini_get, plist, redact_args, Host, Scan, SMALL};

const TOOL: &str = "autostart-inventory";

fn roots(family: &str) -> Vec<&'static str> {
    match family {
        "macos" => vec!["/Library/LaunchAgents", "/Library/LaunchDaemons", "/Users"],
        "windows" => vec!["C:\\Users", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu"],
        _ => vec!["/etc/systemd", "/etc/xdg/autostart", "/usr/local/lib/systemd", "/usr/lib/systemd/system", "/lib/systemd/system", "/home"],
    }
}

/// Push an item if it passes the `match` filter. `args` excludes the program.
#[allow(clippy::too_many_arguments)]
fn push(s: &mut Scan, items: &mut Vec<Value>, kind: &str, user: Option<&str>, path: &str, label: &str, program: &str, args: &[String], mut more: Value) {
    let (interp, found) = s.interpreter_of(program);
    let joined = args.join(" ");
    let Some(matched) = s.keep(&[path, label, program, &joined, interp.as_deref().unwrap_or("")]) else { return };
    let mut item = json!({
        "kind": kind, "scope": if user.is_some() { "user" } else { "system" }, "user": user,
        "path": path, "label": label, "program": program, "arguments": redact_args(args),
        "interpreter": interp, "program_found": found, "matched": matched,
    });
    if let (Value::Object(i), Value::Object(m)) = (&mut item, more.take()) { i.extend(m); }
    s.stamp(&mut item, path);
    items.push(item);
}

fn launchd(s: &mut Scan, items: &mut Vec<Value>, dir: &str, kind: &str, user: Option<&str>) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| e.name.ends_with(".plist")) {
        let path = s.join(dir, &e.name);
        let Some(bytes) = s.read(&path, SMALL) else { continue };
        let Some(v) = plist(&bytes) else { s.error(format!("{path}: not a readable property list")); continue };
        let mut args: Vec<String> = v["ProgramArguments"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default();
        let has_args = !args.is_empty();
        // `BundleProgram` is relative to the app that registered the job.
        let program = v["Program"].as_str().or(v["BundleProgram"].as_str()).map(String::from).or_else(|| args.first().cloned()).unwrap_or_default();
        if has_args { args.remove(0); }
        let label = v["Label"].as_str().unwrap_or(e.name.trim_end_matches(".plist")).to_string();
        let on = |k: &str| !matches!(v.get(k), None | Some(Value::Null) | Some(Value::Bool(false)));
        push(s, items, kind, user, &path, &label, &program, &args, json!({
            "run_at_load": on("RunAtLoad"), "keep_alive": on("KeepAlive"),
            "scheduled": on("StartInterval") || on("StartCalendarInterval"),
            "watches_paths": on("WatchPaths") || on("QueueDirectories"), "disabled": on("Disabled"),
        }));
    }
}

/// `ExecStart=-/usr/bin/x a b` -> ("/usr/bin/x", ["a", "b"]).
fn split_exec(line: &str) -> (String, Vec<String>) {
    let mut t = line.split_whitespace().map(String::from);
    let program = t.next().unwrap_or_default().trim_start_matches(['-', '@', '+', '!', ':']).trim_matches('"').to_string();
    (program, t.collect())
}

fn systemd(s: &mut Scan, items: &mut Vec<Value>, dir: &str, user: Option<&str>) {
    let entries = s.list(dir).unwrap_or_default();
    let mut enabled: Vec<String> = Vec::new();
    for w in entries.iter().filter(|e| e.is_dir && (e.name.ends_with(".wants") || e.name.ends_with(".requires"))) {
        let wd = s.join(dir, &w.name);
        enabled.extend(s.list(&wd).unwrap_or_default().into_iter().map(|e| e.name));
    }
    let mut seen: Vec<String> = Vec::new();
    let unit = |s: &mut Scan, items: &mut Vec<Value>, path: &str, name: &str, is_enabled: bool| -> bool {
        let Some(text) = s.read_text(path, SMALL) else { return false };
        let (program, args) = split_exec(&ini_get(&text, Some("Service"), "ExecStart").unwrap_or_default());
        push(s, items, "systemd-service", user, path, name, &program, &args, json!({
            "enabled": is_enabled, "description": ini_get(&text, Some("Unit"), "Description").map(|d| clip(&d, 80)),
        }));
        true
    };
    for e in entries.iter().filter(|e| !e.is_dir && e.name.ends_with(".service")) {
        let path = s.join(dir, &e.name);
        if unit(s, items, &path, &e.name, enabled.contains(&e.name)) { seen.push(e.name.clone()); }
    }
    // Enabled units that live in the distribution's unit directories.
    enabled.sort();
    enabled.dedup();
    for name in enabled.iter().filter(|n| n.ends_with(".service") && !seen.contains(n)) {
        for d in ["/usr/lib/systemd/system", "/lib/systemd/system", "/usr/local/lib/systemd/system"] {
            if unit(s, items, &format!("{d}/{name}"), name, true) { break; }
        }
    }
}

fn xdg(s: &mut Scan, items: &mut Vec<Value>, dir: &str, user: Option<&str>) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| e.name.ends_with(".desktop")) {
        let path = s.join(dir, &e.name);
        let Some(text) = s.read_text(&path, SMALL) else { continue };
        let (program, args) = split_exec(&ini_get(&text, Some("Desktop Entry"), "Exec").unwrap_or_default());
        let label = ini_get(&text, Some("Desktop Entry"), "Name").unwrap_or_else(|| e.name.clone());
        let hidden = ini_get(&text, Some("Desktop Entry"), "Hidden").is_some_and(|h| h.eq_ignore_ascii_case("true"));
        push(s, items, "xdg-autostart", user, &path, &label, &program, &args, json!({ "disabled": hidden }));
    }
}

fn startup_folder(s: &mut Scan, items: &mut Vec<Value>, dir: &str, user: Option<&str>) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| !e.is_dir && e.name != "desktop.ini") {
        let path = s.join(dir, &e.name);
        // A shortcut stores its target as text inside a binary file: enough to match on.
        let text = s.read_text(&path, SMALL).unwrap_or_default();
        let Some(matched) = s.keep(&[&path, &text]) else { continue };
        let mut item = json!({ "kind": "startup-folder", "scope": if user.is_some() { "user" } else { "system" }, "user": user,
            "path": path, "label": basename(&path), "program": null, "matched": matched });
        s.stamp(&mut item, &path);
        items.push(item);
    }
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, String> {
    let mut s = Scan::new(args, host, 100)?;
    let mut items = Vec::new();
    let homes = s.homes();
    let not_covered: &[&str] = match s.family {
        "macos" => {
            launchd(&mut s, &mut items, "/Library/LaunchAgents", "launchd-agent", None);
            launchd(&mut s, &mut items, "/Library/LaunchDaemons", "launchd-daemon", None);
            for (u, h) in &homes { launchd(&mut s, &mut items, &format!("{h}/Library/LaunchAgents"), "launchd-agent", Some(u)); }
            &["Login Items and background items added through System Settings (kept in a system database)", "Apple's own jobs under /System/Library"]
        }
        "linux" => {
            systemd(&mut s, &mut items, "/etc/systemd/system", None);
            xdg(&mut s, &mut items, "/etc/xdg/autostart", None);
            for (u, h) in &homes {
                systemd(&mut s, &mut items, &format!("{h}/.config/systemd/user"), Some(u));
                xdg(&mut s, &mut items, &format!("{h}/.config/autostart"), Some(u));
            }
            &["units that are not enabled and live only in the distribution's unit directories", "SysV init scripts and rc.local"]
        }
        "windows" => {
            startup_folder(&mut s, &mut items, "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", None);
            for (u, h) in &homes { startup_folder(&mut s, &mut items, &format!("{h}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"), Some(u)); }
            &["registry Run keys and Windows services (the node has no registry access)"]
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

    const AGENT: &[u8] = b"<?xml version=\"1.0\"?><plist><dict><key>Label</key><string>com.acme.updater</string>\
<key>ProgramArguments</key><array><string>/usr/bin/python3</string><string>/opt/acme/update.py</string><string>--token</string><string>s3cret</string></array>\
<key>RunAtLoad</key><true/><key>StartInterval</key><integer>3600</integer></dict></plist>";

    fn mac() -> Fake {
        Fake::new("macos")
            .recent("/Users/jen/Library/LaunchAgents/com.acme.updater.plist", AGENT)
            .file("/Library/LaunchDaemons/com.acme.agent.plist", b"<plist><dict><key>Program</key><string>/opt/acme/agent</string><key>KeepAlive</key><dict/></dict></plist>")
            .file("/opt/acme/agent", b"#!/usr/bin/env python3\nprint(1)\n")
            .file("/Library/LaunchAgents/com.other.plist", b"<plist><dict><key>Label</key><string>com.other</string><key>ProgramArguments</key><array><string>/bin/sh</string></array></dict></plist>")
    }

    #[test]
    fn launchd_jobs_are_listed_with_program_flags_and_masked_arguments() {
        let v = evaluate(&json!({}), &mut mac()).unwrap();
        assert_eq!(v["summary"]["total"], 3);
        assert_eq!(v["summary"]["complete"], json!(true));
        let job = v["items"].as_array().unwrap().iter().find(|i| i["label"] == "com.acme.updater").unwrap();
        assert_eq!(job["kind"], "launchd-agent");
        assert_eq!(job["user"], "jen");
        assert_eq!(job["program"], "/usr/bin/python3");
        assert_eq!(job["arguments"], "/opt/acme/update.py --token <redacted>");
        assert_eq!(job["run_at_load"], json!(true));
        assert_eq!(job["scheduled"], json!(true));
        assert_eq!(job["recently_changed"], json!(true));
    }

    #[test]
    fn match_finds_a_job_by_its_program_or_by_the_script_interpreter() {
        let v = evaluate(&json!({ "match": ["python"] }), &mut mac()).unwrap();
        let labels: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["label"].as_str().unwrap()).collect();
        assert_eq!(labels, vec!["com.acme.agent", "com.acme.updater"]);
        assert_eq!(v["items"][0]["interpreter"], "/usr/bin/env python3");
        assert_eq!(v["items"][0]["keep_alive"], json!(true));
        assert_eq!(v["items"][0]["matched"], "python");
    }

    #[test]
    fn refusals_are_listed_and_the_run_is_not_complete() {
        let mut h = mac().deny(&["/Library/LaunchDaemons"]);
        let v = evaluate(&json!({}), &mut h).unwrap();
        assert_eq!(v["summary"]["complete"], json!(false));
        assert_eq!(v["coverage"]["denied"], json!(["/Library/LaunchDaemons"]));
        assert_eq!(v["summary"]["total"], 2);
    }

    #[test]
    fn linux_units_and_autostart() {
        let mut h = Fake::new("linux-debian")
            .file("/etc/systemd/system/backup.service", b"[Unit]\nDescription=Nightly backup\n[Service]\nExecStart=-/usr/bin/python3 /opt/backup.py\n")
            .file("/etc/systemd/system/multi-user.target.wants/backup.service", b"")
            .file("/etc/systemd/system/multi-user.target.wants/ssh.service", b"")
            .file("/usr/lib/systemd/system/ssh.service", b"[Service]\nExecStart=/usr/sbin/sshd -D\n")
            .file("/etc/systemd/system/idle.service", b"[Service]\nExecStart=/bin/true\n")
            .file("/home/sam/.config/autostart/sync.desktop", b"[Desktop Entry]\nName=Sync\nExec=/opt/sync/run --tray\n");
        let v = evaluate(&json!({}), &mut h).unwrap();
        let get = |l: &str| v["items"].as_array().unwrap().iter().find(|i| i["label"] == l).unwrap().clone();
        assert_eq!(get("backup.service")["enabled"], json!(true));
        assert_eq!(get("backup.service")["program"], "/usr/bin/python3");
        assert_eq!(get("idle.service")["enabled"], json!(false));
        assert_eq!(get("ssh.service")["path"], "/usr/lib/systemd/system/ssh.service");
        assert_eq!(get("Sync")["kind"], "xdg-autostart");
        assert_eq!(get("Sync")["user"], "sam");
    }

    #[test]
    #[ignore]
    fn live() { println!("{}", serde_json::to_string_pretty(&evaluate(&json!({}), &mut Real).unwrap()).unwrap()); }
}
