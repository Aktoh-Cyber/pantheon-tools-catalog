//! Synapse v2 tool — `scheduled-job-inventory`.
//!
//! One question: what is set up to run on a schedule on this node?
//!
//!   - macOS: `/etc/crontab`, user crontabs, `/etc/periodic` scripts.
//!   - Linux: `/etc/crontab`, `/etc/cron.d`, the `cron.hourly|daily|weekly|monthly`
//!     script directories, user crontabs, systemd timers.
//!   - Windows: Task Scheduler task definitions.
//!
//! launchd jobs (including ones with a start interval) are start-up configuration
//! and belong to `autostart-inventory`.
//!
//! Args (all optional):
//! { "match": ["python"], "users": ["jen"], "recent_days": 14, "limit": 100, "offset": 0 }
//! With `match`, only jobs whose path, command or script interpreter contain a term
//! are returned.
//!
//! Read-only; commands are returned with secret-looking values masked.
//! ExitCode: 0 for any completed inventory; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Value};

#[path = "../../_hostscan/hostscan.rs"]
mod hostscan;
use hostscan::{ini_get, redact_args, xml_text, Host, Scan, SMALL};

const TOOL: &str = "scheduled-job-inventory";

fn roots(family: &str) -> Vec<&'static str> {
    match family {
        "macos" => vec!["/etc/crontab", "/etc/periodic", "/var/at"],
        "windows" => vec!["C:\\Windows\\System32\\Tasks"],
        _ => vec!["/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
                  "/var/spool/cron", "/etc/systemd/system", "/home"],
    }
}

/// One crontab line -> (schedule, user, command words). `has_user`: system format.
fn parse_cron(line: &str, has_user: bool) -> Option<(String, Option<String>, Vec<String>)> {
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') { return None; }
    let mut words: Vec<String> = l.split_whitespace().map(String::from).collect();
    let first = words.first()?;
    if first.contains('=') && !first.starts_with('@') && !first.starts_with('*') { return None; } // NAME=value
    let n = if first.starts_with('@') { 1 } else { 5 };
    if words.len() <= n + usize::from(has_user) { return None; }
    let schedule = words.drain(..n).collect::<Vec<_>>().join(" ");
    let user = if has_user { Some(words.remove(0)) } else { None };
    Some((schedule, user, words))
}

#[allow(clippy::too_many_arguments)]
fn push(s: &mut Scan, items: &mut Vec<Value>, kind: &str, user: Option<&str>, path: &str, schedule: &str, words: &[String], more: Value) {
    let program = words.first().cloned().unwrap_or_default();
    let (interp, found) = if program.starts_with('/') || program.contains(":\\") { s.interpreter_of(&program) } else { (None, None) };
    let joined = words.join(" ");
    let Some(matched) = s.keep(&[path, &joined, interp.as_deref().unwrap_or("")]) else { return };
    let mut item = json!({
        "kind": kind, "user": user, "path": path, "schedule": schedule, "program": program,
        "command": redact_args(words), "interpreter": interp, "program_found": found, "matched": matched,
    });
    if let (Value::Object(i), Value::Object(m)) = (&mut item, more) { i.extend(m); }
    s.stamp(&mut item, path);
    items.push(item);
}

fn crontab(s: &mut Scan, items: &mut Vec<Value>, path: &str, has_user: bool, owner: Option<&str>) {
    let Some(text) = s.read_text(path, SMALL) else { return };
    for (n, line) in text.lines().enumerate() {
        if let Some((schedule, user, words)) = parse_cron(line, has_user) {
            push(s, items, "cron", user.as_deref().or(owner), path, &schedule, &words, json!({ "line": n + 1 }));
        }
    }
}

/// A directory of crontab files (`/etc/cron.d`, a spool of per-user tabs).
fn crontab_dir(s: &mut Scan, items: &mut Vec<Value>, dir: &str, has_user: bool) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| !e.is_dir && !e.name.starts_with('.')) {
        let path = s.join(dir, &e.name);
        crontab(s, items, &path, has_user, if has_user { None } else { Some(e.name.as_str()) });
    }
}

/// A directory whose scripts run on the schedule its name gives.
fn script_dir(s: &mut Scan, items: &mut Vec<Value>, dir: &str, kind: &str, schedule: &str) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| !e.is_dir && !e.name.starts_with('.')) {
        let path = s.join(dir, &e.name);
        push(s, items, kind, Some("root"), &path, schedule, &[path.clone()], json!({}));
    }
}

fn timers(s: &mut Scan, items: &mut Vec<Value>, dir: &str, user: Option<&str>) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| !e.is_dir && e.name.ends_with(".timer")) {
        let path = s.join(dir, &e.name);
        let Some(text) = s.read_text(&path, SMALL) else { continue };
        let schedule = ["OnCalendar", "OnBootSec", "OnStartupSec", "OnUnitActiveSec", "OnUnitInactiveSec", "OnActiveSec"].iter()
            .filter_map(|k| ini_get(&text, Some("Timer"), k).map(|v| format!("{k}={v}"))).collect::<Vec<_>>().join("; ");
        let unit = ini_get(&text, Some("Timer"), "Unit").unwrap_or_else(|| e.name.replace(".timer", ".service"));
        let exec = s.read_text(&s.join(dir, &unit), SMALL).and_then(|t| ini_get(&t, Some("Service"), "ExecStart")).unwrap_or_default();
        let words: Vec<String> = exec.trim_start_matches(['-', '@', '+', '!', ':']).split_whitespace().map(String::from).collect();
        push(s, items, "systemd-timer", user, &path, &schedule, &words, json!({ "unit": unit }));
    }
}

fn tasks(s: &mut Scan, items: &mut Vec<Value>, dir: &str, depth: usize) {
    for e in s.list(dir).unwrap_or_default() {
        let path = s.join(dir, &e.name);
        if e.is_dir { if depth > 0 && !e.is_symlink { tasks(s, items, &path, depth - 1); } continue; }
        let Some(text) = s.read_text(&path, SMALL) else { continue };
        let mut words: Vec<String> = xml_text(&text, "Command").into_iter().collect();
        words.extend(xml_text(&text, "Arguments").unwrap_or_default().split_whitespace().map(String::from));
        let triggers: Vec<&str> = ["BootTrigger", "LogonTrigger", "CalendarTrigger", "TimeTrigger", "IdleTrigger", "EventTrigger", "RegistrationTrigger", "SessionStateChangeTrigger"]
            .into_iter().filter(|t| text.contains(&format!("<{t}"))).collect();
        let user = xml_text(&text, "UserId");
        push(s, items, "scheduled-task", user.as_deref(), &path, &triggers.join(", "), &words,
            json!({ "author": xml_text(&text, "Author"), "com_handler": words.is_empty() && text.contains("<ComHandler") }));
    }
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, String> {
    let mut s = Scan::new(args, host, 100)?;
    let mut items = Vec::new();
    let not_covered: &[&str] = match s.family {
        "macos" => {
            crontab(&mut s, &mut items, "/etc/crontab", true, None);
            // Root-owned on a stock Mac: a node running as the user is refused, and says so.
            crontab_dir(&mut s, &mut items, "/var/at/tabs", false);
            for p in ["daily", "weekly", "monthly"] { script_dir(&mut s, &mut items, &format!("/etc/periodic/{p}"), "periodic-script", p); }
            &["launchd jobs with a start interval or calendar: see autostart-inventory (`scheduled: true`)", "`at` jobs"]
        }
        "linux" => {
            crontab(&mut s, &mut items, "/etc/crontab", true, None);
            crontab_dir(&mut s, &mut items, "/etc/cron.d", true);
            for p in ["hourly", "daily", "weekly", "monthly"] { script_dir(&mut s, &mut items, &format!("/etc/cron.{p}"), "cron-script", p); }
            crontab_dir(&mut s, &mut items, "/var/spool/cron", false);
            crontab_dir(&mut s, &mut items, "/var/spool/cron/crontabs", false);
            timers(&mut s, &mut items, "/etc/systemd/system", None);
            for (u, h) in s.homes() { timers(&mut s, &mut items, &format!("{h}/.config/systemd/user"), Some(&u)); }
            &["timers that live only in the distribution's unit directories", "anacron and `at` jobs"]
        }
        "windows" => {
            tasks(&mut s, &mut items, "C:\\Windows\\System32\\Tasks", 5);
            &[]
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

    #[test]
    fn cron_lines_parse_in_both_formats() {
        let (sch, user, cmd) = parse_cron("0 3 * * * root python3 /opt/b.py", true).unwrap();
        assert_eq!((sch.as_str(), user.as_deref(), cmd.join(" ").as_str()), ("0 3 * * *", Some("root"), "python3 /opt/b.py"));
        let (sch, user, cmd) = parse_cron("@reboot /opt/x --go", false).unwrap();
        assert_eq!((sch.as_str(), user, cmd.len()), ("@reboot", None, 2));
        assert!(parse_cron("# 0 3 * * * root x", true).is_none());
        assert!(parse_cron("MAILTO=root", true).is_none());
        assert!(parse_cron("PATH=/usr/bin:/bin", false).is_none());
    }

    #[test]
    fn linux_cron_scripts_and_timers() {
        let mut h = Fake::new("linux-debian")
            .file("/etc/crontab", b"SHELL=/bin/sh\n17 * * * * root cd / && run-parts /etc/cron.hourly\n")
            .recent("/etc/cron.d/backup", b"0 3 * * * root /usr/bin/python3 /opt/backup.py --password hunter2\n")
            .file("/etc/cron.daily/logrotate", b"#!/bin/sh\nlogrotate\n")
            .file("/var/spool/cron/crontabs/sam", b"*/5 * * * * /home/sam/bin/sync\n")
            .file("/home/sam/bin/sync", b"#!/usr/bin/env python3\n")
            .file("/etc/systemd/system/report.timer", b"[Timer]\nOnCalendar=daily\n")
            .file("/etc/systemd/system/report.service", b"[Service]\nExecStart=/opt/report/run\n");
        let v = evaluate(&json!({}), &mut h).unwrap();
        assert_eq!(v["summary"]["total"], 5);
        let by = |k: &str, p: &str| v["items"].as_array().unwrap().iter().find(|i| i["kind"] == k && i["path"].as_str().unwrap().contains(p)).unwrap().clone();
        assert_eq!(by("cron", "cron.d")["command"], "/usr/bin/python3 /opt/backup.py --password <redacted>");
        assert_eq!(by("cron", "cron.d")["recently_changed"], json!(true));
        assert_eq!(by("cron", "crontabs")["user"], "sam");
        assert_eq!(by("cron-script", "logrotate")["interpreter"], "/bin/sh");
        assert_eq!(by("systemd-timer", "report")["schedule"], "OnCalendar=daily");
        assert_eq!(by("systemd-timer", "report")["program"], "/opt/report/run");

        let v = evaluate(&json!({ "match": ["python"] }), &mut h).unwrap();
        assert_eq!(v["summary"]["total"], 2, "one names it, one runs a script whose #! line names it");
    }

    #[test]
    fn mac_periodic_and_refused_user_crontabs() {
        let mut h = Fake::new("macos").file("/etc/periodic/daily/999.local", b"#!/bin/sh\n").file("/var/at/tabs/jen", b"").deny(&["/var/at"]);
        let v = evaluate(&json!({}), &mut h).unwrap();
        assert_eq!(v["items"][0]["kind"], "periodic-script");
        assert_eq!(v["summary"]["complete"], json!(false));
        assert_eq!(v["coverage"]["denied"], json!(["/var/at/tabs"]));
    }

    #[test]
    fn windows_tasks_are_read_from_utf16_xml() {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task><RegistrationInfo><Author>ACME</Author></RegistrationInfo><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Actions><Exec><Command>C:\\Py\\python3.exe</Command><Arguments>C:\\acme\\up.py</Arguments></Exec></Actions></Task>";
        let utf16: Vec<u8> = xml.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut h = Fake::new("windows");
        h.files.insert("C:\\Windows\\System32\\Tasks\\ACME\\Updater".into(), (utf16, 1_000));
        let v = evaluate(&json!({ "match": ["python3"] }), &mut h).unwrap();
        assert_eq!(v["items"][0]["program"], "C:\\Py\\python3.exe");
        assert_eq!(v["items"][0]["schedule"], "LogonTrigger");
        assert_eq!(v["items"][0]["author"], "ACME");
    }

    #[test]
    #[ignore]
    fn live() { println!("{}", serde_json::to_string_pretty(&evaluate(&json!({}), &mut Real).unwrap()).unwrap()); }
}
