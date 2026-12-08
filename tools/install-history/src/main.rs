//! Synapse v2 tool — `install-history`.
//!
//! One question: what was installed on this node, and when?
//!
//!   - macOS: `/Library/Receipts/InstallHistory.plist` (the installer's own record:
//!     OS updates, App Store installs, packages, the Command Line Tools).
//!   - Debian/Ubuntu: `/var/log/dpkg.log` (install, upgrade, remove, purge).
//!   - RHEL family: `/var/log/dnf.rpm.log`.
//!
//! Newest first. `package-inventory` gives the current state; this gives the
//! timeline, which is what dates an event ("the prompt appeared right after X was
//! installed", "the tools were installed at 14:02, so that is when the user
//! accepted the dialog").
//!
//! Args (all optional):
//! { "match": ["command line tools"], "since_days": 30, "limit": 50, "offset": 0 }
//! `record_span` gives the oldest and newest entry in the whole record, so an empty
//! window is distinguishable from an empty history.
//!
//! Read-only. ExitCode: 0 for any completed read; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Value};

#[path = "../../_hostscan/hostscan.rs"]
mod hostscan;
use hostscan::{clip, iso_to_unix, plist, Host, Scan, LARGE};

const TOOL: &str = "install-history";

fn roots(family: &str) -> Vec<&'static str> {
    match family {
        "macos" => vec!["/Library/Receipts"],
        "windows" => vec![],
        _ => vec!["/var/log"],
    }
}

struct Rec { date: String, unix: Option<i64>, action: String, name: String, version: Option<String>, source: Option<String>, packages: Vec<String> }

fn macos(s: &mut Scan, out: &mut Vec<Rec>) {
    let path = "/Library/Receipts/InstallHistory.plist";
    let Some(bytes) = s.read(path, LARGE) else { return };
    let Some(Value::Array(entries)) = plist(&bytes) else { s.error(format!("{path}: not a readable property list")); return };
    for e in entries {
        let date = e["date"].as_str().unwrap_or("").to_string();
        out.push(Rec {
            unix: iso_to_unix(&date), date, action: "install".into(),
            name: e["displayName"].as_str().unwrap_or("").to_string(),
            version: e["displayVersion"].as_str().filter(|v| !v.is_empty()).map(String::from),
            source: e["processName"].as_str().map(String::from),
            packages: e["packageIdentifiers"].as_array().map(|a| a.iter().filter_map(Value::as_str).take(4).map(String::from).collect()).unwrap_or_default(),
        });
    }
}

/// `2026-12-01 10:00:00 install curl:amd64 <none> 8.5.0-2`
fn dpkg(s: &mut Scan, out: &mut Vec<Rec>) {
    for path in ["/var/log/dpkg.log.1", "/var/log/dpkg.log"] {
        let Some(text) = s.read_text(path, LARGE) else { continue };
        for l in text.lines() {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() < 6 || !["install", "upgrade", "remove", "purge"].contains(&w[2]) { continue; }
            let date = format!("{}T{}Z", w[0], w[1]);
            let version = if w[2] == "install" || w[2] == "upgrade" { w[5] } else { w[4] };
            out.push(Rec { unix: iso_to_unix(&date), date, action: w[2].into(), name: w[3].into(), version: Some(version.into()), source: Some("dpkg".into()), packages: vec![] });
        }
    }
}

/// `2026-12-01T10:00:00+0000 SUBDEBUG Installed: curl-8.5.0-2.el9.x86_64`
fn dnf(s: &mut Scan, out: &mut Vec<Rec>) {
    let Some(text) = s.read_text("/var/log/dnf.rpm.log", LARGE) else { return };
    for l in text.lines() {
        let Some((head, name)) = l.split_once(": ") else { continue };
        let mut w = head.split_whitespace();
        let (Some(date), Some(action)) = (w.next(), w.last()) else { continue };
        let action = match action { "Installed" => "install", "Upgraded" | "Upgrade" => "upgrade", "Erase" | "Erased" | "Removed" => "remove", "Reinstalled" => "reinstall", "Downgraded" => "downgrade", _ => continue };
        out.push(Rec { unix: iso_to_unix(date), date: date.into(), action: action.into(), name: name.trim().into(), version: None, source: Some("dnf".into()), packages: vec![] });
    }
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, String> {
    let since_days = match args.get("since_days") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().filter(|d| (1..=3650).contains(d)).ok_or("since_days must be a whole number of days, 1-3650")? as i64),
    };
    let mut s = Scan::new(args, host, 50)?;
    let mut recs = Vec::new();
    let not_covered: &[&str] = match (s.family, s.os.0.as_str()) {
        ("macos", _) => { macos(&mut s, &mut recs); &["software that was copied in or installed without the system installer (drag-and-drop apps, Homebrew, pip, npm)"] }
        ("linux", "linux-alpine") => { s.error("Alpine keeps no install log: nothing was read".into()); &["all of it on Alpine"] }
        ("linux", _) => { dpkg(&mut s, &mut recs); dnf(&mut s, &mut recs); &["rotated and compressed logs older than dpkg.log.1", "software installed outside the package manager"] }
        ("windows", _) => { s.error("Windows keeps install history in the registry and event log, which the node cannot read: nothing was read".into()); &["all of it on Windows"] }
        _ => &[],
    };
    recs.sort_by(|a, b| b.unix.cmp(&a.unix));
    let span = json!({ "entries": recs.len(), "newest": recs.first().map(|r| r.date.clone()), "oldest": recs.last().map(|r| r.date.clone()) });
    let cutoff = since_days.map(|d| s.now - d * 86_400);
    let mut items = Vec::new();
    for r in recs {
        if cutoff.is_some_and(|c| r.unix.is_none_or(|u| u < c)) { continue; }
        let pk = r.packages.join(" ");
        let Some(matched) = s.keep(&[&r.name, r.source.as_deref().unwrap_or(""), &pk]) else { continue };
        items.push(json!({ "date": r.date, "date_unix": r.unix, "action": r.action, "name": clip(&r.name, 160),
            "version": r.version, "installed_by": r.source, "packages": r.packages, "matched": matched }));
    }
    let family = s.family;
    Ok(s.finish(TOOL, env!("CARGO_PKG_VERSION"), items, json!({ "record_span": span, "since_days": since_days }), &roots(family), not_covered))
}

fn main() -> ExitCode { hostscan::main_with(TOOL, evaluate) }

#[cfg(test)]
mod tests {
    use super::*;
    use hostscan::fake::{Fake, Real};

    // Fake::now() is 10_000_000 = 1970-04-26.
    const HISTORY: &[u8] = b"<plist version=\"1.0\"><array>\
<dict><key>date</key><date>1970-01-10T10:00:00Z</date><key>displayName</key><string>macOS 27.1</string><key>displayVersion</key><string>27.1</string><key>processName</key><string>softwareupdated</string></dict>\
<dict><key>date</key><date>1970-04-25T14:02:00Z</date><key>displayName</key><string>Command Line Tools for Xcode</string><key>displayVersion</key><string>26.1</string>\
<key>packageIdentifiers</key><array><string>com.apple.pkg.CLTools_Executables</string></array><key>processName</key><string>softwareupdated</string></dict>\
<dict><key>date</key><date>1970-03-01T09:00:00Z</date><key>displayName</key><string>Zoom</string><key>displayVersion</key><string></string><key>processName</key><string>Installer</string></dict>\
</array></plist>";

    #[test]
    fn mac_history_is_newest_first_with_span() {
        let mut h = Fake::new("macos").file("/Library/Receipts/InstallHistory.plist", HISTORY);
        let v = evaluate(&json!({}), &mut h).unwrap();
        let names: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["Command Line Tools for Xcode", "Zoom", "macOS 27.1"]);
        assert_eq!(v["items"][0]["installed_by"], "softwareupdated");
        assert_eq!(v["items"][0]["packages"][0], "com.apple.pkg.CLTools_Executables");
        assert_eq!(v["items"][1]["version"], Value::Null);
        assert_eq!(v["record_span"]["entries"], 3);
        assert_eq!(v["record_span"]["oldest"], "1970-01-10T10:00:00Z");
        assert_eq!(v["summary"]["complete"], json!(true));
    }

    #[test]
    fn window_and_match_filter_but_the_span_still_covers_everything() {
        let mut h = Fake::new("macos").file("/Library/Receipts/InstallHistory.plist", HISTORY);
        let v = evaluate(&json!({ "since_days": 7 }), &mut h).unwrap();
        assert_eq!(v["summary"]["total"], 1);
        assert_eq!(v["record_span"]["entries"], 3);
        let v = evaluate(&json!({ "match": ["cltools"] }), &mut h).unwrap();
        assert_eq!(v["items"][0]["name"], "Command Line Tools for Xcode");
        assert!(evaluate(&json!({ "since_days": 0 }), &mut h).is_err());
    }

    #[test]
    fn linux_logs_and_unsupported_systems() {
        let mut d = Fake::new("linux-debian").file("/var/log/dpkg.log",
            b"1970-04-20 10:00:00 startup archives unpack\n1970-04-20 10:00:01 install python3:amd64 <none> 3.12.3-1\n1970-04-21 08:00:00 remove curl:amd64 8.5.0-2 <none>\n1970-04-20 10:00:02 status installed python3:amd64 3.12.3-1\n");
        let v = evaluate(&json!({}), &mut d).unwrap();
        assert_eq!(v["summary"]["total"], 2);
        assert_eq!((v["items"][0]["action"].as_str(), v["items"][0]["version"].as_str()), (Some("remove"), Some("8.5.0-2")));
        assert_eq!(v["items"][1]["version"], "3.12.3-1");
        let mut r = Fake::new("linux-rhel").file("/var/log/dnf.rpm.log", b"1970-04-20T10:00:00+0000 SUBDEBUG Installed: python3-3.9.18-3.el9.x86_64\n1970-04-20T10:00:00+0000 INFO --- logging initialized ---\n");
        assert_eq!(evaluate(&json!({}), &mut r).unwrap()["items"][0]["name"], "python3-3.9.18-3.el9.x86_64");
        let v = evaluate(&json!({}), &mut Fake::new("windows")).unwrap();
        assert_eq!(v["summary"]["complete"], json!(false));
        let v = evaluate(&json!({}), &mut Fake::new("macos").file("/Library/Receipts/x", b"").deny(&["/Library"])).unwrap();
        assert_eq!(v["summary"]["complete"], json!(false));
    }

    #[test]
    #[ignore]
    fn live() { println!("{}", serde_json::to_string_pretty(&evaluate(&json!({ "limit": 8 }), &mut Real).unwrap()).unwrap()); }
}
