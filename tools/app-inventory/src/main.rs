//! Synapse v2 tool — `app-inventory`.
//!
//! One question: which applications are installed on this node?
//!
//!   - macOS: app bundles in `/Applications` and each user's `~/Applications`,
//!     including bundles up to two subfolders down (`Adobe Acrobat DC/`,
//!     `Utilities/`), with bundle id and version from `Info.plist`.
//!   - Linux: desktop entries (system, per user, flatpak, snap) with the program
//!     each one starts.
//!   - Windows: program folders under `Program Files` and each user's
//!     `AppData\Local\Programs`.
//!
//! `package-inventory` lists what a package manager installed; this lists what is
//! in the application folders, however it got there.
//!
//! Optional content scan (macOS bundles): `count_extensions` counts files of the
//! given types inside each bundle and `runtime_names` reports which of the given
//! file or folder names the bundle carries. Together they answer "which apps ship
//! scripts of type X without their own runtime for it".
//!
//! Args (all optional):
//! { "match": ["zoom"], "count_extensions": ["py"], "runtime_names": ["python3", "Python.framework"],
//!   "only_with_files": false, "users": ["jen"], "recent_days": 14, "limit": 150, "offset": 0 }
//!
//! Read-only. ExitCode: 0 for any completed inventory; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Map, Value};

#[path = "../../_hostscan/hostscan.rs"]
mod hostscan;
use hostscan::{ini_get, plist, Host, Scan, SMALL};

const TOOL: &str = "app-inventory";
const PER_APP_ENTRIES: usize = 2_500;
/// How far below an Applications folder to look for bundles (not counting the folder itself).
const SUBFOLDER_DEPTH: usize = 2;

fn roots(family: &str) -> Vec<&'static str> {
    match family {
        "macos" => vec!["/Applications", "/Users"],
        "windows" => vec!["C:\\Program Files", "C:\\Program Files (x86)", "C:\\Users"],
        _ => vec!["/usr/share/applications", "/usr/local/share/applications", "/var/lib/flatpak/exports/share/applications", "/var/lib/snapd/desktop/applications", "/home"],
    }
}

struct Content { exts: Vec<String>, runtimes: Vec<String>, counts: Vec<usize>, sample: Option<String>, found: Vec<String>, left: usize }

fn names(args: &Value, key: &str) -> Result<Vec<String>, String> {
    let v: Vec<String> = match args.get(key) {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(|s| s.trim_start_matches('.').to_ascii_lowercase()).collect(),
        Some(_) => return Err(format!("{key} must be an array of strings")),
    };
    if v.len() > 8 || v.iter().any(|n| n.is_empty() || n.len() > 40 || n.contains(['/', '\\'])) {
        return Err(format!("{key} takes up to 8 plain names"));
    }
    Ok(v)
}

fn walk(s: &mut Scan, dir: &str, depth: usize, c: &mut Content) {
    if depth == 0 || c.left == 0 { return; }
    for e in s.list(dir).unwrap_or_default() {
        if c.left == 0 { return; }
        c.left -= 1;
        let lower = e.name.to_ascii_lowercase();
        if c.runtimes.contains(&lower) {
            if !c.found.contains(&e.name) { c.found.push(e.name.clone()); }
            continue;
        }
        if e.is_dir {
            if !e.is_symlink && lower != "node_modules" && lower != "_codesignature" { walk(s, &s.join(dir, &e.name), depth - 1, c); }
        } else if let Some(i) = lower.rsplit_once('.').and_then(|(_, x)| c.exts.iter().position(|w| w == x)) {
            c.counts[i] += 1;
            if c.sample.is_none() { c.sample = Some(s.join(dir, &e.name)); }
        }
    }
}

/// App bundles in `dir` and, `depth` levels down, in its plain subfolders: vendors
/// install into folders such as `/Applications/Adobe Acrobat DC/` and `Utilities/`.
#[allow(clippy::too_many_arguments)]
fn bundles(s: &mut Scan, items: &mut Vec<Value>, dir: &str, depth: usize, user: Option<&str>, exts: &[String], runtimes: &[String], only_with_files: bool) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| e.is_dir) {
        let path = s.join(dir, &e.name);
        if !e.name.ends_with(".app") {
            if depth > 0 && !e.is_symlink && !e.name.starts_with('.') {
                bundles(s, items, &path, depth - 1, user, exts, runtimes, only_with_files);
            }
            continue;
        }
        let info = s.read(&format!("{path}/Contents/Info.plist"), SMALL).and_then(|b| plist(&b)).unwrap_or(Value::Null);
        let name = e.name.trim_end_matches(".app");
        let bundle_id = info["CFBundleIdentifier"].as_str().unwrap_or("");
        let Some(matched) = s.keep(&[name, bundle_id, &path]) else { continue };
        let mut item = json!({
            "kind": "app-bundle", "name": name, "path": path, "user": user,
            "bundle_id": info["CFBundleIdentifier"], "version": info["CFBundleShortVersionString"], "matched": matched,
        });
        if !exts.is_empty() || !runtimes.is_empty() {
            let mut c = Content { exts: exts.to_vec(), runtimes: runtimes.to_vec(), counts: vec![0; exts.len()], sample: None, found: vec![], left: PER_APP_ENTRIES };
            walk(s, &format!("{path}/Contents"), 7, &mut c);
            if only_with_files && c.counts.iter().all(|n| *n == 0) { continue; }
            let counts: Map<String, Value> = c.exts.iter().cloned().zip(c.counts.iter().map(|n| json!(n))).collect();
            item["file_counts"] = Value::Object(counts);
            item["sample"] = json!(c.sample);
            item["runtimes_found"] = json!(c.found);
            item["scan_truncated"] = json!(c.left == 0);
        }
        s.stamp(&mut item, &path);
        items.push(item);
    }
}

fn desktop_entries(s: &mut Scan, items: &mut Vec<Value>, dir: &str, user: Option<&str>) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| e.name.ends_with(".desktop")) {
        let path = s.join(dir, &e.name);
        let Some(text) = s.read_text(&path, SMALL) else { continue };
        let name = ini_get(&text, Some("Desktop Entry"), "Name").unwrap_or_else(|| e.name.clone());
        let exec = ini_get(&text, Some("Desktop Entry"), "Exec").unwrap_or_default();
        let program = exec.split_whitespace().next().unwrap_or("").to_string();
        let Some(matched) = s.keep(&[&name, &program, &path]) else { continue };
        let mut item = json!({ "kind": "desktop-entry", "name": name, "path": path, "user": user, "program": program, "matched": matched });
        s.stamp(&mut item, &path);
        items.push(item);
    }
}

fn program_folders(s: &mut Scan, items: &mut Vec<Value>, dir: &str, user: Option<&str>) {
    for e in s.list(dir).unwrap_or_default().into_iter().filter(|e| e.is_dir && !e.is_symlink) {
        let path = s.join(dir, &e.name);
        let Some(matched) = s.keep(&[&e.name]) else { continue };
        let mut item = json!({ "kind": "program-folder", "name": e.name, "path": path, "user": user, "matched": matched });
        s.stamp(&mut item, &path);
        items.push(item);
    }
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, String> {
    let (exts, runtimes) = (names(args, "count_extensions")?, names(args, "runtime_names")?);
    let only_with_files = args.get("only_with_files").and_then(Value::as_bool).unwrap_or(false);
    let mut s = Scan::new(args, host, 150)?;
    let mut items = Vec::new();
    let homes = s.homes();
    let not_covered: &[&str] = match s.family {
        "macos" => {
            bundles(&mut s, &mut items, "/Applications", SUBFOLDER_DEPTH, None, &exts, &runtimes, only_with_files);
            for (u, h) in &homes { bundles(&mut s, &mut items, &format!("{h}/Applications"), SUBFOLDER_DEPTH, Some(u), &exts, &runtimes, only_with_files); }
            &["Apple's built-in apps under /System/Applications", "apps kept outside the Applications folders (Downloads, Desktop)", "command-line software: see package-inventory"]
        }
        "linux" => {
            for d in &roots("linux")[..4] { desktop_entries(&mut s, &mut items, d, None); }
            for (u, h) in &homes { desktop_entries(&mut s, &mut items, &format!("{h}/.local/share/applications"), Some(u)); }
            &["software without a desktop entry: see package-inventory", "the content scan (macOS bundles only)"]
        }
        "windows" => {
            for d in ["C:\\Program Files", "C:\\Program Files (x86)"] { program_folders(&mut s, &mut items, d, None); }
            for (u, h) in &homes { program_folders(&mut s, &mut items, &format!("{h}\\AppData\\Local\\Programs"), Some(u)); }
            &["versions and Store apps (the node has no registry access)", "the content scan (macOS bundles only)"]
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
            .file("/Applications/Safari.app/Contents/Info.plist", b"<plist><dict><key>CFBundleIdentifier</key><string>com.apple.Safari</string><key>CFBundleShortVersionString</key><string>19.0</string></dict></plist>")
            .recent("/Applications/Acme.app/Contents/Info.plist", b"<plist><dict><key>CFBundleIdentifier</key><string>com.acme.app</string></dict></plist>")
            .file("/Applications/Acme.app/Contents/Resources/helper.py", b"print(1)")
            .file("/Applications/Acme.app/Contents/Resources/lib/more.py", b"print(2)")
            .file("/Applications/Own.app/Contents/Resources/x.py", b"print(1)")
            .file("/Applications/Own.app/Contents/Frameworks/Python.framework/Versions/3.12/Python", b"bin")
            .file("/Users/jen/Applications/Mine.app/Contents/Info.plist", b"<plist><dict/></plist>")
    }

    #[test]
    fn apps_are_listed_with_identity() {
        let v = evaluate(&json!({}), &mut mac()).unwrap();
        assert_eq!(v["summary"]["total"], 4);
        let get = |n: &str| v["items"].as_array().unwrap().iter().find(|i| i["name"] == n).unwrap().clone();
        assert_eq!(get("Safari")["bundle_id"], "com.apple.Safari");
        assert_eq!(get("Safari")["version"], "19.0");
        assert_eq!(get("Acme")["recently_changed"], json!(true));
        assert_eq!(get("Mine")["user"], "jen");
        assert!(get("Safari").get("file_counts").is_none(), "no content scan unless asked");
        assert_eq!(evaluate(&json!({ "match": ["acme"] }), &mut mac()).unwrap()["summary"]["total"], 1);
    }

    #[test]
    fn bundles_in_vendor_subfolders_are_found_and_scanned() {
        let mut h = mac()
            .file("/Applications/Adobe Acrobat DC/Adobe Acrobat.app/Contents/Info.plist", b"<plist><dict><key>CFBundleIdentifier</key><string>com.adobe.Acrobat.Pro</string></dict></plist>")
            .file("/Applications/Adobe Acrobat DC/Adobe Acrobat.app/Contents/Resources/up.py", b"print(1)")
            .file("/Applications/Utilities/Vendor/Tool.app/Contents/Info.plist", b"<plist><dict/></plist>")
            .file("/Applications/a/b/c/TooDeep.app/Contents/Info.plist", b"<plist><dict/></plist>")
            .file("/Applications/.hidden/Ghost.app/Contents/Info.plist", b"<plist><dict/></plist>")
            .file("/Applications/Acme.app/Contents/Helpers/Inner.app/Contents/Info.plist", b"<plist><dict/></plist>");
        let v = evaluate(&json!({}), &mut h).unwrap();
        let paths: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["path"].as_str().unwrap()).collect();
        assert!(paths.contains(&"/Applications/Adobe Acrobat DC/Adobe Acrobat.app"));
        assert!(paths.contains(&"/Applications/Utilities/Vendor/Tool.app"));
        assert!(!paths.iter().any(|p| p.contains("TooDeep") || p.contains("Ghost") || p.contains("Inner.app")), "{paths:?}");
        let v = evaluate(&json!({ "count_extensions": ["py"], "only_with_files": true, "match": ["acrobat"] }), &mut h).unwrap();
        assert_eq!(v["items"][0]["bundle_id"], "com.adobe.Acrobat.Pro");
        assert_eq!(v["items"][0]["file_counts"]["py"], 1);
    }

    #[test]
    fn content_scan_counts_files_and_finds_bundled_runtimes() {
        let args = json!({ "count_extensions": [".py"], "runtime_names": ["Python.framework", "python3"], "only_with_files": true });
        let v = evaluate(&args, &mut mac()).unwrap();
        assert_eq!(v["summary"]["total"], 2, "only apps that ship .py files");
        let get = |n: &str| v["items"].as_array().unwrap().iter().find(|i| i["name"] == n).unwrap().clone();
        assert_eq!(get("Acme")["file_counts"]["py"], 2);
        assert_eq!(get("Acme")["runtimes_found"], json!([]));
        assert_eq!(get("Own")["runtimes_found"], json!(["Python.framework"]));
        assert!(evaluate(&json!({ "count_extensions": ["../x"] }), &mut mac()).is_err());
    }

    #[test]
    fn linux_and_windows_listings() {
        let mut l = Fake::new("linux-debian").file("/usr/share/applications/code.desktop", b"[Desktop Entry]\nName=Code\nExec=/usr/bin/code %F\n");
        let v = evaluate(&json!({}), &mut l).unwrap();
        assert_eq!(v["items"][0]["program"], "/usr/bin/code");
        let mut w = Fake::new("windows").file("C:\\Program Files\\Acme\\acme.exe", b"").file("C:\\Users\\sam\\AppData\\Local\\Programs\\Tool\\t.exe", b"");
        let v = evaluate(&json!({}), &mut w).unwrap();
        assert_eq!(v["summary"]["total"], 2);
        assert_eq!(v["items"][1]["user"], "sam");
    }

    #[test]
    #[ignore]
    fn live() {
        let args = json!({ "count_extensions": ["py"], "runtime_names": ["python.framework", "python3", "python"], "only_with_files": true });
        println!("{}", serde_json::to_string_pretty(&evaluate(&args, &mut Real).unwrap()).unwrap());
    }
}
