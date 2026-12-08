//! Synapse v2 tool — `interpreter-audit`.
//!
//! Answers "what on this endpoint is set up to run `<command>` (default `python3`),
//! and would running it pop an install prompt?". Built for the support case where a
//! user sees "python3 needs to be installed" out of nowhere: the OS dialog never
//! names the caller, so this collects the static evidence that does.
//!
//! Read-only. Imports only `inventory.os-info` and the read-only host `fs`
//! interface, bounded by the lease's `fs_roots`. It reads start-up items, shell
//! profiles, browser helpers, assistant tool-server configs, app bundles and the
//! install history. It never opens Desktop, Documents, Downloads or app containers
//! (macOS would ask the user for permission), and never returns file contents
//! beyond the one line or value that names the interpreter.
//!
//! Args (all optional):
//! {
//!   "command": "python3",        interpreter to look for
//!   "users": ["jen"],            home directories to check; default: every home found
//!   "recent_days": 14,           what counts as "recently changed"
//!   "max_entries": 150000        directory-walk budget
//! }
//!
//! What it cannot see: process history. It reports what is CONFIGURED to call the
//! interpreter, not what called it at a given second. `coverage` lists every path it
//! was refused, so an under-granted run cannot read as "nothing found".
//!
//! ExitCode: 0 for any completed audit; 1 only for malformed args.
use std::process::ExitCode;

use serde_json::{json, Value};

wit_bindgen::generate!({ path: "wit", world: "interpreter-audit", generate_all });
use synapse::host::fs as hostfs;
use synapse::host::inventory::{self, OsKind};

const TOOL: &str = "interpreter-audit";
const SMALL: u64 = 1024 * 1024; // plists, json, profiles, scripts
const LARGE: u64 = 32 * 1024 * 1024; // install.log, big assistant configs
const MAX_EVIDENCE: usize = 180;
const MAX_CALLERS: usize = 200;

// ---- host seam (node providers in production, fakes / std::fs in tests) ----

#[derive(Debug, Clone, PartialEq)]
enum FsErr {
    Denied,
    NotFound,
    TooLarge,
    Other(String),
}

#[derive(Debug, Clone)]
struct Stat {
    is_dir: bool,
    size: u64,
    mtime: i64,
}

#[derive(Debug, Clone)]
struct Entry {
    name: String,
    is_dir: bool,
    is_symlink: bool,
}

trait Host {
    /// (kind, version, arch); kind is `denied` when os-info is not granted.
    fn os(&mut self) -> (String, String, String);
    fn stat(&mut self, path: &str) -> Result<Stat, FsErr>;
    fn read(&mut self, path: &str, max: u64) -> Result<Vec<u8>, FsErr>;
    fn list(&mut self, dir: &str) -> Result<Vec<Entry>, FsErr>;
    fn now(&self) -> i64;
}

struct Node;

fn map_err(e: hostfs::FsError) -> FsErr {
    match e {
        hostfs::FsError::Denied(_) => FsErr::Denied,
        hostfs::FsError::NotFound(_) => FsErr::NotFound,
        hostfs::FsError::TooLarge(_) => FsErr::TooLarge,
        hostfs::FsError::IoError(m) => FsErr::Other(m),
    }
}

impl Host for Node {
    fn os(&mut self) -> (String, String, String) {
        let h = inventory::os_info();
        let kind = match &h.kind {
            OsKind::LinuxDebian => "linux-debian".to_string(),
            OsKind::LinuxRhel => "linux-rhel".to_string(),
            OsKind::LinuxAlpine => "linux-alpine".to_string(),
            OsKind::Macos => "macos".to_string(),
            OsKind::Windows => "windows".to_string(),
            OsKind::Other(s) => s.clone(),
        };
        (kind, h.version, h.arch)
    }
    fn stat(&mut self, path: &str) -> Result<Stat, FsErr> {
        hostfs::stat(path).map(|s| Stat { is_dir: s.is_dir, size: s.size, mtime: s.mtime_unix }).map_err(map_err)
    }
    fn read(&mut self, path: &str, max: u64) -> Result<Vec<u8>, FsErr> {
        hostfs::read_file(path, max).map_err(map_err)
    }
    fn list(&mut self, dir: &str) -> Result<Vec<Entry>, FsErr> {
        hostfs::list_dir(dir)
            .map(|v| v.into_iter().map(|e| Entry { name: e.name, is_dir: e.is_dir, is_symlink: e.is_symlink }).collect())
            .map_err(map_err)
    }
    fn now(&self) -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
    }
}

// ---- audit state ----

struct Audit<'a> {
    host: &'a mut dyn Host,
    command: String,
    /// `python3` -> `python`: a weaker match, reported with confidence `low`.
    base: String,
    sep: char,
    recent_cutoff: i64,
    budget: usize,
    budget_exhausted: bool,
    callers: Vec<Value>,
    denied: Vec<String>,
    errors: Vec<String>,
    files_read: usize,
    dirs_listed: usize,
}

impl Audit<'_> {
    fn join(&self, a: &str, b: &str) -> String {
        if a.ends_with(self.sep) { format!("{a}{b}") } else { format!("{a}{}{b}", self.sep) }
    }
    fn note<T>(&mut self, path: &str, r: Result<T, FsErr>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(FsErr::Denied) => {
                if self.denied.len() < 60 && !self.denied.iter().any(|d| d == path) {
                    self.denied.push(path.to_string());
                }
                None
            }
            Err(FsErr::NotFound) => None,
            Err(FsErr::TooLarge) => {
                if self.errors.len() < 30 { self.errors.push(format!("{path}: larger than the read cap, skipped")); }
                None
            }
            Err(FsErr::Other(m)) => {
                if self.errors.len() < 30 { self.errors.push(format!("{path}: {}", clip(&m, 100))); }
                None
            }
        }
    }
    fn stat(&mut self, path: &str) -> Option<Stat> {
        let r = self.host.stat(path);
        self.note(path, r)
    }
    fn read(&mut self, path: &str, max: u64) -> Option<Vec<u8>> {
        let r = self.host.read(path, max);
        let v = self.note(path, r);
        if v.is_some() { self.files_read += 1; }
        v
    }
    fn list(&mut self, dir: &str) -> Option<Vec<Entry>> {
        if self.budget == 0 { self.budget_exhausted = true; return None; }
        let r = self.host.list(dir);
        let v = self.note(dir, r)?;
        self.dirs_listed += 1;
        self.budget = self.budget.saturating_sub(v.len().max(1));
        Some(v)
    }
    fn exists(&mut self, path: &str) -> Option<bool> {
        match self.host.stat(path) {
            Ok(_) => Some(true),
            Err(FsErr::NotFound) => Some(false),
            Err(e) => { self.note::<()>(path, Err(e)); None }
        }
    }
    /// `high` when the exact command is named, `low` for the base name only.
    fn confidence(&self, hay: &[u8]) -> Option<&'static str> {
        if contains_ci(hay, self.command.as_bytes()) { Some("high") }
        else if self.base != self.command && contains_ci(hay, self.base.as_bytes()) { Some("low") }
        else { None }
    }
    fn caller(&mut self, kind: &str, path: &str, user: Option<&str>, evidence: &str, confidence: &str) {
        if self.callers.len() >= MAX_CALLERS { return; }
        let st = self.host.stat(path).ok();
        let mtime = st.as_ref().map(|s| s.mtime);
        self.callers.push(json!({
            "kind": kind, "path": path, "user": user, "confidence": confidence,
            "evidence": redact(&clip(evidence, MAX_EVIDENCE)),
            "mtime_unix": mtime,
            "recently_changed": mtime.map(|m| m >= self.recent_cutoff),
        }));
    }
    /// Does `path` start with a `#!` line naming the interpreter?
    fn shebang(&mut self, path: &str) -> Option<(String, &'static str)> {
        let st = self.host.stat(path).ok()?;
        if st.is_dir || st.size == 0 || st.size > SMALL { return None; }
        let bytes = self.read(path, SMALL)?;
        if !bytes.starts_with(b"#!") { return None; }
        let line = String::from_utf8_lossy(bytes.split(|b| *b == b'\n').next().unwrap_or(&[])).into_owned();
        let conf = self.confidence(line.as_bytes())?;
        Some((line, conf))
    }
}

// ---- pure helpers ----

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.len() >= needle.len()
        && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

fn clip(s: &str, n: usize) -> String {
    let t = s.trim();
    if t.chars().count() <= n { t.to_string() } else { format!("{}…", t.chars().take(n).collect::<String>()) }
}

/// Mask anything token-shaped: a run of 32+ characters with no path separator or space.
fn redact(s: &str) -> String {
    let is_tok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.');
    let mut out = String::new();
    let mut run = String::new();
    for c in s.chars().chain(std::iter::once(' ')) {
        if is_tok(c) { run.push(c); continue; }
        if run.len() >= 32 { out.push_str("<redacted>"); } else { out.push_str(&run); }
        run.clear();
        out.push(c);
    }
    out.pop();
    out
}

/// UTF-16 text (Windows task XML, .lnk) searched as ASCII: drop the NUL bytes.
fn squash_utf16(b: &[u8]) -> Vec<u8> {
    let nuls = b.iter().take(400).filter(|x| **x == 0).count();
    if nuls > 40 { b.iter().copied().filter(|x| *x != 0).collect() } else { b.to_vec() }
}

/// String values of a property list: `<string>` bodies for XML, printable ASCII
/// runs for the binary format (which stores ASCII strings verbatim).
fn plist_strings(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if b.starts_with(b"bplist") {
        let mut cur = Vec::new();
        for &c in b.iter().chain(std::iter::once(&0u8)) {
            if (0x20..0x7f).contains(&c) { cur.push(c); continue; }
            if cur.len() >= 4 { out.push(String::from_utf8_lossy(&cur).into_owned()); }
            cur.clear();
        }
    } else {
        let s = String::from_utf8_lossy(b);
        let mut rest: &str = &s;
        while let Some(i) = rest.find("<string>") {
            rest = &rest[i + 8..];
            let Some(j) = rest.find("</string>") else { break };
            out.push(rest[..j].replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">"));
            rest = &rest[j + 9..];
        }
    }
    out
}

/// macOS InstallHistory.plist (XML): (date, displayName, processName) per install.
fn install_history(b: &[u8]) -> Vec<(String, String, String)> {
    let s = String::from_utf8_lossy(b);
    let field = |chunk: &str, key: &str, tag: &str| -> String {
        let k = format!("<key>{key}</key>");
        let Some(i) = chunk.find(&k) else { return String::new() };
        let rest = &chunk[i + k.len()..];
        let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
        match (rest.find(&open), rest.find(&close)) {
            (Some(a), Some(z)) if a < z => rest[a + open.len()..z].trim().to_string(),
            _ => String::new(),
        }
    };
    s.split("<dict>").skip(1)
        .map(|c| (field(c, "date", "date"), field(c, "displayName", "string"), field(c, "processName", "string")))
        .filter(|(d, n, _)| !d.is_empty() && !n.is_empty())
        .collect()
}

/// Every `"command": "<x>"` in a JSON config, with the key of the object holding it.
fn json_commands(v: &Value, owner: &str, depth: usize, out: &mut Vec<(String, String, usize)>) {
    if depth > 8 || out.len() > 200 { return; }
    match v {
        Value::Object(m) => {
            if let Some(Value::String(c)) = m.get("command") {
                let nargs = m.get("args").and_then(Value::as_array).map(Vec::len).unwrap_or(0);
                out.push((owner.to_string(), c.clone(), nargs));
            }
            for (k, child) in m { json_commands(child, k, depth + 1, out); }
        }
        Value::Array(a) => for child in a { json_commands(child, owner, depth + 1, out); },
        _ => {}
    }
}

fn basename(p: &str) -> &str { p.rsplit(['/', '\\']).next().unwrap_or(p) }

// ---- collectors ----

fn discover_users(a: &mut Audit, root: &str, asked: &[String]) -> Vec<String> {
    if !asked.is_empty() { return asked.to_vec(); }
    let skip = ["Shared", "Guest", "Public", "Default", "Default User", "All Users", "lost+found"];
    a.list(root).unwrap_or_default().into_iter()
        .filter(|e| e.is_dir && !e.is_symlink && !e.name.starts_with('.') && !skip.contains(&e.name.as_str()))
        .map(|e| e.name).take(12).collect()
}

/// Files in `dir` whose bytes mention the interpreter; `pick` chooses the evidence.
fn scan_dir_mentions(a: &mut Audit, dir: &str, kind: &str, user: Option<&str>, recurse: usize) {
    let Some(entries) = a.list(dir) else { return };
    for e in entries {
        let p = a.join(dir, &e.name);
        if e.is_dir {
            if recurse > 0 && !e.is_symlink { scan_dir_mentions(a, &p, kind, user, recurse - 1); }
            continue;
        }
        let Some(raw) = a.read(&p, SMALL) else { continue };
        let b = squash_utf16(&raw);
        let Some(conf) = a.confidence(&b) else { continue };
        let text = String::from_utf8_lossy(&b);
        let line = text.lines().find(|l| a.confidence(l.as_bytes()).is_some() && !l.trim_start().starts_with('#'))
            .unwrap_or("").to_string();
        if line.is_empty() && !b.contains(&0) { continue; } // only in comments
        let ev = if line.is_empty() { "binary file names the interpreter".to_string() } else { line };
        a.caller(kind, &p, user, &ev, conf);
    }
}

fn scan_launchd(a: &mut Audit, dir: &str, user: Option<&str>) {
    let Some(entries) = a.list(dir) else { return };
    for e in entries.into_iter().filter(|e| e.name.ends_with(".plist")) {
        let p = a.join(dir, &e.name);
        let Some(b) = a.read(&p, SMALL) else { continue };
        let strings = plist_strings(&b);
        if let Some(hit) = strings.iter().find(|s| a.confidence(s.as_bytes()) == Some("high"))
            .or_else(|| strings.iter().find(|s| a.confidence(s.as_bytes()).is_some())) {
            let conf = a.confidence(hit.as_bytes()).unwrap_or("low");
            a.caller("launchd-job", &p, user, &format!("job argument: {hit}"), conf);
            continue;
        }
        // The job may run a script whose first line names the interpreter.
        for prog in strings.iter().filter(|s| s.starts_with('/') && !s.ends_with(".log")).take(4) {
            if let Some((line, conf)) = a.shebang(prog) {
                a.caller("launchd-job", &p, user, &format!("runs {prog} ({line})"), conf);
                break;
            }
        }
    }
}

fn scan_profiles(a: &mut Audit, home: &str, user: &str, names: &[&str]) {
    for n in names {
        let p = a.join(home, n);
        let Some(b) = a.read(&p, SMALL) else { continue };
        let text = String::from_utf8_lossy(&b).into_owned();
        for l in text.lines().filter(|l| !l.trim_start().starts_with('#')).take(4000) {
            if let Some(conf) = a.confidence(l.as_bytes()) {
                a.caller("shell-profile", &p, Some(user), l, conf);
            }
        }
    }
}

fn scan_native_messaging(a: &mut Audit, dir: &str, user: Option<&str>) {
    let Some(entries) = a.list(dir) else { return };
    for e in entries.into_iter().filter(|e| e.name.ends_with(".json")) {
        let p = a.join(dir, &e.name);
        let Some(b) = a.read(&p, SMALL) else { continue };
        let Ok(v) = serde_json::from_slice::<Value>(&b) else { continue };
        let Some(target) = v.get("path").and_then(Value::as_str) else { continue };
        if let Some((line, conf)) = a.shebang(target) {
            a.caller("browser-helper", &p, user, &format!("helper {target} ({line})"), conf);
        } else if target.ends_with(".py") {
            a.caller("browser-helper", &p, user, &format!("helper {target}"), "low");
        }
    }
}

fn scan_tool_servers(a: &mut Audit, path: &str, user: &str) {
    let Some(b) = a.read(path, LARGE) else { return };
    let Ok(v) = serde_json::from_slice::<Value>(&b) else { return };
    let mut cmds = Vec::new();
    json_commands(&v, "", 0, &mut cmds);
    for (owner, cmd, nargs) in cmds {
        let name = basename(&cmd).to_ascii_lowercase();
        let runs_python = ["uv", "uvx", "pipx", "pip", "pip3"].contains(&name.as_str());
        let conf = a.confidence(name.as_bytes()).or(if runs_python { Some("low") } else { None });
        if let Some(conf) = conf {
            // The command and the entry's name only: args can carry credentials.
            a.caller("assistant-tool-server", path, Some(user), &format!("server \"{owner}\" runs {cmd} ({nargs} args)"), conf);
        }
    }
}

fn scan_extensions(a: &mut Audit, dir: &str, user: &str) {
    let names: Vec<String> = a.list(dir).unwrap_or_default().into_iter()
        .filter(|e| { let n = e.name.to_ascii_lowercase(); e.is_dir && (n.contains("python") || n.contains("pylance") || n.contains("jupyter")) })
        .map(|e| e.name).collect();
    if !names.is_empty() {
        let shown = names.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
        a.caller("editor-extension", dir, Some(user), &format!("{} extension(s) that launch the interpreter when a file or workspace opens: {shown}", names.len()), "low");
    }
}

/// Count interpreter-related files inside an app bundle (bounded walk).
fn walk_app(a: &mut Audit, dir: &str, depth: usize, left: &mut usize, found: &mut (usize, bool, Option<String>)) {
    if depth == 0 || *left == 0 { return; }
    let Some(entries) = a.list(dir) else { return };
    for e in entries {
        if *left == 0 { return; }
        *left -= 1;
        let lower = e.name.to_ascii_lowercase();
        if e.is_dir {
            if lower == "python.framework" || lower == "python3.framework" { found.1 = true; continue; }
            if !e.is_symlink && lower != "node_modules" && lower != "_codesignature" {
                let p = a.join(dir, &e.name);
                walk_app(a, &p, depth - 1, left, found);
            }
        } else if lower.ends_with(".py") || lower.ends_with(".pyc") {
            found.0 += 1;
            if found.2.is_none() { found.2 = Some(a.join(dir, &e.name)); }
        } else if lower == a.command || lower == a.base {
            found.1 = true; // ships its own interpreter binary
        }
    }
}

fn scan_apps(a: &mut Audit, dir: &str, apps: &mut Vec<Value>) {
    let Some(entries) = a.list(dir) else { return };
    for e in entries.into_iter().filter(|e| e.is_dir && e.name.ends_with(".app")) {
        let p = a.join(dir, &e.name);
        let mtime = a.stat(&p).map(|s| s.mtime);
        let recent = mtime.map(|m| m >= a.recent_cutoff).unwrap_or(false);
        let (mut left, mut found) = (2500usize, (0usize, false, None));
        let contents = a.join(&p, "Contents");
        walk_app(a, &contents, 6, &mut left, &mut found);
        if found.0 > 0 || recent {
            apps.push(json!({
                "app": p, "python_files": found.0, "sample": found.2,
                "bundles_own_interpreter": found.1, "mtime_unix": mtime, "recently_changed": recent,
                // An app with scripts but no interpreter of its own must borrow the system one.
                "suspect": found.0 > 0 && !found.1,
            }));
        }
    }
}

// ---- per-OS audits ----

fn audit_macos(a: &mut Audit, asked: &[String]) -> Value {
    let cmd = a.command.clone();
    let stub = format!("/usr/bin/{cmd}");
    let stub_present = a.exists(&stub);
    let clt = a.exists(&format!("/Library/Developer/CommandLineTools/usr/bin/{cmd}"));
    let xcode = a.exists("/Applications/Xcode.app");
    let tools_present = match (clt, xcode) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    };
    let mut installs = Vec::new();
    for p in [format!("/opt/homebrew/bin/{cmd}"), format!("/usr/local/bin/{cmd}"),
              "/Library/Frameworks/Python.framework".to_string()] {
        if a.exists(&p) == Some(true) { installs.push(p); }
    }

    for d in ["/Library/LaunchAgents", "/Library/LaunchDaemons"] { scan_launchd(a, d, None); }
    scan_dir_mentions(a, "/etc/periodic", "periodic-script", None, 1);
    if let Some(b) = a.read("/etc/crontab", SMALL) {
        for l in String::from_utf8_lossy(&b).lines().filter(|l| !l.trim_start().starts_with('#')) {
            if let Some(conf) = a.confidence(l.as_bytes()) { a.caller("cron", "/etc/crontab", None, l, conf); }
        }
    }
    for d in ["/Library/Google/Chrome/NativeMessagingHosts", "/Library/Application Support/Mozilla/NativeMessagingHosts"] {
        scan_native_messaging(a, d, None);
    }

    let users = discover_users(a, "/Users", asked);
    for u in &users {
        let home = format!("/Users/{u}");
        scan_launchd(a, &format!("{home}/Library/LaunchAgents"), Some(u));
        scan_profiles(a, &home, u, &[".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bash_profile", ".bashrc", ".profile"]);
        for d in ["Google/Chrome", "Microsoft Edge", "BraveSoftware/Brave-Browser", "Mozilla", "Arc/User Data"] {
            scan_native_messaging(a, &format!("{home}/Library/Application Support/{d}/NativeMessagingHosts"), Some(u));
        }
        for f in ["Library/Application Support/Claude/claude_desktop_config.json", ".claude.json", ".cursor/mcp.json",
                  ".codeium/windsurf/mcp_config.json", "Library/Application Support/Code/User/mcp.json"] {
            scan_tool_servers(a, &format!("{home}/{f}"), u);
        }
        for d in [".vscode/extensions", ".cursor/extensions"] { scan_extensions(a, &format!("{home}/{d}"), u); }
        scan_dir_mentions(a, &format!("{home}/Library/Services"), "automator-service", Some(u), 3);
        scan_dir_mentions(a, &format!("{home}/Library/Scripts"), "user-script", Some(u), 1);
        for p in [format!("{home}/.pyenv/shims/{cmd}"), format!("{home}/miniconda3/bin/{cmd}"), format!("{home}/anaconda3/bin/{cmd}")] {
            if a.exists(&p) == Some(true) { installs.push(p); }
        }
    }

    let mut apps = Vec::new();
    scan_apps(a, "/Applications", &mut apps);
    for u in &users { scan_apps(a, &format!("/Users/{u}/Applications"), &mut apps); }

    let history: Vec<Value> = a.read("/Library/Receipts/InstallHistory.plist", LARGE)
        .map(|b| install_history(&b)).unwrap_or_default().into_iter().rev().take(15)
        .map(|(d, n, p)| json!({ "date": d, "name": n, "installed_by": p })).collect();
    let log_hits: Vec<String> = a.read("/var/log/install.log", LARGE).map(|b| {
        let t = String::from_utf8_lossy(&b).into_owned();
        let mut v: Vec<String> = t.lines()
            .filter(|l| contains_ci(l.as_bytes(), b"Command Line Tools") || contains_ci(l.as_bytes(), b"CLTools") || contains_ci(l.as_bytes(), b"installondemand"))
            .map(|l| clip(l, 220)).collect();
        let n = v.len().saturating_sub(25);
        v.split_off(n)
    }).unwrap_or_default();

    // The dialog appears when the placeholder exists and Apple's tools do not.
    let prompt = match (stub_present, tools_present) {
        (Some(true), Some(false)) => Some(true),
        (Some(false), _) | (_, Some(true)) => Some(false),
        _ => None,
    };
    json!({
        "prompt_condition": prompt,
        "prompt_explanation": match prompt {
            Some(true) => format!("{stub} is Apple's placeholder and the Command Line Tools are not installed: every program that runs it shows the \"requires the command line developer tools\" dialog."),
            Some(false) => "Developer tools are installed, so the placeholder resolves to a real interpreter now. If the user installed them from the dialog, the callers below are still what triggered it.".to_string(),
            None => "Could not determine (paths not granted; see coverage).".to_string(),
        },
        "interpreter": { "placeholder": stub, "placeholder_present": stub_present, "developer_tools_present": tools_present, "other_installs": installs },
        "users_checked": users, "apps": apps, "install_history": history, "install_log_hits": log_hits,
    })
}

fn audit_linux(a: &mut Audit, asked: &[String]) -> Value {
    let cmd = a.command.clone();
    let mut installs = Vec::new();
    for d in ["/usr/bin", "/usr/local/bin", "/bin", "/snap/bin"] {
        let p = format!("{d}/{cmd}");
        if a.exists(&p) == Some(true) { installs.push(p); }
    }
    for d in ["/etc/systemd/system", "/usr/local/lib/systemd/system", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
              "/etc/cron.weekly", "/var/spool/cron", "/var/spool/cron/crontabs", "/etc/profile.d", "/etc/xdg/autostart"] {
        let kind = if d.contains("systemd") { "systemd-unit" } else if d.contains("cron") { "cron" } else { "login-script" };
        scan_dir_mentions(a, d, kind, None, 0);
    }
    if let Some(b) = a.read("/etc/crontab", SMALL) {
        for l in String::from_utf8_lossy(&b).lines().filter(|l| !l.trim_start().starts_with('#')) {
            if let Some(conf) = a.confidence(l.as_bytes()) { a.caller("cron", "/etc/crontab", None, l, conf); }
        }
    }
    let users = discover_users(a, "/home", asked);
    for u in &users {
        let home = format!("/home/{u}");
        scan_profiles(a, &home, u, &[".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile"]);
        scan_dir_mentions(a, &format!("{home}/.config/systemd/user"), "systemd-unit", Some(u), 0);
        scan_dir_mentions(a, &format!("{home}/.config/autostart"), "login-script", Some(u), 0);
        for f in [".claude.json", ".cursor/mcp.json"] { scan_tool_servers(a, &format!("{home}/{f}"), u); }
        for d in [".vscode/extensions", ".cursor/extensions"] { scan_extensions(a, &format!("{home}/{d}"), u); }
    }
    let prompt = if installs.is_empty() && a.denied.is_empty() { Some(true) } else if installs.is_empty() { None } else { Some(false) };
    json!({
        "prompt_condition": prompt,
        "prompt_explanation": if installs.is_empty() { format!("No {cmd} found in the standard directories: a caller gets \"command not found\" (some desktops offer to install it).") } else { format!("{cmd} is installed.") },
        "interpreter": { "installs": installs }, "users_checked": users,
    })
}

fn audit_windows(a: &mut Audit, asked: &[String]) -> Value {
    let cmd = a.command.clone();
    let users = discover_users(a, "C:\\Users", asked);
    let (mut aliases, mut installs) = (Vec::new(), Vec::new());
    for d in ["C:\\Program Files", "C:\\"] {
        for e in a.list(d).unwrap_or_default() {
            if e.is_dir && e.name.to_ascii_lowercase().starts_with("python") { installs.push(a.join(d, &e.name)); }
        }
    }
    scan_dir_mentions(a, "C:\\Windows\\System32\\Tasks", "scheduled-task", None, 3);
    scan_dir_mentions(a, "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", "startup-item", None, 0);
    for u in &users {
        let home = format!("C:\\Users\\{u}");
        // The Store "app execution alias": running it opens the Microsoft Store.
        let alias = format!("{home}\\AppData\\Local\\Microsoft\\WindowsApps\\{cmd}.exe");
        if a.exists(&alias) == Some(true) { aliases.push(alias); }
        for e in a.list(&format!("{home}\\AppData\\Local\\Programs\\Python")).unwrap_or_default() {
            if e.is_dir { installs.push(format!("{home}\\AppData\\Local\\Programs\\Python\\{}", e.name)); }
        }
        scan_dir_mentions(a, &format!("{home}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"), "startup-item", Some(u), 0);
        for f in ["AppData\\Roaming\\Claude\\claude_desktop_config.json", ".claude.json", ".cursor\\mcp.json"] {
            scan_tool_servers(a, &format!("{home}\\{f}"), u);
        }
        for d in [".vscode\\extensions", ".cursor\\extensions"] { scan_extensions(a, &format!("{home}\\{d}"), u); }
    }
    let prompt = if !aliases.is_empty() && installs.is_empty() { Some(true) } else if !installs.is_empty() { Some(false) } else { None };
    json!({
        "prompt_condition": prompt,
        "prompt_explanation": match prompt {
            Some(true) => format!("{cmd}.exe is only the Microsoft Store alias: a caller gets \"Python was not found\" or the Store opens."),
            Some(false) => "A real Python install is present.".to_string(),
            None => "Could not determine (paths not granted or no alias found; see coverage).".to_string(),
        },
        "interpreter": { "store_aliases": aliases, "installs": installs }, "users_checked": users,
    })
}

fn needed_roots(kind: &str) -> Vec<&'static str> {
    match kind {
        "macos" => vec!["/Users", "/Applications", "/Library", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/etc", "/var/log"],
        "windows" => vec!["C:\\Users", "C:\\Program Files", "C:\\Windows\\System32\\Tasks", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu"],
        _ => vec!["/home", "/etc", "/usr/bin", "/usr/local/bin", "/bin", "/snap/bin", "/usr/local/lib/systemd", "/var/spool/cron"],
    }
}

fn evaluate(args: &Value, host: &mut dyn Host) -> Result<Value, Value> {
    let bad = |m: &str| json!({ "tool": TOOL, "error": m });
    let command = args.get("command").and_then(Value::as_str).unwrap_or("python3").to_string();
    if command.is_empty() || command.len() > 32 || !command.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-')) {
        return Err(bad("command must be a bare program name, e.g. \"python3\""));
    }
    let asked: Vec<String> = match args.get("users") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(v)) => v.iter().filter_map(Value::as_str).map(String::from).collect(),
        Some(_) => return Err(bad("users must be an array of account names")),
    };
    if asked.iter().any(|u| u.is_empty() || u.contains(['/', '\\']) || u.starts_with('.')) {
        return Err(bad("users entries must be plain account names"));
    }
    let recent_days = args.get("recent_days").and_then(Value::as_u64).unwrap_or(14).min(365) as i64;
    let budget = args.get("max_entries").and_then(Value::as_u64).unwrap_or(150_000).clamp(500, 400_000) as usize;

    let (kind, version, arch) = host.os();
    let now = host.now();
    let base = command.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.').to_string();
    let mut a = Audit {
        host, base: if base.len() >= 3 { base } else { command.clone() }, command: command.clone(),
        sep: if kind == "windows" { '\\' } else { '/' },
        recent_cutoff: now - recent_days * 86_400, budget, budget_exhausted: false,
        callers: Vec::new(), denied: Vec::new(), errors: Vec::new(), files_read: 0, dirs_listed: 0,
    };
    let mut body = match kind.as_str() {
        "macos" => audit_macos(&mut a, &asked),
        "windows" => audit_windows(&mut a, &asked),
        k if k.starts_with("linux") => audit_linux(&mut a, &asked),
        _ => json!({ "prompt_condition": null, "prompt_explanation": format!("OS kind `{kind}` is not supported (is inventory.os-info granted?).") }),
    };

    // Rank: exact-name matches first, then recently changed.
    a.callers.sort_by_key(|c| (
        c["confidence"].as_str() != Some("high"),
        c["recently_changed"].as_bool() != Some(true),
    ));
    let high = a.callers.iter().filter(|c| c["confidence"].as_str() == Some("high")).count();
    let nothing_granted = a.files_read == 0 && a.dirs_listed == 0;
    let m = body.as_object_mut().expect("audit body is an object");
    m.insert("tool".into(), json!(TOOL));
    m.insert("tool_version".into(), json!(env!("CARGO_PKG_VERSION")));
    m.insert("command".into(), json!(command));
    m.insert("os".into(), json!({ "kind": kind, "version": version, "arch": arch }));
    m.insert("summary".into(), json!({
        "callers": a.callers.len(), "callers_naming_the_command": high,
        "complete": a.denied.is_empty() && !a.budget_exhausted && !nothing_granted,
    }));
    m.insert("callers".into(), Value::Array(a.callers));
    m.insert("coverage".into(), json!({
        "files_read": a.files_read, "directories_listed": a.dirs_listed,
        "nothing_granted": nothing_granted, "denied": a.denied, "errors": a.errors,
        "budget_exhausted": a.budget_exhausted,
        "grant_fs_roots": needed_roots(&kind),
        "not_covered": "process history: this lists what is configured to run the interpreter, not what ran it at a given moment",
    }));
    Ok(body)
}

fn run() -> Result<Value, Value> {
    let raw = std::env::args().next().unwrap_or_else(|| "{}".to_string());
    let raw = if raw.trim().is_empty() { "{}".to_string() } else { raw };
    let a: Value = serde_json::from_str(&raw).map_err(|e| json!({ "tool": TOOL, "error": format!("args is not valid JSON: {e}") }))?;
    if !a.is_object() {
        return Err(json!({ "tool": TOOL, "error": "args must be a JSON object: {\"command\"?:..,\"users\"?:[..]}" }));
    }
    evaluate(&a, &mut Node)
}

fn main() -> ExitCode {
    match run() { Ok(v) => { println!("{v}"); ExitCode::SUCCESS } Err(v) => { println!("{v}"); ExitCode::from(1) } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// In-memory host: path -> bytes (files) with directories derived from the keys.
    struct Fake {
        kind: &'static str,
        files: BTreeMap<String, (Vec<u8>, i64)>,
        denied: Vec<&'static str>,
    }
    impl Fake {
        fn new(kind: &'static str) -> Self { Fake { kind, files: BTreeMap::new(), denied: Vec::new() } }
        fn file(mut self, p: &str, body: &[u8]) -> Self { self.files.insert(p.into(), (body.to_vec(), 1_000)); self }
        fn recent(mut self, p: &str, body: &[u8]) -> Self { self.files.insert(p.into(), (body.to_vec(), 9_999_000)); self }
        fn is_denied(&self, p: &str) -> bool { self.denied.iter().any(|d| p == *d || p.starts_with(&format!("{d}/"))) }
        fn is_dir(&self, p: &str) -> bool { let pre = format!("{}/", p.trim_end_matches('/')); self.files.keys().any(|k| k.starts_with(&pre)) }
    }
    impl Host for Fake {
        fn os(&mut self) -> (String, String, String) { (self.kind.into(), "15.0".into(), "aarch64".into()) }
        fn now(&self) -> i64 { 10_000_000 }
        fn stat(&mut self, p: &str) -> Result<Stat, FsErr> {
            if self.is_denied(p) { return Err(FsErr::Denied); }
            if let Some((b, m)) = self.files.get(p) { return Ok(Stat { is_dir: false, size: b.len() as u64, mtime: *m }); }
            if self.is_dir(p) { return Ok(Stat { is_dir: true, size: 0, mtime: 1_000 }); }
            Err(FsErr::NotFound)
        }
        fn read(&mut self, p: &str, max: u64) -> Result<Vec<u8>, FsErr> {
            if self.is_denied(p) { return Err(FsErr::Denied); }
            match self.files.get(p) {
                Some((b, _)) if b.len() as u64 > max => Err(FsErr::TooLarge),
                Some((b, _)) => Ok(b.clone()),
                None => Err(FsErr::NotFound),
            }
        }
        fn list(&mut self, d: &str) -> Result<Vec<Entry>, FsErr> {
            if self.is_denied(d) { return Err(FsErr::Denied); }
            if !self.is_dir(d) { return Err(FsErr::NotFound); }
            let pre = format!("{}/", d.trim_end_matches('/'));
            let mut names: BTreeMap<String, bool> = BTreeMap::new();
            for k in self.files.keys().filter(|k| k.starts_with(&pre)) {
                let rest = &k[pre.len()..];
                match rest.split_once('/') { Some((dir, _)) => { names.insert(dir.into(), true); } None => { names.insert(rest.into(), false); } }
            }
            Ok(names.into_iter().map(|(name, is_dir)| Entry { name, is_dir, is_symlink: false }).collect())
        }
    }

    const XML_PLIST: &[u8] = b"<?xml version=\"1.0\"?><plist><dict><key>Label</key><string>com.acme.updater</string>\
<key>ProgramArguments</key><array><string>/usr/bin/python3</string><string>/opt/acme/update.py</string></array></dict></plist>";

    fn stock_mac() -> Fake {
        Fake::new("macos")
            .file("/usr/bin/python3", b"\xcf\xfa\xed\xfe stub")
            .file("/Applications/Safari.app/Contents/Info.plist", b"<plist/>")
            .file("/Users/jen/.zshrc", b"export PATH=$PATH:/x\n# python3 in a comment\n")
    }

    fn kinds(v: &Value) -> Vec<String> {
        v["callers"].as_array().unwrap().iter().map(|c| c["kind"].as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn stock_mac_without_tools_is_a_prompt_condition() {
        let v = evaluate(&json!({}), &mut stock_mac()).unwrap();
        assert_eq!(v["prompt_condition"], json!(true));
        assert_eq!(v["interpreter"]["developer_tools_present"], json!(false));
        assert_eq!(v["users_checked"], json!(["jen"]));
        assert_eq!(v["callers"], json!([]), "a comment is not a caller");
        assert_eq!(v["summary"]["complete"], json!(true));
    }

    #[test]
    fn installed_tools_clear_the_prompt_condition() {
        let mut h = stock_mac().file("/Library/Developer/CommandLineTools/usr/bin/python3", b"real");
        assert_eq!(evaluate(&json!({}), &mut h).unwrap()["prompt_condition"], json!(false));
    }

    #[test]
    fn launchd_job_naming_the_command_is_a_high_confidence_caller() {
        let mut h = stock_mac().recent("/Users/jen/Library/LaunchAgents/com.acme.updater.plist", XML_PLIST);
        let v = evaluate(&json!({}), &mut h).unwrap();
        let c = &v["callers"][0];
        assert_eq!(c["kind"], "launchd-job");
        assert_eq!(c["confidence"], "high");
        assert_eq!(c["user"], "jen");
        assert_eq!(c["recently_changed"], json!(true));
        assert!(c["evidence"].as_str().unwrap().contains("/usr/bin/python3"));
    }

    #[test]
    fn launchd_job_running_a_python_script_is_found_through_its_shebang() {
        let plist = b"<plist><dict><key>Program</key><string>/opt/acme/agent</string></dict></plist>";
        let mut h = stock_mac()
            .file("/Library/LaunchDaemons/com.acme.agent.plist", plist)
            .file("/opt/acme/agent", b"#!/usr/bin/env python3\nprint(1)\n");
        let v = evaluate(&json!({}), &mut h).unwrap();
        assert_eq!(kinds(&v), vec!["launchd-job"]);
        assert!(v["callers"][0]["evidence"].as_str().unwrap().contains("env python3"));
    }

    #[test]
    fn binary_plist_strings_are_searched() {
        let mut b = b"bplist00\xd1\x01\x02".to_vec();
        b.extend_from_slice(b"_\x10\x10/usr/bin/python3\x08\x0b");
        assert!(plist_strings(&b).iter().any(|s| s.contains("/usr/bin/python3")));
        let mut h = stock_mac().file("/Library/LaunchAgents/com.bin.plist", &b);
        assert_eq!(kinds(&evaluate(&json!({}), &mut h).unwrap()), vec!["launchd-job"]);
    }

    #[test]
    fn profile_lines_helpers_tool_servers_and_extensions_are_callers() {
        let cfg = br#"{"mcpServers":{"files":{"command":"python3","args":["-m","srv","--key","SECRETSECRETSECRETSECRETSECRETSECRET12"]},"web":{"command":"node","args":[]},"aws":{"command":"/opt/homebrew/bin/uvx","args":["x"]}}}"#;
        let mut h = stock_mac()
            .file("/Users/jen/.zprofile", b"alias py='python3 -q'\n")
            .file("/Users/jen/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.x.json", br#"{"name":"com.x","path":"/opt/x/host"}"#)
            .file("/opt/x/host", b"#!/usr/bin/python3\n")
            .file("/Users/jen/Library/Application Support/Claude/claude_desktop_config.json", cfg)
            .file("/Users/jen/.vscode/extensions/ms-python.python-2026.1/package.json", b"{}");
        let v = evaluate(&json!({}), &mut h).unwrap();
        let k = kinds(&v);
        for want in ["shell-profile", "browser-helper", "assistant-tool-server", "editor-extension"] {
            assert!(k.iter().any(|x| x == want), "missing {want} in {k:?}");
        }
        let servers: Vec<&Value> = v["callers"].as_array().unwrap().iter().filter(|c| c["kind"] == "assistant-tool-server").collect();
        assert_eq!(servers.len(), 2, "python3 and uvx, not node");
        assert!(!v.to_string().contains("SECRETSECRET"), "args never leave the node");
        // exact-name matches sort ahead of weak ones
        assert_eq!(v["callers"][0]["confidence"], "high");
    }

    #[test]
    fn apps_with_scripts_and_no_interpreter_are_suspects() {
        let mut h = stock_mac()
            .file("/Applications/Acme.app/Contents/Resources/helper.py", b"print(1)")
            .file("/Applications/Own.app/Contents/Resources/x.py", b"print(1)")
            .file("/Applications/Own.app/Contents/Frameworks/Python.framework/Versions/3.12/Python", b"bin");
        let v = evaluate(&json!({}), &mut h).unwrap();
        let apps = v["apps"].as_array().unwrap();
        let get = |n: &str| apps.iter().find(|a| a["app"].as_str().unwrap().contains(n)).unwrap().clone();
        assert_eq!(get("Acme")["suspect"], json!(true));
        assert_eq!(get("Own")["suspect"], json!(false));
        assert!(!apps.iter().any(|a| a["app"].as_str().unwrap().contains("Safari")));
    }

    #[test]
    fn denied_paths_make_the_run_incomplete_never_clean() {
        let mut h = stock_mac();
        h.denied = vec!["/Users", "/Library", "/Applications", "/usr/bin", "/etc", "/var/log"];
        let v = evaluate(&json!({ "users": ["jen"] }), &mut h).unwrap();
        assert_eq!(v["summary"]["complete"], json!(false));
        assert_eq!(v["prompt_condition"], Value::Null);
        assert_eq!(v["coverage"]["nothing_granted"], json!(true));
        assert!(!v["coverage"]["denied"].as_array().unwrap().is_empty());
    }

    #[test]
    fn install_history_is_parsed_newest_first() {
        let p = b"<plist><array><dict><key>date</key><date>2026-11-01T10:00:00Z</date><key>displayName</key><string>macOS 27.1</string><key>processName</key><string>softwareupdated</string></dict>\
<dict><key>date</key><date>2026-12-01T10:00:00Z</date><key>displayName</key><string>Command Line Tools for Xcode</string><key>processName</key><string>softwareupdated</string></dict></array></plist>";
        let mut h = stock_mac().file("/Library/Receipts/InstallHistory.plist", p);
        let v = evaluate(&json!({}), &mut h).unwrap();
        assert_eq!(v["install_history"][0]["name"], "Command Line Tools for Xcode");
        assert_eq!(v["install_history"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn linux_and_windows_paths() {
        let mut l = Fake::new("linux-debian")
            .file("/etc/cron.d/backup", b"0 3 * * * root python3 /opt/backup.py\n")
            .file("/home/sam/.bashrc", b"export X=1\n");
        let v = evaluate(&json!({}), &mut l).unwrap();
        assert_eq!(kinds(&v), vec!["cron"]);
        assert_eq!(v["prompt_condition"], json!(true), "no python3 anywhere");

        let mut w = Fake::new("windows");
        w.files.insert("C:\\Users/sam/x".into(), (vec![], 0)); // gives the fake a C:\Users directory
        let v = evaluate(&json!({ "users": ["sam"] }), &mut w).unwrap();
        assert_eq!(v["os"]["kind"], "windows");
        assert!(v["coverage"]["grant_fs_roots"].as_array().unwrap().iter().any(|r| r == "C:\\Users"));
    }

    #[test]
    fn bad_args_are_rejected_and_secrets_redacted() {
        assert!(evaluate(&json!({ "command": "../../bin/sh" }), &mut stock_mac()).is_err());
        assert!(evaluate(&json!({ "users": ["../root"] }), &mut stock_mac()).is_err());
        assert_eq!(redact("export K=abcdefghijklmnopqrstuvwxyz0123456789 python3"), "export K=<redacted> python3");
        assert_eq!(redact("/usr/local/bin/python3 -m x"), "/usr/local/bin/python3 -m x");
        assert!(contains_ci(&squash_utf16(&"<Command>Python3.exe</Command>".encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>().repeat(4)), b"python3"));
    }
}

/// Smoke test against the machine running the tests: `cargo test -- --ignored --nocapture live`.
#[cfg(test)]
mod live {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    struct Real;
    fn e(err: std::io::Error) -> FsErr {
        match err.kind() {
            std::io::ErrorKind::NotFound => FsErr::NotFound,
            std::io::ErrorKind::PermissionDenied => FsErr::Denied,
            _ => FsErr::Other(err.to_string()),
        }
    }
    impl Host for Real {
        fn os(&mut self) -> (String, String, String) {
            (if cfg!(target_os = "macos") { "macos" } else { "linux-debian" }.into(), "live".into(), std::env::consts::ARCH.into())
        }
        fn now(&self) -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 }
        fn stat(&mut self, p: &str) -> Result<Stat, FsErr> {
            std::fs::metadata(p).map(|m| Stat { is_dir: m.is_dir(), size: m.len(), mtime: m.mtime() }).map_err(e)
        }
        fn read(&mut self, p: &str, max: u64) -> Result<Vec<u8>, FsErr> {
            if std::fs::metadata(p).map_err(e)?.len() > max { return Err(FsErr::TooLarge); }
            std::fs::read(p).map_err(e)
        }
        fn list(&mut self, d: &str) -> Result<Vec<Entry>, FsErr> {
            Ok(std::fs::read_dir(d).map_err(e)?.flatten().map(|x| {
                let t = x.file_type().ok();
                Entry { name: x.file_name().to_string_lossy().into_owned(), is_dir: x.path().is_dir(), is_symlink: t.map(|t| t.is_symlink()).unwrap_or(false) }
            }).collect())
        }
    }

    #[test]
    #[ignore]
    fn live_host() {
        let v = evaluate(&json!({}), &mut Real).unwrap();
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        assert_eq!(v["tool"], TOOL);
    }
}
