//! Shared core of the read-only host-inventory tools: `autostart-inventory`,
//! `scheduled-job-inventory`, `shell-profile-inventory`, `native-host-inventory`,
//! `mcp-server-inventory`, `editor-extension-inventory`, `app-inventory`,
//! `install-history` and `interpreter-check`.
//!
//! Each tool includes this file (`#[path = "../../_hostscan/hostscan.rs"]`) and adds
//! only its own collector. What lives here is what must behave the same in all of
//! them:
//!   - the host seam (`Host`), so collectors run against fakes in unit tests;
//!   - the common args: `users`, `match`, `recent_days`, `limit`, `offset`,
//!     `max_entries`;
//!   - coverage: every refused path is recorded and `summary.complete` goes false,
//!     so an under-granted run never reads as "nothing found";
//!   - the result envelope, kept under the node's 64 KiB stdout capture by paging.
#![allow(dead_code)]
use std::process::ExitCode;

use serde_json::{json, Map, Value};

wit_bindgen::generate!({ path: "../_hostscan/wit", world: "host-read", generate_all });
use self::synapse::host::fs as hostfs;
use self::synapse::host::inventory::{self, OsKind};

pub const SMALL: u64 = 1024 * 1024; // plists, json, profiles, unit files
pub const LARGE: u64 = 32 * 1024 * 1024; // install history, big assistant configs
const SCRIPT_MAX: u64 = 256 * 1024; // a program larger than this is not read for a `#!` line
const OUT_CAP: usize = 56_000; // node captures 64 KiB of stdout
const MAX_DENIED: usize = 40;
const MAX_ERRORS: usize = 20;

// ---- host seam (node providers in production, fakes in tests) ----

#[derive(Debug, Clone, PartialEq)]
pub enum FsErr {
    Denied,
    NotFound,
    TooLarge,
    Other(String),
}

#[derive(Debug, Clone)]
pub struct Stat {
    pub is_dir: bool,
    pub size: u64,
    pub mtime: i64,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
}

pub trait Host {
    /// (kind, version, arch).
    fn os(&mut self) -> (String, String, String);
    fn stat(&mut self, path: &str) -> Result<Stat, FsErr>;
    fn read(&mut self, path: &str, max: u64) -> Result<Vec<u8>, FsErr>;
    fn list(&mut self, dir: &str) -> Result<Vec<Entry>, FsErr>;
    fn now(&self) -> i64;
}

pub struct Node;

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

// ---- scan state: args, budget, coverage ----

pub struct Scan<'a> {
    pub host: &'a mut dyn Host,
    /// `macos` | `linux` | `windows` | `other`.
    pub family: &'static str,
    pub os: (String, String, String),
    pub sep: char,
    pub now: i64,
    pub recent_cutoff: i64,
    /// Lower-cased `match` terms; empty means "return everything".
    pub terms: Vec<String>,
    pub users_asked: Vec<String>,
    pub users_checked: Vec<String>,
    pub limit: usize,
    pub offset: usize,
    budget: usize,
    budget_exhausted: bool,
    denied: Vec<String>,
    denied_count: usize,
    errors: Vec<String>,
    ok_calls: usize,
    files_read: usize,
    dirs_listed: usize,
}

fn str_list(args: &Value, key: &str) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(v)) => v.iter()
            .map(|x| x.as_str().map(String::from).ok_or_else(|| format!("{key} entries must be strings")))
            .collect(),
        Some(_) => Err(format!("{key} must be an array of strings")),
    }
}

impl<'a> Scan<'a> {
    pub fn new(args: &Value, host: &'a mut dyn Host, default_limit: usize) -> Result<Scan<'a>, String> {
        let users = str_list(args, "users")?;
        if users.iter().any(|u| u.is_empty() || u.contains(['/', '\\']) || u.starts_with('.')) {
            return Err("users entries must be plain account names".into());
        }
        let terms: Vec<String> = str_list(args, "match")?.into_iter().map(|t| t.to_lowercase()).collect();
        if terms.len() > 16 || terms.iter().any(|t| t.len() < 2 || t.len() > 64) {
            return Err("match takes up to 16 terms of 2-64 characters".into());
        }
        let recent_days = args.get("recent_days").and_then(Value::as_u64).unwrap_or(14).min(3650) as i64;
        let limit = args.get("limit").and_then(Value::as_u64).map(|n| n.clamp(1, 1000) as usize).unwrap_or(default_limit);
        let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
        let budget = args.get("max_entries").and_then(Value::as_u64).unwrap_or(150_000).clamp(500, 400_000) as usize;
        let os = host.os();
        let family = match os.0.as_str() {
            "macos" => "macos",
            "windows" => "windows",
            k if k.starts_with("linux") => "linux",
            _ => "other",
        };
        let now = host.now();
        Ok(Scan {
            host, family, os, sep: if family == "windows" { '\\' } else { '/' }, now,
            recent_cutoff: now - recent_days * 86_400, terms, users_asked: users, users_checked: Vec::new(),
            limit, offset, budget, budget_exhausted: false, denied: Vec::new(), denied_count: 0,
            errors: Vec::new(), ok_calls: 0, files_read: 0, dirs_listed: 0,
        })
    }

    pub fn join(&self, a: &str, b: &str) -> String {
        if a.ends_with(self.sep) { format!("{a}{b}") } else { format!("{a}{}{b}", self.sep) }
    }

    fn note<T>(&mut self, path: &str, r: Result<T, FsErr>) -> Option<T> {
        match r {
            Ok(v) => { self.ok_calls += 1; Some(v) }
            Err(FsErr::NotFound) => { self.ok_calls += 1; None }
            Err(FsErr::Denied) => {
                self.denied_count += 1;
                if self.denied.len() < MAX_DENIED && !self.denied.iter().any(|d| d == path) {
                    self.denied.push(path.to_string());
                }
                None
            }
            Err(FsErr::TooLarge) => { self.error(format!("{path}: larger than the read cap, skipped")); None }
            Err(FsErr::Other(m)) => { self.error(format!("{path}: {}", clip(&m, 100))); None }
        }
    }
    pub fn error(&mut self, m: String) {
        if self.errors.len() < MAX_ERRORS { self.errors.push(m); }
    }
    pub fn stat(&mut self, path: &str) -> Option<Stat> {
        let r = self.host.stat(path);
        self.note(path, r)
    }
    pub fn read(&mut self, path: &str, max: u64) -> Option<Vec<u8>> {
        let r = self.host.read(path, max);
        let v = self.note(path, r);
        if v.is_some() { self.files_read += 1; }
        v
    }
    pub fn read_text(&mut self, path: &str, max: u64) -> Option<String> {
        self.read(path, max).map(|b| String::from_utf8_lossy(&squash_utf16(&b)).into_owned())
    }
    pub fn list(&mut self, dir: &str) -> Option<Vec<Entry>> {
        if self.budget == 0 { self.budget_exhausted = true; return None; }
        let r = self.host.list(dir);
        let mut v = self.note(dir, r)?;
        self.dirs_listed += 1;
        self.budget = self.budget.saturating_sub(v.len().max(1));
        v.sort_by(|a, b| a.name.cmp(&b.name));
        Some(v)
    }
    /// `Some(true|false)`, or `None` when the path could not be checked (recorded).
    pub fn exists(&mut self, path: &str) -> Option<bool> {
        match self.host.stat(path) {
            Ok(_) => { self.ok_calls += 1; Some(true) }
            Err(FsErr::NotFound) => { self.ok_calls += 1; Some(false) }
            Err(e) => { self.note::<()>(path, Err(e)); None }
        }
    }
    /// The `#!` line of `program`, if it is a script. A program outside the granted
    /// roots is not a coverage gap of the inventory itself, so a refusal here is
    /// reported on the item (`None` in `.1`) and not in `coverage.denied`.
    pub fn interpreter_of(&mut self, program: &str) -> (Option<String>, Option<bool>) {
        if program.is_empty() { return (None, None); }
        let st = match self.host.stat(program) {
            Ok(s) => s,
            Err(FsErr::NotFound) => return (None, Some(false)),
            Err(_) => return (None, None),
        };
        if st.is_dir || st.size < 3 || st.size > SCRIPT_MAX { return (None, Some(true)); }
        match self.host.read(program, SCRIPT_MAX) {
            Ok(b) if b.starts_with(b"#!") => {
                let line = String::from_utf8_lossy(b.split(|c| *c == b'\n').next().unwrap_or(&[])).into_owned();
                (Some(clip(line.trim_start_matches("#!").trim(), 120)), Some(true))
            }
            Ok(_) => (None, Some(true)),
            Err(_) => (None, None),
        }
    }
    /// With no `match` terms every item is kept. With terms, an item is kept when
    /// any haystack contains a term (case-insensitive); the term is reported.
    pub fn keep(&self, hays: &[&str]) -> Option<Value> {
        if self.terms.is_empty() { return Some(Value::Null); }
        let lower: Vec<String> = hays.iter().map(|h| h.to_lowercase()).collect();
        self.terms.iter().find(|t| lower.iter().any(|h| h.contains(t.as_str()))).map(|t| json!(t))
    }
    /// Add `mtime_unix` and `recently_changed` for `path` to an item.
    pub fn stamp(&mut self, item: &mut Value, path: &str) {
        let mtime = self.host.stat(path).ok().map(|s| s.mtime);
        item["mtime_unix"] = json!(mtime);
        item["recently_changed"] = json!(mtime.map(|m| m >= self.recent_cutoff));
    }
    /// (account, home directory) for every user asked for, or every home found.
    pub fn homes(&mut self) -> Vec<(String, String)> {
        let root = match self.family { "macos" => "/Users", "windows" => "C:\\Users", _ => "/home" };
        let names: Vec<String> = if !self.users_asked.is_empty() { self.users_asked.clone() } else {
            let skip = ["Shared", "Guest", "Public", "Default", "Default User", "All Users", "lost+found"];
            self.list(root).unwrap_or_default().into_iter()
                .filter(|e| e.is_dir && !e.is_symlink && !e.name.starts_with('.') && !skip.contains(&e.name.as_str()))
                .map(|e| e.name).take(24).collect()
        };
        self.users_checked = names.clone();
        names.into_iter().map(|u| { let h = self.join(root, &u); (u, h) }).collect()
    }

    /// Build the result. `items` are paged (`limit`/`offset`) and trimmed to fit the
    /// node's stdout capture; `extra` is merged at the top level.
    pub fn finish(self, tool: &str, version: &str, items: Vec<Value>, extra: Value, roots: &[&str], not_covered: &[&str]) -> Value {
        let total = items.len();
        let mut page: Vec<Value> = items.into_iter().skip(self.offset).take(self.limit).collect();
        let nothing_granted = self.ok_calls == 0 && self.denied_count > 0;
        let complete = self.denied_count == 0 && self.errors.is_empty() && !self.budget_exhausted && self.family != "other";
        let build = |page: &Vec<Value>| -> Value {
            let end = self.offset + page.len();
            let mut m = Map::new();
            m.insert("tool".into(), json!(tool));
            m.insert("tool_version".into(), json!(version));
            m.insert("os".into(), json!({ "kind": self.os.0, "version": self.os.1, "arch": self.os.2 }));
            m.insert("summary".into(), json!({
                "total": total, "returned": page.len(),
                "next_offset": if end < total { json!(end) } else { Value::Null },
                "matched_on": if self.terms.is_empty() { Value::Null } else { json!(self.terms) },
                "complete": complete,
            }));
            if let Value::Object(x) = &extra { for (k, v) in x { m.insert(k.clone(), v.clone()); } }
            m.insert("users_checked".into(), json!(self.users_checked));
            m.insert("items".into(), json!(page));
            m.insert("coverage".into(), json!({
                "files_read": self.files_read, "directories_listed": self.dirs_listed,
                "nothing_granted": nothing_granted,
                "denied": self.denied, "denied_count": self.denied_count, "errors": self.errors,
                "budget_exhausted": self.budget_exhausted,
                "os_supported": self.family != "other",
                "grant_fs_roots": roots, "not_covered": not_covered,
            }));
            Value::Object(m)
        };
        let mut doc = build(&page);
        while doc.to_string().len() > OUT_CAP && !page.is_empty() {
            let drop = (page.len() / 8).max(1);
            page.truncate(page.len() - drop);
            doc = build(&page);
        }
        doc
    }
}

/// Entry point shared by every tool: args arrive as one JSON object in argv[0].
pub fn main_with(tool: &str, eval: fn(&Value, &mut dyn Host) -> Result<Value, String>) -> ExitCode {
    let raw = std::env::args().next().unwrap_or_default();
    let raw = if raw.trim().is_empty() { "{}".to_string() } else { raw };
    let out = serde_json::from_str::<Value>(&raw)
        .map_err(|e| format!("args is not valid JSON: {e}"))
        .and_then(|a| if a.is_object() { Ok(a) } else { Err("args must be a JSON object".to_string()) })
        .and_then(|a| eval(&a, &mut Node));
    match out {
        Ok(v) => { println!("{v}"); ExitCode::SUCCESS }
        Err(m) => { println!("{}", json!({ "tool": tool, "error": m })); ExitCode::from(1) }
    }
}

// ---- pure helpers ----

pub fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.len() >= needle.len() && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

pub fn clip(s: &str, n: usize) -> String {
    let t = s.trim();
    if t.chars().count() <= n { t.to_string() } else { format!("{}…", t.chars().take(n).collect::<String>()) }
}

pub fn basename(p: &str) -> &str { p.rsplit(['/', '\\']).next().unwrap_or(p) }

/// Mask anything token-shaped: a run of 32+ characters with no path separator or space.
pub fn redact(s: &str) -> String {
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

fn secretish(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["token", "secret", "passw", "apikey", "api-key", "api_key", "credential", "auth", "bearer"].iter().any(|k| n.contains(k))
        || n.ends_with("key") || n.ends_with("_pat")
}

/// A command line safe to return: the value after a secret-looking flag, and the
/// value of a secret-looking `NAME=value`, are masked; long tokens are masked too.
pub fn redact_args(args: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut mask_next = false;
    for a in args {
        if mask_next { out.push("<redacted>".into()); mask_next = false; continue; }
        if let Some((k, _)) = a.split_once('=') {
            if secretish(k) { out.push(format!("{k}=<redacted>")); continue; }
        } else if a.starts_with('-') && secretish(a) {
            mask_next = true;
        }
        out.push(a.clone());
    }
    clip(&redact(&out.join(" ")), 300)
}

/// UTF-16 text (Windows task XML, .lnk) searched as ASCII: drop the NUL bytes.
pub fn squash_utf16(b: &[u8]) -> Vec<u8> {
    let nuls = b.iter().take(400).filter(|x| **x == 0).count();
    if nuls > 40 { b.iter().copied().filter(|x| *x != 0 && *x != 0xff && *x != 0xfe).collect() } else { b.to_vec() }
}

/// First `key=value` in INI-style text (systemd units, .desktop files), optionally
/// only inside `[section]`.
pub fn ini_get(text: &str, section: Option<&str>, key: &str) -> Option<String> {
    let mut current = String::new();
    for l in text.lines() {
        let l = l.trim();
        if l.starts_with('[') && l.ends_with(']') { current = l[1..l.len() - 1].to_string(); continue; }
        if l.starts_with('#') || l.starts_with(';') { continue; }
        if section.is_some_and(|s| s != current) { continue; }
        if let Some((k, v)) = l.split_once('=') {
            if k.trim() == key { return Some(v.trim().to_string()); }
        }
    }
    None
}

/// Text between `<tag>` (attributes allowed) and `</tag>`, first occurrence.
pub fn xml_text(s: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(i) = s[from..].find(&open) {
        let at = from + i + open.len();
        let next = s[at..].chars().next()?;
        if next == '>' || next == ' ' {
            let body = at + s[at..].find('>')? + 1;
            let end = body + s[body..].find(&format!("</{tag}>"))?;
            return Some(xml_unescape(s[body..end].trim()));
        }
        from = at;
    }
    None
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

// ---- dates ----

/// Unix seconds -> `YYYY-MM-DDTHH:MM:SSZ`.
pub fn unix_to_iso(t: i64) -> String {
    let (days, rem) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Leading `YYYY-MM-DD[ T]HH:MM:SS` -> unix seconds (taken as UTC).
pub fn iso_to_unix(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' { return None; }
    let n = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse::<i64>().ok() };
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) { return None; }
    let (hh, mm, ss) = if b.len() >= 19 && b[13] == b':' && b[16] == b':' { (n(11..13)?, n(14..16)?, n(17..19)?) } else { (0, 0, 0) };
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss)
}

// ---- property lists (XML and binary) -> JSON ----

/// Parse a property list. Dates become ISO strings; binary data becomes `"<data>"`.
pub fn plist(b: &[u8]) -> Option<Value> {
    if b.starts_with(b"bplist0") { return bplist(b); }
    let s = String::from_utf8_lossy(b);
    let mut x = Xml { s: &s, i: 0 };
    let tag = x.next_tag()?;
    x.value(&tag, 0)
}

struct Xml<'s> { s: &'s str, i: usize }

impl Xml<'_> {
    /// Next element tag (`dict`, `/dict`, `true/`), skipping the prolog and `<plist>`.
    fn next_tag(&mut self) -> Option<String> {
        loop {
            let lt = self.i + self.s[self.i..].find('<')?;
            let gt = lt + self.s[lt..].find('>')?;
            let raw = &self.s[lt + 1..gt];
            self.i = gt + 1;
            if raw.starts_with('?') || raw.starts_with('!') || raw.starts_with("plist") || raw == "/plist" { continue; }
            return Some(raw.split_whitespace().collect::<Vec<_>>().join(""));
        }
    }
    fn text(&mut self, close: &str) -> Option<String> {
        let end = self.i + self.s[self.i..].find(close)?;
        let t = &self.s[self.i..end];
        self.i = end + close.len();
        Some(xml_unescape(t))
    }
    fn value(&mut self, tag: &str, depth: usize) -> Option<Value> {
        if depth > 24 { return None; }
        Some(match tag {
            "dict" => {
                let mut m = Map::new();
                loop {
                    let t = self.next_tag()?;
                    if t == "/dict" { break; }
                    if t != "key" { return None; }
                    let k = self.text("</key>")?;
                    let vt = self.next_tag()?;
                    let v = self.value(&vt, depth + 1)?;
                    m.insert(k, v);
                }
                Value::Object(m)
            }
            "array" => {
                let mut a = Vec::new();
                loop {
                    let t = self.next_tag()?;
                    if t == "/array" { break; }
                    a.push(self.value(&t, depth + 1)?);
                }
                Value::Array(a)
            }
            "string" => Value::String(self.text("</string>")?),
            "date" => Value::String(self.text("</date>")?.trim().to_string()),
            "integer" => { let t = self.text("</integer>")?; t.trim().parse::<i64>().map(|n| json!(n)).unwrap_or(Value::Null) }
            "real" => { let t = self.text("</real>")?; t.trim().parse::<f64>().map(|n| json!(n)).unwrap_or(Value::Null) }
            "data" => { self.text("</data>")?; json!("<data>") }
            "true/" => Value::Bool(true),
            "false/" => Value::Bool(false),
            "dict/" => json!({}),
            "array/" => json!([]),
            "string/" => json!(""),
            _ => return None,
        })
    }
}

struct Bp<'b> { b: &'b [u8], table: usize, off_size: usize, ref_size: usize, num: usize, left: usize }

fn be(b: &[u8]) -> u64 { b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)) }

fn bplist(b: &[u8]) -> Option<Value> {
    if b.len() < 40 { return None; }
    let t = &b[b.len() - 32..];
    let (off_size, ref_size) = (t[6] as usize, t[7] as usize);
    let (num, top, table) = (be(&t[8..16]) as usize, be(&t[16..24]) as usize, be(&t[24..32]) as usize);
    if !(1..=8).contains(&off_size) || !(1..=8).contains(&ref_size) || num > 2_000_000 { return None; }
    if table.checked_add(num.checked_mul(off_size)?)? > b.len() { return None; }
    let mut p = Bp { b, table, off_size, ref_size, num, left: 200_000 };
    p.obj(top, 0)
}

impl Bp<'_> {
    /// (count, offset of the payload) for a marker whose low nibble may defer to an int.
    fn count(&self, at: usize) -> Option<(usize, usize)> {
        let lo = (self.b.get(at)? & 0x0f) as usize;
        if lo != 0x0f { return Some((lo, at + 1)); }
        let m = *self.b.get(at + 1)?;
        if m >> 4 != 0x1 { return None; }
        let n = 1usize << (m & 0x0f);
        Some((be(self.b.get(at + 2..at + 2 + n)?) as usize, at + 2 + n))
    }
    fn obj(&mut self, idx: usize, depth: usize) -> Option<Value> {
        if depth > 24 || idx >= self.num || self.left == 0 { return None; }
        self.left -= 1;
        let e = self.table + idx * self.off_size;
        let at = be(self.b.get(e..e + self.off_size)?) as usize;
        let marker = *self.b.get(at)?;
        let lo = marker & 0x0f;
        Some(match marker >> 4 {
            0x0 => match lo { 8 => Value::Bool(false), 9 => Value::Bool(true), _ => Value::Null },
            0x1 => {
                let n = 1usize << lo;
                let raw = self.b.get(at + 1..at + 1 + n)?;
                json!(be(&raw[raw.len().saturating_sub(8)..]) as i64)
            }
            0x2 => {
                let n = 1usize << lo;
                let raw = self.b.get(at + 1..at + 1 + n)?;
                match n { 4 => json!(f64::from(f32::from_bits(be(raw) as u32))), 8 => json!(f64::from_bits(be(raw))), _ => Value::Null }
            }
            0x3 => {
                let secs = f64::from_bits(be(self.b.get(at + 1..at + 9)?));
                json!(unix_to_iso(secs as i64 + 978_307_200))
            }
            0x4 => json!("<data>"),
            0x5 => {
                let (n, p) = self.count(at)?;
                Value::String(String::from_utf8_lossy(self.b.get(p..p.checked_add(n)?)?).into_owned())
            }
            0x6 => {
                let (n, p) = self.count(at)?;
                let raw = self.b.get(p..p.checked_add(n.checked_mul(2)?)?)?;
                let units: Vec<u16> = raw.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                Value::String(String::from_utf16_lossy(&units))
            }
            0xA => {
                let (n, p) = self.count(at)?;
                let mut a = Vec::new();
                for i in 0..n {
                    let r = be(self.b.get(p + i * self.ref_size..p + (i + 1) * self.ref_size)?) as usize;
                    a.push(self.obj(r, depth + 1)?);
                }
                Value::Array(a)
            }
            0xD => {
                let (n, p) = self.count(at)?;
                let mut m = Map::new();
                for i in 0..n {
                    let kr = be(self.b.get(p + i * self.ref_size..p + (i + 1) * self.ref_size)?) as usize;
                    let vp = p + (n + i) * self.ref_size;
                    let vr = be(self.b.get(vp..vp + self.ref_size)?) as usize;
                    if let Some(Value::String(k)) = self.obj(kr, depth + 1) {
                        m.insert(k, self.obj(vr, depth + 1)?);
                    }
                }
                Value::Object(m)
            }
            _ => Value::Null,
        })
    }
}

// ---- test support ----

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::collections::BTreeMap;

    /// In-memory host: path -> (bytes, mtime), directories derived from the keys.
    pub struct Fake {
        pub kind: &'static str,
        pub files: BTreeMap<String, (Vec<u8>, i64)>,
        pub denied: Vec<&'static str>,
    }
    pub const NOW: i64 = 10_000_000;
    impl Fake {
        pub fn new(kind: &'static str) -> Self { Fake { kind, files: BTreeMap::new(), denied: Vec::new() } }
        pub fn file(mut self, p: &str, body: &[u8]) -> Self { self.files.insert(p.into(), (body.to_vec(), 1_000)); self }
        pub fn recent(mut self, p: &str, body: &[u8]) -> Self { self.files.insert(p.into(), (body.to_vec(), NOW - 1_000)); self }
        pub fn deny(mut self, roots: &[&'static str]) -> Self { self.denied = roots.to_vec(); self }
        fn sep(&self) -> char { if self.kind == "windows" { '\\' } else { '/' } }
        fn is_denied(&self, p: &str) -> bool { self.denied.iter().any(|d| p == *d || p.starts_with(&format!("{d}{}", self.sep()))) }
        fn prefix(&self, p: &str) -> String { format!("{}{}", p.trim_end_matches(self.sep()), self.sep()) }
        fn is_dir(&self, p: &str) -> bool { let pre = self.prefix(p); self.files.keys().any(|k| k.starts_with(&pre)) }
    }
    impl Host for Fake {
        fn os(&mut self) -> (String, String, String) { (self.kind.into(), "1.0".into(), "aarch64".into()) }
        fn now(&self) -> i64 { NOW }
        fn stat(&mut self, p: &str) -> Result<Stat, FsErr> {
            if self.is_denied(p) { return Err(FsErr::Denied); }
            if let Some((b, m)) = self.files.get(p) { return Ok(Stat { is_dir: false, size: b.len() as u64, mtime: *m }); }
            if self.is_dir(p) {
                // A directory is as new as the newest file under it.
                let pre = self.prefix(p);
                let mtime = self.files.iter().filter(|(k, _)| k.starts_with(&pre)).map(|(_, (_, m))| *m).max().unwrap_or(1_000);
                return Ok(Stat { is_dir: true, size: 0, mtime });
            }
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
            let (pre, sep) = (self.prefix(d), self.sep());
            let mut names: BTreeMap<String, bool> = BTreeMap::new();
            for k in self.files.keys().filter(|k| k.starts_with(&pre)) {
                let rest = &k[pre.len()..];
                match rest.split_once(sep) { Some((dir, _)) => { names.insert(dir.into(), true); } None => { names.insert(rest.into(), false); } }
            }
            Ok(names.into_iter().map(|(name, is_dir)| Entry { name, is_dir, is_symlink: false }).collect())
        }
    }

    /// The host the tests are running on, for `cargo test -- --ignored live`.
    pub struct Real;
    fn e(err: std::io::Error) -> FsErr {
        match err.kind() {
            std::io::ErrorKind::NotFound => FsErr::NotFound,
            _ => FsErr::Other(err.to_string()),
        }
    }
    impl Host for Real {
        fn os(&mut self) -> (String, String, String) {
            (if cfg!(target_os = "macos") { "macos" } else { "linux-debian" }.into(), "live".into(), std::env::consts::ARCH.into())
        }
        fn now(&self) -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 }
        fn stat(&mut self, p: &str) -> Result<Stat, FsErr> {
            use std::time::UNIX_EPOCH;
            std::fs::metadata(p).map(|m| Stat {
                is_dir: m.is_dir(), size: m.len(),
                mtime: m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0),
            }).map_err(e)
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

    /// Tests of the shared core, run from every tool that includes it.
    #[test]
    fn shared_core() {
        let xml = br#"<?xml version="1.0"?><!DOCTYPE plist><plist version="1.0"><dict><key>Label</key><string>a&amp;b</string>
<key>ProgramArguments</key><array><string>/bin/x</string><string>-v</string></array><key>RunAtLoad</key><true/>
<key>StartInterval</key><integer>300</integer><key>When</key><date>2026-12-01T10:00:00Z</date></dict></plist>"#;
        let v = plist(xml).unwrap();
        assert_eq!(v["Label"], "a&b");
        assert_eq!(v["ProgramArguments"][1], "-v");
        assert_eq!(v["RunAtLoad"], json!(true));
        assert_eq!(v["StartInterval"], json!(300));
        // `plutil -convert binary1` of {Label: com.x, ProgramArguments: [/usr/bin/python3, -m], RunAtLoad: true}
        let bin: &[u8] = &[
            0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0xd3, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x55, 0x4c, 0x61, 0x62, 0x65,
            0x6c, 0x5f, 0x10, 0x10, 0x50, 0x72, 0x6f, 0x67, 0x72, 0x61, 0x6d, 0x41, 0x72, 0x67, 0x75, 0x6d, 0x65, 0x6e, 0x74, 0x73,
            0x59, 0x52, 0x75, 0x6e, 0x41, 0x74, 0x4c, 0x6f, 0x61, 0x64, 0x55, 0x63, 0x6f, 0x6d, 0x2e, 0x78, 0xa2, 0x06, 0x07, 0x5f,
            0x10, 0x10, 0x2f, 0x75, 0x73, 0x72, 0x2f, 0x62, 0x69, 0x6e, 0x2f, 0x70, 0x79, 0x74, 0x68, 0x6f, 0x6e, 0x33, 0x52, 0x2d,
            0x6d, 0x09, 0x08, 0x0f, 0x15, 0x28, 0x32, 0x38, 0x3b, 0x4e, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x52,
        ];
        let v = plist(bin).unwrap();
        assert_eq!(v["Label"], "com.x");
        assert_eq!(v["ProgramArguments"], json!(["/usr/bin/python3", "-m"]));
        assert_eq!(v["RunAtLoad"], json!(true));

        assert_eq!(unix_to_iso(1_796_119_200), "2026-12-01T10:00:00Z");
        assert_eq!(iso_to_unix("2026-12-01T10:00:00Z"), Some(1_796_119_200));
        assert_eq!(iso_to_unix("2026-12-01 10:00:00 install"), Some(1_796_119_200));
        assert_eq!(redact("K=abcdefghijklmnopqrstuvwxyz0123456789 x"), "K=<redacted> x");
        let args: Vec<String> = ["/bin/x", "--token", "hunter2", "API_KEY=abc", "--port", "80"].iter().map(|s| s.to_string()).collect();
        assert_eq!(redact_args(&args), "/bin/x --token <redacted> API_KEY=<redacted> --port 80");
        assert_eq!(ini_get("[Unit]\nX=1\n[Service]\nExecStart=/bin/a b\n", Some("Service"), "ExecStart").as_deref(), Some("/bin/a b"));
        assert_eq!(xml_text("<Exec><Command>a &amp; b</Command></Exec>", "Command").as_deref(), Some("a & b"));

        // paging, the match filter, and refusals never reading as clean
        let mut h = Fake::new("macos").file("/Users/jen/x", b"1").deny(&["/Library"]);
        let mut s = Scan::new(&json!({ "match": ["PyThon"], "limit": 2 }), &mut h, 100).unwrap();
        assert_eq!(s.keep(&["/usr/bin/python3"]), Some(json!("python")));
        assert_eq!(s.keep(&["/bin/sh"]), None);
        assert_eq!(s.homes(), vec![("jen".to_string(), "/Users/jen".to_string())]);
        assert!(s.list("/Library/LaunchAgents").is_none());
        let v = s.finish("t", "0", vec![json!(1), json!(2), json!(3)], json!({}), &["/Library"], &[]);
        assert_eq!(v["summary"]["total"], 3);
        assert_eq!(v["summary"]["returned"], 2);
        assert_eq!(v["summary"]["next_offset"], 2);
        assert_eq!(v["summary"]["complete"], json!(false));
        assert_eq!(v["coverage"]["denied"], json!(["/Library/LaunchAgents"]));
        assert!(Scan::new(&json!({ "users": ["../root"] }), &mut Fake::new("macos"), 10).is_err());

        let big: Vec<Value> = (0..900).map(|i| json!({ "i": i, "pad": "x".repeat(200) })).collect();
        let mut h = Fake::new("linux-debian");
        let v = Scan::new(&json!({ "limit": 1000 }), &mut h, 100).unwrap().finish("t", "0", big, json!({}), &[], &[]);
        assert!(v.to_string().len() <= OUT_CAP);
        assert_eq!(v["summary"]["next_offset"], v["summary"]["returned"]);
    }
}
