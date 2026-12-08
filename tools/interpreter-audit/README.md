# interpreter-audit

Finds what on a node is **configured to run an interpreter** (default `python3`) and
whether running it triggers an OS install prompt. Built for the support case "a user
got a message saying Python 3 needs to be installed, out of nowhere": the OS dialog
never names the program that asked.

Read-only: `inventory.os-info` plus the read-only host `fs` provider, bounded by the
lease's `fs_roots`. No network, no exec, no writes.

## What it reports
- **`prompt_condition`**: `true` when a call to the interpreter would prompt.
  - macOS: `/usr/bin/python3` is Apple's placeholder and neither the Command Line Tools nor Xcode is installed.
  - Windows: only the Microsoft Store alias exists.
  - Linux: the interpreter is absent.
  - `null` when the paths that decide it were not granted.
- **`callers`**: each item names a `kind`, `path`, `user`, one line of `evidence`, a `confidence` (`high` = names the exact command, `low` = names the family, e.g. `python`, or a launcher such as `uvx`) and `recently_changed`. Kinds:
  - `launchd-job`, `systemd-unit`, `scheduled-task`, `startup-item`, `cron`, `periodic-script`, `login-script`
  - `shell-profile`
  - `browser-helper` (native messaging hosts)
  - `assistant-tool-server` (MCP server configs for Claude, Cursor, Windsurf, VS Code)
  - `editor-extension`, `automator-service`, `user-script`
- **`apps`** (macOS): app bundles that ship Python scripts or changed recently. `suspect: true` means scripts with no bundled interpreter, so the app borrows the system one.
- **`install_history`** / **`install_log_hits`** (macOS): recent installs, and install-log lines about the Command Line Tools. An OS update that removed the tools, or the moment the user accepted the dialog, shows up here with a timestamp.
- **`coverage`**: files read, every path refused, and `grant_fs_roots` for the node's OS. `summary.complete` is false if anything was refused or the walk budget ran out, so an under-granted run never reads as "nothing found".

## What it cannot see
Process history. It lists what is configured to call the interpreter, not what called it
at a given second. A one-off call from a running app (a button, an installer) leaves no
static trace; narrow those with `apps[].suspect`, `recently_changed` and the install
history.

## Privacy
- Reads fixed locations only. Never opens Desktop, Documents, Downloads or app
  containers (macOS would show the user a permission prompt).
- Returns one line or value per finding, clipped to 180 characters, with token-shaped
  strings masked. Tool-server entries return the command and argument count, never the
  arguments.

## Invoking
```json
{"tool": "interpreter-audit", "args": {},
 "capabilities": {"fs_roots": ["/Users", "/Applications", "/Library", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/etc", "/var/log"]}}
```
Args (all optional): `command` (default `python3`), `users`, `recent_days` (14),
`max_entries` (150000). Root lists for Linux and Windows are in `tool.toml`'s
`invoke_hint`.

## Testing
`cargo test` runs the unit tests against an in-memory host.
`cargo test -- --ignored --nocapture live_host` runs the audit against the machine
you are on (macOS or Linux).
