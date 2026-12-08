# autostart-inventory

Answers one question: what is configured to start by itself on this node?

Read-only: `inventory.os-info` plus the read-only host `fs` provider, bounded by the lease's
`fs_roots`. No network, no exec, no writes. Built on the shared core in
[`tools/_hostscan`](../_hostscan/README.md).

## Result

- `items[]`: `kind` (`launchd-agent`, `launchd-daemon`, `systemd-service`, `xdg-autostart`, `startup-folder`), `scope`, `user`, `path`, `label`, `program`, `arguments` (secret-looking values masked), `interpreter` (the `#!` line when the program is a script), `program_found`, `mtime_unix`, `recently_changed`.
- launchd: `run_at_load`, `keep_alive`, `scheduled`, `watches_paths`, `disabled`. systemd: `enabled`, `description`.
- `summary`: `total`, `returned`, `next_offset`, `matched_on`, `complete`.
- `coverage`: `denied` (every path the lease refused), `errors` (unreadable or unparseable
  files), `budget_exhausted`, `grant_fs_roots`, `not_covered`. `summary.complete` is false when
  anything was refused or unreadable, so a partial run never reads as a clean one.

`match` is tested against the path, label, program, arguments and interpreter, so `["python"]` finds both a job that runs `python3` directly and one that runs a script whose first line names it.

## Args

All optional.

| Arg | Type | Meaning |
|---|---|---|
| `match` | array | Case-insensitive terms. Only items containing one are returned; `matched` names it. Omit to list everything. |
| `users` | array | Account names whose home directories to read. Default: every home directory found. |
| `recent_days` | integer | Window for `recently_changed`. Default 14. |
| `limit` | integer | Items per call. Default 100; the result is also trimmed to fit the node's output cap. |
| `offset` | integer | Start index for paging; pass the previous `summary.next_offset`. |

## Invoke

The fs calls read nothing unless the caller grants `capabilities.fs_roots`:

| OS | `fs_roots` |
|---|---|
| macOS | `["/Library/LaunchAgents", "/Library/LaunchDaemons", "/Users"]` |
| Linux | `["/etc/systemd", "/etc/xdg/autostart", "/usr/local/lib/systemd", "/usr/lib/systemd/system", "/lib/systemd/system", "/home"]` |
| Windows | `["C:\\Users", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu"]` |

```json
{"tool": "autostart-inventory", "args": {"match": ["python"]}, "capabilities": {"fs_roots": ["/Library/LaunchAgents", "/Library/LaunchDaemons", "/Users"]}}
```

## Build and test

```bash
cargo test                                  # unit tests against an in-memory host
cargo test -- --ignored --nocapture live    # run against this machine's real filesystem
./build.sh                                  # wasm32-wasip2 component in out/<sha256>.wasm
```
