# scheduled-job-inventory

Answers one question: what is set up to run on a schedule on this node?

Read-only: `inventory.os-info` plus the read-only host `fs` provider, bounded by the lease's
`fs_roots`. No network, no exec, no writes. Built on the shared core in
[`tools/_hostscan`](../_hostscan/README.md).

## Result

- `items[]`: `kind` (`cron`, `cron-script`, `periodic-script`, `systemd-timer`, `scheduled-task`), `user`, `path`, `line` (crontabs), `schedule`, `program`, `command` (secret-looking values masked), `interpreter`, `program_found`, `mtime_unix`, `recently_changed`.
- Windows tasks add `author` and `com_handler`.
- `summary`: `total`, `returned`, `next_offset`, `matched_on`, `complete`.
- `coverage`: `denied` (every path the lease refused), `errors` (unreadable or unparseable
  files), `budget_exhausted`, `grant_fs_roots`, `not_covered`. `summary.complete` is false when
  anything was refused or unreadable, so a partial run never reads as a clean one.

On macOS user crontabs live in a root-only directory. A node running as the user is refused there; the refusal is listed in `coverage.errors` and `summary.complete` is false, so user crontabs are reported as unchecked, not as empty.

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
| macOS | `["/etc/crontab", "/etc/periodic", "/var/at"]` |
| Linux | `["/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/etc/systemd/system", "/home"]` |
| Windows | `["C:\\Windows\\System32\\Tasks"]` |

```json
{"tool": "scheduled-job-inventory", "args": {"match": ["python"]}, "capabilities": {"fs_roots": ["/etc/crontab", "/etc/periodic", "/var/at"]}}
```

## Build and test

```bash
cargo test                                  # unit tests against an in-memory host
cargo test -- --ignored --nocapture live    # run against this machine's real filesystem
./build.sh                                  # wasm32-wasip2 component in out/<sha256>.wasm
```
