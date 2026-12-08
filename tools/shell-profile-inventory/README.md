# shell-profile-inventory

Answers one question: what do the shell start-up files on this node do?

Read-only: `inventory.os-info` plus the read-only host `fs` provider, bounded by the lease's
`fs_roots`. No network, no exec, no writes. Built on the shared core in
[`tools/_hostscan`](../_hostscan/README.md).

## Result

- `items[]`: one per active line (comments and blanks dropped): `path`, `user`, `line`, `category` (`path`, `env`, `alias`, `source`, `eval`, `function`, `command`), `text`.
- `files[]`: every start-up file found, with `active_lines`, `mtime_unix`, `recently_changed`, whether or not a line matched.
- `summary`: `total`, `returned`, `next_offset`, `matched_on`, `complete`.
- `coverage`: `denied` (every path the lease refused), `errors` (unreadable or unparseable
  files), `budget_exhausted`, `grant_fs_roots`, `not_covered`. `summary.complete` is false when
  anything was refused or unreadable, so a partial run never reads as a clean one.

The value of a secret-looking variable (`*TOKEN*`, `*KEY`, `*PASSW*`, ...) is replaced with `<redacted>`; only the name leaves the node. Long token-shaped strings are masked everywhere. `match` is tested against the original line on the node.

## Args

All optional.

| Arg | Type | Meaning |
|---|---|---|
| `match` | array | Case-insensitive terms. Only items containing one are returned; `matched` names it. Omit to list everything. |
| `users` | array | Account names whose home directories to read. Default: every home directory found. |
| `recent_days` | integer | Window for `recently_changed`. Default 14. |
| `limit` | integer | Items per call. Default 200; the result is also trimmed to fit the node's output cap. |
| `offset` | integer | Start index for paging; pass the previous `summary.next_offset`. |

## Invoke

The fs calls read nothing unless the caller grants `capabilities.fs_roots`:

| OS | `fs_roots` |
|---|---|
| macOS | `["/Users", "/etc"]` |
| Linux | `["/home", "/etc"]` |
| Windows | `["C:\\Users"]` |

```json
{"tool": "shell-profile-inventory", "args": {"match": ["python"]}, "capabilities": {"fs_roots": ["/Users", "/etc"]}}
```

## Build and test

```bash
cargo test                                  # unit tests against an in-memory host
cargo test -- --ignored --nocapture live    # run against this machine's real filesystem
./build.sh                                  # wasm32-wasip2 component in out/<sha256>.wasm
```
