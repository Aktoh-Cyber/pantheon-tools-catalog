# native-host-inventory

Answers one question: which helper programs can the browsers on this node launch?

Read-only: `inventory.os-info` plus the read-only host `fs` provider, bounded by the lease's
`fs_roots`. No network, no exec, no writes. Built on the shared core in
[`tools/_hostscan`](../_hostscan/README.md).

## Result

- `items[]`: `browser`, `scope`, `user`, `path` (the manifest), `name`, `description`, `program` (the helper), `program_found`, `interpreter`, `allowed` (first five extension ids or origins), `allowed_count`, `mtime_unix`, `recently_changed`.
- `summary`: `total`, `returned`, `next_offset`, `matched_on`, `complete`.
- `coverage`: `denied` (every path the lease refused), `errors` (unreadable or unparseable
  files), `budget_exhausted`, `grant_fs_roots`, `not_covered`. `summary.complete` is false when
  anything was refused or unreadable, so a partial run never reads as a clean one.

A manifest whose helper is missing (`program_found: false`) is a leftover from an uninstalled product. On Windows hosts are registered in the registry, which the node cannot read: the run reports that it checked nothing.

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
| macOS | `["/Users", "/Library/Google", "/Library/Microsoft", "/Library/Application Support/Chromium", "/Library/Application Support/Mozilla"]` |
| Linux | `["/home", "/etc/opt", "/etc/chromium", "/usr/lib/mozilla", "/usr/lib64/mozilla"]` |

```json
{"tool": "native-host-inventory", "args": {"match": ["python"]}, "capabilities": {"fs_roots": ["/Users", "/Library/Google", "/Library/Microsoft", "/Library/Application Support/Chromium", "/Library/Application Support/Mozilla"]}}
```

## Build and test

```bash
cargo test                                  # unit tests against an in-memory host
cargo test -- --ignored --nocapture live    # run against this machine's real filesystem
./build.sh                                  # wasm32-wasip2 component in out/<sha256>.wasm
```
