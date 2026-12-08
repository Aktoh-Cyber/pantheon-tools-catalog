# app-inventory

Answers one question: which applications are installed on this node?

On macOS it looks in `/Applications` and each user's `~/Applications`, including bundles up to
two subfolders down (`Adobe Acrobat DC/`, `Utilities/`). It does not look inside one app for
another.

Read-only: `inventory.os-info` plus the read-only host `fs` provider, bounded by the lease's
`fs_roots`. No network, no exec, no writes. Built on the shared core in
[`tools/_hostscan`](../_hostscan/README.md).

## Result

- `items[]`: `kind` (`app-bundle`, `desktop-entry`, `program-folder`), `name`, `path`, `user`, `mtime_unix`, `recently_changed`; bundles add `bundle_id`, `version`; desktop entries add `program`.
- With a content scan: `file_counts` (per extension), `sample` (one matching file), `runtimes_found`, `scan_truncated`.
- `summary`: `total`, `returned`, `next_offset`, `matched_on`, `complete`.
- `coverage`: `denied` (every path the lease refused), `errors` (unreadable or unparseable
  files), `budget_exhausted`, `grant_fs_roots`, `not_covered`. `summary.complete` is false when
  anything was refused or unreadable, so a partial run never reads as a clean one.

`package-inventory` lists what a package manager installed; this lists what is in the application folders, however it got there. An app with `file_counts.py > 0` and an empty `runtimes_found` ships Python scripts without its own interpreter, so it borrows the system one.

## Args

All optional.

| Arg | Type | Meaning |
|---|---|---|
| `match` | array | Case-insensitive terms. Only items containing one are returned; `matched` names it. Omit to list everything. |
| `users` | array | Account names whose home directories to read. Default: every home directory found. |
| `recent_days` | integer | Window for `recently_changed`. Default 14. |
| `limit` | integer | Items per call. Default 150; the result is also trimmed to fit the node's output cap. |
| `offset` | integer | Start index for paging; pass the previous `summary.next_offset`. |
| `count_extensions` | array | macOS: file extensions to count inside each bundle, e.g. ["py"]. Up to 8. |
| `runtime_names` | array | macOS: file or folder names to look for inside each bundle, e.g. ["python3","Python.framework"]. Up to 8. |
| `only_with_files` | boolean | With `count_extensions`: return only apps that contain at least one such file. Default false. |
| `max_entries` | integer | Directory-walk budget for the content scan. Default 150000. |

## Invoke

The fs calls read nothing unless the caller grants `capabilities.fs_roots`:

| OS | `fs_roots` |
|---|---|
| macOS | `["/Applications", "/Users"]` |
| Linux | `["/usr/share/applications", "/usr/local/share/applications", "/var/lib/flatpak/exports/share/applications", "/var/lib/snapd/desktop/applications", "/home"]` |
| Windows | `["C:\\Program Files", "C:\\Program Files (x86)", "C:\\Users"]` |

```json
{"tool": "app-inventory", "args": {"match": ["python"]}, "capabilities": {"fs_roots": ["/Applications", "/Users"]}}
```

## Build and test

```bash
cargo test                                  # unit tests against an in-memory host
cargo test -- --ignored --nocapture live    # run against this machine's real filesystem
./build.sh                                  # wasm32-wasip2 component in out/<sha256>.wasm
```
