# install-history

Answers one question: what was installed on this node, and when?

Read-only: `inventory.os-info` plus the read-only host `fs` provider, bounded by the lease's
`fs_roots`. No network, no exec, no writes. Built on the shared core in
[`tools/_hostscan`](../_hostscan/README.md).

## Result

- `items[]`: `date`, `date_unix`, `action` (`install`, `upgrade`, `remove`, ...), `name`, `version`, `installed_by`, `packages`.
- `record_span`: `entries`, `oldest`, `newest` for the whole record, so an empty window is distinguishable from an empty history.
- `summary`: `total`, `returned`, `next_offset`, `matched_on`, `complete`.
- `coverage`: `denied` (every path the lease refused), `errors` (unreadable or unparseable
  files), `budget_exhausted`, `grant_fs_roots`, `not_covered`. `summary.complete` is false when
  anything was refused or unreadable, so a partial run never reads as a clean one.

It only knows about installs that went through the system installer or package manager. Drag-and-drop apps, Homebrew, pip and npm installs are not in the record. Windows and Alpine keep no log the node can read: the run reports that it read nothing.

## Args

All optional.

| Arg | Type | Meaning |
|---|---|---|
| `match` | array | Case-insensitive terms. Only items containing one are returned; `matched` names it. Omit to list everything. |
| `since_days` | integer | Only entries from the last N days. Default: no window. |
| `limit` | integer | Items per call. Default 50; the result is also trimmed to fit the node's output cap. |
| `offset` | integer | Start index for paging; pass the previous `summary.next_offset`. |

## Invoke

The fs calls read nothing unless the caller grants `capabilities.fs_roots`:

| OS | `fs_roots` |
|---|---|
| macOS | `["/Library/Receipts"]` |
| Linux | `["/var/log"]` |

```json
{"tool": "install-history", "args": {"match": ["python"]}, "capabilities": {"fs_roots": ["/Library/Receipts"]}}
```

## Build and test

```bash
cargo test                                  # unit tests against an in-memory host
cargo test -- --ignored --nocapture live    # run against this machine's real filesystem
./build.sh                                  # wasm32-wasip2 component in out/<sha256>.wasm
```
