# interpreter-check

Answers one question: if a program on the node runs `<command>` (default `python3`), does the OS answer with an install prompt instead of an interpreter?

Read-only: `inventory.os-info` plus the read-only host `fs` provider, bounded by the lease's
`fs_roots`. No network, no exec, no writes. Built on the shared core in
[`tools/_hostscan`](../_hostscan/README.md).

## Result

- `would_prompt`: `true`, `false`, or `null` when a path that decides it was not readable.
- `explanation`: the reason in one sentence.
- macOS: `placeholder`, `placeholder_present`, `developer_tools_present`. Windows: `store_aliases`.
- `items[]`: every install found: `path`, `kind` (`command-line-tools`, `homebrew`, `local`, `framework`, `system-install`, `user-install`), `user`.
- `summary`: `total`, `returned`, `next_offset`, `matched_on`, `complete`.
- `coverage`: `denied` (every path the lease refused), `errors` (unreadable or unparseable
  files), `budget_exhausted`, `grant_fs_roots`, `not_covered`. `summary.complete` is false when
  anything was refused or unreadable, so a partial run never reads as a clean one.

On macOS the verdict turns on two facts: `/usr/bin/python3` is Apple's placeholder, and the Command Line Tools (or Xcode) are absent. A Homebrew or pyenv install does not change it for a caller that runs `/usr/bin/python3` or has `/usr/bin` first on `PATH`.

## Args

All optional.

| Arg | Type | Meaning |
|---|---|---|
| `command` | string | Bare program name. Default `python3`. |
| `users` | array | Account names whose home directories to read. Default: every home directory found. |

## Invoke

The fs calls read nothing unless the caller grants `capabilities.fs_roots`:

| OS | `fs_roots` |
|---|---|
| macOS | `["/usr/bin", "/Library/Developer", "/Library/Frameworks", "/Applications/Xcode.app", "/opt/homebrew/bin", "/usr/local/bin", "/Users"]` |
| Linux | `["/usr/bin", "/usr/local/bin", "/bin", "/snap/bin", "/home"]` |
| Windows | `["C:\\Users", "C:\\Program Files"]` |

```json
{"tool": "interpreter-check", "args": {}, "capabilities": {"fs_roots": ["/usr/bin", "/Library/Developer", "/Library/Frameworks", "/Applications/Xcode.app", "/opt/homebrew/bin", "/usr/local/bin", "/Users"]}}
```

## Build and test

```bash
cargo test                                  # unit tests against an in-memory host
cargo test -- --ignored --nocapture live    # run against this machine's real filesystem
./build.sh                                  # wasm32-wasip2 component in out/<sha256>.wasm
```
