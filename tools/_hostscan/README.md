# _hostscan

Shared core of the read-only host-inventory tools. Not a tool: it has no `tool.toml` and is
never published. Each tool includes `hostscan.rs` with
`#[path = "../../_hostscan/hostscan.rs"] mod hostscan;` and adds only its own collector.

| Tool | The one question it answers |
|---|---|
| `autostart-inventory` | What is configured to start by itself? |
| `scheduled-job-inventory` | What runs on a schedule? |
| `shell-profile-inventory` | What do the shell start-up files do? |
| `native-host-inventory` | Which helper programs can browsers launch? |
| `mcp-server-inventory` | Which MCP servers are AI assistants configured to use? |
| `editor-extension-inventory` | Which editor extensions are installed? |
| `app-inventory` | Which applications are installed? |
| `install-history` | What was installed, and when? |
| `interpreter-check` | Would running an interpreter pop an OS install prompt? |

## What is shared, and why

These must behave the same in every tool, so they live here once:

- **Host seam** (`Host`): `os`, `stat`, `read`, `list`, `now`. `Node` implements it over the
  WIT host imports in `wit/`; tests use `fake::Fake` (in memory) or `fake::Real` (this machine).
- **Common args**: `match`, `users`, `recent_days`, `limit`, `offset`, `max_entries`.
- **`match`**: with no terms a tool lists everything; with terms it returns only items that
  contain one, tested on the node, and reports which term matched. This is what makes the
  tools composable: the same inventory answers "what starts at login" and "what at login
  runs python".
- **Coverage**: every path the lease refuses goes to `coverage.denied`, every unreadable or
  unparseable file to `coverage.errors`, and `summary.complete` goes false. A partial run
  never reads as a clean one.
- **Result envelope**: `tool`, `os`, `summary`, `items`, `coverage`, paged and trimmed to
  stay under the node's 64 KiB stdout capture.
- **Parsers**: property lists (XML and binary), INI-style unit files, UTF-16 text, dates.
- **Redaction**: `redact_args` masks the value after a secret-looking flag and the value of a
  secret-looking `NAME=value`; `redact` masks long token-shaped strings.

## Sequencing

A question that spans several inventories is a sequence of calls, not a bigger tool. Example,
"a user got a prompt saying python3 needs to be installed; what asked for it?":

1. `interpreter-check` confirms the node is in the state that prompts.
2. `autostart-inventory`, `scheduled-job-inventory`, `shell-profile-inventory`,
   `native-host-inventory` with `match: ["python"]`; `mcp-server-inventory` with
   `match: ["python", "uv", "pipx"]`; `editor-extension-inventory` with
   `match: ["python", "jupyter", "pylance"]`.
3. `app-inventory` with `count_extensions: ["py"]`,
   `runtime_names: ["python", "python3", "Python.framework"]`, `only_with_files: true`.
4. `install-history` with `since_days` for the timeline.

## Adding a tool

Copy a small one (`editor-extension-inventory`), keep it to one question, return items through
`Scan::finish`, and add its `tool.toml`. Bump the count in `tests/test_tool_manifests.py`.
