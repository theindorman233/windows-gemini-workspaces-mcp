# Windows Gemini Workspaces MCP

[English](README.md) | [简体中文](README.zh-CN.md)

A security-hardened **Model Context Protocol (MCP)** harness server that gives **Gemini App** (Task mode) live, controlled read, search, code-intelligence, data-analysis, edit, and command execution access to selected local Windows workspaces over **GitHub OAuth 2.0** and **Cloudflare Tunnel** (or **Tailscale Funnel**).

## Highlights

- **Single-Owner GitHub OAuth & Resilience**: Fail-closed owner verification (`MCP_GITHUB_OWNER_ID`, rejecting missing or placeholder config), Fernet-encrypted persistent token/client storage, configurable Dynamic Client Registration lockdown (`MCP_ALLOW_DCR=0`), client-count caps (`MCP_MAX_REGISTERED_CLIENTS`), single-flight upstream token checks, and bounded transient-failure grace caching.
- **Windows Path & Symlink/Junction Sandboxing**: Win32 `CreateFileW` ancestor/file handle pinning and reparse-point checks block directory traversal, NTFS junctions, symlinks, hardlink aliases, sensitive files (`.env`, `.git`, credentials, keys), and writes to the running MCP server or persistent state directories.
- **Composite Exploration & Code Intelligence**: Combine directory listing, file previews, recursive content search, Git changes, and project environment discovery in a single `list_workspace_dir` call; extract top-level outlines with CommonMark-compliant Markdown fence handling (`outline_workspace_files`); query AST definitions, references, callers, and callees (`query_workspace_symbol`) with optional read-only **Codegraph 1.6.x** two-hop impact analysis.
- **Data & Document Inspection**: Query 1–4 local `.csv`/`.tsv`/`.parquet`/`.jsonl`/`.json`/`.duckdb` files in an isolated read-only in-memory DuckDB instance (`query_workspace_tables`), and inspect Excel, Word, PowerPoint, images, and paginated PDF text layers (`inspect_workspace_document`).
- **CRLF-Safe Atomic Edits, Verification & Restore**: Optimistic version-hash locking (`read_workspace_ranges` -> `edit_workspace_file` / `write_workspace_file`), multi-file atomic batch edits with explicit verification outcomes (`batch_edit_workspace_files`), rolling backups (latest 200 snapshots), and single-call rollback (`restore_workspace_backup`).
- **Multi-Runner Execution, Persistent Python & Task DAGs**: Execute `pwsh`, direct `python`, or direct `node` without shell escaping overhead; run 1–4 concurrent checks (`run_workspace_checks`); keep stateful Python kernels alive across turns (`python_session`); and submit 1–8 dependency-ordered steps with optional atomic edits and post-check version verification (`run_workspace_task`).

> **Gemini App Usage Note**: In Gemini Web/Desktop, custom MCP connectors are mounted in **Task mode** ("New chat -> Task" below the prompt box). Standard chat mode does not attach custom MCP tools.

## Available Tools (22)

| # | Tool | Mode | Description & Key Limits |
|---:|---|---|---|
| 1 | `probe` | Read-only | Connectivity and OAuth health check (`WG-MCP-OAUTH-PROBE-001`). |
| 2 | `list_workspaces` | Read-only | List configured workspace names and local root mappings. |
| 3 | `list_workspace_dir` | Read-only | Browse directory trees (`depth` 1–5, `after_path`, `sort='name'/'mtime'`). Optionally combine `preview_glob` (up to 8 files), recursive `query` search, `include_git=true`, and `include_project=true` (venv, package managers, entry points, candidate test commands) in one call. |
| 4 | `find_workspace_files` | Read-only | Fast filename search via Everything CLI (`es.exe`) with automatic `rg --files` fallback and `sort='name'/'mtime'`. |
| 5 | `search_workspace_content` | Read-only | `rg.exe --json` streaming search (`regex`, `case_sensitive`, `glob`, `context_lines` 0–5, `output_mode='content'/'files_with_matches'/'count'`, 1 MiB file cap). |
| 6 | `read_workspace_ranges` | Read-only | Read up to 8 inclusive 1-based (or negative tail) ranges per call (up to 500 lines / 16,384 chars per range, 36 KiB cross-range budget, optional `include_line_hashes`). Files >1 MiB (up to 50 MiB) stream read-only with `version="unhashed-large"`. |
| 7 | `outline_workspace_files` | Read-only | Batch top-level symbol outlines for 1–16 files (Python, JS/TS, Go, Rust, PS1, Markdown with CommonMark fence rules, TOML, YAML, JSON; 24 KiB budget). |
| 8 | `query_workspace_git` | Read-only | Read-only Git inspection: `status`, `log`, `diff`, `diff_staged`, `diff_stat`, `show` (commit objects), `branch`, `worktree`, and `blame` (16,000-char cap, 10s timeout, protected paths filtered). |
| 9 | `search_workspace_ast` | Read-only | Structural code search via `ast-grep --json=stream` across 18+ languages (1 MiB file cap, centered snippets). |
| 10 | `query_workspace_symbol` | Read-only | Find definitions, non-call references, direct callers, and callees across Python/JS/JSX/TS/TSX (alias-aware). Set `include_impact=true` to append two-hop upstream callers from an existing workspace-root Codegraph 1.6.x index. |
| 11 | `query_workspace_tables` | Read-only | Isolated in-memory DuckDB `SELECT`/`WITH` (or schema inspection when `sql` is empty) across 1–4 local CSV/TSV/Parquet/JSONL/JSON/DuckDB files (network & extensions disabled, 24 KiB budget, 10s timeout). |
| 12 | `inspect_workspace_document` | Read-only | Inspect Excel sheets/slices, Word paragraphs/tables, PowerPoint slides, image dimensions, and PDF text layers via `pypdf` (up to 10 pages/call, 2,000 chars/page, resumable via `text_offset`). |
| 13 | `edit_workspace_file` | Write | Apply 1–12 exact replacements (`start_line`/`end_line`, `replace_all`, optional `line_hash`, `dry_run` diff) with CRLF preservation and auto-backup (`backup_id`). |
| 14 | `write_workspace_file` | Write | Create or overwrite a UTF-8 file (up to 1 MiB) with version guard (`version="missing"` for create-only) and auto-backup. |
| 15 | `batch_edit_workspace_files` | Write/Verify | Atomically edit or create 1–8 files (rollback on write failure unless `best_effort=true`) with optional post-edit `verify_command` (`pwsh`/`python`/`node`). Inspect `overall_ok` and `outcome` (`verified`, `applied_unverified`, `verification_failed`, `verification_timed_out`, `partially_applied`, `rolled_back`, `rollback_failed`). |
| 16 | `restore_workspace_backup` | Write | Roll back a previous edit/overwrite by `backup_id` when path and current file version match (refuses to clobber subsequent external edits). |
| 17 | `run_workspace_checks` | Exec | Run 1–4 independent checks concurrently (`pwsh`, `python`, or `node`, 1–60s each, 16 KiB combined output budget). |
| 18 | `run_workspace_command` | Exec | Run `pwsh`, direct `python`, or direct `node` commands synchronously or in the background (auto-backgrounds past 25s). |
| 19 | `python_session` | Exec | Persistent project-venv Python kernel (`action='start'/'run'/'close'`) preserving imports, variables, and DataFrames/DuckDB tables across turns (up to 3 concurrent sessions, 20 min idle TTL, 1–60s per cell). |
| 20 | `run_workspace_task` | Exec | Submit optional atomic `file_edits` plus 1–8 dependency-ordered steps (`pwsh`/`python`/`node`, up to 4 parallel), fail-fast branch skipping, post-check edit-version verification, `request_id` deduplication, and background polling/stop. |
| 21 | `read_command_job` | Read-only | List retained jobs, concurrently wait/poll 1–8 `job_ids` (up to 20s) with failure summaries, or inspect one `job_id` / `task-*` via `offset`, `since_offset`, `tail_chars`, or `query`. |
| 22 | `stop_command_job` | Exec | Terminate a running background command or workspace task and its Win32 Job Object child process tree via a dedicated control thread pool. |

## Key Workflows

### Multi-Step Task DAGs (`run_workspace_task`)

Submit builds, edits, and parallel verifications in a single round-trip:

```json
{
  "workspace": "work",
  "directory": "demo",
  "request_id": "demo-report-001",
  "steps": [
    {"name": "build", "runner": "pwsh", "command": "npm run build"},
    {"name": "format", "runner": "node", "command": "require('./check-format.cjs')", "depends_on": ["build"], "kind": "check"},
    {"name": "total", "runner": "python", "command": "from checks import verify_total; verify_total()", "depends_on": ["build"], "kind": "check"}
  ]
}
```

- Steps run sequentially by default; pass `depends_on: []` for independent steps (up to 4 parallel, 1–60s each).
- A task reports `outcome="verified"` only when every terminal step has `kind="check"`, succeeds, and all applied `file_edits` still match their written versions (`edits_changed` otherwise).
- Supports up to 2 active tasks and retains the latest 16 task records for `request_id` replay protection.

### Symbol Navigation & Optional Codegraph Impact (`query_workspace_symbol`)

- Uses `ripgrep` (up to 50 candidate files, 1 MiB cap) + in-memory `ast-grep-py` parsing for definitions, non-call references, callers, and callees (including named import aliases).
- Pass `include_impact=true` to query an existing read-only `.codegraph/codegraph.db` (Codegraph 1.6.x) at the workspace root for two-hop upstream callers (`depth=1`, `depth=2`) with content-hash freshness verification (`matched`, `partial`, `unavailable`, `no_live_definition`).

### Persistent Python Sessions (`python_session`)

- Start with `action="start"`, workspace, directory, and initial `code`; continue with `action="run"` and the returned `session_id`; release with `action="close"`.
- Automatically resolves the nearest valid `.venv` walking up from the project directory to the workspace root. Ordinary Python exceptions preserve the live kernel; timeouts or close kill the worker process tree.

## Quick Start

### 1. Prerequisites

- Windows 10/11 with **Python 3.11+** and **PowerShell 7 (`pwsh`)**
- HTTPS tunnel: **[Cloudflare Tunnel (`cloudflared`)](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/)** (recommended for stable HTTP/2 keep-alive) or **[Tailscale Funnel](https://tailscale.com/)**
- Optional CLI tools on `PATH` (or via `.env`): `rg.exe` (ripgrep), `es.exe` (Everything CLI), `ast-grep.exe`, `git.exe`, `node.exe`

### 2. Install Dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -e .
.\.venv\Scripts\pip.exe install pytest httpx
```

### 3. Configure Environment & GitHub OAuth Secret

1. Copy `.env.example` and configure your real values (`MCP_PUBLIC_BASE`, `MCP_PUBLIC_HOST`, `MCP_GITHUB_CLIENT_ID`, `MCP_GITHUB_OWNER_ID`, `MCP_WORKSPACES_JSON`).
2. Create a GitHub OAuth App with callback URL `https://<your-domain>/auth/callback`.
3. Store your GitHub OAuth client secret encrypted with Windows DPAPI (CurrentUser scope):

```powershell
$dir = Join-Path $env:LOCALAPPDATA 'WindowsGeminiMCP'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$secret = Read-Host -Prompt 'GitHub OAuth Client Secret' -AsSecureString
ConvertFrom-SecureString $secret | Set-Content (Join-Path $dir 'github-client-secret.dpapi') -Encoding UTF8
```

4. Initialize the persistent state directory once:

```powershell
$stateDir = Join-Path $env:LOCALAPPDATA 'WindowsGeminiMCP\live-state'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
.\.venv\Scripts\python.exe synthetic_edits.py init --workspaces
```

### 4. Expose & Start

#### Option A: Cloudflare Tunnel (Recommended)

Save your Cloudflare Tunnel token to `%LOCALAPPDATA%\WindowsGeminiMCP\cf-tunnel.token` (protected with user-only ACLs) and route your hostname to `http://127.0.0.1:8766`:

```powershell
.\start_cloudflared_tunnel.ps1
```

In a second terminal, start the MCP server:

```powershell
$env:MCP_ALLOW_DCR = '1'   # Enable only during initial Gemini App connector linking
.\start_live_task.ps1
```

#### Option B: Tailscale Funnel

```powershell
tailscale funnel --bg --set-path=/mcp 8766
$env:MCP_ALLOW_DCR = '1'
.\start_live_task.ps1
```

Once linked in Gemini App, keep `MCP_ALLOW_DCR=0` (default in `start_live_task.ps1`) to disable public `/register`.

### 5. Run Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### 6. Optional: Host as Scheduled Tasks (Zero Console Flash + Auto-Recovery)

Run `register_tasks.ps1` from an elevated PowerShell to register all 3 per-user scheduled tasks:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\register_tasks.ps1
```

| Task | Trigger | Action |
| --- | --- | --- |
| `WindowsGeminiMcpLive` | At logon + at boot | `wscript.exe //B //Nologo launch_hidden.vbs` (starts `start_live_task.ps1 -Detach`, verifies `/healthz` 200) |
| `WindowsGeminiMcpLiveGuard` | Every minute + Modern Standby/S3 wake (`Kernel-Power 507` / `Power-Troubleshooter 1`) | `wscript.exe //B //Nologo guard_hidden.vbs` (monitors local `/healthz`, tunnel `127.0.0.1:20241/ready`, and public reachability) |
| `WindowsGeminiMcpTunnel` | At logon + at boot | `wscript.exe //B //Nologo tunnel_hidden.vbs` (`start_cloudflared_tunnel.ps1`, HTTP/2 + local metrics) |

All three tasks invoke `wscript.exe` (GUI subsystem) so Task Scheduler never flashes a console window; `launch_detached.ps1` spawns Python with `CreateNoWindow` and routes logs via `MCP_LOG_FILE` to `%LOCALAPPDATA%\WindowsGeminiMCP\server.log`.

## Limits & Safety Defaults

- **Text read/write**: up to `1 MiB` UTF-8 for edits/writes; up to `50 MiB` streaming read-only in `read_workspace_ranges` (`500` lines / `16,384` chars per range, `36 KiB` cross-range budget).
- **Selective `.agents/` allowlist & secret blocking**: safe `.agents/` subdirectories (`handoffs`, `rules`, `skills`, `plans`, `workflows`, `templates`, `docs`, `notes`, `memory`) and root docs are readable, while `.agents/credentials`, `.env*`, `.netrc`, `.pgpass`, `.pypirc`, `secrets`, `api_key*`, `auth_token*`, `cookie*`, `id_rsa`, `id_ed25519`, and certificate/key files stay blocked across Python and CLI globs.
- **Keep-alive & concurrency**: Uvicorn keep-alive defaults to `120s` (`MCP_KEEP_ALIVE_SECONDS`) to stay above Cloudflare's 90s pool timeout; blocking worker concurrency defaults to `8` (`MCP_MAX_CONCURRENT_BLOCKING`); `stop_command_job` runs on an isolated control limiter.
- **Manual CLI backup restore**: `.\.venv\Scripts\python.exe .\synthetic_edits.py restore-direct <workspace> <backup_id>`.

## Security Notes

- Restrict `%LOCALAPPDATA%\WindowsGeminiMCP` ACLs (`icacls`) to your Windows user, `SYSTEM`, and `Administrators`.
- Never commit `.env`, `workspaces.json`, `*.dpapi`, or `cf-tunnel.token` files.
- All write tools block modifications to the running MCP server directory and `%LOCALAPPDATA%\WindowsGeminiMCP`.

## License

[MIT](LICENSE)
