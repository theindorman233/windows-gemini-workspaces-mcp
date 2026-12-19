# Windows Gemini Workspaces MCP

[English](README.md) | [简体中文](README.zh-CN.md)

A security-hardened **Model Context Protocol (MCP)** server that gives **Gemini App** live, controlled read/search/edit/command access to selected local Windows workspaces over **GitHub OAuth 2.0 + Tailscale Funnel**.

## Highlights

- **Single-Owner GitHub OAuth + DCR Guard**: Authenticates via GitHub OAuth with strict `MCP_GITHUB_OWNER_ID` verification, Fernet-encrypted persistent token/client storage, configurable Dynamic Client Registration lockdown (`MCP_ALLOW_DCR=0`), and client-count caps (`MCP_MAX_REGISTERED_CLIENTS`).
- **Windows Path & Symlink/Junction Sandboxing**: Uses Win32 `CreateFileW` handle locks and reparse-point checks to block directory traversal, NTFS junctions, symlinks, hardlink aliases, protected files (`.env`, `.git`, private keys), and edits to the running MCP server directory itself.
- **Fast Search & Code Navigation**: Native `ripgrep` (`rg.exe`) content search with automatic ignore rules, Everything CLI (`es.exe`) filename lookup with automatic `rg --files` fallback, `ast-grep` structural search, and read-only Git queries.
- **CRLF-Safe Atomic Edits & Automatic Backups**: Optimistic version-hash locking (`read_workspace_ranges` -> `edit_workspace_file` / `write_workspace_file`), automatic CRLF/LF detection and preservation, and rolling backup retention (latest 200 snapshots).
- **Controlled PowerShell Execution**: ANSI-stripped UTF-8 output with head+tail truncation, sensitive environment variable redaction (`*TOKEN*`, `*SECRET*`, `*API_KEY*`, `*PASSWORD*`), background job polling, and Win32 Job Object process-tree cleanup to prevent orphan child processes.

## Available Tools (13)

| Tool | Mode | Description |
|---|---|---|
| `probe` | Read-only | Connectivity and OAuth health check |
| `list_workspaces` | Read-only | List configured workspace names and local roots |
| `list_workspace_dir` | Read-only | Browse directory tree with `after_path` cursor pagination and `sort` (`name`/`mtime`) |
| `find_workspace_files` | Read-only | Fast filename search via Everything CLI (falls back to `rg --files`) |
| `search_workspace_content` | Read-only | Case-insensitive literal search via `rg.exe --json` streaming (1 MiB file cap, centered snippets) |
| `search_workspace_ast` | Read-only | Structural code search via `ast-grep --json=stream` (1 MiB file cap, centered snippets) |
| `read_workspace_ranges` | Read-only | Read up to 8 line ranges with version hashes for optimistic edits |
| `query_workspace_git` | Read-only | Inspect `status`, `log`, or unstaged `diff` inside a workspace |
| `edit_workspace_file` | Write | Apply 1–12 unique replacements with CRLF preservation and auto-backup |
| `write_workspace_file` | Write | Create or overwrite a UTF-8 file with version guard and auto-backup |
| `run_workspace_command` | Exec | Run PowerShell commands synchronously or as background jobs |
| `read_command_job` | Read-only | Poll status, elapsed/remaining time, `suggested_poll_seconds`, `offset`/`since_offset` paging, or `query` search |
| `stop_command_job` | Exec | Terminate a running background command job and its child process tree |

## Quick Start

### 1. Prerequisites

- Windows 10/11 with **Python 3.11+** and **PowerShell 7 (`pwsh`)**
- [Tailscale](https://tailscale.com/) with Funnel enabled (or another HTTPS reverse proxy)
- Optional CLI tools on `PATH` (or configured via `.env`): `rg.exe` (ripgrep), `es.exe` (Everything CLI), `ast-grep.exe`, `git.exe`

### 2. Install Dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -e .
.\.venv\Scripts\pip.exe install pytest httpx
```

### 3. Configure Environment & GitHub OAuth Secret

1. Copy `.env.example` and configure your environment variables (`MCP_PUBLIC_BASE`, `MCP_GITHUB_CLIENT_ID`, `MCP_GITHUB_OWNER_ID`, `MCP_WORKSPACES`).
2. Create a GitHub OAuth App with callback URL `https://<your-node>.ts.net/auth/callback`.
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

### 4. Expose via Tailscale Funnel & Start

```powershell
tailscale funnel --bg --set-path=/mcp 8766
$env:MCP_ALLOW_DCR = '1'   # Enable during first-time Gemini App linking
.\start_live_task.ps1
```

Once linked in Gemini App, set `MCP_ALLOW_DCR=0` (the default in `start_live_task.ps1`) to lock down public `/register` requests.

### 5. Run Tests

```powershell
.\.venv\Scripts\pytest.exe -v
```

### 6. Optional: Host as a Scheduled Task

`register_tasks.ps1` creates two per-user tasks. Run it from an elevated PowerShell:

```powershell
.\register_tasks.ps1
```

| Task | Trigger | Action |
| --- | --- | --- |
| `WindowsGeminiMcpLive` | at logon and at boot | `wscript.exe //B //Nologo launch_hidden.vbs` |
| `WindowsGeminiMcpLiveGuard` | every minute | `wscript.exe //B //Nologo guard_hidden.vbs` |

Both actions go through `wscript.exe` on purpose. It is a GUI-subsystem host, so Task Scheduler never creates a console for the task. Pointing a task at `pwsh.exe` directly does not work: as a console-subsystem program it gets a console window at creation, and `-WindowStyle Hidden` only hides that window afterwards, which flashes a terminal on screen.

`launch_hidden.vbs` calls `start_live_task.ps1 -Detach`, which starts the server with `CreateNoWindow` so it owns no console at all, writes the PID to `live-server-<port>.pid`, and waits for the port before reporting success. Because a detached process has no stdout/stderr, `oauth_probe.py` reopens both onto `%LOCALAPPDATA%\WindowsGeminiMCP\server.log` when `MCP_LOG_FILE` is set. The PID file is per port, so instances on different ports never shut each other down.

No `RestartOnFailure` is configured. Recovery is the guard's job: it checks the port once a minute, exits in under a second while the service answers, and otherwise restarts the main task and logs the outcome to `guard.log`.

## Security Notes

- Keep `%LOCALAPPDATA%\WindowsGeminiMCP` restricted to your Windows user, `SYSTEM`, and `Administrators` (`icacls`).
- Never commit `.env`, `workspaces.json`, or `*.dpapi` files.
- `edit_workspace_file` and `write_workspace_file` intentionally block writes into the running MCP server directory.

## License

[MIT](LICENSE)

## Limits & Safety Defaults

- **File read/write size**: up to `1 MiB` UTF-8 per file (`MAX_TEXT_BYTES` / `MAX_READ_BYTES`).
- **Range reads (`read_workspace_ranges`)**: up to `300` lines and `12,288` characters per range, with a `28 KiB` cross-range response budget preserving valid `next` cursors; missing parent directories return `version: "missing"`.
- **Search streaming**: `search_workspace_content` uses `rg --json` streaming (`1M` max filesize, centered UTF-8-aware match windows, safe event cap); `search_workspace_ast` uses `ast-grep --json=stream` with clean truncation and `diagnostics` excluded.
- **Selective `.agents/` allowlist & extensionless text**: safe `.agents/` subdirectories (`handoffs`, `rules`, `skills`, `plans`, `workflows`, `templates`, `docs`, `notes`, `memory`) and root docs (`README.md`, `INDEX.md`, `AGENTS.md`) plus common text/config files (`LICENSE`, `Dockerfile`, `Makefile`, `.gitignore`, `.gitattributes`, `.editorconfig`, `.log`, `.cfg`, `.conf`, `.jsonl`, `.svg`, etc.) are allowed, while `.agents/credentials`, `.env*`, `.netrc`, `.pgpass`, `.pypirc`, `secrets`, `api_key*`, `auth_token*`, `cookie*`, `id_rsa`, `id_ed25519`, and cert/key extensions stay strictly blocked across Python and CLI globs.
- **Command execution & keep-alive**: `read_command_job` returns `elapsed_seconds`, `timeout_seconds`, `remaining_seconds`, `stdout_chars`, `stderr_chars`, `suggested_poll_seconds`, and supports `since_offset` tail-delta reads with buffered spill handles and bounded concurrent spill reads. Set `MCP_KEEP_ALIVE_SECONDS` (default `75`) to tune Uvicorn keep-alive.
