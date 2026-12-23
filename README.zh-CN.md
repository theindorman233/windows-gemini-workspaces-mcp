# Windows Gemini Workspaces MCP

[English](README.md) | [简体中文](README.zh-CN.md)

一个面向 **Gemini App（任务模式）** 的 Windows 本地工作区 **MCP（Model Context Protocol）Harness** 服务端，通过 **GitHub OAuth 2.0** 与 **Cloudflare Tunnel**（或 **Tailscale Funnel**），提供安全可控的实时检索、代码关系分析、DuckDB 查表、文档提取、原子编辑、多步任务编排与持久化 Python 计算能力。

## 核心特性

- **单用户 GitHub OAuth 与高韧性鉴权**：强制校验 `MCP_GITHUB_OWNER_ID`（缺失或占位配置时 fail-closed 拒绝启动）；OAuth 客户端与令牌经 Fernet 加密持久化；支持日常关闭公网动态注册（`MCP_ALLOW_DCR=0`）与客户端数量上限（`MCP_MAX_REGISTERED_CLIENTS`）；上游校验具备单飞去重（single-flight）、短暂网络故障重建连接重试与有界容错缓存。
- **Windows 路径与重解析点隔离**：基于 Win32 `CreateFileW` 祖先/目标句柄锁定与重解析点校验，阻断目录穿越、NTFS Junction、符号链接、多硬链接别名、敏感文件（`.env`、`.git`、凭据与私钥等），并禁止写入运行中的 MCP 服务目录和持久化状态目录。
- **组合式只读探索与代码智能**：`list_workspace_dir` 支持单次调用合并列目录、文件预览、递归正文搜索、Git 变更及项目环境识别；`outline_workspace_files` 支持按 CommonMark 围栏规则提取 Markdown 与多语言顶层符号；`query_workspace_symbol` 通过 `ripgrep` + `ast-grep` 返回定义、引用、调用方与被调用方，并支持可选只读接入工作区已有 **Codegraph 1.6.x** 索引查两层上游影响。
- **本地数据表与文档检查**：`query_workspace_tables` 在隔离只读内存 DuckDB 中直接查询 1–4 个本地 CSV/TSV/Parquet/JSONL/JSON/DuckDB 文件；`inspect_workspace_document` 支持 Excel、Word、PPT、图片尺寸及基于 `pypdf` 的 PDF 分页正文提取。
- **CRLF 无损原子编辑、写后验证与一键撤销**：支持版本哈希乐观锁编辑（`edit_workspace_file` / `write_workspace_file`）、多文件原子批量编辑与明确写后验证状态（`batch_edit_workspace_files`）、自动滚动备份（最近 200 份）以及 `restore_workspace_backup` 一键按备份编号恢复。
- **多执行器、持久化 Python 会话与任务 DAG**：支持 `pwsh`、直连 `python` 与直连 `node` 执行；支持并发独立检查（`run_workspace_checks`）、跨轮保留变量与内存数据的持久化 Python 会话（`python_session`），以及支持依赖编排、并发执行、失败分支跳过与版本复核的任务级工具（`run_workspace_task`）。

> **Gemini 使用注意**：在 Gemini 网页端或桌面端中，**必须通过「新对话 -> 输入框下方选择“任务”」挂载自定义 MCP**；普通对话模式不会调用自定义 MCP 工具。

## 工具清单（共 22 个）

| # | 工具名 | 类型 | 说明与关键限制 |
|---:|---|---|---|
| 1 | `probe` | 只读 | 连通性与 OAuth 鉴权探针（返回 `WG-MCP-OAUTH-PROBE-001`）。 |
| 2 | `list_workspaces` | 只读 | 列出已配置的工作区名称与本机根目录映射。 |
| 3 | `list_workspace_dir` | 只读 | 列目录（`depth` 1~5、`after_path` 游标、`sort='name'/'mtime'`）。可一次合并 `preview_glob`（最多 8 个文件预览）、递归 `query` 搜索、`include_git=true` 与 `include_project=true`（自动识别 `.venv`、包管理器、入口与候选检查命令）。 |
| 4 | `find_workspace_files` | 只读 | 通过 Everything CLI（`es.exe`）极速按文件名检索，缺失或失败自动降级 `rg --files`，支持 `sort='name'/'mtime'`。 |
| 5 | `search_workspace_content` | 只读 | 基于 `rg.exe --json` 流式全文检索（支持 `regex`、`case_sensitive`、`glob`、`context_lines` 0~5、`output_mode='content'/'files_with_matches'/'count'`，1 MiB 文件上限）。 |
| 6 | `read_workspace_ranges` | 只读 | 单次读取最多 8 段 1-based（或负行尾）区间（每段最多 500 行 / 16,384 字符、跨段 36 KiB 预算、可选 `include_line_hashes`）；>1 MiB 文件（上限 50 MiB）自动流式只读返回 `version="unhashed-large"`。 |
| 7 | `outline_workspace_files` | 只读 | 批量抽取 1~16 个文件（Python/JS/TS/Go/Rust/PS1/Markdown/TOML/YAML/JSON，Markdown 遵循 CommonMark 围栏边界，24 KiB 预算）的顶层符号与精确行号范围。 |
| 8 | `query_workspace_git` | 只读 | 支持 9 种只读 Git 操作：`status`、`log`、`diff`、`diff_staged`、`diff_stat`、`show`（限 commit）、`branch`、`worktree`、`blame`（16,000 字符上限、10 秒超时并过滤受保护文件）。 |
| 9 | `search_workspace_ast` | 只读 | 基于 `ast-grep --json=stream` 的多语言代码结构搜索（1 MiB 上限、居中截断）。 |
| 10 | `query_workspace_symbol` | 只读 | 查询 Python/JS/JSX/TS/TSX 单个符号的定义、非调用引用、调用方与被调用方（支持命名导入别名）；传 `include_impact=true` 可只读读取工作区根目录 Codegraph 1.6.x 索引补充两层上游调用影响。 |
| 11 | `query_workspace_tables` | 只读 | 在隔离只读内存 DuckDB 中对 1~4 个本地 CSV/TSV/Parquet/JSONL/JSON/DuckDB 文件执行 `SELECT`/`WITH`（空 `sql` 返回 schema；禁用外网与扩展加载，24 KiB 预算，10 秒超时）。 |
| 12 | `inspect_workspace_document` | 只读 | 只读检查 Excel 工作表切片、Word 段落/表格、PPT 幻灯片、图片尺寸，以及通过 `pypdf` 分页提取 PDF 文本层（单次最多 10 页、每页 2,000 字符，支持 `text_offset` 续读）。 |
| 13 | `edit_workspace_file` | 写入 | 对已有 UTF-8 文件执行 1~12 处精确替换（支持行范围、`replace_all`、`line_hash` 与 `dry_run` 预览），保留原换行符并自动备份返回 `backup_id`。 |
| 14 | `write_workspace_file` | 写入 | 创建或覆写 UTF-8 文件（上限 1 MiB，传 `version="missing"` 仅新建），覆写前自动备份。 |
| 15 | `batch_edit_workspace_files` | 写入/校验 | 一次编辑或新建 1~8 个文件（默认失败回滚，可选 `best_effort=true`）并支持写后 `verify_command`（`pwsh`/`python`/`node`）。查看 `overall_ok` 与 `outcome`（`verified`、`applied_unverified`、`verification_failed`、`verification_timed_out`、`partially_applied`、`rolled_back`、`rollback_failed`）。 |
| 16 | `restore_workspace_backup` | 写入 | 按单个 `backup_id` 恢复历史编辑/覆写版本，仅在路径与当前文件版本匹配时执行，防止覆盖后续外部改动。 |
| 17 | `run_workspace_checks` | 执行 | 并发执行 1~4 个独立检查（支持 `pwsh`、`python`、`node`，单步 1~60 秒，合计输出上限 16 KiB）。 |
| 18 | `run_workspace_command` | 执行 | 支持 `pwsh`、直连 `python` 与直连 `node` 执行，可同步返回或后台运行（超过 25 秒自动转后台）。 |
| 19 | `python_session` | 执行 | 使用项目虚拟环境运行持久化 Python 进程（`action='start'/'run'/'close'`），跨轮保留导入、变量与内存表（最多 3 个会话、空闲 20 分钟自动释放、单单元 1~60 秒）。 |
| 20 | `run_workspace_task` | 执行 | 在单工作区一次提交可选原子 `file_edits` 与 1~8 个带依赖步骤（最多 4 步并行），支持失败跳过下游分支、写后版本复核、`request_id` 去重及后台续查/停止。 |
| 21 | `read_command_job` | 只读 | 列出保留作业、并发轮询 1~8 个 `job_ids`（最多 20 秒并附失败摘要），或对单个命令/任务编号做 `offset`/`since_offset`/`tail_chars`/`query` 增量查询。 |
| 22 | `stop_command_job` | 执行 | 通过独立控制线程池与 Win32 Job Object 立即终止运行中的命令或任务及其整个子进程树。 |

## 关键能力说明

### 任务级多步编排（`run_workspace_task`）

可在单次调用中完成构建、批量修改与并发核验：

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

- 默认依次串行；显式传入 `depends_on: []` 表示独立步骤（最多 4 步并行，单步 1~60 秒）。
- 仅当所有末端步骤均标为 `kind="check"` 并成功，且所有 `file_edits` 复核版本未被改动时，才返回 `outcome="verified"`（否则返回 `completed_unverified`、`verification_failed` 或 `edits_changed`）。
- 最多同时运行 2 个任务，进程内保留最近 16 条记录用于 `request_id` 去重。

### 符号调用关系与 Codegraph 影响分析（`query_workspace_symbol`）

- 由 `ripgrep` 预选最多 50 个候选文件，`ast-grep-py` 在内存解析定义、非调用引用、调用方与被调用方（支持命名导入别名）。
- 传 `include_impact=true` 时，只读查询工作区根目录已有的 `.codegraph/codegraph.db`（Codegraph 1.6.x），返回两层上游调用（`depth=1`、`depth=2`）并核对内容摘要（状态为 `matched`、`partial`、`unavailable` 或 `no_live_definition`）。

### 持久化 Python 计算会话（`python_session`）

- 以 `action="start"` 创建会话并运行首段代码，后续传 `action="run"` 与 `session_id` 复用内存状态，结束后传 `action="close"` 释放进程。
- 自动从目标目录向工作区根查找最近的有效 `.venv`。普通 Python 异常后会话仍可继续使用；执行超时或主动关闭会终止对应进程树。

## 快速开始

### 1. 环境准备

- Windows 10/11，安装 **Python 3.11+** 与 **PowerShell 7 (`pwsh`)**
- 公网 HTTPS 隧道：**[Cloudflare Tunnel (`cloudflared`)](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/)**（推荐，HTTP/2 长连接更稳）或 **[Tailscale Funnel](https://tailscale.com/)**
- 可选命令行工具（加入 `PATH` 或通过环境变量指定）：`rg.exe`、`es.exe`、`ast-grep.exe`、`git.exe`、`node.exe`

### 2. 安装依赖

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -e .
.\.venv\Scripts\pip.exe install pytest httpx
```

### 3. 配置环境变量与 GitHub OAuth 密钥

1. 参考 `.env.example` 配置真实参数（`MCP_PUBLIC_BASE`、`MCP_PUBLIC_HOST`、`MCP_GITHUB_CLIENT_ID`、`MCP_GITHUB_OWNER_ID`、`MCP_WORKSPACES_JSON`）。
2. 在 GitHub 创建 OAuth App，回调地址填写 `https://<your-domain>/auth/callback`。
3. 使用 Windows DPAPI（当前用户作用域）加密保存 GitHub Client Secret：

```powershell
$dir = Join-Path $env:LOCALAPPDATA 'WindowsGeminiMCP'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$secret = Read-Host -Prompt 'GitHub OAuth Client Secret' -AsSecureString
ConvertFrom-SecureString $secret | Set-Content (Join-Path $dir 'github-client-secret.dpapi') -Encoding UTF8
```

4. 首次初始化持久化状态目录：

```powershell
$stateDir = Join-Path $env:LOCALAPPDATA 'WindowsGeminiMCP\live-state'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
.\.venv\Scripts\python.exe synthetic_edits.py init --workspaces
```

### 4. 配置隧道并启动服务

#### 方式 A：Cloudflare Tunnel（推荐）

将 Cloudflare Tunnel Token 写入 `%LOCALAPPDATA%\WindowsGeminiMCP\cf-tunnel.token`（仅限当前用户可读），并将公网域名指向 `http://127.0.0.1:8766`：

```powershell
.\start_cloudflared_tunnel.ps1
```

在另一个终端启动 MCP 服务：

```powershell
$env:MCP_ALLOW_DCR = '1'   # 仅首次在 Gemini App 关联连接器时临时开启
.\start_live_task.ps1
```

#### 方式 B：Tailscale Funnel

```powershell
tailscale funnel --bg --set-path=/mcp 8766
$env:MCP_ALLOW_DCR = '1'
.\start_live_task.ps1
```

在 Gemini App 关联成功后，保持 `start_live_task.ps1` 默认的 `MCP_ALLOW_DCR=0` 关闭公网动态注册。

### 5. 运行测试

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### 6. 可选：托管为 3 个无闪窗计划任务（含睡眠唤醒自愈）

在管理员 PowerShell 中运行 `register_tasks.ps1`，一次性注册 3 个用户级计划任务：

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\register_tasks.ps1
```

| 任务 | 触发器 | 动作 |
| --- | --- | --- |
| `WindowsGeminiMcpLive` | 登录时 + 开机时 | `wscript.exe //B //Nologo launch_hidden.vbs`（以 `-Detach` 启动并校验 `/healthz` 200） |
| `WindowsGeminiMcpLiveGuard` | 每分钟 + Modern Standby/S3 唤醒事件（`Kernel-Power 507` / `Power-Troubleshooter 1`） | `wscript.exe //B //Nologo guard_hidden.vbs`（巡检本地 `/healthz`、隧道 `127.0.0.1:20241/ready` 与公网可用性） |
| `WindowsGeminiMcpTunnel` | 登录时 + 开机时 | `wscript.exe //B //Nologo tunnel_hidden.vbs`（`start_cloudflared_tunnel.ps1`，HTTP/2 + 本地监控端口） |

三项任务均通过 GUI 子系统宿主 `wscript.exe` 启动，不会闪现终端窗口；`launch_detached.ps1` 使用 `CreateNoWindow` 启动 Python，并通过 `MCP_LOG_FILE` 将日志输出到 `%LOCALAPPDATA%\WindowsGeminiMCP\server.log`。

## 默认限制与安全策略

- **文本读写限制**：单文件编辑/写入上限 `1 MiB` UTF-8；`read_workspace_ranges` 单段最多 `500` 行、`16,384` 字符，跨段预算 `36 KiB`，大文件（>1 MiB 至 50 MiB）自动流式只读。
- **`.agents/` 选择性白名单与敏感路径屏蔽**：放行 `.agents/` 下安全子目录（`handoffs`、`rules`、`skills`、`plans`、`workflows`、`templates`、`docs`、`notes`、`memory`）与根目录文档，同时在 Python 与 CLI 规则中严格屏蔽 `.agents/credentials`、`.env*`、`.netrc`、`.pgpass`、`.pypirc`、`secrets`、`api_key*`、`auth_token*`、`cookie*`、`id_rsa`、`id_ed25519` 及证书/密钥扩展名。
- **长连接与并发保护**：Uvicorn keep-alive 默认 `120s`（`MCP_KEEP_ALIVE_SECONDS`），高于 Cloudflare 90s 连接池超时；阻塞工具并发上限默认 `8`（`MCP_MAX_CONCURRENT_BLOCKING`）；`stop_command_job` 使用独立控制线程池，防止被高负载任务饿死。
- **本机命令行恢复备份**：`.\.venv\Scripts\python.exe .\synthetic_edits.py restore-direct <workspace> <backup_id>`。

## 安全建议

- 使用 `icacls` 收紧 `%LOCALAPPDATA%\WindowsGeminiMCP` 权限，仅保留当前用户、`SYSTEM` 与 `Administrators`。
- 切勿将 `.env`、`workspaces.json`、`*.dpapi` 或 `cf-tunnel.token` 提交至公开仓库。
- 所有写入工具默认拒绝修改运行中的 MCP 服务目录与 `%LOCALAPPDATA%\WindowsGeminiMCP`。

## 开源协议

[MIT](LICENSE)
