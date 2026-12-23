"""Local command runners, project discovery and background jobs for live workspaces."""

import asyncio
import base64
import codecs
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
import tomllib

if os.name == "nt":
    import winreg
else:
    winreg = None

from live_workspaces import (
    CREATE_NO_WINDOW,
    DRIVE_PATH,
    _close_job_object,
    _create_and_assign_job_object,
    _kernel32,
    _terminate_and_close_job_object,
    live_target,
    read_live,
    terminate_process_tree,
)
from synthetic_edits import offline_placeholder, regular_file, reparse
from workspace_files import WORKSPACES


PWSH = Path(shutil.which("pwsh") or r"C:\Program Files\PowerShell\7\pwsh.exe")
NODE = Path(shutil.which("node.exe") or "C:/Program Files/nodejs/node.exe")
MAX_COMMAND_CHARS = 16000
MAX_CAPTURE_CHARS = 32768
MAX_RETURN_CHARS = 8000
HEAD_RETURN_CHARS = 2000
TAIL_RETURN_CHARS = MAX_RETURN_CHARS - HEAD_RETURN_CHARS
_HEAD_CAPTURE_LIMIT = 8192
MAX_RETAINED_JOBS = 32
MAX_RUNNING_JOBS = 8
SYNC_WAIT_CAP_SECONDS = 25
MAX_COMMAND_TIMEOUT_SECONDS = 600
MAX_JOB_WAIT_SECONDS = 20
MAX_CONCURRENT_CHECKS = 4
MAX_CHECK_TIMEOUT_SECONDS = 60
MAX_CHECKS_TOTAL_OUTPUT_CHARS = 16000

logger = logging.getLogger("workspace_commands")

_SENSITIVE_ENV_TOKENS = (
    "TOKEN", "SECRET", "API_KEY", "PASSWORD", "PASSWD",
    "CREDENTIAL", "PRIVATE_KEY", "COOKIE", "AUTH",
)
_SENSITIVE_ENV_PREFIXES = ("MCP_PROBE_", "AWS_", "AZURE_")
_AUDIT_LOG_NAME = "command-audit.jsonl"
_AUDIT_LOG_MAX_BYTES = 5 * 1024 * 1024
_SPILL_DIR_NAME = "cmd-outputs"
_MAX_SPILL_BYTES = 2 * 1024 * 1024
_AUDIT_LOCK = threading.Lock()
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{35}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_AUTH_HEADER_RE = re.compile(r"""(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s'"`]+)""")
_URL_CRED_RE = re.compile(r"(\bhttps?://[^/\s:@]+:)([^/\s@]{4,})(@)")
_KV_SECRET_RE = re.compile(
    r"(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"secret[_-]?key|private[_-]?key|password|passwd|db_password|connection_string)"
    r"""\s*[=:]\s*['"]?)([^\s'",;}\]\r\n]{8,})"""
)
_KV_SAFE_LITERALS = frozenset({"none", "null", "true", "false", "[redacted]"})


def strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text)


def redact_secrets(text: str) -> tuple[str, int]:
    """Mask common secrets, tokens, private keys, and credentials in output text."""
    if not text:
        return text, 0
    total = 0
    text, n = _PEM_PRIVATE_KEY_RE.subn("[REDACTED:PRIVATE_KEY]", text)
    total += n
    text, n = _PROVIDER_TOKEN_RE.subn("[REDACTED:TOKEN]", text)
    total += n
    text, n = _JWT_RE.subn("[REDACTED:JWT]", text)
    total += n

    def _mask_g2(m: re.Match[str]) -> str:
        nonlocal total
        if m.group(2).startswith("[REDACTED"):
            return m.group(0)
        total += 1
        return f"{m.group(1)}[REDACTED]"

    text = _AUTH_HEADER_RE.sub(_mask_g2, text)

    def _mask_url(m: re.Match[str]) -> str:
        nonlocal total
        if m.group(2).startswith("[REDACTED"):
            return m.group(0)
        total += 1
        return f"{m.group(1)}[REDACTED]{m.group(3)}"

    text = _URL_CRED_RE.sub(_mask_url, text)

    def _mask_kv(m: re.Match[str]) -> str:
        nonlocal total
        val = m.group(2)
        if val.lower() in _KV_SAFE_LITERALS or val.startswith("[REDACTED"):
            return m.group(0)
        total += 1
        return f"{m.group(1)}[REDACTED]"

    text = _KV_SECRET_RE.sub(_mask_kv, text)
    return text, total


def _write_command_audit(store_dir: Path | None, record: dict[str, object]) -> None:
    if store_dir is None:
        return
    path = store_dir / _AUDIT_LOG_NAME
    entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **record}
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    try:
        with _AUDIT_LOCK:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists() and path.stat().st_size >= _AUDIT_LOG_MAX_BYTES:
                rotated = path.with_name(f"{path.name}.1")
                if rotated.exists():
                    rotated.unlink()
                path.replace(rotated)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(line)
    except OSError as exc:
        logger.warning("Failed to write command audit entry: %s", exc)


def _command_preview(command: str) -> tuple[str, str]:
    normalized = " ".join(command.split())
    redacted, _ = redact_secrets(normalized[:240])
    digest = hashlib.sha256(command.encode("utf-8", errors="replace")).hexdigest()[:16]
    return redacted, digest


def _is_sensitive_env_key(key: str) -> bool:
    upper = key.upper()
    return upper.startswith(_SENSITIVE_ENV_PREFIXES) or any(token in upper for token in _SENSITIVE_ENV_TOKENS)


_PATH_REFRESH_LOCK = threading.Lock()
_PATH_REFRESH_CACHE: tuple[float, str] | None = None
_PATH_REFRESH_TTL_SECONDS = 60.0


def _merged_windows_path(current_path: str) -> str:
    """Merge live Windows Machine+User registry Path entries with current_path (cached 60s)."""
    global _PATH_REFRESH_CACHE
    if winreg is None:
        return current_path
    now = time.monotonic()
    with _PATH_REFRESH_LOCK:
        if _PATH_REFRESH_CACHE is not None and (now - _PATH_REFRESH_CACHE[0]) < _PATH_REFRESH_TTL_SECONDS:
            reg_path = _PATH_REFRESH_CACHE[1]
        else:
            reg_parts: list[str] = []
            for hive, subkey in (
                (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
                (winreg.HKEY_CURRENT_USER, r"Environment"),
            ):
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        val, _ = winreg.QueryValueEx(key, "Path")
                        if isinstance(val, str) and val.strip():
                            reg_parts.append(os.path.expandvars(val))
                except OSError:
                    pass
            reg_path = ";".join(reg_parts)
            _PATH_REFRESH_CACHE = (now, reg_path)
    if not reg_path:
        return current_path
    seen: set[str] = set()
    merged: list[str] = []
    for item in (*current_path.split(";"), *reg_path.split(";")):
        cleaned = item.strip()
        if not cleaned:
            continue
        norm = cleaned.rstrip("\\").casefold()
        if norm not in seen:
            seen.add(norm)
            merged.append(cleaned)
    return ";".join(merged)


def _build_command_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not _is_sensitive_env_key(key)}
    for path_key in ("PATH", "Path"):
        if path_key in env:
            env[path_key] = _merged_windows_path(env[path_key])
            break
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["NO_COLOR"] = "1"
    env["CLICOLOR"] = "0"
    env["FORCE_COLOR"] = "0"
    env["TERM"] = "dumb"
    return env


@dataclass
class StreamCapture:
    decoder: codecs.IncrementalDecoder = field(
        default_factory=lambda: codecs.getincrementaldecoder("utf-8")("replace")
    )
    _head_chunks: list[str] = field(default_factory=list)
    _head_len: int = 0
    _tail_chunks: deque[str] = field(default_factory=deque)
    _tail_len: int = 0
    total_chars: int = 0
    truncated: bool = False
    spill_path: Path | None = None
    _spill_bytes: int = 0
    _spill_fh: object | None = field(default=None, repr=False)
    _finished: bool = False
    _cached_render_chars: int = -1
    _cached_render: tuple[str, bool, int] | None = field(default=None, repr=False)
    _cached_full_key: tuple[int, int, bool] | None = field(default=None, repr=False)
    _cached_full: tuple[str, int] | None = field(default=None, repr=False)

    def _open_spill(self) -> object | None:
        if self._spill_fh is not None:
            return self._spill_fh
        if self.spill_path is None:
            return None
        try:
            self.spill_path.parent.mkdir(parents=True, exist_ok=True)
            self._spill_fh = self.spill_path.open("ab", buffering=65536)
        except OSError:
            self._spill_fh = None
        return self._spill_fh

    def flush_spill(self) -> None:
        fh = self._spill_fh
        if fh is not None:
            try:
                fh.flush()
            except OSError:
                pass

    def close_spill(self) -> None:
        fh = self._spill_fh
        self._spill_fh = None
        if fh is not None:
            try:
                fh.flush()
            except OSError:
                pass
            try:
                fh.close()
            except OSError:
                pass

    def _push_piece(self, piece: str) -> None:
        if not piece:
            return
        self.total_chars += len(piece)
        if self.spill_path is not None and self._spill_bytes < _MAX_SPILL_BYTES:
            encoded = piece.encode("utf-8", errors="replace")
            room = _MAX_SPILL_BYTES - self._spill_bytes
            chunk = encoded[:room]
            fh = self._open_spill()
            if fh is not None:
                try:
                    fh.write(chunk)
                    self._spill_bytes += len(chunk)
                    if self._spill_bytes >= _MAX_SPILL_BYTES:
                        self.close_spill()
                except OSError:
                    self.close_spill()
        if self._head_len < _HEAD_CAPTURE_LIMIT:
            need = _HEAD_CAPTURE_LIMIT - self._head_len
            head_part = piece[:need]
            self._head_chunks.append(head_part)
            self._head_len += len(head_part)
        self._tail_chunks.append(piece)
        self._tail_len += len(piece)
        while self._tail_len > MAX_CAPTURE_CHARS and self._tail_chunks:
            first_len = len(self._tail_chunks[0])
            if self._tail_len - first_len >= MAX_CAPTURE_CHARS:
                self._tail_chunks.popleft()
                self._tail_len -= first_len
                self.truncated = True
            elif len(self._tail_chunks) == 1:
                excess = self._tail_len - MAX_CAPTURE_CHARS
                self._tail_chunks[0] = self._tail_chunks[0][excess:]
                self._tail_len -= excess
                self.truncated = True
                break
            else:
                break

    def append(self, chunk: bytes) -> None:
        self._push_piece(self.decoder.decode(chunk, final=False))

    def finish(self) -> None:
        self._push_piece(self.decoder.decode(b"", final=True))
        self._finished = True
        self.close_spill()

    def render(self) -> tuple[str, bool, int]:
        if self._cached_render is not None and self._cached_render_chars == self.total_chars:
            return self._cached_render
        if not self.truncated:
            full, redactions = redact_secrets(strip_ansi("".join(self._tail_chunks)))
            if len(full) <= MAX_RETURN_CHARS:
                result = (full, False, redactions)
            else:
                head = full[:HEAD_RETURN_CHARS]
                tail = full[-TAIL_RETURN_CHARS:] if TAIL_RETURN_CHARS > 0 else ""
                dropped = len(full) - len(head) - len(tail)
                result = (f"{head}\n...[truncated {dropped} chars]...\n{tail}", True, redactions)
        else:
            head_clean, head_red = redact_secrets(strip_ansi("".join(self._head_chunks)))
            tail_clean, tail_red = redact_secrets(strip_ansi("".join(self._tail_chunks)))
            head = head_clean[:HEAD_RETURN_CHARS]
            tail = tail_clean[-TAIL_RETURN_CHARS:] if TAIL_RETURN_CHARS > 0 else ""
            dropped = max(0, self.total_chars - len(head) - len(tail))
            result = (f"{head}\n...[truncated {dropped} chars]...\n{tail}", True, head_red + tail_red)
        self._cached_render_chars = self.total_chars
        self._cached_render = result
        return result

    def text(self) -> tuple[str, bool]:
        rendered, truncated, _ = self.render()
        return rendered, truncated

@dataclass
class CommandJob:
    job_id: str
    cwd: Path
    process: subprocess.Popen
    timeout_seconds: int
    stdout: StreamCapture = field(default_factory=StreamCapture)
    stderr: StreamCapture = field(default_factory=StreamCapture)
    status: str = "running"
    returncode: int | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)
    done: threading.Event = field(default_factory=threading.Event)
    timer: threading.Timer | None = None
    readers: list[threading.Thread] = field(default_factory=list)
    job_handle: int | None = None
    workspace: str = ""
    store_dir: Path | None = None
    started_at: float = field(default_factory=time.perf_counter)
    finished_at: float | None = None
    runner: str = "pwsh"
    command_sha256: str = ""
    script_path: Path | None = None
    async_waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = field(default_factory=list, repr=False)


_JOBS: OrderedDict[str, CommandJob] = OrderedDict()
_PENDING_STARTS = 0
_JOBS_LOCK = threading.Lock()


def valid_int_range(value: int, low: int, high: int) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and low <= value <= high


def sanitize_error(error: Exception) -> str:
    return DRIVE_PATH.sub("<path>", str(error))[:300]


def resolve_command_cwd(store: Path, workspace: str, directory: str = "") -> Path:
    if workspace not in WORKSPACES:
        raise ValueError("unknown workspace")
    prefix = f"{workspace}/{directory}" if directory else workspace
    try:
        folder = live_target(store, f"{prefix}/cmd-scope-check.txt").parent
    except OSError:
        raise ValueError("workspace directory is unavailable") from None
    if not folder.is_dir():
        raise ValueError("workspace directory is unavailable")
    return folder


def encode_pwsh_command(command: str) -> str:
    payload_b64 = base64.b64encode(command.encode("utf-8")).decode("ascii")
    script = (
        "if ($PSStyle) { $PSStyle.OutputRendering = 'PlainText' }\n"
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$OutputEncoding = [System.Text.Encoding]::UTF8\n"
        f"$__c = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{payload_b64}'))\n"
        "$__errs = $null\n"
        "[void][System.Management.Automation.Language.Parser]::ParseInput($__c, [ref]$null, [ref]$__errs)\n"
        "if ($__errs.Count -gt 0) { [Console]::Error.WriteLine($__errs[0].Message); exit 1 }\n"
        "$global:LASTEXITCODE = 0\n"
        "$__w = $__c + \"`nif (-not `$?) { if (`$LASTEXITCODE) { exit `$LASTEXITCODE } else { exit 1 } }`nexit 0\"\n"
        "& ([scriptblock]::Create($__w))"
    )
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _drain_stream(stream, capture: StreamCapture, job_lock: threading.Lock) -> None:
    try:
        while True:
            chunk = stream.read1(4096)
            if not chunk:
                break
            with job_lock:
                capture.append(chunk)
    finally:
        with job_lock:
            capture.finish()
        try:
            stream.close()
        except OSError:
            pass


def _finalize_job(job: CommandJob) -> None:
    code = job.process.wait()
    with job.lock:
        if job.timer is not None:
            job.timer.cancel()
        job.returncode = code
        if job.status == "running":
            job.status = "completing"
        job_handle = job.job_handle
        job.job_handle = None
    _close_job_object(job_handle)
    for reader in job.readers:
        reader.join(timeout=1.5)
    with job.lock:
        if job.status == "completing":
            job.status = "completed"
        final_status, final_rc = job.status, job.returncode
        job.finished_at = time.perf_counter()
        _, _, out_red = job.stdout.render()
        _, _, err_red = job.stderr.render()
    _write_command_audit(job.store_dir, {
        "event": "finish", "job_id": job.job_id, "workspace": job.workspace,
        "command_sha256": job.command_sha256, "status": final_status, "returncode": final_rc,
        "duration_ms": round((time.perf_counter() - job.started_at) * 1000, 1),
        "redactions": out_red + err_red,
    })
    with job.lock:
        script_path = job.script_path
        job.script_path = None
    if script_path is not None:
        try:
            script_path.unlink(missing_ok=True)
        except OSError:
            pass
    with job.lock:
        job.done.set()
        waiters = list(job.async_waiters)
        job.async_waiters.clear()
    for loop, evt in waiters:
        try:
            loop.call_soon_threadsafe(evt.set)
        except RuntimeError:
            pass


def _expire_job(job: CommandJob) -> None:
    with job.lock:
        if job.status != "running":
            return
        job.status = "timed_out"
        job_handle = job.job_handle
        job.job_handle = None
    terminate_process_tree(job.process.pid, job_handle=job_handle, process=job.process)


def _cleanup_job_spills(job: CommandJob) -> None:
    if job.script_path is not None:
        try:
            job.script_path.unlink(missing_ok=True)
        except OSError:
            pass
        job.script_path = None
    for cap in (job.stdout, job.stderr):
        cap.close_spill()
        if cap.spill_path is not None:
            try:
                cap.spill_path.unlink(missing_ok=True)
            except OSError:
                pass


def cleanup_stale_spills(store_dir: Path) -> int:
    """Remove orphaned cmd-outputs spill and temp script files not owned by any active tracked job."""
    spill_dir = store_dir / _SPILL_DIR_NAME
    if not spill_dir.is_dir():
        return 0
    with _JOBS_LOCK:
        active_names: set[str] = set()
        for item in _JOBS.values():
            if item.script_path is not None:
                active_names.add(item.script_path.name)
            for cap in (item.stdout, item.stderr):
                if cap.spill_path is not None:
                    active_names.add(cap.spill_path.name)
    removed = 0
    try:
        entries = list(spill_dir.iterdir())
    except OSError:
        return 0
    for entry in entries:
        if not entry.is_file() or not (entry.suffix.lower() in {".log", ".ps1", ".py"} or entry.name.endswith(".cmd.js")):
            continue
        if entry.name in active_names:
            continue
        try:
            entry.unlink(missing_ok=True)
            removed += 1
        except OSError:
            pass
    if removed:
        logger.info("Purged %d stale spill file(s) from %s", removed, _SPILL_DIR_NAME)
    return removed


def shutdown_all_jobs(wait_seconds: float = 2.0) -> int:
    """Terminate all active command jobs and clean up retained spill files on shutdown."""
    with _JOBS_LOCK:
        jobs = list(_JOBS.values())
        _JOBS.clear()
    stopped = 0
    for job in jobs:
        job_handle = None
        with job.lock:
            if job.timer is not None:
                job.timer.cancel()
            was_running = job.status == "running"
            if was_running:
                job.status = "stopped"
                job_handle = job.job_handle
                job.job_handle = None
        if was_running:
            stopped += 1
            terminate_process_tree(job.process.pid, job_handle=job_handle, process=job.process)
    deadline = time.monotonic() + max(0.0, wait_seconds)
    for job in jobs:
        remaining = max(0.0, deadline - time.monotonic())
        if not job.done.is_set() and remaining > 0:
            job.done.wait(timeout=remaining)
        with job.lock:
            _cleanup_job_spills(job)
    return stopped


def _prune_finished_jobs_locked() -> None:
    while len(_JOBS) >= MAX_RETAINED_JOBS:
        evict_key = next((key for key, item in _JOBS.items() if item.done.is_set()), None)
        if evict_key is None:
            break
        evicted = _JOBS.pop(evict_key, None)
        if evicted is not None:
            _cleanup_job_spills(evicted)


def _suggested_poll_seconds(status: str, elapsed: float, remaining: float) -> int:
    if status != "running":
        return 0
    if elapsed < 10:
        base = 2
    elif elapsed < 30:
        base = 5
    elif elapsed < 120:
        base = 10
    else:
        base = 15
    if remaining > 0:
        return max(1, min(base, int(remaining)))
    return 1


def _job_progress_meta(job: CommandJob, status: str) -> dict[str, object]:
    elapsed = max(0.0, (job.finished_at or time.perf_counter()) - job.started_at)
    remaining = max(0.0, job.timeout_seconds - elapsed) if status == "running" else 0.0
    return {
        "elapsed_seconds": round(elapsed, 2),
        "runner": job.runner,
        "timeout_seconds": job.timeout_seconds,
        "remaining_seconds": round(remaining, 2),
        "stdout_chars": job.stdout.total_chars,
        "stderr_chars": job.stderr.total_chars,
        "suggested_poll_seconds": _suggested_poll_seconds(status, elapsed, remaining),
    }


def _failure_summary(status: str, returncode: int | None, stdout: str, stderr: str) -> str:
    """Select an actionable line from the already redacted head and tail."""
    if status != "completed":
        return status
    lines = (stderr.strip() or stdout.strip()).splitlines()
    for line in reversed(lines):
        if re.match(r"^([A-Za-z0-9_.]*(Error|Exception)( [^:]+)?|FAILED|FAIL|error):? ", line.strip(), re.I):
            return line.strip()[:300]
    return lines[-1].strip()[:300] if lines else f"exit code {returncode}"


def _snapshot_job(job: CommandJob, *, note: str = "") -> dict:
    with job.lock:
        stdout_text, out_trunc, out_red = job.stdout.render()
        stderr_text, err_trunc, err_red = job.stderr.render()
        status = "running" if job.status == "completing" else job.status
        returncode = job.returncode
        meta = _job_progress_meta(job, status)
    ok = status == "running" or (status == "completed" and returncode == 0)
    total_red = out_red + err_red
    payload: dict[str, object] = {
        "ok": ok,
        "job_id": job.job_id,
        "status": status,
        "returncode": returncode,
        "cwd": str(job.cwd),
        "stdout": stdout_text,
        "stderr": stderr_text,
        "truncated": out_trunc or err_trunc,
        **meta,
    }
    if total_red > 0:
        payload["redacted"] = True
        payload["redaction_count"] = total_red
    if status == "timed_out":
        payload["error"] = f"command timed out after {job.timeout_seconds}s"
    if not ok:
        payload["failure_summary"] = _failure_summary(status, returncode, stdout_text, stderr_text)
    if note:
        payload["note"] = note
    return payload

def _project_python(cwd: Path, workspace_root: Path) -> Path | None:
    # Prefer the nearest project environment without walking above the workspace.
    if not cwd.is_relative_to(workspace_root):
        return None
    bases = [cwd, *cwd.parents[:len(cwd.parts) - len(workspace_root.parts)]]
    for base in bases:
        venv_dir = base / ".venv"
        scripts_dir = venv_dir / "Scripts"
        cfg_file = venv_dir / "pyvenv.cfg"
        candidate = scripts_dir / "python.exe"
        try:
            for d in (venv_dir, scripts_dir):
                st = d.lstat()
                if not stat.S_ISDIR(st.st_mode) or reparse(st) or offline_placeholder(st):
                    raise ValueError("invalid venv directory")
            if not regular_file(cfg_file) or not regular_file(candidate):
                continue
            return candidate
        except (OSError, ValueError):
            continue
    return None


def _resolve_python_exe(cwd: Path, workspace_root: Path) -> Path:
    return _project_python(cwd, workspace_root) or Path(sys.executable)


def _declares_pytest(config: dict, requirements: list[str]) -> bool:
    groups = [requirements]
    project = config.get("project")
    if isinstance(project, dict):
        groups.append(project.get("dependencies", []))
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            groups.extend(optional.values())
    dev = config.get("dependency-groups")
    if isinstance(dev, dict):
        groups.extend(dev.values())
    return any(isinstance(dep, str) and re.match(r"^pytest(?:$|[^a-zA-Z0-9_.-])", dep.strip(), re.I)
               for group in groups if isinstance(group, list) for dep in group)


def inspect_project(store: Path, workspace: str, directory: str) -> dict:
    """Read only known markers in the requested directory. Never execute project configuration."""
    cwd = resolve_command_cwd(store, workspace, directory)
    prefix = f"{workspace}/{directory}" if directory else workspace
    python = _project_python(cwd, WORKSPACES[workspace])
    result = {
        "python": {"executable": str(python or sys.executable), "project_venv": python is not None},
        "node": {"available": NODE.is_file()},
        "checks": [],
        "unreadable": [],
    }

    def marker(name: str) -> bool:
        try:
            return regular_file(cwd / name)
        except (ValueError, OSError):
            return False

    def entry_file(name: str) -> bool:
        try:
            return regular_file(live_target(store, f"{prefix}/{name}"))
        except (ValueError, OSError):
            return False

    def manifest(name: str, parse) -> dict:
        try:
            data = read_live(store, f"{prefix}/{name}")
            if data is None:
                return {}
            parsed = parse(data.decode("utf-8-sig"))
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, OSError, RecursionError):
            pass
        result["unreadable"].append(name)
        return {}

    pyproject = manifest("pyproject.toml", tomllib.loads)
    project = pyproject.get("project")
    entry_points = project.get("scripts") if isinstance(project, dict) else None
    if isinstance(entry_points, dict):
        result["python"]["console_scripts"] = [
            key for key in entry_points if re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}", key)
        ][:12]
    result["python"]["entry_files"] = [name for name in ("main.py", "__main__.py", "app.py") if marker(name)]
    py_markers = {"uv.lock": "uv", "poetry.lock": "poetry", "Pipfile.lock": "pipenv", "pdm.lock": "pdm"}
    result["python"]["package_managers"] = [pm for name, pm in py_markers.items() if marker(name)]
    requirements = []
    for name in ("requirements.txt", "requirements-dev.txt"):
        if marker(name):
            try:
                data = read_live(store, f"{prefix}/{name}")
                if data:
                    requirements.extend(data.decode("utf-8-sig").splitlines())
            except (ValueError, OSError):
                result["unreadable"].append(name)
            if "pip" not in result["python"]["package_managers"]:
                result["python"]["package_managers"].append("pip")
    tool = pyproject.get("tool")
    if isinstance(tool, dict):
        for manager in ("poetry", "uv", "pdm"):
            if manager in tool and manager not in result["python"]["package_managers"]:
                result["python"]["package_managers"].append(manager)
    pytest_config = isinstance(tool, dict) and "pytest" in tool
    if (pytest_config or marker("pytest.ini") or marker("conftest.py") or entry_file("tests/conftest.py")
            or _declares_pytest(pyproject, requirements)):
        result["checks"].append({"name": "pytest", "runner": "python",
                                 "command": "import pytest; raise SystemExit(pytest.main(['-q']))"})

    package = manifest("package.json", json.loads)
    locks = {"pnpm-lock.yaml": "pnpm", "yarn.lock": "yarn", "bun.lock": "bun",
             "bun.lockb": "bun", "package-lock.json": "npm", "npm-shrinkwrap.json": "npm"}
    declared = str(package.get("packageManager", "")).partition("@")[0]
    managers = sorted({pm for name, pm in locks.items() if marker(name)})
    if declared in locks.values():
        managers = [declared]
    elif not declared and package and not managers:
        managers = ["npm"]
    result["node"]["package_managers"] = managers
    main = package.get("main", "index.js")
    if isinstance(main, str) and entry_file(main.removeprefix("./")):
        result["node"]["entry_file"] = main.removeprefix("./")
    scripts = package.get("scripts")
    if isinstance(scripts, dict) and len(managers) == 1:
        result["node"]["entry_scripts"] = [name for name in ("start", "dev") if isinstance(scripts.get(name), str)]
        for name in ("test", "lint", "typecheck", "build"):
            if isinstance(scripts.get(name), str) and scripts[name].strip():
                result["checks"].append({"name": name, "runner": "pwsh", "command": f"{managers[0]} run {name}"})
    return result


def _write_temp_script(store_dir: Path, job_id: str, runner: str, command: str) -> Path:
    """Write command script into cmd-outputs/ to avoid Windows 32KB CreateProcessW limits."""
    encoded_utf8 = command.encode("utf-8")
    spill_dir = store_dir / _SPILL_DIR_NAME
    spill_dir.mkdir(parents=True, exist_ok=True)
    if runner in {"python", "node"}:
        extension = "py" if runner == "python" else "js"
        script_path = spill_dir / f"{job_id}.cmd.{extension}"
        script_path.write_text(command, encoding="utf-8", newline="\n")
        return script_path
    payload_b64 = base64.b64encode(encoded_utf8).decode("ascii")
    script_path = spill_dir / f"{job_id}.cmd.ps1"
    wrapper = (
        "if ($PSStyle) { $PSStyle.OutputRendering = 'PlainText' }\n"
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8\n"
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$OutputEncoding = [System.Text.Encoding]::UTF8\n"
        f"$__c = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{payload_b64}'))\n"
        "$__errs = $null\n"
        "[void][System.Management.Automation.Language.Parser]::ParseInput($__c, [ref]$null, [ref]$__errs)\n"
        "if ($__errs.Count -gt 0) { [Console]::Error.WriteLine($__errs[0].Message); exit 1 }\n"
        "$global:LASTEXITCODE = 0\n"
        "$__w = $__c + \"`nif (-not `$?) { if (`$LASTEXITCODE) { exit `$LASTEXITCODE } else { exit 1 } }`nexit 0\"\n"
        "& ([scriptblock]::Create($__w))\n"
    )
    script_path.write_text(wrapper, encoding="utf-8", newline="\n")
    return script_path


async def await_job_done_async(job: CommandJob, timeout: float) -> bool:
    """Await job completion on the asyncio event loop without pinning a worker thread or semaphore."""
    if job.done.is_set():
        return True
    loop = asyncio.get_running_loop()
    evt = asyncio.Event()
    waiter = (loop, evt)
    with job.lock:
        if job.done.is_set():
            return True
        job.async_waiters.append(waiter)
    try:
        await asyncio.wait_for(evt.wait(), timeout=timeout)
        return True
    except asyncio.TimeoutError:
        return job.done.is_set()
    finally:
        with job.lock:
            try:
                job.async_waiters.remove(waiter)
            except ValueError:
                pass


def _runner_error(runner: str) -> str | None:
    if runner not in ("pwsh", "python", "node"):
        return "runner must be 'pwsh', 'python' or 'node'"
    if runner == "pwsh" and not PWSH.is_file():
        return "pwsh executable is unavailable"
    if runner == "node" and not NODE.is_file():
        return "Node.js executable is unavailable"
    return None


def _start_command_job(
    store: Path,
    workspace: str,
    command: str,
    directory: str = "",
    timeout_seconds: int = 20,
    background: bool = False,
    runner: str = "pwsh",
    *,
    stop_requested: threading.Event | None = None,
) -> CommandJob | dict:
    global _PENDING_STARTS
    if not command.strip() or len(command) > MAX_COMMAND_CHARS:
        return {"ok": False, "error": f"provide a non-empty command of at most {MAX_COMMAND_CHARS} characters"}
    if not valid_int_range(timeout_seconds, 1, MAX_COMMAND_TIMEOUT_SECONDS):
        return {"ok": False, "error": f"timeout_seconds must be an integer between 1 and {MAX_COMMAND_TIMEOUT_SECONDS}"}
    if isinstance(background, bool) is False:
        return {"ok": False, "error": "background must be a boolean"}
    runner_error = _runner_error(runner)
    if runner_error:
        return {"ok": False, "error": runner_error}
    try:
        cwd = resolve_command_cwd(store, workspace, directory)
        command.encode("utf-8")
    except UnicodeEncodeError:
        return {"ok": False, "error": "command contains invalid Unicode surrogates"}
    except ValueError as error:
        return {"ok": False, "error": sanitize_error(error)}

    env = _build_command_env()
    job_id = f"cmd-{int(time.time())}-{secrets.token_hex(4)}"
    store_dir = store if store.is_dir() else store.parent

    with _JOBS_LOCK:
        running = sum(1 for item in _JOBS.values() if not item.done.is_set())
        if running + _PENDING_STARTS >= MAX_RUNNING_JOBS:
            return {"ok": False, "error": f"too many running background jobs (max {MAX_RUNNING_JOBS}); stop or wait for one first"}
        _PENDING_STARTS += 1
        reserved = True

    script_path: Path | None = None
    try:
        try:
            script_path = _write_temp_script(store_dir, job_id, runner, command)
            if runner == "python":
                py_exe = _resolve_python_exe(cwd, WORKSPACES[workspace])
                prev_pp = env.get("PYTHONPATH", "")
                env["PYTHONPATH"] = f"{cwd}{os.pathsep}{prev_pp}" if prev_pp else str(cwd)
                env["PYTHONSAFEPATH"] = "1"
                argv = [str(py_exe), "-X", "utf8", "-B", str(script_path)]
            elif runner == "node":
                # Node resolves stdin imports relative to the project, not the spill directory.
                argv = [str(NODE), "-"]
            else:
                argv = [
                    str(PWSH), "-NoProfile", "-NonInteractive", "-OutputFormat", "Text",
                    "-ExecutionPolicy", "Bypass", "-File", str(script_path),
                ]
            if stop_requested is not None and stop_requested.is_set():
                script_path.unlink(missing_ok=True)
                return {"ok": False, "status": "stopped"}
            source = script_path.open("rb") if runner == "node" else nullcontext(subprocess.DEVNULL)
            with source as stdin:
                process = subprocess.Popen(
                    argv,
                    cwd=str(cwd),
                    env=env,
                    stdin=stdin,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    creationflags=CREATE_NO_WINDOW,
                )
        except OSError as error:
            if script_path is not None:
                try:
                    script_path.unlink(missing_ok=True)
                except OSError:
                    pass
            return {"ok": False, "error": f"failed to start command: {sanitize_error(error)}"}

        job_handle = _create_and_assign_job_object(process)
        preview, cmd_sha = _command_preview(command)
        spill_dir = store_dir / _SPILL_DIR_NAME
        job = CommandJob(
            job_id=job_id, cwd=cwd, process=process, timeout_seconds=timeout_seconds,
            stdout=StreamCapture(spill_path=spill_dir / f"{job_id}.stdout.log"),
            stderr=StreamCapture(spill_path=spill_dir / f"{job_id}.stderr.log"),
            job_handle=job_handle, workspace=workspace, store_dir=store_dir,
            command_sha256=cmd_sha, script_path=script_path, runner=runner,
        )
        _write_command_audit(store_dir, {
            "event": "start", "job_id": job_id, "workspace": workspace, "directory": directory,
            "runner": runner, "command_preview": preview, "command_sha256": cmd_sha,
            "timeout_seconds": timeout_seconds, "background": background,
        })
        out_thread = threading.Thread(target=_drain_stream, args=(process.stdout, job.stdout, job.lock), daemon=True)
        err_thread = threading.Thread(target=_drain_stream, args=(process.stderr, job.stderr, job.lock), daemon=True)
        job.readers = [out_thread, err_thread]
        out_thread.start()
        err_thread.start()

        timer = threading.Timer(timeout_seconds, _expire_job, args=(job,))
        timer.daemon = True
        job.timer = timer
        timer.start()

        wait_thread = threading.Thread(target=_finalize_job, args=(job,), daemon=True)
        wait_thread.start()

        with _JOBS_LOCK:
            _prune_finished_jobs_locked()
            _JOBS[job_id] = job
            _PENDING_STARTS -= 1
            reserved = False
        return job
    finally:
        if reserved:
            with _JOBS_LOCK:
                _PENDING_STARTS -= 1


def run_workspace_command(
    store: Path,
    workspace: str,
    command: str,
    directory: str = "",
    timeout_seconds: int = 20,
    background: bool = False,
    runner: str = "pwsh",
) -> dict:
    """Execute a local script synchronously or as a job."""
    started = _start_command_job(store, workspace, command, directory, timeout_seconds, background, runner)
    if isinstance(started, dict):
        return started
    job = started
    if background:
        return _snapshot_job(job, note="started in background; poll with read_command_job")

    wait_cap = min(timeout_seconds, SYNC_WAIT_CAP_SECONDS)
    finished = job.done.wait(timeout=wait_cap)
    if not finished and timeout_seconds > SYNC_WAIT_CAP_SECONDS:
        return _snapshot_job(job, note="still running in background; poll with read_command_job")
    if not finished:
        _expire_job(job)
        job.done.wait(timeout=5)
    return _snapshot_job(job)


async def run_workspace_command_async(
    store: Path,
    workspace: str,
    command: str,
    directory: str = "",
    timeout_seconds: int = 20,
    background: bool = False,
    runner: str = "pwsh",
) -> dict:
    """Async variant that releases worker threads/semaphores immediately after spawning the process."""
    started = await asyncio.to_thread(
        _start_command_job, store, workspace, command, directory, timeout_seconds, background, runner,
    )
    if isinstance(started, dict):
        return started
    job = started
    if background:
        return await asyncio.to_thread(_snapshot_job, job, note="started in background; poll with read_command_job")

    wait_cap = min(timeout_seconds, SYNC_WAIT_CAP_SECONDS)
    finished = await await_job_done_async(job, timeout=wait_cap)
    if not finished and timeout_seconds > SYNC_WAIT_CAP_SECONDS:
        return await asyncio.to_thread(_snapshot_job, job, note="still running in background; poll with read_command_job")
    if not finished:
        await asyncio.to_thread(_expire_job, job)
        await await_job_done_async(job, timeout=5)
    return await asyncio.to_thread(_snapshot_job, job)


def _capture_stream_source(cap: StreamCapture) -> tuple[Path | None, int, str]:
    cap.flush_spill()
    # Always retain in-memory tail as fallback in case concurrent eviction removes spill_path.
    fallback_raw = "".join(cap._tail_chunks)
    if cap.spill_path is not None and cap.spill_path.is_file():
        return cap.spill_path, cap._spill_bytes, fallback_raw
    return None, 0, fallback_raw


def _capture_stream_source_cached(
    cap: StreamCapture,
) -> tuple[Path | None, int, str, tuple[int, int, bool], tuple[str, int] | None]:
    cap.flush_spill()
    cache_key = (cap._spill_bytes, cap.total_chars, cap._finished)
    if cap._cached_full is not None and cap._cached_full_key == cache_key:
        return None, 0, "", cache_key, cap._cached_full
    fallback_raw = "".join(cap._tail_chunks)
    if cap.spill_path is not None and cap.spill_path.is_file():
        return cap.spill_path, cap._spill_bytes, fallback_raw, cache_key, None
    return None, 0, fallback_raw, cache_key, None


def _read_bounded_bytes(spill_path: Path, max_bytes: int) -> bytes:
    if max_bytes <= 0:
        return b""
    chunks: list[bytes] = []
    remaining = max_bytes
    with spill_path.open("rb") as fh:
        while remaining > 0:
            part = fh.read(min(65536, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
    return b"".join(chunks)


def _read_stream_source_status(
    spill_path: Path | None, max_bytes: int, fallback_raw: str,
) -> tuple[str, int, bool]:
    used_fallback = False
    if spill_path is not None:
        try:
            raw = _read_bounded_bytes(spill_path, max_bytes).decode("utf-8", errors="replace")
        except OSError:
            raw = fallback_raw
            used_fallback = True
    else:
        raw = fallback_raw
    text, red = redact_secrets(strip_ansi(raw))
    return text, red, used_fallback


def _read_stream_source(spill_path: Path | None, max_bytes: int, fallback_raw: str) -> tuple[str, int]:
    text, red, _ = _read_stream_source_status(spill_path, max_bytes, fallback_raw)
    return text, red


def _read_full_stream(cap: StreamCapture) -> tuple[str, int]:
    spill_path, max_bytes, fallback_raw, cache_key, cached = _capture_stream_source_cached(cap)
    if cached is not None:
        return cached
    text, red, used_fallback = _read_stream_source_status(spill_path, max_bytes, fallback_raw)
    if not used_fallback:
        cap._cached_full_key = cache_key
        cap._cached_full = (text, red)
    return text, red


def _validate_read_job_args(
    wait_seconds: int,
    stream: str,
    offset: int,
    query: str,
    since_offset: int | None,
    tail_chars: int,
) -> dict | None:
    if not valid_int_range(wait_seconds, 0, MAX_JOB_WAIT_SECONDS):
        return {"ok": False, "error": f"wait_seconds must be an integer between 0 and {MAX_JOB_WAIT_SECONDS}"}
    if stream not in {"both", "stdout", "stderr"}:
        return {"ok": False, "error": "stream must be 'both', 'stdout', or 'stderr'"}
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        return {"ok": False, "error": "offset must be a non-negative integer"}
    if since_offset is not None and (isinstance(since_offset, bool) or not isinstance(since_offset, int) or since_offset < 0):
        return {"ok": False, "error": "since_offset must be a non-negative integer"}
    if isinstance(tail_chars, bool) or not isinstance(tail_chars, int) or not (0 <= tail_chars <= MAX_RETURN_CHARS):
        return {"ok": False, "error": f"tail_chars must be an integer between 0 and {MAX_RETURN_CHARS}"}
    if len(query) > 200:
        return {"ok": False, "error": "query must be at most 200 characters"}
    return None


def _render_read_job(
    job: CommandJob,
    stream: str,
    offset: int,
    query: str,
    since_offset: int | None,
    tail_chars: int,
) -> dict:
    if stream == "both" and offset == 0 and since_offset is None and not query and tail_chars == 0:
        return _snapshot_job(job)

    targets = ["stdout", "stderr"] if stream == "both" else [stream]
    sources: dict[str, tuple[Path | None, int, str, tuple[int, int, bool], tuple[str, int] | None]] = {}
    with job.lock:
        status = "running" if job.status == "completing" else job.status
        returncode = job.returncode
        meta = _job_progress_meta(job, status)
        for name in targets:
            cap = job.stdout if name == "stdout" else job.stderr
            sources[name] = _capture_stream_source_cached(cap)

    texts: dict[str, str] = {}
    total_red = 0
    computed: dict[str, tuple[tuple[int, int, bool], tuple[str, int]]] = {}
    for name in targets:
        spill_path, max_bytes, fallback_raw, cache_key, cached = sources[name]
        if cached is not None:
            t, r = cached
        else:
            t, r, used_fallback = _read_stream_source_status(spill_path, max_bytes, fallback_raw)
            if not used_fallback:
                computed[name] = (cache_key, (t, r))
        texts[name] = t
        total_red += r

    if computed:
        with job.lock:
            for name, (cache_key, res) in computed.items():
                cap = job.stdout if name == "stdout" else job.stderr
                if (cap._spill_bytes, cap.total_chars, cap._finished) == cache_key:
                    cap._cached_full_key = cache_key
                    cap._cached_full = res

    ok = status == "running" or (status == "completed" and returncode == 0)
    payload: dict[str, object] = {
        "ok": ok,
        "job_id": job.job_id,
        "status": status,
        "returncode": returncode,
        "cwd": str(job.cwd),
        "stream": stream,
        **meta,
    }
    if total_red > 0:
        payload["redacted"] = True
        payload["redaction_count"] = total_red

    if query:
        needle = query.casefold()
        matches: list[dict[str, object]] = []
        total_matches = 0
        used_chars = 0
        for name in targets:
            for line_no, line in enumerate(texts[name].splitlines(), start=1):
                if needle in line.casefold():
                    total_matches += 1
                    if len(matches) < 50 and used_chars < MAX_RETURN_CHARS:
                        snippet = line[:400]
                        matches.append({"stream": name, "line": line_no, "text": snippet})
                        used_chars += len(snippet)
        payload["query"] = query
        payload["matches"] = matches
        payload["total_matches"] = total_matches
        payload["truncated"] = total_matches > len(matches)
        return payload

    combined = texts[targets[0]] if len(targets) == 1 else (
        f"[stdout]\n{texts['stdout']}\n[stderr]\n{texts['stderr']}"
    )
    if tail_chars > 0:
        eff_offset = max(0, len(combined) - tail_chars)
        chunk = combined[eff_offset:]
        next_offset = None
    else:
        eff_offset = since_offset if since_offset is not None else offset
        chunk = combined[eff_offset:eff_offset + MAX_RETURN_CHARS]
        next_offset = eff_offset + len(chunk) if eff_offset + len(chunk) < len(combined) else None
    payload["offset"] = eff_offset
    if since_offset is not None and tail_chars == 0:
        payload["since_offset"] = since_offset
        payload["delta_chars"] = len(chunk)
    payload["total_chars"] = len(combined)
    payload["text"] = chunk
    payload["next_offset"] = next_offset
    payload["truncated"] = next_offset is not None
    return payload


def read_command_job(
    job_id: str,
    wait_seconds: int = 0,
    stream: str = "both",
    offset: int = 0,
    query: str = "",
    since_offset: int | None = None,
    tail_chars: int = 0,
) -> dict:
    """Wait optionally up to 20s and return status/output of a command job, with optional offset/since_offset/tail_chars paging or keyword search."""
    err = _validate_read_job_args(wait_seconds, stream, offset, query, since_offset, tail_chars)
    if err is not None:
        return err
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if job is None:
        return {"ok": False, "error": "unknown command job ID"}
    if wait_seconds > 0 and not job.done.is_set():
        job.done.wait(timeout=wait_seconds)
    return _render_read_job(job, stream, offset, query, since_offset, tail_chars)


async def read_command_job_async(
    job_id: str,
    wait_seconds: int = 0,
    stream: str = "both",
    offset: int = 0,
    query: str = "",
    since_offset: int | None = None,
    tail_chars: int = 0,
) -> dict:
    """Async variant of read_command_job that awaits completion without occupying a worker thread or semaphore."""
    err = _validate_read_job_args(wait_seconds, stream, offset, query, since_offset, tail_chars)
    if err is not None:
        return err
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if job is None:
        return {"ok": False, "error": "unknown command job ID"}
    if wait_seconds > 0 and not job.done.is_set():
        await await_job_done_async(job, timeout=wait_seconds)
    return await asyncio.to_thread(_render_read_job, job, stream, offset, query, since_offset, tail_chars)

async def summarize_jobs(job_ids: list[str] | None, wait_seconds: int) -> dict:
    """List retained jobs or wait concurrently for a selected group with bounded output tails."""
    if not valid_int_range(wait_seconds, 0, 20):
        raise ValueError("wait_seconds must be between 0 and 20")
    if job_ids is not None and not 1 <= len(job_ids) <= MAX_RUNNING_JOBS:
        raise ValueError(f"provide 1 to {MAX_RUNNING_JOBS} job IDs")
    with _JOBS_LOCK:
        ids = list(reversed(_JOBS)) if job_ids is None else list(dict.fromkeys(job_ids))
        jobs = [_JOBS.get(key) for key in ids]
    if wait_seconds:
        await asyncio.gather(*(await_job_done_async(job, wait_seconds) for job in jobs if job is not None))
    summaries = []
    for key, job in zip(ids, jobs):
        if job is None:
            summaries.append({"job_id": key[:80], "status": "unknown"})
            continue
        with job.lock:
            status = "running" if job.status == "completing" else job.status
            item = {"job_id": key, "workspace": job.workspace, "status": status,
                    "returncode": job.returncode, **_job_progress_meta(job, status)}
            if job_ids is not None:
                stdout, _, _ = job.stdout.render()
                stderr, _, _ = job.stderr.render()
                item["stdout_tail"] = stdout[-500:]
                item["stderr_tail"] = stderr[-500:]
                if status != "running" and (status != "completed" or job.returncode != 0):
                    item["failure_summary"] = _failure_summary(status, job.returncode, stdout, stderr)
        summaries.append(item)
    return {"jobs": summaries}


def stop_command_job(job_id: str) -> dict:
    """Terminate a running command job tree and return its captured output."""
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if job is None:
        return {"ok": False, "error": "unknown command job ID"}
    job_handle = None
    with job.lock:
        was_running = job.status == "running"
        if was_running:
            job.status = "stopped"
            job_handle = job.job_handle
            job.job_handle = None
    if was_running:
        _write_command_audit(job.store_dir, {
            "event": "stop", "job_id": job.job_id, "workspace": job.workspace,
            "command_sha256": job.command_sha256,
        })
        terminate_process_tree(job.process.pid, job_handle=job_handle, process=job.process)
    if not job.done.is_set():
        job.done.wait(timeout=5)
    return _snapshot_job(job)


_CHECK_TRIM_SUFFIX = "\n...[trimmed; use read_command_job]"


def validate_command_inputs(
    store: Path,
    workspace: str,
    command: str,
    directory: str = "",
    timeout_seconds: int = 20,
    runner: str = "pwsh",
    *,
    max_timeout: int = MAX_COMMAND_TIMEOUT_SECONDS,
) -> str | None:
    """Pre-validate command execution arguments without spawning a process; returns error message or None."""
    if not isinstance(command, str) or not command.strip() or len(command) > MAX_COMMAND_CHARS:
        return f"provide a non-empty command of at most {MAX_COMMAND_CHARS} characters"
    if not isinstance(directory, str):
        return "directory must be a string"
    if not valid_int_range(timeout_seconds, 1, max_timeout):
        return f"timeout_seconds must be an integer between 1 and {max_timeout}"
    runner_error = _runner_error(runner)
    if runner_error:
        return runner_error
    try:
        resolve_command_cwd(store, workspace, directory)
        command.encode("utf-8")
    except UnicodeEncodeError:
        return "command contains invalid Unicode surrogates"
    except ValueError as err:
        return sanitize_error(err)
    return None


def _expire_jobs_in_background(jobs: list[CommandJob]) -> None:
    """Terminate unfinished jobs off the asyncio event loop so taskkill never blocks concurrent requests."""
    active = [job for job in jobs if not job.done.is_set()]
    if not active:
        return

    def _worker() -> None:
        for job in active:
            try:
                _expire_job(job)
            except Exception:
                pass

    threading.Thread(target=_worker, daemon=True).start()


async def run_workspace_command_wait_async(
    store: Path,
    workspace: str,
    command: str,
    directory: str = "",
    timeout_seconds: int = 30,
    runner: str = "pwsh",
    *,
    on_started: Callable[[str], Awaitable[None]] | None = None,
    stop_requested: threading.Event | None = None,
) -> dict:
    """Run one bounded verification command waiting up to full timeout_seconds (1..60s) without detaching."""
    err = validate_command_inputs(
        store, workspace, command, directory, timeout_seconds, runner, max_timeout=MAX_CHECK_TIMEOUT_SECONDS,
    )
    if err is not None:
        return {"ok": False, "error": err}
    job: CommandJob | None = None

    spawn_task = asyncio.create_task(asyncio.to_thread(
        _start_command_job, store, workspace, command, directory, timeout_seconds, False, runner,
        stop_requested=stop_requested,
    ))
    try:
        started = await asyncio.shield(spawn_task)
        if isinstance(started, dict):
            return started
        job = started
        if on_started is not None:
            await on_started(job.job_id)
        finished = await await_job_done_async(job, timeout=timeout_seconds)
        if not finished:
            await asyncio.to_thread(_expire_job, job)
            await await_job_done_async(job, timeout=5)
        snap = await asyncio.to_thread(_snapshot_job, job)
        if snap.get("status") != "completed":
            snap["ok"] = False
        return snap
    except BaseException:
        if job is not None:
            _expire_jobs_in_background([job])
        else:
            def _stop_late(fut: asyncio.Task) -> None:
                if not fut.cancelled() and fut.exception() is None:
                    res = fut.result()
                    if isinstance(res, CommandJob):
                        _expire_jobs_in_background([res])
            spawn_task.add_done_callback(_stop_late)
        raise


async def run_workspace_checks_async(
    store: Path,
    workspace: str,
    commands: list[dict],
    directory: str = "",
    timeout_seconds: int = 30,
) -> dict:
    """Run 1 to 4 independent check commands concurrently inside one workspace with bounded combined output."""
    if not isinstance(directory, str):
        return {"ok": False, "error": "directory must be a string"}
    if not isinstance(commands, list) or not (1 <= len(commands) <= MAX_CONCURRENT_CHECKS):
        return {"ok": False, "error": f"provide 1 to {MAX_CONCURRENT_CHECKS} check commands"}
    if not valid_int_range(timeout_seconds, 1, MAX_CHECK_TIMEOUT_SECONDS):
        return {"ok": False, "error": f"timeout_seconds must be an integer between 1 and {MAX_CHECK_TIMEOUT_SECONDS}"}

    specs: list[dict] = []
    for idx, entry in enumerate(commands):
        if not isinstance(entry, dict):
            return {"ok": False, "error": f"commands[{idx}] must be an object"}
        raw_name = entry.get("name", f"check-{idx + 1}")
        if not isinstance(raw_name, str) or not raw_name.strip() or len(raw_name.strip()) > 60:
            return {"ok": False, "error": f"commands[{idx}].name must be 1 to 60 characters"}
        raw_cmd = entry.get("command", "")
        cmd_dir = entry.get("directory", directory)
        if not isinstance(cmd_dir, str):
            return {"ok": False, "error": f"commands[{idx}].directory must be a string"}
        eff_dir = cmd_dir if cmd_dir else directory
        runner = entry.get("runner", "pwsh")
        cmd_timeout = entry.get("timeout_seconds", timeout_seconds)
        err = validate_command_inputs(
            store, workspace, raw_cmd, eff_dir, cmd_timeout, runner, max_timeout=MAX_CHECK_TIMEOUT_SECONDS,
        )
        if err is not None:
            return {"ok": False, "error": f"commands[{idx}]: {err}"}
        specs.append({
            "name": raw_name.strip(),
            "command": raw_cmd,
            "directory": eff_dir,
            "runner": runner,
            "timeout_seconds": cmd_timeout,
        })

    started_items: list[tuple[dict, CommandJob | dict]] = []
    in_flight_spawn: asyncio.Task | None = None

    async def _await_one(spec: dict, item: CommandJob | dict) -> dict:
        if isinstance(item, dict):
            return {"name": spec["name"], **item}
        job = item
        finished = await await_job_done_async(job, timeout=spec["timeout_seconds"])
        if not finished:
            await asyncio.to_thread(_expire_job, job)
            await await_job_done_async(job, timeout=5)
        snap = await asyncio.to_thread(_snapshot_job, job)
        if snap.get("status") != "completed":
            snap["ok"] = False
        return {"name": spec["name"], **snap}

    try:
        for spec in specs:
            in_flight_spawn = asyncio.create_task(asyncio.to_thread(
                _start_command_job, store, workspace, spec["command"], spec["directory"],
                spec["timeout_seconds"], False, spec["runner"],
            ))
            res = await asyncio.shield(in_flight_spawn)
            in_flight_spawn = None
            started_items.append((spec, res))
        results = list(await asyncio.gather(*(_await_one(s, it) for s, it in started_items)))
    except BaseException:
        jobs_to_stop = [it for _, it in started_items if isinstance(it, CommandJob)]
        _expire_jobs_in_background(jobs_to_stop)
        if in_flight_spawn is not None:
            def _stop_late_spawn(fut: asyncio.Task) -> None:
                if not fut.cancelled() and fut.exception() is None:
                    res = fut.result()
                    if isinstance(res, CommandJob):
                        _expire_jobs_in_background([res])
            in_flight_spawn.add_done_callback(_stop_late_spawn)
        raise

    trim_check_output(results)
    passed = sum(1 for r in results if r.get("status") == "completed" and r.get("returncode") == 0)
    failed = len(results) - passed
    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "results": results,
    }


def trim_check_output(results: list[dict]) -> None:
    """Apply the shared output budget to check or task result snapshots."""
    per_cmd_budget = max(1200, MAX_CHECKS_TOTAL_OUTPUT_CHARS // len(results))
    suffix_len = len(_CHECK_TRIM_SUFFIX)
    for item in results:
        out = str(item.get("stdout", ""))
        err = str(item.get("stderr", ""))
        if len(out) + len(err) > per_cmd_budget:
            if len(out) == 0:
                out_cap, err_cap = 0, per_cmd_budget
            elif len(err) == 0:
                out_cap, err_cap = per_cmd_budget, 0
            else:
                half = per_cmd_budget // 2
                if len(err) <= half:
                    err_cap = len(err)
                    out_cap = per_cmd_budget - err_cap
                elif len(out) <= half:
                    out_cap = len(out)
                    err_cap = per_cmd_budget - out_cap
                else:
                    err_cap = half
                    out_cap = per_cmd_budget - err_cap
            trimmed = False
            if len(out) > out_cap:
                keep = max(0, out_cap - suffix_len)
                item["stdout"] = out[:keep] + _CHECK_TRIM_SUFFIX
                item["stdout_truncated"] = True
                trimmed = True
            if len(err) > err_cap:
                keep = max(0, err_cap - suffix_len)
                item["stderr"] = err[:keep] + _CHECK_TRIM_SUFFIX
                item["stderr_truncated"] = True
                trimmed = True
            if trimmed:
                item["truncated"] = True
