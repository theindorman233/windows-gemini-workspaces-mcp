"""Controlled PowerShell command execution and background job management for live workspaces."""

import base64
import codecs
from collections import OrderedDict, deque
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
import subprocess
import threading
import time

from live_workspaces import (
    CREATE_NO_WINDOW,
    DRIVE_PATH,
    _close_job_object,
    _create_and_assign_job_object,
    _kernel32,
    _terminate_and_close_job_object,
    live_target,
    terminate_process_tree,
)
from workspace_files import WORKSPACES


PWSH = Path(shutil.which("pwsh") or r"C:\Program Files\PowerShell\7\pwsh.exe")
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


def _build_command_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not _is_sensitive_env_key(key)}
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
    _cached_render_chars: int = -1
    _cached_render: tuple[str, bool, int] | None = field(default=None, repr=False)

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
    command_sha256: str = ""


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
            chunk = stream.read(4096)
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
        _, _, out_red = job.stdout.render()
        _, _, err_red = job.stderr.render()
    _write_command_audit(job.store_dir, {
        "event": "finish", "job_id": job.job_id, "workspace": job.workspace,
        "command_sha256": job.command_sha256, "status": final_status, "returncode": final_rc,
        "duration_ms": round((time.perf_counter() - job.started_at) * 1000, 1),
        "redactions": out_red + err_red,
    })
    job.done.set()


def _expire_job(job: CommandJob) -> None:
    with job.lock:
        if job.status != "running":
            return
        job.status = "timed_out"
        job_handle = job.job_handle
        job.job_handle = None
    terminate_process_tree(job.process.pid, job_handle=job_handle, process=job.process)


def _cleanup_job_spills(job: CommandJob) -> None:
    for cap in (job.stdout, job.stderr):
        cap.close_spill()
        if cap.spill_path is not None:
            try:
                cap.spill_path.unlink(missing_ok=True)
            except OSError:
                pass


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
    elapsed = max(0.0, time.perf_counter() - job.started_at)
    remaining = max(0.0, job.timeout_seconds - elapsed) if status == "running" else 0.0
    return {
        "elapsed_seconds": round(elapsed, 2),
        "timeout_seconds": job.timeout_seconds,
        "remaining_seconds": round(remaining, 2),
        "stdout_chars": job.stdout.total_chars,
        "stderr_chars": job.stderr.total_chars,
        "suggested_poll_seconds": _suggested_poll_seconds(status, elapsed, remaining),
    }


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
    if note:
        payload["note"] = note
    return payload

def run_workspace_command(store: Path, workspace: str, command: str, directory: str = "",
                          timeout_seconds: int = 20, background: bool = False) -> dict:
    """Execute a PowerShell command inside one workspace directory, synchronously or as a job."""
    global _PENDING_STARTS
    if not command.strip() or len(command) > MAX_COMMAND_CHARS:
        return {"ok": False, "error": f"provide a non-empty command of at most {MAX_COMMAND_CHARS} characters"}
    if not valid_int_range(timeout_seconds, 1, MAX_COMMAND_TIMEOUT_SECONDS):
        return {"ok": False, "error": f"timeout_seconds must be an integer between 1 and {MAX_COMMAND_TIMEOUT_SECONDS}"}
    if isinstance(background, bool) is False:
        return {"ok": False, "error": "background must be a boolean"}
    if not PWSH.is_file():
        return {"ok": False, "error": "pwsh executable is unavailable"}
    try:
        cwd = resolve_command_cwd(store, workspace, directory)
        encoded = encode_pwsh_command(command)
    except UnicodeEncodeError:
        return {"ok": False, "error": "command contains invalid Unicode surrogates"}
    except ValueError as error:
        return {"ok": False, "error": sanitize_error(error)}

    env = _build_command_env()
    job_id = f"cmd-{int(time.time())}-{secrets.token_hex(4)}"

    with _JOBS_LOCK:
        running = sum(1 for item in _JOBS.values() if not item.done.is_set())
        if running + _PENDING_STARTS >= MAX_RUNNING_JOBS:
            return {"ok": False, "error": f"too many running background jobs (max {MAX_RUNNING_JOBS}); stop or wait for one first"}
        _PENDING_STARTS += 1
        reserved = True

    try:
        try:
            process = subprocess.Popen(
                [str(PWSH), "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-EncodedCommand", encoded],
                cwd=str(cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=CREATE_NO_WINDOW,
            )
        except OSError as error:
            return {"ok": False, "error": f"failed to start command: {sanitize_error(error)}"}

        job_handle = _create_and_assign_job_object(process)
        preview, cmd_sha = _command_preview(command)
        store_dir = store if store.is_dir() else store.parent
        spill_dir = store_dir / _SPILL_DIR_NAME
        job = CommandJob(
            job_id=job_id, cwd=cwd, process=process, timeout_seconds=timeout_seconds,
            stdout=StreamCapture(spill_path=spill_dir / f"{job_id}.stdout.log"),
            stderr=StreamCapture(spill_path=spill_dir / f"{job_id}.stderr.log"),
            job_handle=job_handle, workspace=workspace, store_dir=store_dir, command_sha256=cmd_sha,
        )
        _write_command_audit(store_dir, {
            "event": "start", "job_id": job_id, "workspace": workspace, "directory": directory,
            "command_preview": preview, "command_sha256": cmd_sha,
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
    finally:
        if reserved:
            with _JOBS_LOCK:
                _PENDING_STARTS -= 1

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


def _capture_stream_source(cap: StreamCapture) -> tuple[Path | None, int, str]:
    cap.flush_spill()
    if cap.spill_path is not None and cap.spill_path.is_file():
        return cap.spill_path, cap._spill_bytes, ""
    return None, 0, "".join(cap._tail_chunks)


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


def _read_stream_source(spill_path: Path | None, max_bytes: int, fallback_raw: str) -> tuple[str, int]:
    if spill_path is not None:
        try:
            raw = _read_bounded_bytes(spill_path, max_bytes).decode("utf-8", errors="replace")
        except OSError:
            raw = fallback_raw
    else:
        raw = fallback_raw
    return redact_secrets(strip_ansi(raw))


def _read_full_stream(cap: StreamCapture) -> tuple[str, int]:
    spill_path, max_bytes, fallback_raw = _capture_stream_source(cap)
    return _read_stream_source(spill_path, max_bytes, fallback_raw)


def read_command_job(
    job_id: str,
    wait_seconds: int = 0,
    stream: str = "both",
    offset: int = 0,
    query: str = "",
    since_offset: int | None = None,
) -> dict:
    """Wait optionally up to 20s and return status/output of a command job, with optional offset/since_offset paging or keyword search."""
    if not valid_int_range(wait_seconds, 0, MAX_JOB_WAIT_SECONDS):
        return {"ok": False, "error": f"wait_seconds must be an integer between 0 and {MAX_JOB_WAIT_SECONDS}"}
    if stream not in {"both", "stdout", "stderr"}:
        return {"ok": False, "error": "stream must be 'both', 'stdout', or 'stderr'"}
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        return {"ok": False, "error": "offset must be a non-negative integer"}
    if since_offset is not None and (isinstance(since_offset, bool) or not isinstance(since_offset, int) or since_offset < 0):
        return {"ok": False, "error": "since_offset must be a non-negative integer"}
    if len(query) > 200:
        return {"ok": False, "error": "query must be at most 200 characters"}
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if job is None:
        return {"ok": False, "error": "unknown command job ID"}
    if wait_seconds > 0 and not job.done.is_set():
        job.done.wait(timeout=wait_seconds)
    if stream == "both" and offset == 0 and since_offset is None and not query:
        return _snapshot_job(job)

    targets = ["stdout", "stderr"] if stream == "both" else [stream]
    sources: dict[str, tuple[Path | None, int, str]] = {}
    with job.lock:
        status = "running" if job.status == "completing" else job.status
        returncode = job.returncode
        meta = _job_progress_meta(job, status)
        for name in targets:
            cap = job.stdout if name == "stdout" else job.stderr
            sources[name] = _capture_stream_source(cap)

    texts: dict[str, str] = {}
    total_red = 0
    for name in targets:
        spill_path, max_bytes, fallback_raw = sources[name]
        t, r = _read_stream_source(spill_path, max_bytes, fallback_raw)
        texts[name] = t
        total_red += r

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
    eff_offset = since_offset if since_offset is not None else offset
    chunk = combined[eff_offset:eff_offset + MAX_RETURN_CHARS]
    next_offset = eff_offset + len(chunk) if eff_offset + len(chunk) < len(combined) else None
    payload["offset"] = eff_offset
    if since_offset is not None:
        payload["since_offset"] = since_offset
        payload["delta_chars"] = len(chunk)
    payload["total_chars"] = len(combined)
    payload["text"] = chunk
    payload["next_offset"] = next_offset
    payload["truncated"] = next_offset is not None
    return payload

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
