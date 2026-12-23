import base64
import ctypes
import difflib
import json
import os
import re
import secrets
import stat
import subprocess
import threading
import time
from bisect import bisect_right
from collections import deque
from contextlib import ExitStack, closing, contextmanager
from fnmatch import fnmatchcase
from pathlib import Path

from synthetic_edits import (
    atomic_write, connect, decode_text, digest, local_action, offline_placeholder, read_bytes, regular_file, reparse,
    validate_root,
)
from workspace_files import (
    ALLOWED_DOT_DIRS, ALLOWED_DOT_FILES, EDIT_SETTINGS, MAX_READ_BYTES, MAX_READ_LINES, MAX_STREAM_READ_BYTES,
    MAX_TEXT_BYTES, PRIVATE_NAME, PRIVATE_PARTS, TEXT_FILENAMES, TEXT_SUFFIXES, WORKSPACES,
    _line_hash_tag, detect_newline, is_allowed_text_name, is_protected_part, is_protected_rel_parts,
    normalize_newlines, read_workspace_ranges, replace_preserving_acl, resolve_workspace_target,
    windows_path_guard, workspace_path,
)


EVERYTHING = Path.home() / "Tools" / "bin" / "es.exe"
RIPGREP = EVERYTHING.with_name("rg.exe")
AST_GREP = EVERYTHING.with_name("ast-grep.exe")
GIT = Path("C:/Program Files/Git/cmd/git.exe")
CONTENT_SCAN_LIMIT = 2048
CONTENT_SCAN_SECONDS = 10
GIT_OUTPUT_CHARS = 16000
GIT_TIMEOUT_SECONDS = 10
AST_RESULT_BYTES = 4 * 1024 * 1024
GIT_OPERATIONS = frozenset({
    "status", "log", "diff", "diff_staged", "diff_stat", "show", "branch", "worktree", "blame",
})
AST_LANGUAGES = frozenset(
    "python javascript typescript tsx go rust java kotlin c cpp csharp php ruby bash yaml json html css".split())
QUERY_CELL_CHARS = 500
QUERY_SECONDS = 10
LIST_DIR_SECONDS = 4.0
FIND_FILES_SECONDS = 8.0
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
EVERYTHING_LIMIT = 512
EVERYTHING_EXCLUDES = (
    "!\\.git\\", "!\\.hg\\", "!\\.svn\\", "!\\.ssh\\", "!\\.gnupg\\", "!\\.aws\\",
    "!\\.azure\\", "!\\.venv\\", "!\\.kube\\", "!\\.docker\\", "!\\.npm\\", "!\\.config\\",
    "!\\.local\\", "!\\.cache\\", "!\\.agents\\credentials\\",
    "!\\credentials\\", "!\\credential\\", "!\\secrets\\", "!\\secret\\",
    "!\\node_modules\\", "!\\diagnostics\\", "!\\__pycache__\\",
    "!\\venv\\", "!\\dist\\", "!\\build\\", "!\\target\\", "!\\coverage\\", "!\\site-packages\\", "!\\out\\",
    "!.env*", "!.netrc", "!.pgpass", "!.pypirc",
    "!*.pem", "!*.pfx", "!*.p12", "!*.kdbx", "!*.key", "!*.jks", "!*.keystore",
    "!id_rsa", "!id_ed25519",
)
RG_IGNORE_GLOBS = (
    "!.git", "!.hg", "!.svn", "!.ssh", "!.gnupg", "!.aws", "!.azure", "!.venv",
    "!.kube", "!.docker", "!.npm", "!.config", "!.local", "!.cache", "!.codex", "!.gemini",
    "!.env*", "!.netrc", "!.pgpass", "!.pypirc",
    "!.agents/credentials", "!credentials", "!credential", "!secrets", "!secret",
    "!*credential*", "!*secret*", "!*password*", "!*passwd*",
    "!*.token", "!*_token*", "!*-token*", "!token.*",
    "!*api_key*", "!*api-key*", "!*cookie*", "!*.keys",
    "!captured_request.txt", "!trace.jsonl", "!capture_codex_request.py",
    "!*.pem", "!*.pfx", "!*.p12", "!*.kdbx", "!*.key", "!*.jks", "!*.keystore",
    "!id_rsa*", "!id_ed25519*",
    "!node_modules", "!diagnostics", "!__pycache__", "!venv",
    "!dist", "!build", "!target", "!coverage", "!site-packages", "!out",
)
AST_IGNORE_GLOBS = (
    "!**/.git/**", "!**/.venv/**", "!**/.env*", "!**/.netrc", "!**/.pgpass", "!**/.pypirc",
    "!**/.agents/credentials/**", "!**/credentials/**", "!**/credential/**", "!**/secrets/**", "!**/secret/**",
    "!**/diagnostics/**", "!**/venv/**", "!**/node_modules/**", "!**/__pycache__/**",
    "!**/dist/**", "!**/build/**", "!**/target/**", "!**/coverage/**", "!**/site-packages/**", "!**/out/**",
    "!**/*.pem", "!**/*.pfx", "!**/*.p12", "!**/*.kdbx", "!**/*.key", "!**/*.jks", "!**/*.keystore",
    "!**/id_rsa", "!**/id_ed25519",
)
LIST_DIR_SKIP_NAMES = frozenset({
    "node_modules", "__pycache__", "diagnostics", "venv", "dist", "build", "target", "coverage", "site-packages", "out",
    "captured_request.txt", "trace.jsonl", "capture_codex_request.py", "id_rsa.txt", "id_ed25519.txt",
})
MAX_DIRECT_BACKUPS = 200
SQL_FORBIDDEN = re.compile(
    r"\b(?:attach|detach|copy|export|import|install|load|pragma|set|create|drop|alter|insert|update|delete"
    r"|call|prepare|execute|vacuum|checkpoint|use|query|query_table|json_execute_serialized_sql"
    r"|json_serialize_sql|read_[a-z0-9_]+|[a-z0-9_]+_scan|sniff_[a-z0-9_]+|parquet_[a-z0-9_]+"
    r"|glob|httpfs|sqlite_attach|current_setting|current_query|current_query_id|current_catalog"
    r"|getenv|getvariable|which_secret|force_checkpoint|write_log|truncate_duckdb_logs"
    r"|enable_[a-z0-9_]+|disable_[a-z0-9_]+|python_map_function|copy_database"
    r"|duckdb_[a-z0-9_]+|pragma_[a-z0-9_]+)\b", re.I)
DRIVE_PATH = re.compile(
    r"""(?:"(?:[A-Za-z]:[\\/]|\\\\)[^"]*"|'(?:[A-Za-z]:[\\/]|\\\\)[^']*'|(?:[A-Za-z]:[\\/]|\\\\)[^\n"']*)"""
)
BATCH_SCOPE = "live-workspace-batch-v1"
EDIT_SCOPE = "live-workspace-edit-v1"
_STDLIB_SUBPROCESS_RUN = subprocess.run

if os.name == "nt":
    from ctypes import wintypes

    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
else:
    _kernel32 = None


def _create_and_assign_job_object(process: subprocess.Popen) -> int | None:
    if os.name != "nt" or _kernel32 is None:
        return None
    proc_handle = getattr(process, "_handle", None)
    if not proc_handle:
        return None
    h_job = None
    try:
        h_job = _kernel32.CreateJobObjectW(None, None)
        if not h_job:
            return None
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = _kernel32.SetInformationJobObject(
            h_job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            _kernel32.CloseHandle(h_job)
            return None
        assigned = _kernel32.AssignProcessToJobObject(h_job, wintypes.HANDLE(int(proc_handle)))
        if not assigned:
            _kernel32.CloseHandle(h_job)
            return None
        return int(h_job)
    except Exception:
        if h_job:
            try:
                _kernel32.CloseHandle(h_job)
            except Exception:
                pass
        return None


def _close_job_object(job_handle: int | None) -> None:
    if os.name != "nt" or _kernel32 is None or not job_handle:
        return
    try:
        _kernel32.CloseHandle(wintypes.HANDLE(job_handle))
    except Exception:
        pass


def _terminate_and_close_job_object(job_handle: int | None) -> bool:
    if os.name != "nt" or _kernel32 is None or not job_handle:
        return False
    terminated = False
    try:
        terminated = bool(_kernel32.TerminateJobObject(wintypes.HANDLE(job_handle), 1))
    except Exception:
        terminated = False
    finally:
        _close_job_object(job_handle)
    return terminated


def terminate_process_tree(
    pid: int,
    *,
    job_handle: int | None = None,
    process: subprocess.Popen | None = None,
) -> None:
    terminated_by_job = False
    if job_handle is not None:
        terminated_by_job = _terminate_and_close_job_object(job_handle)
    if pid == os.getpid() or pid <= 0:
        return
    if terminated_by_job:
        return
    try:
        if os.name == "nt":
            res = subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            if res.returncode != 0 and process is not None and process.poll() is None:
                process.kill()
        else:
            os.kill(pid, 9)
    except (OSError, subprocess.SubprocessError):
        if process is not None:
            try:
                process.kill()
            except OSError:
                pass


def _run_cli(
    arguments: list[str],
    *,
    timeout: float,
    input_bytes: bytes | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess:
    """Run a CLI tool with DEVNULL stdin, no console window, and process-tree cleanup on timeout."""
    if subprocess.run is not _STDLIB_SUBPROCESS_RUN:
        kwargs: dict = {
            "capture_output": True,
            "timeout": timeout,
            "check": check,
            "creationflags": CREATE_NO_WINDOW,
        }
        if input_bytes is not None:
            kwargs["input"] = input_bytes
        else:
            kwargs["stdin"] = subprocess.DEVNULL
        return subprocess.run(arguments, **kwargs)

    proc = subprocess.Popen(
        arguments,
        stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=CREATE_NO_WINDOW,
    )
    job_handle = _create_and_assign_job_object(proc)
    terminated = False
    try:
        try:
            stdout, stderr = proc.communicate(input=input_bytes, timeout=timeout)
        except subprocess.TimeoutExpired:
            terminate_process_tree(proc.pid, job_handle=job_handle, process=proc)
            terminated = True
            try:
                stdout, stderr = proc.communicate(timeout=1)
            except subprocess.SubprocessError:
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                for pipe in (proc.stdin, proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
                try:
                    proc.wait(timeout=1)
                except subprocess.SubprocessError:
                    pass
                stdout, stderr = b"", b""
            raise subprocess.TimeoutExpired(arguments, timeout, output=stdout, stderr=stderr) from None
    except BaseException:
        if not terminated:
            terminate_process_tree(proc.pid, job_handle=job_handle, process=proc)
            terminated = True
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except (OSError, subprocess.SubprocessError):
                    pass
        raise
    finally:
        if not terminated:
            _close_job_object(job_handle)
    if check and proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, arguments, output=stdout, stderr=stderr)
    return subprocess.CompletedProcess(arguments, proc.returncode, stdout, stderr)


def live_target(store: Path, path: str) -> Path:
    target = resolve_workspace_target(store, path)
    parts = path.split("/")[1:]
    if is_protected_rel_parts(parts):
        raise ValueError("protected workspace path")
    return target


def live_edit_target(store: Path, path: str) -> Path:
    target = live_target(store, path)
    if target.is_relative_to(Path(__file__).resolve().parent):
        raise ValueError("the running MCP project is not editable through this server")
    return target


LIVE_SETTINGS = {**EDIT_SETTINGS, "resolve_target": live_edit_target, "scope": EDIT_SCOPE,
                 "block_on_other_intents": False}


_DIRECT_WRITE_LOCK = threading.Lock()


@contextmanager
def local_direct_lock(store: Path):
    import msvcrt

    validate_root(store)
    with _DIRECT_WRITE_LOCK:
        with (store / "live-direct.lock").open("a+b") as lock:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


@contextmanager
def local_batch_lock(store: Path):
    import msvcrt

    validate_root(store)
    with (store / "live-batch.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise ValueError("another local batch operation is running") from None
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def valid_limit(limit: int) -> bool:
    return not isinstance(limit, bool) and isinstance(limit, int) and 1 <= limit <= 50


def normalize_rel_dir(directory: str) -> str:
    if not directory:
        return ""
    normalized = directory.replace("\\", "/").strip("/")
    while normalized.startswith("./"):
        normalized = normalized[2:].lstrip("/")
    return "" if normalized == "." else normalized


def read_live(store: Path, path: str) -> bytes | None:
    try:
        with windows_path_guard(store, path, share_delete=False) as target:
            return read_bytes(target, MAX_TEXT_BYTES)
    except FileNotFoundError:
        workspace_path(store, path)
        if is_protected_rel_parts(path.split("/")[1:]):
            raise ValueError("protected workspace path") from None
        return None


def _stream_count_lines_and_check_nul(target: Path) -> int:
    """O(1)-memory line counter in 64 KiB chunks that rejects NUL bytes."""
    line_count = 0
    ends_with_nl = True
    has_data = False
    with target.open("rb") as bfh:
        while True:
            chunk = bfh.read(65536)
            if not chunk:
                break
            if b"\x00" in chunk:
                raise ValueError("target must be UTF-8 text")
            has_data = True
            line_count += chunk.count(b"\n")
            ends_with_nl = chunk.endswith(b"\n")
    if not has_data:
        return 0
    return line_count if ends_with_nl else line_count + 1


def _read_bounded_line(fh, max_chars: int) -> tuple[str, bool]:
    """Read one logical line up to max_chars, discarding remainder of overlong lines without buffering 50 MiB."""
    line = fh.readline(max_chars + 1)
    if not line:
        return "", False
    if "\x00" in line:
        raise ValueError("target must be UTF-8 text")
    if len(line) > max_chars and not line.endswith("\n"):
        while True:
            rest = fh.readline(65536)
            if not rest:
                break
            if "\x00" in rest:
                raise ValueError("target must be UTF-8 text")
            if rest.endswith("\n"):
                break
        return line[:max_chars], True
    return line, False


def read_live_stream_range(
    store: Path,
    path_name: str,
    start: int,
    end: int,
    column: int,
    range_budget: int,
    include_line_hashes: bool = False,
) -> dict:
    """Stream-read a requested line window from a large (>1 MiB, <=50 MiB) UTF-8 file in bounded RAM."""
    negative_mode = start < 0 and end < 0
    missing_payload = {
        "path": path_name,
        "version": "missing",
        "start_line": 1 if negative_mode else start,
        "start_column": column,
        "end_line": None,
        "total_lines": 0,
        "text": "",
        "next": None,
        "truncated": False,
    }
    try:
        with windows_path_guard(store, path_name, share_delete=False) as target:
            if not regular_file(target):
                return missing_payload
            size = target.lstat().st_size
            if size > MAX_STREAM_READ_BYTES:
                raise ValueError(f"target exceeds {MAX_STREAM_READ_BYTES // (1024 * 1024)} MiB streaming read limit")
            selected: list[tuple[int, str, bool]] = []
            total_lines: int | None = None
            per_line_cap = max(2048, range_budget + column + 1024)
            try:
                if negative_mode:
                    total_lines = _stream_count_lines_and_check_nul(target)
                    eff_start = max(1, total_lines + start + 1)
                    eff_end = total_lines + end + 1
                else:
                    eff_start, eff_end = start, end

                if eff_end >= eff_start and eff_end >= 1:
                    with target.open("r", encoding="utf-8", newline="") as fh:
                        count = 0
                        reached_eof = True
                        while True:
                            cap = per_line_cap if (count + 1) >= eff_start else 65536
                            raw_line, line_cut = _read_bounded_line(fh, cap)
                            if not raw_line:
                                break
                            count += 1
                            if count > eff_end:
                                reached_eof = False
                                break
                            if count >= eff_start:
                                selected.append((count, raw_line, line_cut))
                        if not negative_mode and reached_eof:
                            total_lines = count
            except UnicodeDecodeError:
                raise ValueError("target must be UTF-8 text") from None
    except FileNotFoundError:
        workspace_path(store, path_name)
        return missing_payload

    if column != 1:
        if not selected or selected[0][0] != eff_start or column > len(selected[0][1]):
            raise ValueError("start column is outside the requested line")

    show: list[str] = []
    remaining = range_budget
    last_line = None
    continuation = None
    for number, line_text, line_cut in selected:
        offset = column - 1 if number == eff_start else 0
        raw_part = line_text[offset:]
        prefix = _line_hash_tag(number, line_text) if (include_line_hashes and offset == 0) else ""
        part = prefix + raw_part
        if remaining:
            show.append(part[:remaining])
            last_line = number
        if len(part) > remaining or line_cut:
            if include_line_hashes and offset == 0 and remaining <= len(prefix):
                next_col = 1
            else:
                consumed_raw = max(0, min(len(raw_part), remaining - len(prefix)))
                next_col = offset + consumed_raw + 1
            continuation = {
                "path": path_name,
                "start_line": number,
                "start_column": next_col,
                "end_line": eff_end,
            }
            remaining = 0
            break
        remaining -= len(part)

    return {
        "path": path_name,
        "version": "unhashed-large",
        "start_line": eff_start if negative_mode else start,
        "start_column": column,
        "end_line": last_line,
        "total_lines": total_lines,
        "text": "".join(show),
        "next": continuation,
        "truncated": continuation is not None,
    }


def _validate_user_glob(glob_pattern: str) -> str:
    cleaned = glob_pattern.strip()
    if not cleaned:
        return ""
    if (
        len(cleaned) > 120
        or cleaned.startswith("!")
        or ".." in cleaned
        or "\\" in cleaned
        or any(ord(ch) < 32 for ch in cleaned)
    ):
        raise ValueError("glob must be a positive forward-slash pattern of at most 120 characters without '..'")
    return cleaned


def _rg_find_candidates(root: Path, *, timeout: float = 5.0, glob_pattern: str = "", include_hidden: bool = True) -> list[str]:
    arguments = [str(RIPGREP), "--no-config", "--files", "--no-follow", "--color=never"]
    if include_hidden:
        arguments.append("--hidden")
    # Put user glob BEFORE security RG_IGNORE_GLOBS so security exclusions always override.
    if glob_pattern:
        arguments.extend(["-g", glob_pattern])
    for ignore_glob in RG_IGNORE_GLOBS:
        arguments.extend(["--iglob", ignore_glob])
    arguments.extend(["--", str(root)])
    try:
        result = _run_cli(arguments, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"ripgrep is unavailable or did not finish within {timeout:g} seconds") from None
    if result.returncode not in {0, 1} and not result.stdout:
        raise ValueError(f"ripgrep is unavailable or did not finish within {timeout:g} seconds")
    return result.stdout.decode("utf-8", errors="replace").splitlines()


def find_files(
    store: Path,
    workspace: str,
    query: str = "",
    limit: int = 20,
    directory: str = "",
    glob: str = "",
    sort: str = "name",
) -> dict:
    if workspace not in WORKSPACES or not valid_limit(limit):
        raise ValueError("choose a workspace and a limit of 1 to 50")
    if sort not in {"name", "mtime"}:
        raise ValueError("sort must be 'name' or 'mtime'")
    glob_pattern = _validate_user_glob(glob)
    if len(query) > 120 or any(ord(char) < 32 for char in query):
        raise ValueError("provide a literal filename fragment of 1 to 120 characters")
    if not query.strip():
        query = ""
    if not query and not glob_pattern:
        raise ValueError("provide a literal filename fragment or a glob filter")

    directory = normalize_rel_dir(directory)
    root = WORKSPACES[workspace]
    if directory:
        try:
            folder = live_target(store, f"{workspace}/{directory}/find-scope-check.txt").parent
        except OSError:
            raise ValueError("workspace directory is unavailable") from None
    else:
        folder = root

    deadline = time.monotonic() + FIND_FILES_SECONDS
    truncated_by_backend = False
    use_rg_directly = bool(directory or glob_pattern or sort == "mtime" or not query)

    def _filter_candidates(raw_candidates: list[str]) -> tuple[list[tuple[float, str]], bool]:
        matched: list[tuple[float, str]] = []
        more = False
        q_fold = query.casefold()
        for candidate in raw_candidates:
            if time.monotonic() >= deadline:
                more = True
                break
            try:
                target = Path(candidate)
                if not target.is_absolute():
                    target = folder / target
                key = f"{workspace}/{target.relative_to(root).as_posix()}"
                if q_fold and q_fold not in target.name.casefold():
                    continue
                if not is_allowed_text_name(target.name):
                    continue
                if live_target(store, key) != target or not target.is_file():
                    continue
                if not regular_file(target):
                    continue
                mtime = target.lstat().st_mtime if sort == "mtime" else 0.0
            except (OSError, ValueError):
                continue
            matched.append((mtime, key))
            if sort == "name" and len(matched) > limit:
                more = True
                break
        if sort == "mtime":
            matched.sort(key=lambda item: (-item[0], item[1]))
            if len(matched) > limit:
                more = True
        return matched[:limit], more

    hits: list[tuple[float, str]] = []
    has_more = False
    if not use_rg_directly:
        pattern = "".join(f"\\x{{{ord(char):x}}}" for char in query)
        try:
            result = _run_cli(
                [str(EVERYTHING), "-n", str(EVERYTHING_LIMIT), *EVERYTHING_EXCLUDES,
                 "-path", f"{root}\\", "/a-d", "nopath:", "-regex", pattern],
                timeout=5, check=True,
            )
            try:
                candidates = result.stdout.decode("utf-8-sig").splitlines()
            except UnicodeDecodeError:
                raise ValueError("Everything returned non-UTF-8 paths") from None
            hits, has_more = _filter_candidates(candidates)
            if len(candidates) == EVERYTHING_LIMIT and len(hits) < limit:
                # Non-text files saturated Everything's 512 cap; fall back to ripgrep --files.
                use_rg_directly = True
            else:
                truncated_by_backend = len(candidates) == EVERYTHING_LIMIT
        except (OSError, subprocess.SubprocessError):
            use_rg_directly = True

    if use_rg_directly:
        remaining = max(1.0, min(6.0, deadline - time.monotonic()))
        if glob_pattern:
            rg_candidates = _rg_find_candidates(folder, timeout=remaining, glob_pattern=glob_pattern)
        else:
            rg_candidates = _rg_find_candidates(folder, timeout=remaining)
        if sort == "name":
            rg_candidates.sort(key=lambda item: (item.replace("\\", "/").casefold(), item))
        hits, has_more = _filter_candidates(rg_candidates)
        truncated_by_backend = False

    return {"paths": [key for _, key in hits], "truncated": has_more or truncated_by_backend}


def scan_content_chunk(documents: list[tuple[str, list[str]]], query: str, limit: int, timeout: float) -> list[dict]:
    starts, lines = [], []
    for _, document in documents:
        starts.append(len(lines))
        lines.extend(document)
    try:
        result = _run_cli(
            [str(RIPGREP), "--no-config", "--text", "--fixed-strings", "--ignore-case", "--line-number",
             "--no-heading", "--color=never", "--max-count", str(limit), "-e", query, "--", "-"],
            input_bytes=("\n".join(lines) + "\n").encode("utf-8"), timeout=timeout,
        )
    except OSError:
        raise ValueError("ripgrep is unavailable") from None
    if result.returncode not in {0, 1}:
        raise ValueError("ripgrep could not search the requested text")
    hits = []
    for record in result.stdout.decode("utf-8").splitlines():
        number, _, text = record.partition(":")
        index = int(number) - 1
        document = bisect_right(starts, index) - 1
        match = re.search(re.escape(query), text, re.IGNORECASE)
        start = max(0, match.start() - 100) if match else 0
        hits.append({"path": documents[document][0], "line": index - starts[document] + 1,
                     "text": text[start:start + 400]})
    return hits


def _search_content_fallback(store: Path, prefix: str, folder: Path, query: str, limit: int) -> dict:
    deadline = time.monotonic() + CONTENT_SCAN_SECONDS
    hits, documents = [], []
    scanned = chunk_bytes = 0
    truncated = False
    skipped = 0
    pending = [(prefix, folder)]
    use_rg = RIPGREP.is_file()
    needle = query.casefold()

    def flush() -> bool:
        nonlocal chunk_bytes
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        if use_rg:
            try:
                hits.extend(scan_content_chunk(documents, query, limit + 1 - len(hits), min(2, remaining)))
            except (subprocess.TimeoutExpired, ValueError):
                documents.clear()
                return False
        else:
            for doc_path, doc_lines in documents:
                for line_no, line_text in enumerate(doc_lines, 1):
                    if needle in line_text.casefold():
                        match = re.search(re.escape(query), line_text, re.IGNORECASE)
                        start = max(0, match.start() - 100) if match else 0
                        hits.append({"path": doc_path, "line": line_no, "text": line_text[start:start + 400]})
                        if len(hits) > limit:
                            break
                if len(hits) > limit:
                    break
        documents.clear()
        chunk_bytes = 0
        return len(hits) <= limit

    while pending and not truncated:
        if time.monotonic() >= deadline or scanned >= CONTENT_SCAN_LIMIT:
            truncated = True
            break
        parent_key, parent = pending.pop()
        try:
            with windows_path_guard(store, f"{parent_key}/search-scope-check.txt", share_delete=False):
                with os.scandir(parent) as entries:
                    for entry in entries:
                        if scanned >= CONTENT_SCAN_LIMIT or time.monotonic() >= deadline:
                            truncated = True
                            break
                        scanned += 1
                        path = f"{parent_key}/{entry.name}"
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if entry.name.casefold() in LIST_DIR_SKIP_NAMES or is_protected_part(entry.name, is_leaf=False):
                                    continue
                                live_target(store, f"{path}/search-scope-check.txt")
                                pending.append((path, Path(entry.path)))
                                continue
                            if not is_allowed_text_name(entry.name):
                                continue
                            content = read_live(store, path)
                            if not content:
                                continue
                            lines = decode_text(content).splitlines()
                        except (ValueError, OSError):
                            skipped += 1
                            continue
                        documents.append((path, lines))
                        chunk_bytes += len(content)
                        if (chunk_bytes >= 512 * 1024 or len(documents) >= 64) and not flush():
                            truncated = True
                            break
        except (ValueError, OSError):
            skipped += 1
    if documents and len(hits) <= limit and not flush():
        truncated = True
    return {"hits": hits[:limit], "truncated": truncated or len(hits) > limit, "skipped": skipped}


MAX_RG_EVENT_BYTES = 16 * 1024 * 1024


def _rg_max_filesize_arg() -> str:
    if MAX_READ_BYTES % (1024 * 1024) == 0:
        return f"{max(1, MAX_READ_BYTES // (1024 * 1024))}M"
    return str(MAX_READ_BYTES)


def _decode_rg_field(obj: dict) -> bytes:
    if "text" in obj:
        return str(obj["text"]).encode("utf-8")
    if "bytes" in obj:
        return base64.b64decode(obj["bytes"])
    return b""


def _center_rg_match_snippet(raw_bytes: bytes, submatches: list) -> str:
    clean_bytes = raw_bytes.rstrip(b"\r\n")
    char_start = 0
    if submatches and isinstance(submatches[0], dict):
        try:
            byte_start = int(submatches[0].get("start", 0))
        except (TypeError, ValueError):
            byte_start = 0
        byte_start = max(0, min(len(clean_bytes), byte_start))
        char_start = len(clean_bytes[:byte_start].decode("utf-8", errors="replace"))
    clean_text = clean_bytes.decode("utf-8", errors="replace")
    start = max(0, char_start - 100)
    return clean_text[start:start + 400]


def search_content(
    store: Path,
    workspace: str,
    query: str,
    directory: str = "",
    limit: int = 20,
    *,
    regex: bool = False,
    case_sensitive: bool = False,
    glob: str = "",
    context_lines: int = 0,
    output_mode: str = "content",
) -> dict:
    if workspace not in WORKSPACES or not valid_limit(limit):
        raise ValueError("choose a workspace and a limit of 1 to 50")
    if not query.strip() or len(query) > 300 or len(query.splitlines()) != 1 or any(ord(char) < 32 for char in query):
        raise ValueError("provide a single-line query of 1 to 300 characters")
    if isinstance(regex, bool) is False or isinstance(case_sensitive, bool) is False:
        raise ValueError("regex and case_sensitive must be booleans")
    if isinstance(context_lines, bool) or not isinstance(context_lines, int) or not (0 <= context_lines <= 5):
        raise ValueError("context_lines must be an integer between 0 and 5")
    if output_mode not in {"content", "files_with_matches", "count"}:
        raise ValueError("output_mode must be 'content', 'files_with_matches', or 'count'")
    glob_pattern = _validate_user_glob(glob)
    directory = normalize_rel_dir(directory)
    prefix = f"{workspace}/{directory}" if directory else workspace
    try:
        folder = live_target(store, f"{prefix}/search-scope-check.txt").parent
    except OSError:
        raise ValueError("workspace directory is unavailable") from None
    if not RIPGREP.is_file():
        if regex or case_sensitive or glob_pattern or context_lines or output_mode != "content":
            raise ValueError("ripgrep is unavailable for advanced search options")
        return _search_content_fallback(store, prefix, folder, query, limit)

    arguments = [
        str(RIPGREP), "--no-config", "--no-follow", "--hidden",
        "--max-filesize", _rg_max_filesize_arg(), "--json", "--color=never",
    ]
    if not regex:
        arguments.append("--fixed-strings")
    if not case_sensitive:
        arguments.append("--ignore-case")
    if output_mode == "content":
        arguments.extend(["--max-count", str(limit + 1)])
        if context_lines > 0:
            arguments.extend(["-C", str(context_lines)])
    elif output_mode == "files_with_matches":
        arguments.extend(["--max-count", "1"])
    # User glob MUST precede RG_IGNORE_GLOBS so security ignore globs always override.
    if glob_pattern:
        arguments.extend(["-g", glob_pattern])
    for ignore_glob in RG_IGNORE_GLOBS:
        arguments.extend(["--iglob", ignore_glob])
    arguments.extend(["-e", query, "--", str(folder)])

    try:
        proc = subprocess.Popen(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=CREATE_NO_WINDOW,
        )
    except OSError:
        if regex or case_sensitive or glob_pattern or context_lines or output_mode != "content":
            raise ValueError("ripgrep is unavailable for advanced search options") from None
        return _search_content_fallback(store, prefix, folder, query, limit)

    job_handle = _create_and_assign_job_object(proc)
    job_lock = threading.Lock()
    timed_out = threading.Event()
    stderr_buf: list[bytes] = []

    def _take_job_handle() -> int | None:
        nonlocal job_handle
        with job_lock:
            handle = job_handle
            job_handle = None
            return handle

    def _drain_err() -> None:
        assert proc.stderr is not None
        total = 0
        try:
            while True:
                data = proc.stderr.read(4096)
                if not data:
                    break
                if total < 4096:
                    keep = data[:4096 - total]
                    stderr_buf.append(keep)
                    total += len(keep)
        except OSError:
            pass

    def _on_timeout() -> None:
        timed_out.set()
        terminate_process_tree(proc.pid, job_handle=_take_job_handle(), process=proc)

    err_thread = threading.Thread(target=_drain_err, daemon=True)
    err_thread.start()
    timer = threading.Timer(CONTENT_SCAN_SECONDS, _on_timeout)
    timer.daemon = True
    timer.start()

    root = WORKSPACES[workspace]
    hits: list[dict] = []
    matched_paths: list[str] = []
    file_counts: dict[str, int] = {}
    skipped = 0
    truncated = False
    validated_files: dict[str, str | None] = {}
    stopped_early = False
    total_count_events = 0
    pending_before: dict[str, list[dict]] = {}
    last_hit_by_file: dict[str, dict] = {}

    def _validate_rg_path(raw_path: str) -> str | None:
        nonlocal skipped
        if raw_path not in validated_files:
            try:
                target = Path(raw_path)
                rel = target.relative_to(root)
                if is_protected_rel_parts(rel.parts) or not is_allowed_text_name(target.name):
                    # Silently drop protected/non-text paths so skipped cannot act as an existence oracle.
                    validated_files[raw_path] = None
                    return None
                key = f"{workspace}/{rel.as_posix()}"
                checked = live_target(store, key)
            except ValueError:
                validated_files[raw_path] = None
                return None
            except OSError:
                validated_files[raw_path] = None
                skipped += 1
                return None
            try:
                if checked != target or not regular_file(target):
                    validated_files[raw_path] = None
                    skipped += 1
                    return None
            except (OSError, ValueError):
                validated_files[raw_path] = None
                skipped += 1
                return None
            validated_files[raw_path] = key
        return validated_files[raw_path]

    try:
        assert proc.stdout is not None
        while True:
            raw_line = proc.stdout.readline(MAX_RG_EVENT_BYTES + 1)
            if not raw_line:
                break
            if len(raw_line) > MAX_RG_EVENT_BYTES:
                while raw_line and not raw_line.endswith(b"\n"):
                    raw_line = proc.stdout.readline(65536)
                skipped += 1
                continue
            try:
                event = json.loads(raw_line)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                skipped += 1
                continue
            ev_type = event.get("type")
            if ev_type not in {"match", "context"}:
                if ev_type == "end":
                    pending_before.clear()
                    last_hit_by_file.clear()
                continue
            data = event.get("data") or {}
            raw_path = _decode_rg_field(data.get("path") or {}).decode("utf-8", errors="replace")
            if not raw_path:
                continue
            key = _validate_rg_path(raw_path)
            if key is None:
                continue

            if ev_type == "context":
                if output_mode == "content" and context_lines > 0:
                    c_line = data.get("line_number")
                    if isinstance(c_line, int):
                        c_text = _center_rg_match_snippet(_decode_rg_field(data.get("lines") or {}), [])
                        ctx_item = {"line": c_line, "text": c_text}
                        last_hit = last_hit_by_file.get(key)
                        if last_hit is not None and 0 < (c_line - last_hit["line"]) <= context_lines:
                            after_list = last_hit.setdefault("context_after", [])
                            if len(after_list) < context_lines:
                                after_list.append(ctx_item)
                        buf = pending_before.setdefault(key, [])
                        buf.append(ctx_item)
                        if len(buf) > context_lines:
                            del buf[:-context_lines]
                continue

            if output_mode == "files_with_matches":
                if key not in file_counts:
                    if len(matched_paths) >= limit:
                        truncated = True
                        stopped_early = True
                        break
                    file_counts[key] = 1
                    matched_paths.append(key)
                continue

            if output_mode == "count":
                total_count_events += 1
                if key not in file_counts and len(file_counts) >= limit:
                    truncated = True
                    continue
                file_counts[key] = file_counts.get(key, 0) + 1
                if total_count_events >= 10000:
                    truncated = True
                    stopped_early = True
                    break
                continue

            if len(hits) >= limit:
                truncated = True
                stopped_early = True
                break
            line_no = data.get("line_number")
            if not isinstance(line_no, int):
                continue
            raw_bytes = _decode_rg_field(data.get("lines") or {})
            snippet = _center_rg_match_snippet(raw_bytes, data.get("submatches") or [])
            hit: dict = {"path": key, "line": line_no, "text": snippet}
            if context_lines > 0:
                before = [c for c in pending_before.get(key, []) if 0 < (line_no - c["line"]) <= context_lines]
                if before:
                    hit["context_before"] = before
                last_hit_by_file[key] = hit
            hits.append(hit)
    finally:
        timer.cancel()
        if stopped_early or proc.poll() is None:
            terminate_process_tree(proc.pid, job_handle=_take_job_handle(), process=proc)
        try:
            proc.wait(timeout=2)
        except subprocess.SubprocessError:
            pass
        _close_job_object(_take_job_handle())
        err_thread.join(timeout=1.0)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    if timed_out.is_set():
        truncated = True
    elif not stopped_early and proc.returncode not in {0, 1} and not hits and not matched_paths and not file_counts and stderr_buf:
        detail = DRIVE_PATH.sub("<path>", b"".join(stderr_buf).decode("utf-8", errors="replace").strip())[:200]
        raise ValueError(f"ripgrep could not search the requested text: {detail}")

    if not truncated and CONTENT_SCAN_LIMIT < 2048:
        seen = 0
        try:
            with os.scandir(folder) as entries:
                for _ in entries:
                    seen += 1
                    if seen > CONTENT_SCAN_LIMIT:
                        truncated = True
                        break
        except OSError:
            pass

    if output_mode == "files_with_matches":
        return {"paths": matched_paths[:limit], "truncated": truncated, "skipped": skipped}
    if output_mode == "count":
        counts = [{"path": k, "count": v} for k, v in list(file_counts.items())[:limit]]
        return {"counts": counts, "truncated": truncated, "skipped": skipped}
    return {"hits": hits[:limit], "truncated": truncated, "skipped": skipped}

def list_dir(
    workspace: str,
    directory: str = "",
    depth: int = 2,
    limit: int = 100,
    after_path: str = "",
    sort: str = "name",
) -> dict:
    if workspace not in WORKSPACES:
        raise ValueError("choose a valid workspace")
    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 5:
        raise ValueError("depth must be an integer between 1 and 5")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
        raise ValueError("limit must be an integer between 1 and 500")
    if sort not in {"name", "mtime"}:
        raise ValueError("sort must be 'name' or 'mtime'")
    if not isinstance(after_path, str) or len(after_path) > 1100:
        raise ValueError("invalid after_path cursor")
    directory = normalize_rel_dir(directory)
    prefix = f"{workspace}/{directory}" if directory else workspace
    try:
        folder = live_target(Path(), f"{prefix}/list-dir-check.txt").parent
    except OSError:
        raise ValueError("workspace directory is unavailable") from None
    entries: list[dict] = []
    truncated = False
    deadline = time.monotonic() + LIST_DIR_SECONDS
    after_cf = after_path.replace("\\", "/").strip("/").casefold() if after_path else ""

    if sort == "name":
        def _walk(parent_key: str, parent_path: Path, level: int) -> None:
            nonlocal truncated
            if truncated or time.monotonic() >= deadline:
                truncated = True
                return
            try:
                with os.scandir(parent_path) as it:
                    items = sorted(it, key=lambda e: e.name.casefold())
            except OSError:
                return
            for entry in items:
                if truncated or time.monotonic() >= deadline:
                    truncated = True
                    return
                name = entry.name
                lowered = name.casefold()
                if lowered in LIST_DIR_SKIP_NAMES:
                    continue
                entry_key = f"{parent_key}/{name}"
                entry_cf = entry_key.casefold()
                try:
                    attrs = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if reparse(attrs) or offline_placeholder(attrs):
                    continue
                is_dir = stat.S_ISDIR(attrs.st_mode)
                is_reg = stat.S_ISREG(attrs.st_mode)
                if not is_dir and not is_reg:
                    continue
                if is_protected_rel_parts(entry_key.split("/")[1:], is_leaf=not is_dir):
                    continue
                if is_reg and attrs.st_nlink > 1:
                    continue
                if after_cf and entry_cf <= after_cf:
                    if is_dir and level < depth and after_cf.startswith(entry_cf + "/"):
                        _walk(entry_key, Path(entry.path), level + 1)
                    continue
                if len(entries) >= limit:
                    truncated = True
                    return
                entries.append({
                    "path": entry_key,
                    "kind": "dir" if is_dir else "file",
                    "size": None if is_dir else attrs.st_size,
                })
                if is_dir and level < depth:
                    _walk(entry_key, Path(entry.path), level + 1)

        _walk(prefix, folder, 1)
    else:
        collected: list[tuple[float, str, dict]] = []
        queue: deque[tuple[str, Path, int]] = deque([(prefix, folder, 1)])
        while queue:
            if time.monotonic() >= deadline:
                truncated = True
                break
            parent_key, parent_path, level = queue.popleft()
            try:
                with os.scandir(parent_path) as it:
                    items = list(it)
            except OSError:
                continue
            for entry in items:
                if time.monotonic() >= deadline:
                    truncated = True
                    break
                name = entry.name
                lowered = name.casefold()
                if lowered in LIST_DIR_SKIP_NAMES:
                    continue
                try:
                    attrs = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if reparse(attrs) or offline_placeholder(attrs):
                    continue
                is_dir = stat.S_ISDIR(attrs.st_mode)
                is_reg = stat.S_ISREG(attrs.st_mode)
                if not is_dir and not is_reg:
                    continue
                entry_key = f"{parent_key}/{name}"
                if is_protected_rel_parts(entry_key.split("/")[1:], is_leaf=not is_dir):
                    continue
                if is_reg and attrs.st_nlink > 1:
                    continue
                collected.append((
                    attrs.st_mtime,
                    entry_key.casefold(),
                    {
                        "path": entry_key,
                        "kind": "dir" if is_dir else "file",
                        "size": None if is_dir else attrs.st_size,
                        "mtime": round(attrs.st_mtime, 3),
                    },
                ))
                if is_dir and level < depth:
                    queue.append((entry_key, Path(entry.path), level + 1))
        collected.sort(key=lambda item: (-item[0], item[1]))
        if after_cf:
            found_idx = None
            for idx, (_, key_cf, _) in enumerate(collected):
                if key_cf == after_cf:
                    found_idx = idx
                    break
            if found_idx is None:
                raise ValueError("pagination cursor entry no longer exists; retry from start")
            collected = collected[found_idx + 1:]
        if len(collected) > limit:
            truncated = True
        entries = [item[2] for item in collected[:limit]]

    result = {
        "workspace": workspace,
        "directory": directory,
        "entries": entries,
        "truncated": truncated,
    }
    if truncated and entries:
        result["next_after_path"] = entries[-1]["path"]
    return result

def _json_size(value: object) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def list_with_previews(store: Path, workspace: str, directory: str, depth: int, limit: int,
                       after_path: str, sort: str, preview_glob: str) -> dict:
    """Preview ordinary text files on this page only, using the live reader's path guards."""
    pattern = _validate_user_glob(preview_glob).casefold()
    if not pattern or "/" in pattern:
        raise ValueError("preview_glob must match a filename, e.g. '*.py'")
    result = list_dir(workspace, directory, depth, limit, after_path, sort)
    previews = []
    budget = 18 * 1024 - 1  # Each item pays for a comma, plus one byte for the array.
    result.update(previews=previews, previews_truncated=False)
    for entry in result["entries"]:
        path = entry["path"]
        name = path.rsplit("/", 1)[-1]
        if entry["kind"] != "file" or not fnmatchcase(name.casefold(), pattern) or not is_allowed_text_name(name):
            continue
        if len(previews) == 8:
            result["previews_truncated"] = True
            break
        if entry["size"] > MAX_TEXT_BYTES:
            preview = {"path": path, "skipped": "over 1 MiB, use read_workspace_ranges"}
        else:
            try:
                preview, = read_workspace_ranges(
                    store, [{"path": path, "start_line": 1, "end_line": 80}],
                    reader=read_live, snippet_chars=2048,
                )
                if preview["truncated"]:
                    cursor = preview["next"]
                    cursor["end_line"] = min(preview["total_lines"], cursor["start_line"] + MAX_READ_LINES - 1)
                elif preview["total_lines"] > 80:
                    preview["truncated"] = True
                    preview["next"] = {"path": path, "start_line": 81, "end_line": min(80 + MAX_READ_LINES, preview["total_lines"])}
            except (OSError, ValueError):
                preview = {"path": path, "skipped": "unavailable or invalid UTF-8 text"}
        budget -= _json_size(preview) + 1
        if budget < 0:
            result["previews_truncated"] = True
            break
        previews.append(preview)
    return result


def search_directory_context(store: Path, workspace: str, directory: str, query: str, regex: bool) -> dict:
    """Combine overlapping context lines and retain the exact hit positions."""
    search = search_content(store, workspace, query, directory, limit=12, regex=regex, context_lines=3)
    files = {}
    for hit in search["hits"]:
        path = hit["path"]
        previous = files.get(path, {"matches": [], "lines": {}})
        lines = previous["lines"].copy()
        for row in [*hit.get("context_before", []), hit, *hit.get("context_after", [])]:
            lines[row["line"]] = row["text"]
        merged = {"matches": [*previous["matches"], hit["line"]], "lines": lines}
        if _json_size({**files, path: merged}) > 10 * 1024:
            search["truncated"] = True
            break
        files[path] = merged
    return {"files": files, "truncated": search["truncated"], "skipped": search["skipped"]}


def _validate_git_rev(rev: str) -> str:
    cleaned = rev.strip()
    if not cleaned:
        return ""
    if (
        len(cleaned) > 120
        or cleaned.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 for ch in cleaned)
        or any(ch in "\\*?[]':{}" for ch in cleaned)
    ):
        raise ValueError("invalid git revision specifier")
    return cleaned


def git_query(
    store: Path,
    workspace: str,
    operation: str = "status",
    directory: str = "",
    path: str = "",
    limit: int = 20,
    rev: str = "",
    start_line: int = 0,
    end_line: int = 0,
    *,
    scoped_status: bool = False,
) -> dict:
    if workspace not in WORKSPACES or operation not in GIT_OPERATIONS or not valid_limit(limit):
        raise ValueError("choose a workspace, a supported git operation, and a limit of 1 to 50")
    if not GIT.is_file():
        raise ValueError("git is unavailable")
    rev_spec = _validate_git_rev(rev)
    directory = normalize_rel_dir(directory)
    prefix = f"{workspace}/{directory}" if directory else workspace
    try:
        folder = live_target(store, f"{prefix}/git-scope-check.txt").parent
    except OSError:
        raise ValueError("workspace directory is unavailable") from None

    target: Path | None = None
    if path:
        if path.partition("/")[0] != workspace:
            raise ValueError("diff requires a file path inside the same workspace" if operation == "diff" else "git path must be inside the same workspace")
        try:
            target = live_target(store, path)
            regular_file(target)
        except OSError:
            raise ValueError("diff target is unavailable" if operation == "diff" else "git target path is unavailable") from None

    truncated_paths = False
    arguments = [str(GIT), "-c", "core.quotepath=false"]
    if operation == "diff":
        if target is None:
            raise ValueError("diff requires a file path inside the same workspace")
        arguments += ["-C", str(target.parent), "diff", "--no-ext-diff", "--no-textconv", "--", str(target)]
    elif operation == "diff_staged":
        if target is not None:
            arguments += ["-C", str(target.parent), "diff", "--cached", "--no-ext-diff", "--no-textconv", "--", str(target)]
        else:
            try:
                top_res = _run_cli([str(GIT), "-C", str(folder), "rev-parse", "--show-toplevel"], timeout=5)
                if top_res.returncode != 0:
                    detail = DRIVE_PATH.sub("<path>", top_res.stderr.decode("utf-8", errors="replace").strip())[:200]
                    raise ValueError(f"git reported an error: {detail or 'is this a git repository?'}")
                repo_root = Path(top_res.stdout.decode("utf-8", errors="replace").strip()).resolve()
                names_res = _run_cli(
                    [str(GIT), "-C", str(folder), "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "-z", "--", "."],
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError):
                raise ValueError(f"git did not finish within {GIT_TIMEOUT_SECONDS} seconds") from None
            if names_res.returncode != 0:
                detail = DRIVE_PATH.sub("<path>", names_res.stderr.decode("utf-8", errors="replace").strip())[:200]
                raise ValueError(f"git reported an error: {detail or 'is this a git repository?'}")
            ws_root = WORKSPACES[workspace].resolve()
            safe_specs: list[str] = []
            specs_chars = 0
            for rel_posix in names_res.stdout.decode("utf-8", errors="replace").split("\x00"):
                if not rel_posix:
                    continue
                try:
                    abs_file = (repo_root / Path(rel_posix)).resolve(strict=False)
                    ws_rel = abs_file.relative_to(ws_root)
                    if is_protected_rel_parts(ws_rel.parts) or is_protected_rel_parts(Path(rel_posix).parts):
                        continue
                    if not is_allowed_text_name(abs_file.name) or not is_allowed_text_name(Path(rel_posix).name):
                        continue
                    checked = live_target(store, f"{workspace}/{ws_rel.as_posix()}")
                    if checked.exists() and not regular_file(checked):
                        continue
                except (OSError, ValueError):
                    continue
                spec = f":(literal){rel_posix}"
                if len(safe_specs) >= 200 or (specs_chars + len(spec) + 1) > 16000:
                    truncated_paths = True
                    break
                safe_specs.append(spec)
                specs_chars += len(spec) + 1
            if not safe_specs:
                return {"operation": operation, "output": "", "truncated": False}
            arguments += ["-C", str(repo_root), "diff", "--cached", "--no-ext-diff", "--no-textconv", "--", *safe_specs]
    elif operation == "diff_stat":
        repo_dir = target.parent if target is not None else folder
        arguments += ["-C", str(repo_dir), "diff", "--no-ext-diff", "--no-textconv", "--stat"]
        if rev_spec == "staged":
            arguments.append("--cached")
        elif rev_spec:
            arguments.append(rev_spec)
        arguments += ["--", str(target) if target is not None else "."]
    elif operation == "show":
        show_rev = rev_spec or "HEAD"
        repo_dir = target.parent if target is not None else folder
        try:
            verify = _run_cli(
                [str(GIT), "-C", str(repo_dir), "rev-parse", "--verify", "--end-of-options", f"{show_rev}^{{commit}}"],
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            raise ValueError(f"git did not finish within {GIT_TIMEOUT_SECONDS} seconds") from None
        if verify.returncode != 0:
            raise ValueError("show revision must resolve to a commit")
        commit_sha = verify.stdout.decode("utf-8", errors="replace").strip()
        if target is not None:
            arguments += ["-C", str(target.parent), "show", "--no-ext-diff", "--no-textconv", commit_sha, "--", str(target)]
        else:
            arguments += ["-C", str(folder), "show", "--stat", "--no-ext-diff", "--no-textconv", commit_sha]
    elif operation == "branch":
        arguments += ["-C", str(folder), "branch", "-vv"]
    elif operation == "worktree":
        arguments += ["-C", str(folder), "worktree", "list", "--porcelain"]
    elif operation == "blame":
        if target is None:
            raise ValueError("blame requires a file path inside the same workspace")
        if isinstance(start_line, bool) or isinstance(end_line, bool) or not isinstance(start_line, int) or not isinstance(end_line, int):
            raise ValueError("start_line and end_line must be integers")
        if start_line < 0 or end_line < 0:
            raise ValueError("start_line and end_line must be non-negative integers")
        if (start_line == 0) != (end_line == 0):
            raise ValueError("provide both start_line and end_line, or omit both")
        if start_line > 0:
            if end_line < start_line:
                raise ValueError("end_line must be greater than or equal to start_line")
            if (end_line - start_line) >= 300:
                raise ValueError("blame line range must be at most 300 lines")
        arguments += ["-C", str(target.parent), "blame", "--date=short", "--no-textconv"]
        if start_line > 0:
            arguments += [f"-L{start_line},{end_line}"]
        if rev_spec:
            arguments.append(rev_spec)
        arguments += ["--", str(target)]
    elif operation == "status":
        if scoped_status:
            arguments += ["--no-optional-locks", "-C", str(folder), "status", "--porcelain=v1",
                          "--no-renames", "--untracked-files=all", "-z", "--", "."]
        else:
            arguments += ["-C", str(folder), "status", "--short", "--branch"]
    else:
        repo_dir = target.parent if target is not None else folder
        arguments += ["-C", str(repo_dir), "log", "--oneline", f"--max-count={limit}"]
        if rev_spec:
            arguments.append(rev_spec)
        arguments.append("--")
        if target is not None:
            arguments.append(str(target))

    try:
        result = _run_cli(arguments, timeout=GIT_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"git did not finish within {GIT_TIMEOUT_SECONDS} seconds") from None
    if result.returncode != 0:
        detail = DRIVE_PATH.sub("<path>", result.stderr.decode("utf-8", errors="replace").strip())[:200]
        raise ValueError(f"git reported an error: {detail or 'is this a git repository?'}")
    output = result.stdout.decode("utf-8", errors="replace")
    if scoped_status and operation == "status":
        changes = []
        budget = 4 * 1024 - 1
        for record in output.split(chr(0)):
            name = record[3:]
            if not name or is_protected_rel_parts(name.split("/")):
                continue
            change = {"status": record[:2], "repo_path": name}
            budget -= _json_size(change) + 1
            if len(changes) == limit or budget < 0:
                truncated_paths = True
                break
            changes.append(change)
        return {"changes": changes, "truncated": truncated_paths}
    return {"operation": operation, "output": output[:GIT_OUTPUT_CHARS],
            "truncated": truncated_paths or len(output) > GIT_OUTPUT_CHARS}


def _center_ast_snippet(lines_text: str, col: int) -> str:
    raw_bytes = lines_text.encode("utf-8", errors="replace")
    byte_col = max(0, min(len(raw_bytes), int(col))) if col > 0 else 0
    char_col = len(raw_bytes[:byte_col].decode("utf-8", errors="replace"))
    start = max(0, char_col - 100)
    return lines_text[start:start + 400]


def search_ast(store: Path, workspace: str, pattern: str, language: str, directory: str = "",
               limit: int = 20) -> dict:
    if workspace not in WORKSPACES or language not in AST_LANGUAGES or not valid_limit(limit):
        raise ValueError("choose a workspace, a supported language and a limit of 1 to 50")
    if not pattern.strip() or len(pattern) > 500 or any(ord(char) < 32 and char not in "\n\r\t" for char in pattern):
        raise ValueError("provide an ast-grep pattern of 1 to 500 characters")
    if not AST_GREP.is_file():
        raise ValueError("ast-grep is unavailable")
    directory = normalize_rel_dir(directory)
    prefix = f"{workspace}/{directory}" if directory else workspace
    try:
        folder = live_target(store, f"{prefix}/ast-scope-check.txt").parent
    except OSError:
        raise ValueError("workspace directory is unavailable") from None
    arguments = [str(AST_GREP), "run", "--pattern", pattern, "--lang", language, "--json=stream"]
    for glob in AST_IGNORE_GLOBS:
        arguments.extend(["--globs", glob])
    arguments.extend(["--", str(folder)])

    try:
        proc = subprocess.Popen(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=CREATE_NO_WINDOW,
        )
    except OSError:
        raise ValueError("ast-grep is unavailable") from None

    job_handle = _create_and_assign_job_object(proc)
    job_lock = threading.Lock()
    timed_out = threading.Event()
    stderr_buf: list[bytes] = []

    def _take_job_handle() -> int | None:
        nonlocal job_handle
        with job_lock:
            handle = job_handle
            job_handle = None
            return handle

    def _drain_err() -> None:
        assert proc.stderr is not None
        total = 0
        try:
            while True:
                data = proc.stderr.read(4096)
                if not data:
                    break
                if total < 4096:
                    keep = data[:4096 - total]
                    stderr_buf.append(keep)
                    total += len(keep)
        except OSError:
            pass

    def _on_timeout() -> None:
        timed_out.set()
        terminate_process_tree(proc.pid, job_handle=_take_job_handle(), process=proc)

    err_thread = threading.Thread(target=_drain_err, daemon=True)
    err_thread.start()
    timer = threading.Timer(5.0, _on_timeout)
    timer.daemon = True
    timer.start()

    root = WORKSPACES[workspace]
    hits: list[dict] = []
    skipped = 0
    truncated = False
    stopped_early = False
    total_bytes = 0

    try:
        assert proc.stdout is not None
        while True:
            raw_line = proc.stdout.readline(MAX_RG_EVENT_BYTES + 1)
            if not raw_line:
                break
            total_bytes += len(raw_line)
            if total_bytes > AST_RESULT_BYTES:
                truncated = True
                stopped_early = True
                break
            if len(raw_line) > MAX_RG_EVENT_BYTES:
                while raw_line and not raw_line.endswith(b"\n"):
                    raw_line = proc.stdout.readline(65536)
                skipped += 1
                continue
            if not raw_line.strip():
                continue
            try:
                match = json.loads(raw_line.decode("utf-8"))
                if not isinstance(match, dict):
                    skipped += 1
                    continue
                target = Path(match["file"])
                key = f"{workspace}/{target.relative_to(root).as_posix()}"
                if live_target(store, key) != target or not regular_file(target):
                    skipped += 1
                    continue
                if target.stat().st_size > MAX_READ_BYTES:
                    skipped += 1
                    continue
                start_pos = match["range"]["start"]
                line = int(start_pos["line"]) + 1
                col = int(start_pos.get("column", 0))
                snip = _center_ast_snippet(str(match["lines"]), col)
            except (OSError, ValueError, KeyError, TypeError, IndexError, UnicodeDecodeError):
                skipped += 1
                continue
            if len(hits) >= limit:
                truncated = True
                stopped_early = True
                break
            hits.append({"path": key, "line": line, "text": snip})
    finally:
        timer.cancel()
        if stopped_early or proc.poll() is None:
            terminate_process_tree(proc.pid, job_handle=_take_job_handle(), process=proc)
        try:
            proc.wait(timeout=2)
        except subprocess.SubprocessError:
            pass
        _close_job_object(_take_job_handle())
        err_thread.join(timeout=1.0)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    if timed_out.is_set():
        raise ValueError("ast-grep did not finish within five seconds")
    if not stopped_early and proc.returncode not in {0, 1} and not hits:
        detail = DRIVE_PATH.sub("<path>", b"".join(stderr_buf).decode("utf-8", errors="replace").strip())[:200]
        raise ValueError(f"ast-grep rejected the query: {detail}")
    warning = DRIVE_PATH.sub("<path>", b"".join(stderr_buf).decode("utf-8", errors="replace").strip())[:200]
    return {"hits": hits, "truncated": truncated, "skipped": skipped, "warning": warning}

def extract_sql_token(raw: str) -> str:
    """Return the unquoted identifier or leading keyword/identifier from a DuckDB token slice."""
    if raw.startswith('"'):
        out: list[str] = []
        i, n = 1, len(raw)
        while i < n:
            if raw.startswith('""', i):
                out.append('"')
                i += 2
            elif raw[i] == '"':
                return "".join(out)
            else:
                out.append(raw[i])
                i += 1
        return "".join(out)
    for index, char in enumerate(raw):
        if char.isspace() or raw.startswith("--", index) or raw.startswith("/*", index):
            return raw[:index]
    return raw


def validate_readonly_sql(duckdb_module, sql: str) -> str:
    """Validate that sql is a single read-only SELECT/WITH query using DuckDB's lexer and parser."""
    statement = sql.strip()
    try:
        statements = duckdb_module.extract_statements(statement)
    except duckdb_module.Error:
        raise ValueError("invalid or unterminated SQL syntax") from None
    if not statements:
        raise ValueError("only SELECT or WITH queries are allowed")
    if len(statements) != 1:
        raise ValueError("only one statement per query")
    encoded = statement.encode("utf-8")
    tokens = duckdb_module.tokenize(statement)
    first_word = None
    prev_word = ""
    for index, (offset, token_type) in enumerate(tokens):
        if token_type == duckdb_module.token_type.comment:
            continue
        end = tokens[index + 1][0] if index + 1 < len(tokens) else len(encoded)
        if token_type == duckdb_module.token_type.string_const:
            if prev_word in {"from", "join"}:
                raise ValueError("query uses a forbidden table source")
            prev_word = ""
            continue
        if token_type not in (duckdb_module.token_type.keyword, duckdb_module.token_type.identifier):
            prev_word = ""
            continue
        word = extract_sql_token(encoded[offset:end].decode("utf-8"))
        lowered = word.casefold()
        if first_word is None:
            first_word = lowered
            if first_word not in {"select", "with"}:
                raise ValueError("only SELECT or WITH queries are allowed")
        forbidden = SQL_FORBIDDEN.fullmatch(word)
        if forbidden:
            raise ValueError(f"query uses a forbidden operation: {forbidden.group(0)}")
        prev_word = lowered
    if first_word is None or statements[0].type != duckdb_module.StatementType.SELECT:
        raise ValueError("only SELECT or WITH queries are allowed")
    return statements[0].query


def _closest_match_hint(original: str, needle: str) -> str:
    orig_lines = original.splitlines()
    needle_lines = needle.splitlines()
    if not orig_lines or not needle_lines:
        return ""
    window = max(1, min(len(needle_lines), 12))
    needle_sample = "\n".join(needle_lines[:window]).strip()
    if not needle_sample:
        return ""
    best_ratio = 0.0
    best_line = 0
    best_preview = ""
    limit = min(len(orig_lines), 2000)
    for idx in range(0, max(1, limit - window + 1)):
        chunk = "\n".join(orig_lines[idx:idx + window]).strip()
        if not chunk:
            continue
        ratio = difflib.SequenceMatcher(None, needle_sample, chunk).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_line = idx + 1
            best_preview = orig_lines[idx].strip()[:100]
    if best_ratio < 0.45:
        return ""
    return f" (closest match near line {best_line}, similarity {best_ratio:.2f}: {best_preview!r})"


class _OldTextNotFoundError(ValueError):
    """Internal marker carrying match context so closest-match hints compute outside write locks."""

    def __init__(self, index: int, original: str, old: str) -> None:
        super().__init__(f"edits[{index}]: old_text not found")
        self.index = index
        self.original = original
        self.old = old


def _verify_edit_line_hash(orig_lines: list[str], line_hash: str, start_line: int | None, index: int) -> None:
    cleaned = line_hash.strip().rstrip("|")
    if not cleaned:
        raise ValueError(f"edits[{index}]: invalid line_hash format")
    if ":" in cleaned:
        ln_str, _, hex_part = cleaned.partition(":")
        if not (ln_str.isascii() and ln_str.isdigit()) or not hex_part:
            raise ValueError(f"edits[{index}]: invalid line_hash format")
        check_line = int(ln_str)
    else:
        if start_line is None:
            raise ValueError(f"edits[{index}]: line_hash without 'line:' prefix requires start_line")
        check_line = start_line
        hex_part = cleaned
    if not (1 <= check_line <= len(orig_lines)):
        raise ValueError(f"edits[{index}]: line_hash line {check_line} out of range")
    actual_hex = _line_hash_tag(check_line, orig_lines[check_line - 1]).rstrip("|").partition(":")[2]
    if hex_part.casefold() != actual_hex.casefold():
        raise ValueError(f"edits[{index}]: line_hash mismatch at line {check_line}; re-read the file")


def apply_replacements(original: str, edits: list[dict], *, compute_hints: bool = True) -> str:
    if not isinstance(edits, list) or not 1 <= len(edits) <= 12:
        raise ValueError("provide 1 to 12 replacements per file")
    primary_nl = detect_newline(original)
    orig_lines = original.splitlines(keepends=True)
    line_starts = [0]
    for ln in orig_lines:
        line_starts.append(line_starts[-1] + len(ln))
    total_lines = len(orig_lines)

    spans: list[tuple[int, int, str]] = []
    for index, edit in enumerate(edits):
        if not isinstance(edit, dict):
            raise ValueError(f"edits[{index}] must be an object")
        old, new = edit.get("old_text"), edit.get("new_text")
        if not isinstance(old, str) or not isinstance(new, str) or not old or len(old) > MAX_TEXT_BYTES or len(new) > MAX_TEXT_BYTES:
            raise ValueError("invalid replacement size")
        replace_all = edit.get("replace_all", False)
        if not isinstance(replace_all, bool):
            raise ValueError(f"edits[{index}]: replace_all must be a boolean")
        s_line = edit.get("start_line")
        e_line = edit.get("end_line")
        for label, val in (("start_line", s_line), ("end_line", e_line)):
            if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 1):
                raise ValueError(f"edits[{index}]: {label} must be a positive integer")
        if s_line is not None and e_line is not None and e_line < s_line:
            raise ValueError(f"edits[{index}]: end_line must be >= start_line")
        if s_line is not None or e_line is not None:
            eff_s = s_line if s_line is not None else 1
            eff_e = e_line if e_line is not None else total_lines
            if total_lines == 0 or eff_s > total_lines:
                raise ValueError(f"edits[{index}]: start_line {eff_s} exceeds file length {total_lines}")
            eff_e = min(eff_e, total_lines)
            win_start, win_end = line_starts[eff_s - 1], line_starts[eff_e]
        else:
            win_start, win_end = 0, len(original)

        line_hash = edit.get("line_hash", "")
        if line_hash:
            if not isinstance(line_hash, str):
                raise ValueError(f"edits[{index}]: line_hash must be a string")
            _verify_edit_line_hash(orig_lines, line_hash, s_line, index)

        matched_old = old
        start = original.find(matched_old, win_start, win_end)
        if start < 0 and primary_nl == "\r\n" and "\n" in old:
            candidate_old = normalize_newlines(old, "\r\n")
            if candidate_old != old:
                start = original.find(candidate_old, win_start, win_end)
                if start >= 0:
                    matched_old = candidate_old
        if start < 0:
            if compute_hints:
                hint = _closest_match_hint(original, old)
                raise ValueError(f"edits[{index}]: old_text not found{hint}")
            raise _OldTextNotFoundError(index, original, old)

        normalized_new = normalize_newlines(new, primary_nl) if ("\n" in new or "\r\n" in new) else new
        if replace_all:
            pos = start
            matches = 0
            while pos >= 0:
                matches += 1
                if matches > 200:
                    raise ValueError(f"edits[{index}]: replace_all matched more than 200 occurrences")
                spans.append((pos, pos + len(matched_old), normalized_new))
                pos = original.find(matched_old, pos + len(matched_old), win_end)
        else:
            pos = original.find(matched_old, start + 1, win_end)
            if pos >= 0:
                count = 1
                while pos >= 0:
                    count += 1
                    pos = original.find(matched_old, pos + 1, win_end)
                raise ValueError(f"edits[{index}]: old_text matched {count} times (must be unique)")
            spans.append((start, start + len(matched_old), normalized_new))
    spans.sort()
    # Verify non-overlap and projected UTF-8 byte budget BEFORE materializing to prevent O(N^2) / memory amplification.
    prev_end = 0
    projected_bytes = len(original.encode("utf-8"))
    for start, end, new in spans:
        if start < prev_end:
            raise ValueError("replacements overlap")
        projected_bytes += len(new.encode("utf-8")) - len(original[start:end].encode("utf-8"))
        if projected_bytes > MAX_TEXT_BYTES:
            raise ValueError(f"replacement result exceeds {MAX_TEXT_BYTES // (1024 * 1024)} MiB limit")
        prev_end = end
    chunks: list[str] = []
    cursor = 0
    for start, end, new in spans:
        chunks.append(original[cursor:start])
        chunks.append(new)
        cursor = end
    chunks.append(original[cursor:])
    return "".join(chunks)


def ensure_live_write_target(store: Path, path: str, *, create_parents: bool = False) -> Path:
    target = workspace_path(store, path)
    parts = path.split("/")[1:]
    if is_protected_rel_parts(parts):
        raise ValueError("protected workspace path")
    if target.is_relative_to(Path(__file__).resolve().parent):
        raise ValueError("the running MCP project is not editable through this server")
    root = WORKSPACES[path.partition("/")[0]]
    for ancestor in (*reversed(root.parents), root):
        attributes = ancestor.lstat()
        if not stat.S_ISDIR(attributes.st_mode) or reparse(attributes):
            raise ValueError("workspace path must use ordinary directories")
    if root.resolve(strict=True) != root:
        raise ValueError("workspace path must use ordinary directories")
    current = root
    for part in parts[:-1]:
        current = current / part
        try:
            attributes = current.lstat()
        except FileNotFoundError:
            if not create_parents:
                raise ValueError("workspace directory does not exist") from None
            current.mkdir(exist_ok=True)
            attributes = current.lstat()
        if not stat.S_ISDIR(attributes.st_mode) or reparse(attributes) or current.resolve(strict=False) != current:
            raise ValueError("workspace path must use ordinary directories")
    return live_edit_target(store, path)


def _direct_backup_dir(store: Path) -> Path:
    validate_root(store)
    backup_dir = store / "direct-backups"
    backup_dir.mkdir(exist_ok=True)
    attributes = backup_dir.lstat()
    if not stat.S_ISDIR(attributes.st_mode) or reparse(attributes):
        raise ValueError("invalid backup directory")
    return backup_dir


def save_direct_backup(store: Path, path: str, target: Path, previous_bytes: bytes, new_version: str) -> str:
    backup_dir = _direct_backup_dir(store)
    backup_id = f"{int(time.time())}-{secrets.token_hex(6)}"
    meta = {
        "path": path,
        "target": str(target),
        "previous_version": digest(previous_bytes),
        "new_version": new_version,
        "created_at": int(time.time()),
        "restored": False,
    }
    atomic_write(backup_dir / f"{backup_id}.bak", previous_bytes, create=True)
    atomic_write(backup_dir / f"{backup_id}.json", json.dumps(meta, indent=2).encode("utf-8"), create=True)
    _prune_direct_backups(backup_dir, MAX_DIRECT_BACKUPS)
    return backup_id


def _prune_direct_backups(backup_dir: Path, keep: int = MAX_DIRECT_BACKUPS) -> None:
    if keep < 0:
        return
    records = []
    try:
        for meta_file in backup_dir.glob("*.json"):
            try:
                mtime = meta_file.lstat().st_mtime_ns
            except OSError:
                continue
            records.append((mtime, meta_file.stem))
    except OSError:
        return
    if len(records) <= keep:
        return
    records.sort(reverse=True)
    for _, stem in records[keep:]:
        for ext in (".bak", ".json"):
            try:
                (backup_dir / f"{stem}{ext}").unlink(missing_ok=True)
            except OSError:
                pass


def _discard_direct_backup(store: Path, backup_id: str | None) -> None:
    if not backup_id:
        return
    backup_dir = _direct_backup_dir(store)
    (backup_dir / f"{backup_id}.bak").unlink(missing_ok=True)
    (backup_dir / f"{backup_id}.json").unlink(missing_ok=True)


def restore_direct_backup(store: Path, backup_id: str) -> dict:
    if not re.fullmatch(r"[0-9]+-[0-9a-f]{12}", backup_id):
        raise ValueError("invalid backup ID")
    with local_direct_lock(store):
        backup_dir = _direct_backup_dir(store)
        meta_path = backup_dir / f"{backup_id}.json"
        bak_path = backup_dir / f"{backup_id}.bak"
        if not regular_file(meta_path) or not regular_file(bak_path):
            raise ValueError("backup files missing")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("restored"):
            raise ValueError("backup already restored")
        previous = read_bytes(bak_path, MAX_TEXT_BYTES)
        if previous is None or digest(previous) != meta["previous_version"]:
            raise ValueError("backup payload missing or changed")
        with windows_path_guard(store, meta["path"]) as target:
            if str(live_edit_target(store, meta["path"])) != meta["target"]:
                raise ValueError("backup target moved")
            current = read_bytes(target, MAX_TEXT_BYTES)
            # A retry can finish the receipt after an interrupted metadata write.
            if meta.get("restore_pending"):
                if current != previous:
                    raise ValueError("file changed during recovery; refusing to overwrite")
            else:
                if current is None or digest(current) != meta["new_version"]:
                    raise ValueError("file changed after direct edit; refusing to overwrite")
                meta["restore_pending"] = True
                atomic_write(meta_path, json.dumps(meta, indent=2).encode("utf-8"), create=False)
                try:
                    atomic_write(target, previous, create=False, replace=replace_preserving_acl)
                except (OSError, ValueError):
                    if read_bytes(target, MAX_TEXT_BYTES) == current:
                        meta.pop("restore_pending")
                        atomic_write(meta_path, json.dumps(meta, indent=2).encode("utf-8"), create=False)
                    raise
        meta.pop("restore_pending", None)
        meta["restored"] = True
        try:
            atomic_write(meta_path, json.dumps(meta, indent=2).encode("utf-8"), create=False)
        except OSError:
            return {"status": "restored_receipt_pending", "path": meta["path"], "version": meta["previous_version"],
                    "note": "File restored. Retry the same backup ID to finalize its receipt."}
        return {"status": "restored", "path": meta["path"], "version": meta["previous_version"]}


def edit_live_file(store: Path, path: str, edits: list[dict], version: str = "", dry_run: bool = False) -> dict:
    """Apply exact unique replacements directly to an existing workspace file with automatic backup."""
    not_found_err: _OldTextNotFoundError | None = None
    try:
        with local_direct_lock(store):
            ensure_live_write_target(store, path, create_parents=False)
            with windows_path_guard(store, path) as target:
                live_edit_target(store, path)
                current = read_bytes(target, MAX_TEXT_BYTES)
                if current is None:
                    return {"ok": False, "error": "target file does not exist; use write_workspace_file to create it"}
                previous_version = digest(current)
                if version and previous_version != version:
                    return {"ok": False, "error": "file version changed; read it again"}
                original_text = decode_text(current)
                try:
                    revised = apply_replacements(original_text, edits, compute_hints=False)
                except _OldTextNotFoundError as err:
                    not_found_err = err
                    revised = ""
                if not_found_err is None:
                    data = revised.encode("utf-8")
                    if not data or b"\0" in data or len(data) > MAX_TEXT_BYTES or data == current:
                        return {"ok": False, "error": f"replacement must be changed, nonempty UTF-8 text of at most {MAX_TEXT_BYTES // (1024 * 1024)} MiB"}
                    new_version = digest(data)
                    if dry_run:
                        diff_text = "".join(difflib.unified_diff(
                            original_text.splitlines(keepends=True),
                            revised.splitlines(keepends=True),
                            fromfile=f"a/{path}",
                            tofile=f"b/{path}",
                            n=2,
                        ))
                        return {
                            "ok": True,
                            "dry_run": True,
                            "path": path,
                            "version": previous_version,
                            "would_change_to": new_version,
                            "diff": diff_text[:4000],
                            "diff_truncated": len(diff_text) > 4000,
                        }
                    backup_id = save_direct_backup(store, path, target, current, new_version)
                    try:
                        atomic_write(target, data, create=False, replace=replace_preserving_acl)
                    except BaseException:
                        _discard_direct_backup(store, backup_id)
                        raise
                    return {
                        "ok": True,
                        "path": path,
                        "version": new_version,
                        "previous_version": previous_version,
                        "backup_id": backup_id,
                    }
    except (ValueError, UnicodeDecodeError, OSError) as error:
        return {"ok": False, "error": DRIVE_PATH.sub("<path>", str(error))[:300]}
    # Compute closest-match hint outside write locks to avoid blocking concurrent edits.
    assert not_found_err is not None
    hint = _closest_match_hint(not_found_err.original, not_found_err.old)
    return {"ok": False, "error": f"edits[{not_found_err.index}]: old_text not found{hint}"[:300]}


def write_live_file(store: Path, path: str, content: str, version: str = "") -> dict:
    """Create or overwrite a UTF-8 workspace file directly, saving a backup before overwriting."""
    try:
        data = content.encode("utf-8")
        if b"\0" in data or len(data) > MAX_TEXT_BYTES:
            return {"ok": False, "error": f"content must be UTF-8 text of at most {MAX_TEXT_BYTES} bytes without NUL"}
        with local_direct_lock(store):
            create_parents = (not version) or (version == "missing")
            ensure_live_write_target(store, path, create_parents=create_parents)
            with windows_path_guard(store, path) as target:
                live_edit_target(store, path)
                current = read_bytes(target, MAX_TEXT_BYTES)
                previous_version = digest(current) if current is not None else "missing"
                if version and previous_version != version:
                    return {"ok": False, "error": "file version changed; read it again"}
                if current is not None and "\r\n" not in content and "\n" in content:
                    try:
                        if detect_newline(decode_text(current)) == "\r\n":
                            content = normalize_newlines(content, "\r\n")
                            data = content.encode("utf-8")
                            if len(data) > MAX_TEXT_BYTES:
                                return {"ok": False, "error": f"content must be UTF-8 text of at most {MAX_TEXT_BYTES} bytes without NUL"}
                    except (ValueError, UnicodeDecodeError):
                        pass
                new_version = digest(data)
                if current is not None and current == data:
                    return {
                        "ok": True,
                        "path": path,
                        "version": new_version,
                        "previous_version": previous_version,
                        "backup_id": None,
                        "unchanged": True,
                    }
                backup_id = save_direct_backup(store, path, target, current, new_version) if current is not None else None
                try:
                    atomic_write(target, data, create=current is None, replace=replace_preserving_acl)
                except BaseException:
                    _discard_direct_backup(store, backup_id)
                    raise
                return {
                    "ok": True,
                    "path": path,
                    "version": new_version,
                    "previous_version": previous_version,
                    "backup_id": backup_id,
                }
    except (ValueError, UnicodeEncodeError, OSError) as error:
        return {"ok": False, "error": DRIVE_PATH.sub("<path>", str(error))[:300]}


MAX_BATCH_FILES = 8
MAX_BATCH_DIFF_CHARS = 16000


def _validate_write_path_no_mkdir(store: Path, path: str, *, allow_missing_parents: bool) -> tuple[Path, bool]:
    """Validate target write policy & existing ancestors without mutating the filesystem."""
    target = workspace_path(store, path)
    parts = path.split("/")[1:]
    if is_protected_rel_parts(parts):
        raise ValueError("protected workspace path")
    if target.is_relative_to(Path(__file__).resolve().parent):
        raise ValueError("the running MCP project is not editable through this server")
    root = WORKSPACES[path.partition("/")[0]]
    for ancestor in (*reversed(root.parents), root):
        attrs = ancestor.lstat()
        if not stat.S_ISDIR(attrs.st_mode) or reparse(attrs) or offline_placeholder(attrs):
            raise ValueError("workspace path must use ordinary directories")
    if root.resolve(strict=True) != root:
        raise ValueError("workspace path must use ordinary directories")
    current = root
    parent_exists = True
    for part in parts[:-1]:
        current = current / part
        try:
            attrs = current.lstat()
        except FileNotFoundError:
            if not allow_missing_parents:
                raise ValueError("workspace directory does not exist") from None
            parent_exists = False
            break
        if (
            not stat.S_ISDIR(attrs.st_mode)
            or reparse(attrs)
            or offline_placeholder(attrs)
            or current.resolve(strict=False) != current
        ):
            raise ValueError("workspace path must use ordinary directories")
    if parent_exists:
        live_edit_target(store, path)
    return target, parent_exists


def batch_edit_live_files(
    store: Path,
    file_edits: list[dict],
    *,
    dry_run: bool = False,
    best_effort: bool = False,
    stop_requested: threading.Event | None = None,
) -> dict:
    """Apply 1 to 8 file edits/writes atomically (all-or-nothing by default, or best_effort=True) with backups."""
    if not isinstance(file_edits, list) or not (1 <= len(file_edits) <= MAX_BATCH_FILES):
        return {"ok": False, "dry_run": bool(dry_run), "best_effort": bool(best_effort), "applied": [],
                "failed": [{"path": "", "error": f"provide 1 to {MAX_BATCH_FILES} file edits"}]}
    if not isinstance(dry_run, bool) or not isinstance(best_effort, bool):
        return {"ok": False, "dry_run": False, "best_effort": False, "applied": [],
                "failed": [{"path": "", "error": "dry_run and best_effort must be booleans"}]}

    seen_paths: set[str] = set()
    for idx, entry in enumerate(file_edits):
        if not isinstance(entry, dict):
            return {"ok": False, "dry_run": dry_run, "best_effort": best_effort, "applied": [],
                    "failed": [{"path": "", "error": f"file_edits[{idx}] must be an object"}]}
        path = entry.get("path", "")
        if not isinstance(path, str) or not path.strip():
            return {"ok": False, "dry_run": dry_run, "best_effort": best_effort, "applied": [],
                    "failed": [{"path": "", "error": f"file_edits[{idx}].path must be non-empty"}]}
        norm_key = path.strip().casefold()
        if norm_key in seen_paths:
            return {"ok": False, "dry_run": dry_run, "best_effort": best_effort, "applied": [],
                    "failed": [{"path": path, "error": "duplicate path in batch_edit_workspace_files"}]}
        seen_paths.add(norm_key)
        has_edits = "edits" in entry and entry["edits"] is not None
        has_content = "content" in entry and entry["content"] is not None
        if has_edits == has_content:
            return {"ok": False, "dry_run": dry_run, "best_effort": best_effort, "applied": [],
                    "failed": [{"path": path, "error": "provide exactly one of 'edits' or 'content' per file"}]}

    plans: list[dict] = []
    applied: list[dict] = []
    failed: list[dict] = []
    rollback_failed: list[dict] = []
    rolled_back = False
    deferred_hints: list[tuple[str, _OldTextNotFoundError]] = []
    seen_canonical: set[str] = set()

    try:
        validate_root(store)
    except (ValueError, OSError) as err:
        return {
            "ok": False, "dry_run": dry_run, "best_effort": best_effort,
            "applied": [], "failed": [{"path": "", "error": DRIVE_PATH.sub("<path>", str(err))[:300]}],
        }

    with local_direct_lock(store), ExitStack() as pins:
        # Phase 1: Validate and stage every target in memory without mutating disk.
        for entry in file_edits:
            path = entry["path"]
            version = entry.get("version", "")
            if not isinstance(version, str):
                failed.append({"path": path, "error": "version must be a string"})
                continue
            try:
                if entry.get("edits") is not None:
                    edits = entry["edits"]
                    if not isinstance(edits, list):
                        raise ValueError("edits must be a list")
                    planned_target, _ = _validate_write_path_no_mkdir(store, path, allow_missing_parents=False)
                    canon_key = str(planned_target.resolve(strict=False)).casefold()
                    if canon_key in seen_canonical:
                        raise ValueError("duplicate canonical target path in batch_edit_workspace_files")
                    seen_canonical.add(canon_key)
                    target = pins.enter_context(windows_path_guard(store, path))
                    live_edit_target(store, path)
                    current = read_bytes(target, MAX_TEXT_BYTES)
                    if current is None:
                        raise ValueError("target file does not exist; use content mode to create it")
                    previous_version = digest(current)
                    if version and previous_version != version:
                        raise ValueError("file version changed; read it again")
                    original_text = decode_text(current)
                    revised = apply_replacements(original_text, edits, compute_hints=False)
                    data = revised.encode("utf-8")
                    if not data or b"\0" in data or len(data) > MAX_TEXT_BYTES or data == current:
                        raise ValueError(
                            f"replacement must be changed, nonempty UTF-8 text of at most {MAX_TEXT_BYTES // (1024 * 1024)} MiB"
                        )
                    plans.append({
                        "path": path, "target": target, "needs_mkdir": False, "create": False,
                        "current": current, "original_text": original_text, "revised": revised,
                        "data": data, "previous_version": previous_version, "new_version": digest(data),
                        "unchanged": False,
                    })
                else:
                    content = entry["content"]
                    if not isinstance(content, str):
                        raise ValueError("content must be a string")
                    data = content.encode("utf-8")
                    if b"\0" in data or len(data) > MAX_TEXT_BYTES:
                        raise ValueError(f"content must be UTF-8 text of at most {MAX_TEXT_BYTES} bytes without NUL")
                    allow_missing_parents = (not version) or (version == "missing")
                    planned_target, parent_exists = _validate_write_path_no_mkdir(
                        store, path, allow_missing_parents=allow_missing_parents,
                    )
                    canon_key = str(planned_target.resolve(strict=False)).casefold()
                    if canon_key in seen_canonical:
                        raise ValueError("duplicate canonical target path in batch_edit_workspace_files")
                    seen_canonical.add(canon_key)
                    if parent_exists:
                        target = pins.enter_context(windows_path_guard(store, path))
                        live_edit_target(store, path)
                        current = read_bytes(target, MAX_TEXT_BYTES)
                        previous_version = digest(current) if current is not None else "missing"
                        if version and previous_version != version:
                            raise ValueError("file version changed; read it again")
                        original_text = ""
                        decoded_cur: str | None = None
                        if current is not None:
                            try:
                                decoded_cur = decode_text(current)
                                original_text = decoded_cur
                            except (ValueError, UnicodeDecodeError):
                                if dry_run:
                                    original_text = current.decode("utf-8", errors="replace")
                        if decoded_cur is not None and "\r\n" not in content and "\n" in content and detect_newline(decoded_cur) == "\r\n":
                            content = normalize_newlines(content, "\r\n")
                            data = content.encode("utf-8")
                            if len(data) > MAX_TEXT_BYTES:
                                raise ValueError(f"content exceeds {MAX_TEXT_BYTES} bytes")
                        new_version = digest(data)
                        plans.append({
                            "path": path, "target": target, "needs_mkdir": False, "create": current is None,
                            "current": current, "original_text": original_text, "revised": content,
                            "data": data, "previous_version": previous_version, "new_version": new_version,
                            "unchanged": current is not None and current == data,
                        })
                    else:
                        if version and version != "missing":
                            raise ValueError("file version changed; read it again")
                        plans.append({
                            "path": path, "target": None, "needs_mkdir": True, "create": True,
                            "current": None, "original_text": "", "revised": content,
                            "data": data, "previous_version": "missing", "new_version": digest(data),
                            "unchanged": False,
                        })
            except _OldTextNotFoundError as err:
                deferred_hints.append((path, err))
            except (ValueError, UnicodeDecodeError, UnicodeEncodeError, OSError) as err:
                failed.append({"path": path, "error": DRIVE_PATH.sub("<path>", str(err))[:300]})

        should_execute = bool(plans) and (best_effort or (not failed and not deferred_hints))
        if should_execute and dry_run:
            diff_budget = MAX_BATCH_DIFF_CHARS
            for plan in plans:
                if plan["unchanged"]:
                    applied.append({
                        "path": plan["path"], "version": plan["previous_version"],
                        "would_change_to": plan["new_version"], "unchanged": True, "diff": "",
                    })
                    continue
                diff_text = "".join(difflib.unified_diff(
                    plan["original_text"].splitlines(keepends=True),
                    plan["revised"].splitlines(keepends=True),
                    fromfile=f"a/{plan['path']}",
                    tofile=f"b/{plan['path']}",
                    n=2,
                ))
                take = min(len(diff_text), min(4000, diff_budget))
                diff_budget -= take
                applied.append({
                    "path": plan["path"],
                    "version": plan["previous_version"],
                    "would_change_to": plan["new_version"],
                    "created": plan["create"],
                    "diff": diff_text[:take],
                    "diff_truncated": len(diff_text) > take,
                })
        elif should_execute:
            # Stop at the commit boundary. Once the batch begins, finish it or roll it back.
            if stop_requested is not None and stop_requested.is_set():
                return {"ok": False, "stopped": True, "dry_run": False, "best_effort": best_effort,
                        "applied": [], "failed": []}
            written: list[tuple[dict, Path, str | None, list[Path]]] = []
            for plan in plans:
                path = plan["path"]
                if plan["unchanged"]:
                    applied.append({
                        "path": path, "version": plan["new_version"],
                        "previous_version": plan["previous_version"], "backup_id": None, "unchanged": True,
                    })
                    continue
                backup_id: str | None = None
                new_dirs: list[Path] = []
                try:
                    target = plan["target"]
                    if plan["needs_mkdir"]:
                        root = WORKSPACES[path.partition("/")[0]]
                        cur = root
                        for part in path.split("/")[1:-1]:
                            cur = cur / part
                            if not cur.exists():
                                new_dirs.append(cur)
                        ensure_live_write_target(store, path, create_parents=True)
                        target = pins.enter_context(windows_path_guard(store, path))
                        live_edit_target(store, path)
                        if read_bytes(target, MAX_TEXT_BYTES) is not None:
                            raise ValueError("file version changed; read it again")
                    assert target is not None
                    if plan["current"] is not None:
                        backup_id = save_direct_backup(store, path, target, plan["current"], plan["new_version"])
                    atomic_write(target, plan["data"], create=plan["create"], replace=replace_preserving_acl)
                    written.append((plan, target, backup_id, new_dirs))
                    applied.append({
                        "path": path,
                        "version": plan["new_version"],
                        "previous_version": plan["previous_version"],
                        "backup_id": backup_id,
                        "created": plan["create"],
                    })
                except BaseException as err:
                    if backup_id is not None:
                        try:
                            _discard_direct_backup(store, backup_id)
                        except OSError:
                            pass
                    dirs_to_prune = list(new_dirs)
                    if isinstance(err, (ValueError, OSError)):
                        failed.append({"path": path, "error": DRIVE_PATH.sub("<path>", str(err))[:300]})
                    if not best_effort or not isinstance(err, (ValueError, OSError)):
                        rolled_back = bool(written)
                        for prev_plan, prev_target, prev_bid, prev_dirs in reversed(written):
                            try:
                                if prev_plan["current"] is not None:
                                    atomic_write(prev_target, prev_plan["current"], create=False, replace=replace_preserving_acl)
                                else:
                                    prev_target.unlink(missing_ok=True)
                                    dirs_to_prune.extend(prev_dirs)
                                if prev_bid is not None:
                                    try:
                                        _discard_direct_backup(store, prev_bid)
                                    except OSError:
                                        pass
                            except OSError as rb_err:
                                rollback_failed.append({
                                    "path": prev_plan["path"],
                                    "backup_id": prev_bid,
                                    "error": DRIVE_PATH.sub("<path>", str(rb_err))[:200],
                                })
                        applied.clear()
                        pins.close()
                        for d in reversed(dirs_to_prune):
                            try:
                                d.rmdir()
                            except OSError:
                                pass
                        if not isinstance(err, (ValueError, OSError)):
                            raise
                        break
                    for d in reversed(dirs_to_prune):
                        try:
                            d.rmdir()
                        except OSError:
                            pass

    for path, err in deferred_hints:
        hint = _closest_match_hint(err.original, err.old)
        failed.append({"path": path, "error": f"edits[{err.index}]: old_text not found{hint}"[:300]})

    response: dict = {
        "ok": len(failed) == 0 and len(rollback_failed) == 0 and len(applied) > 0,
        "dry_run": dry_run,
        "best_effort": best_effort,
        "applied": applied,
        "failed": failed,
    }
    if rollback_failed:
        response["rollback_failed"] = rollback_failed
    elif rolled_back:
        response["rolled_back"] = True
    return response


def build_edit(store: Path, item: dict) -> dict:
    path = item["path"]
    version = item["version"]
    target = live_edit_target(store, path)
    current = read_live(store, path)
    if current is None or digest(current) != version:
        raise ValueError("file version changed; read it again")
    revised = apply_replacements(decode_text(current), item["edits"])
    data = revised.encode()
    if not data or b"\0" in data or len(data) > MAX_TEXT_BYTES or data == current:
        raise ValueError("replacement must be changed, nonempty UTF-8 text of at most 1 MiB")
    return {"path": path, "version": version, "replacement": revised,
            "scope": EDIT_SCOPE, "target": str(target)}


def serialize(value: dict) -> tuple[str, str]:
    body = json.dumps(value, sort_keys=True)
    return digest(body.encode()), body


def propose_batch(store: Path, files: list[dict]) -> dict:
    if not 1 <= len(files) <= 8:
        raise ValueError("provide 1 to 8 distinct files per batch")
    items = [build_edit(store, item) for item in files]
    if len({item["target"].casefold() for item in items}) != len(items):
        raise ValueError("batch contains a duplicate file")
    request, _ = serialize({"scope": BATCH_SCOPE, "files": items})
    batch, body = serialize({"scope": BATCH_SCOPE, "files": items, "request": request, "attempt": secrets.token_hex(16)})
    with closing(connect(store)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute("SELECT id, state FROM proposals WHERE state IN ('pending', 'batch-applying') "
                                      "AND json_extract(body, '$.request')=?", (request,)).fetchone()
        if existing:
            return {"proposal_id": existing[0], "status": existing[1], "files": len(items)}
        if connection.execute("SELECT COUNT(*) FROM proposals WHERE state IN ('pending', 'batch-applying') "
                              "AND json_extract(body, '$.scope')=?", (BATCH_SCOPE,)).fetchone()[0] >= 32:
            raise ValueError("pending batch limit reached; apply or cancel outstanding batches locally")
        connection.execute("INSERT INTO proposals VALUES (?, ?, 'pending', NULL)", (batch, body))
    return {"proposal_id": batch, "status": "pending", "files": len(items)}


def batch_action(store: Path, command: str, batch: str, approval: str = "") -> dict:
    if command == "batch-status":
        return _batch_action(store, command, batch, approval)
    with local_batch_lock(store):
        return _batch_action(store, command, batch, approval)


def restore_batch_file(store: Path, child: str) -> dict:
    with local_batch_lock(store):
        with closing(connect(store)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT body, state FROM proposals WHERE id=?", (child,)).fetchone()
            if row is None or digest(row[0].encode()) != child:
                raise ValueError("batch file proposal missing or changed")
            item = json.loads(row[0])
            parent = item.get("batch")
            if connection.execute("SELECT 1 FROM proposals WHERE id=? AND state IN ('applied', 'cancelled')",
                                  (parent,)).fetchone() is None:
                raise ValueError("finish or cancel the batch before restoring files")
            if connection.execute("SELECT 1 FROM proposals WHERE state='batch-applying'").fetchone():
                raise ValueError("resume or cancel the interrupted batch first")
            if row[1] == "restore-pending":
                if str(live_edit_target(store, item["path"])) != item["target"]:
                    raise ValueError("batch target moved")
                current = read_live(store, item["path"])
                version = digest(current) if current is not None else "missing"
                if version == item["version"]:
                    connection.execute("UPDATE proposals SET state='restored' WHERE id=?", (child,))
                    return {"status": "restored", "path": item["target"]}
                if version != digest(item["replacement"].encode()):
                    raise ValueError("file version changed; no third-party changes were overwritten")
                connection.execute("UPDATE proposals SET state='applied' WHERE id=?", (child,))
        return local_action(store, "restore", child, **LIVE_SETTINGS)


def _batch_action(store: Path, command: str, batch: str, approval: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", batch):
        raise ValueError("invalid batch ID")
    with closing(connect(store)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT body, state, approval FROM proposals WHERE id=?", (batch,)).fetchone()
        if row is None or digest(row[0].encode()) != batch:
            raise ValueError("batch missing or changed")
        manifest = json.loads(row[0])
        if manifest.get("scope") != BATCH_SCOPE:
            raise ValueError("not a live workspace batch")
        items = manifest["files"]
        state = row[1]
        if command == "batch-status":
            statuses = []
            for position, item in enumerate(items):
                child, _ = serialize({**item, "batch": batch, "position": position})
                child_row = connection.execute("SELECT state FROM proposals WHERE id=?", (child,)).fetchone()
                child_state = child_row[0] if child_row else ("cancelled" if state == "cancelled" else "pending")
                statuses.append({"path": item["path"], "restore_id": child, "status": child_state})
            return {"status": state, "files": statuses}
        if command == "cancel-batch":
            if state not in {"pending", "batch-applying"}:
                raise ValueError("batch is not pending or interrupted")
            for position, item in enumerate(items):
                child, _ = serialize({**item, "batch": batch, "position": position})
                child_row = connection.execute("SELECT state FROM proposals WHERE id=?", (child,)).fetchone()
                if child_row is None or child_row[0] == "applied":
                    continue
                child_state = "restore-pending" if child_row[0] == "applying" else "cancelled"
                connection.execute("UPDATE proposals SET state=?, approval=NULL WHERE id=?", (child_state, child))
            connection.execute("UPDATE proposals SET state='cancelled', approval=NULL WHERE id=?", (batch,))
            return {"status": "cancelled"}
        if command not in {"show-batch", "apply-batch"}:
            raise ValueError("unknown batch command")
        if command == "show-batch" and state != "pending":
            raise ValueError("batch is not pending")
        if command == "apply-batch" and (state not in {"pending", "batch-applying"} or not approval or approval != row[2]):
            raise ValueError("apply requires the local batch approval")
        if command == "apply-batch" and connection.execute(
            "SELECT 1 FROM proposals WHERE id<>? AND state='batch-applying'", (batch,)
        ).fetchone():
            raise ValueError("resume or cancel the interrupted batch first")
        children = []
        previews = []
        for position, item in enumerate(items):
            target = live_edit_target(store, item["path"])
            if str(target) != item["target"]:
                raise ValueError("batch target moved")
            current = read_live(store, item["path"])
            version = digest(current) if current is not None else "missing"
            child, body = serialize({**item, "batch": batch, "position": position})
            child_token = digest(f"{approval}:{child}".encode())
            child_row = connection.execute("SELECT state FROM proposals WHERE id=?", (child,)).fetchone()
            child_state = child_row[0] if child_row else "pending"
            revised = digest(item["replacement"].encode())
            allowed = {"pending": {item["version"]}, "applying": {item["version"], revised}, "applied": {revised}}
            if version not in allowed.get(child_state, set()):
                raise ValueError(f"file version changed: {item['path']}")
            if command == "show-batch":
                diff = list(difflib.unified_diff(decode_text(current or b"").splitlines(keepends=True),
                                                item["replacement"].splitlines(keepends=True),
                                                fromfile=str(target), tofile=str(target)))
                previews.append({"path": str(target), "diff": diff})
            children.append((child, body, child_token, child_state))
        if command == "show-batch":
            token = secrets.token_hex(32)
            connection.execute("UPDATE proposals SET approval=? WHERE id=?", (token, batch))
            return {"proposal_id": batch, "approval_sha256": token, "files": previews}
        for child, body, token, child_state in children:
            if child_state == "pending":
                connection.execute("INSERT OR IGNORE INTO proposals VALUES (?, ?, 'pending', ?)", (child, body, token))
        connection.execute("UPDATE proposals SET state='batch-applying' WHERE id=?", (batch,))
    try:
        for child, _, token, child_state in children:
            if child_state != "applied":
                local_action(store, "apply", child, token, **LIVE_SETTINGS)
    except (ValueError, OSError) as error:
        raise ValueError(f"batch stopped; some files may have changed. Retry the same approval after resolving: {error}") from error
    with closing(connect(store)) as connection, connection:
        connection.execute("UPDATE proposals SET state='applied' WHERE id=?", (batch,))
    return {"status": "applied", "files": [{"path": item["path"], "restore_id": child}
                                          for item, (child, *_) in zip(items, children)]}
