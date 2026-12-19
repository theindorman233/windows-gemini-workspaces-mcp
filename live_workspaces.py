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
from contextlib import closing, contextmanager
from pathlib import Path

from synthetic_edits import (
    atomic_write, connect, decode_text, digest, local_action, offline_placeholder, read_bytes, regular_file, reparse,
    validate_root,
)
from workspace_files import (
    ALLOWED_DOT_DIRS, ALLOWED_DOT_FILES, EDIT_SETTINGS, MAX_READ_BYTES, MAX_TEXT_BYTES,
    PRIVATE_NAME, PRIVATE_PARTS, TEXT_FILENAMES, TEXT_SUFFIXES, WORKSPACES,
    detect_newline, is_allowed_text_name, is_protected_part, is_protected_rel_parts,
    normalize_newlines, replace_preserving_acl, resolve_workspace_target,
    windows_path_guard, workspace_path,
)


EVERYTHING = Path.home() / "Tools" / "bin" / "es.exe"
RIPGREP = EVERYTHING.with_name("rg.exe")
AST_GREP = EVERYTHING.with_name("ast-grep.exe")
GIT = Path("C:/Program Files/Git/cmd/git.exe")
CONTENT_SCAN_LIMIT = 2048
CONTENT_SCAN_SECONDS = 5
GIT_OUTPUT_CHARS = 8000
AST_RESULT_BYTES = 4 * 1024 * 1024
GIT_OPERATIONS = frozenset({"status", "log", "diff"})
AST_LANGUAGES = frozenset(
    "python javascript typescript tsx go rust java kotlin c cpp csharp php ruby bash yaml json html css".split())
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
    "!.env*", "!.netrc", "!.pgpass", "!.pypirc",
    "!.agents/credentials", "!credentials", "!credential", "!secrets", "!secret",
    "!*.pem", "!*.pfx", "!*.p12", "!*.kdbx", "!*.key", "!*.jks", "!*.keystore",
    "!id_rsa", "!id_ed25519",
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
        live_target(store, path)
    except FileNotFoundError:
        workspace_path(store, path)
        if is_protected_rel_parts(path.split("/")[1:]):
            raise ValueError("protected workspace path") from None
        return None
    try:
        with windows_path_guard(store, path, share_delete=False) as target:
            live_target(store, path)
            return read_bytes(target, MAX_TEXT_BYTES)
    except FileNotFoundError:
        return None


def _rg_find_candidates(root: Path, *, timeout: float = 5.0) -> list[str]:
    arguments = [str(RIPGREP), "--no-config", "--files", "--no-follow", "--color=never"]
    for glob in RG_IGNORE_GLOBS:
        arguments.extend(["-g", glob])
    arguments.extend(["--", str(root)])
    try:
        result = _run_cli(arguments, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"ripgrep is unavailable or did not finish within {timeout:g} seconds") from None
    if result.returncode not in {0, 1} and not result.stdout:
        raise ValueError(f"ripgrep is unavailable or did not finish within {timeout:g} seconds")
    return result.stdout.decode("utf-8", errors="replace").splitlines()


def find_files(store: Path, workspace: str, query: str, limit: int = 20) -> dict:
    if workspace not in WORKSPACES or not valid_limit(limit):
        raise ValueError("choose a workspace and a limit of 1 to 50")
    if not query.strip() or len(query) > 120 or any(ord(char) < 32 for char in query):
        raise ValueError("provide a literal filename fragment of 1 to 120 characters")
    root = WORKSPACES[workspace]
    pattern = "".join(f"\\x{{{ord(char):x}}}" for char in query)
    candidates = None
    truncated_by_backend = False
    deadline = time.monotonic() + FIND_FILES_SECONDS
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
        truncated_by_backend = len(candidates) == EVERYTHING_LIMIT
    except (OSError, subprocess.SubprocessError):
        remaining = max(1.0, min(5.0, deadline - time.monotonic()))
        candidates = _rg_find_candidates(root, timeout=remaining)
    hits = []
    for candidate in candidates:
        try:
            target = Path(candidate)
            if not target.is_absolute():
                target = root / target
            key = f"{workspace}/{target.relative_to(root).as_posix()}"
            if query.casefold() not in target.name.casefold():
                continue
            if live_target(store, key) != target or not target.is_file():
                continue
            if not regular_file(target):
                continue
        except (OSError, ValueError):
            continue
        hits.append(key)
        if len(hits) > limit:
            break
    return {"paths": hits[:limit], "truncated": len(hits) > limit or truncated_by_backend}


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


def search_content(store: Path, workspace: str, query: str, directory: str = "", limit: int = 20) -> dict:
    if workspace not in WORKSPACES or not valid_limit(limit):
        raise ValueError("choose a workspace and a limit of 1 to 50")
    if not query.strip() or len(query) > 120 or len(query.splitlines()) != 1 or any(ord(char) < 32 for char in query):
        raise ValueError("provide a literal single-line query of 1 to 120 characters")
    directory = normalize_rel_dir(directory)
    prefix = f"{workspace}/{directory}" if directory else workspace
    try:
        folder = live_target(store, f"{prefix}/search-scope-check.txt").parent
    except OSError:
        raise ValueError("workspace directory is unavailable") from None
    if not RIPGREP.is_file():
        return _search_content_fallback(store, prefix, folder, query, limit)

    arguments = [
        str(RIPGREP), "--no-config", "--no-follow", "--max-filesize", _rg_max_filesize_arg(),
        "--json", "--color=never", "--fixed-strings", "--ignore-case", "--max-count", str(limit + 1),
    ]
    for glob in RG_IGNORE_GLOBS:
        arguments.extend(["-g", glob])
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
        return _search_content_fallback(store, prefix, folder, query, limit)

    job_handle = _create_and_assign_job_object(proc)
    timed_out = threading.Event()
    stderr_buf: list[bytes] = []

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
        terminate_process_tree(proc.pid, job_handle=job_handle, process=proc)

    err_thread = threading.Thread(target=_drain_err, daemon=True)
    err_thread.start()
    timer = threading.Timer(CONTENT_SCAN_SECONDS, _on_timeout)
    timer.daemon = True
    timer.start()

    root = WORKSPACES[workspace]
    hits: list[dict] = []
    skipped = 0
    truncated = False
    validated_files: dict[str, str | None] = {}
    stopped_early = False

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
            if event.get("type") != "match":
                continue
            data = event.get("data") or {}
            path_obj = data.get("path") or {}
            raw_path = _decode_rg_field(path_obj).decode("utf-8", errors="replace")
            if not raw_path:
                continue
            if raw_path not in validated_files:
                try:
                    target = Path(raw_path)
                    key = f"{workspace}/{target.relative_to(root).as_posix()}"
                    if live_target(store, key) != target or not regular_file(target):
                        validated_files[raw_path] = None
                        skipped += 1
                        continue
                    validated_files[raw_path] = key
                except (OSError, ValueError):
                    validated_files[raw_path] = None
                    skipped += 1
                    continue
            key = validated_files[raw_path]
            if key is None:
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
            hits.append({"path": key, "line": line_no, "text": snippet})
    finally:
        timer.cancel()
        if stopped_early or proc.poll() is None:
            terminate_process_tree(proc.pid, job_handle=job_handle, process=proc)
        try:
            proc.wait(timeout=2)
        except subprocess.SubprocessError:
            pass
        _close_job_object(job_handle)
        err_thread.join(timeout=1.0)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    if timed_out.is_set():
        return {"hits": hits[:limit], "truncated": True, "skipped": skipped}
    if not stopped_early and proc.returncode not in {0, 1} and not hits and stderr_buf:
        raise ValueError("ripgrep could not search the requested text")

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

def git_query(store: Path, workspace: str, operation: str = "status", directory: str = "",
              path: str = "", limit: int = 20) -> dict:
    if workspace not in WORKSPACES or operation not in GIT_OPERATIONS or not valid_limit(limit):
        raise ValueError("choose a workspace, an operation of status, log or diff, and a limit of 1 to 50")
    if not GIT.is_file():
        raise ValueError("git is unavailable")
    directory = normalize_rel_dir(directory)
    prefix = f"{workspace}/{directory}" if directory else workspace
    try:
        folder = live_target(store, f"{prefix}/git-scope-check.txt").parent
    except OSError:
        raise ValueError("workspace directory is unavailable") from None
    arguments = [str(GIT), "-c", "core.quotepath=false"]
    if operation == "diff":
        if not path or path.partition("/")[0] != workspace:
            raise ValueError("diff requires a file path inside the same workspace")
        try:
            target = live_target(store, path)
            regular_file(target)
        except OSError:
            raise ValueError("diff target is unavailable") from None
        arguments += ["-C", str(target.parent), "diff", "--no-ext-diff", "--no-textconv", "--", str(target)]
    else:
        arguments += ["-C", str(folder)]
        if operation == "status":
            arguments += ["status", "--short", "--branch"]
        else:
            arguments += ["log", "--oneline", f"--max-count={limit}"]
    try:
        result = _run_cli(arguments, timeout=5)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("git did not finish within five seconds") from None
    if result.returncode != 0:
        detail = DRIVE_PATH.sub("<path>", result.stderr.decode("utf-8", errors="replace").strip())[:200]
        raise ValueError(f"git reported an error: {detail or 'is this a git repository?'}")
    output = result.stdout.decode("utf-8", errors="replace")
    return {"operation": operation, "output": output[:GIT_OUTPUT_CHARS],
            "truncated": len(output) > GIT_OUTPUT_CHARS}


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
    timed_out = threading.Event()
    stderr_buf: list[bytes] = []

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
        terminate_process_tree(proc.pid, job_handle=job_handle, process=proc)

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
            terminate_process_tree(proc.pid, job_handle=job_handle, process=proc)
        try:
            proc.wait(timeout=2)
        except subprocess.SubprocessError:
            pass
        _close_job_object(job_handle)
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


def apply_replacements(original: str, edits: list[dict]) -> str:
    if not 1 <= len(edits) <= 12:
        raise ValueError("provide 1 to 12 replacements per file")
    primary_nl = detect_newline(original)
    spans = []
    for index, edit in enumerate(edits):
        old, new = edit["old_text"], edit["new_text"]
        if not old or len(old) > MAX_TEXT_BYTES or len(new) > MAX_TEXT_BYTES:
            raise ValueError("invalid replacement size")
        matched_old = old
        start = original.find(matched_old)
        if start < 0 and primary_nl == "\r\n" and "\n" in old:
            candidate_old = normalize_newlines(old, "\r\n")
            if candidate_old != old:
                start = original.find(candidate_old)
                if start >= 0:
                    matched_old = candidate_old
        if start < 0:
            hint = _closest_match_hint(original, old)
            raise ValueError(f"edits[{index}]: old_text not found{hint}")
        pos = original.find(matched_old, start + 1)
        if pos >= 0:
            count = 1
            while pos >= 0:
                count += 1
                pos = original.find(matched_old, pos + 1)
            raise ValueError(f"edits[{index}]: old_text matched {count} times (must be unique)")
        normalized_new = normalize_newlines(new, primary_nl) if ("\n" in new or "\r\n" in new) else new
        spans.append((start, start + len(matched_old), normalized_new))
    spans.sort()
    revised = original
    next_start = len(original)
    for start, end, new in reversed(spans):
        if end > next_start:
            raise ValueError("replacements overlap")
        revised = revised[:start] + new + revised[end:]
        next_start = start
    return revised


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
            if current is None or digest(current) != meta["new_version"]:
                raise ValueError("file changed after direct edit; refusing to overwrite")
            atomic_write(target, previous, create=False, replace=replace_preserving_acl)
        meta["restored"] = True
        atomic_write(meta_path, json.dumps(meta, indent=2).encode("utf-8"), create=False)
        return {"status": "restored", "path": meta["path"], "version": meta["previous_version"]}


def edit_live_file(store: Path, path: str, edits: list[dict], version: str = "", dry_run: bool = False) -> dict:
    """Apply exact unique replacements directly to an existing workspace file with automatic backup."""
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
                revised = apply_replacements(original_text, edits)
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
        raise ValueError("replacement must be changed, nonempty UTF-8 text of at most 256 KiB")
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
