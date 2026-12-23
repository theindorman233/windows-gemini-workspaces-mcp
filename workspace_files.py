import ctypes
import json
import logging
import ntpath
import os
import re
import stat
import zlib
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path, PureWindowsPath

from synthetic_edits import atomic_write, connect, decode_text, digest, offline_placeholder, read_bytes, reparse


_WF_LOGGER = logging.getLogger(__name__)
DEFAULT_WORKSPACES: dict[str, Path] = {}
_WORKSPACE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_LOCAL_DRIVE_ANCHOR_RE = re.compile(r"^[A-Za-z]:\\$")
_SELF_PROJECT_ROOT = Path(__file__).resolve().parent


def _persistent_state_root() -> Path | None:
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if not local_app_data:
        return None
    try:
        return (Path(local_app_data) / "WindowsGeminiMCP").resolve(strict=False)
    except OSError:
        return None


def load_workspaces_config(raw_json: str | None = None, *, strict: bool = False) -> dict[str, Path]:
    """Load default workspaces merged with validated optional MCP_WORKSPACES_JSON overrides."""
    workspaces = dict(DEFAULT_WORKSPACES)
    raw = os.environ.get("MCP_WORKSPACES_JSON", "") if raw_json is None else raw_json
    raw = raw.strip()
    if not raw:
        return workspaces
    try:
        parsed = json.loads(raw)
    except ValueError as err:
        if strict:
            raise ValueError("MCP_WORKSPACES_JSON must be a valid JSON object") from err
        _WF_LOGGER.warning("Ignoring invalid MCP_WORKSPACES_JSON: %s", err)
        return workspaces
    if not isinstance(parsed, dict) or len(parsed) > 16:
        if strict:
            raise ValueError("MCP_WORKSPACES_JSON must be a JSON object with at most 16 entries")
        _WF_LOGGER.warning("Ignoring invalid MCP_WORKSPACES_JSON object")
        return workspaces

    state_root = _persistent_state_root()
    for name, path_str in parsed.items():
        try:
            if not isinstance(name, str) or not _WORKSPACE_NAME_RE.fullmatch(name):
                raise ValueError(f"invalid workspace name: {name!r}")
            if not isinstance(path_str, str) or not path_str.strip() or len(path_str) > 500:
                raise ValueError(f"invalid workspace path for {name!r}")
            cleaned = path_str.strip()
            if cleaned.startswith(("\\\\", "//")):
                raise ValueError(f"UNC and extended-length device paths are not permitted: {name!r}")
            candidate = Path(cleaned)
            if not candidate.is_absolute() or len(candidate.parts) <= 1:
                raise ValueError(f"workspace root must be a non-root absolute directory: {name!r}")
            for directory in (*reversed(candidate.parents), candidate):
                attrs = directory.lstat()
                if not stat.S_ISDIR(attrs.st_mode) or reparse(attrs) or offline_placeholder(attrs):
                    raise ValueError(f"workspace root must use ordinary directories: {name!r}")
            canonical = candidate.resolve(strict=True)
            if os.name == "nt" and (str(canonical).startswith("\\\\") or not _LOCAL_DRIVE_ANCHOR_RE.fullmatch(canonical.anchor)):
                raise ValueError(f"workspace root must use a canonical local drive path: {name!r}")
            if canonical == _SELF_PROJECT_ROOT or canonical.is_relative_to(_SELF_PROJECT_ROOT):
                raise ValueError(f"workspace root cannot target the MCP server directory: {name!r}")
            if state_root is not None and (canonical == state_root or canonical.is_relative_to(state_root)):
                raise ValueError(f"workspace root cannot target the MCP state directory: {name!r}")
            if is_protected_rel_parts(canonical.parts[1:], is_leaf=False):
                raise ValueError(f"workspace root cannot target a protected directory: {name!r}")
            workspaces[name] = canonical
        except (OSError, ValueError) as err:
            if strict:
                raise ValueError(str(err)) from None
            _WF_LOGGER.warning("Skipping invalid MCP_WORKSPACES_JSON entry %r: %s", name, err)
    return workspaces
TEXT_SUFFIXES = frozenset(
    ".md .txt .rst .tex .bib .csv .tsv .json .jsonl .ndjson .yaml .yml .toml .ini .cfg .conf "
    ".py .ps1 .sh .bat .cmd .vbs .js .mjs .cjs .ts .tsx .jsx .html .css .xml .svg .sql .r .do "
    ".rs .go .java .kt .c .h .cpp .hpp .cs .vue .svelte .log .lock .diff .patch .sty .cls .bst".split()
)
TEXT_FILENAMES = frozenset({
    "license", "dockerfile", "makefile", ".gitignore", ".gitattributes", ".editorconfig",
})
ALLOWED_DOT_DIRS = frozenset({".agents"})
ALLOWED_DOT_FILES = frozenset({".gitignore", ".gitattributes", ".editorconfig"})
ALLOWED_AGENTS_DIRS = frozenset({
    "handoffs", "rules", "skills", "plans", "workflows", "templates", "docs", "notes", "memory",
})
ALLOWED_AGENTS_ROOT_FILES = frozenset({"readme.md", "index.md", "agents.md"})
PRIVATE_PARTS = {
    ".git", ".hg", ".svn", ".ssh", ".gnupg", ".aws", ".azure", ".venv",
    ".kube", ".docker", ".npm", ".pypirc", ".config", ".local", ".cache",
    ".netrc", ".pgpass", "venv", "credentials", "credential", "secrets", "secret",
    "diagnostics", "node_modules", "__pycache__",
    "captured_request.txt", "trace.jsonl", "capture_codex_request.py",
    "id_rsa", "id_rsa.txt", "id_ed25519", "id_ed25519.txt",
}
PRIVATE_NAME = re.compile(
    r"(?:^|[._-])(?:credential[s]?|secret[s]?|password[s]?|passwd|token[s]?"
    r"|api[_-]?key[s]?|auth[_-]?token[s]?|oauth[_-]?token[s]?|cookie[s]?|keys)(?:$|[._-])"
    r"|\.(?:pem|pfx|p12|kdbx|key|jks|keystore)$",
    re.I,
)
MAX_TEXT_BYTES = 1024 * 1024
MAX_READ_BYTES = MAX_TEXT_BYTES
MAX_STREAM_READ_BYTES = 50 * 1024 * 1024
MAX_READ_LINES = 500
MAX_SNIPPET_CHARS = 16384
MAX_TOTAL_READ_CHARS = 36 * 1024
SEARCH_SCAN_LIMIT = 64


def is_allowed_text_name(filename: str) -> bool:
    lowered = filename.casefold()
    if lowered in TEXT_FILENAMES:
        return True
    return PureWindowsPath(filename).suffix.casefold() in TEXT_SUFFIXES


def is_protected_part(part: str, *, is_leaf: bool = False) -> bool:
    lowered = part.casefold()
    if lowered in PRIVATE_PARTS or lowered.startswith(".env"):
        return True
    if PRIVATE_NAME.search(part):
        return True
    if lowered.startswith("."):
        if is_leaf and lowered in ALLOWED_DOT_FILES:
            return False
        if not is_leaf and lowered in ALLOWED_DOT_DIRS:
            return False
        return True
    return False


def is_protected_rel_parts(parts: list[str] | tuple[str, ...], *, is_leaf: bool = True) -> bool:
    if not parts:
        return False
    last_idx = len(parts) - 1
    for idx, part in enumerate(parts):
        part_is_leaf = is_leaf and (idx == last_idx)
        if is_protected_part(part, is_leaf=part_is_leaf):
            return True
        if part.casefold() == ".agents" and idx + 1 < len(parts):
            child = parts[idx + 1].casefold()
            child_is_leaf = is_leaf and (idx + 1 == last_idx)
            if child_is_leaf:
                if child not in ALLOWED_AGENTS_ROOT_FILES:
                    return True
            elif child not in ALLOWED_AGENTS_DIRS:
                return True
    return False


def _load_initial_workspaces() -> dict[str, Path]:
    raw = os.environ.get("MCP_WORKSPACES_JSON", "").strip() or os.environ.get("MCP_WORKSPACES", "").strip()
    if raw:
        loaded = load_workspaces_config(raw, strict=False)
        if loaded:
            return loaded
    cfg = Path(__file__).resolve().with_name("workspaces.json")
    if cfg.is_file():
        loaded = load_workspaces_config(cfg.read_text(encoding="utf-8"), strict=False)
        if loaded:
            return loaded
    return {"demo": Path.cwd()}


WORKSPACES = _load_initial_workspaces()


def detect_newline(text: str) -> str:
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    return "\r\n" if crlf > 0 and crlf >= lf else "\n"


def normalize_newlines(text: str, newline: str) -> str:
    normalized = text.replace("\r\n", "\n")
    return normalized.replace("\n", "\r\n") if newline == "\r\n" else normalized


def reserved_windows_name(part: str) -> bool:
    if hasattr(ntpath, "isreserved"):
        return ntpath.isreserved(part)
    return PureWindowsPath(part).is_reserved()


def workspace_path(_store: Path, name: str) -> Path:
    workspace, separator, relative = name.partition("/")
    root = WORKSPACES.get(workspace)
    if root is None or not separator or len(relative) > 1000:
        raise ValueError("choose a workspace and a relative text-file path")
    parts = relative.split("/")
    for part in parts:
        if (not part or part != part.strip() or part.endswith(".") or reserved_windows_name(part)
                or any(character in '<>:"\\|?*' or ord(character) < 32 for character in part)):
            raise ValueError("invalid or protected workspace path")
    if is_protected_rel_parts(parts, is_leaf=True):
        raise ValueError("invalid or protected workspace path")
    if not is_allowed_text_name(parts[-1]):
        raise ValueError("unsupported workspace text-file extension")
    return root.joinpath(*parts)


def resolve_workspace_target(store: Path, name: str) -> Path:
    target = workspace_path(store, name)
    for directory in (*reversed(target.parent.parents), target.parent):
        attributes = directory.lstat()
        if not stat.S_ISDIR(attributes.st_mode) or reparse(attributes):
            raise ValueError("workspace path must use ordinary directories")
    if target.resolve(strict=False) != target:
        raise ValueError("workspace path must use its canonical name")
    return target


def read_workspace_text(store: Path, name: str) -> dict:
    with closing(connect(store)) as connection:
        content = exported_content(connection, name)
    if content is None:
        return {"path": name, "version": "missing", "text": ""}
    return {"path": name, "version": digest(content), "text": decode_text(content)}


def search_workspace(store: Path, query: str, workspace: str = "", mode: str = "content",
                     limit: int = 20, after_path: str = "", after_line: int = 0) -> dict:
    if not query or len(query) > 256 or "\n" in query or "\r" in query:
        raise ValueError("provide a literal single-line query of 1 to 256 characters")
    if workspace and workspace not in WORKSPACES:
        raise ValueError("unknown workspace")
    if mode not in {"content", "path"} or not 1 <= limit <= 50 or after_line < 0 or len(after_path) > 1100:
        raise ValueError("invalid search options")
    needle = query.casefold()
    hits = []
    cursor = None
    with closing(connect(store)) as connection:
        columns = "path, target" if mode == "path" else "path, target, content"
        prefix = workspace + "/" if workspace else ""
        upper = workspace + "0" if workspace else "\U0010ffff"
        lower = max(after_path, prefix)
        include_lower = lower != after_path or (mode == "content" and after_line > 0)
        rows = connection.execute(
            f"SELECT {columns} FROM exports WHERE path >= ? AND path < ? "
            "AND (path > ? OR ?) ORDER BY path LIMIT ?",
            (lower, upper, lower, include_lower, SEARCH_SCAN_LIMIT + 1),
        )
        for scanned, row in enumerate(rows):
            if scanned == SEARCH_SCAN_LIMIT:
                return {"hits": hits, "next": cursor}
            path, target = row[:2]
            content = row[2] if mode == "content" else None
            if target != str(workspace_path(store, path)):
                cursor = {"after_path": path, "after_line": 0}
                continue
            start = after_line if path == after_path else 0
            if mode == "path":
                matches = [(0, "")] if path != after_path and needle in path.casefold() else []
            else:
                lines = decode_text(content).splitlines() if content is not None else []
                matches = ((line, text) for line, text in enumerate(lines, 1)
                           if line > start and needle in text.casefold())
            for line, text in matches:
                if len(hits) == limit:
                    return {"hits": hits, "next": cursor}
                hit = {"path": path, "line": line}
                if mode == "content":
                    folded = text.casefold()
                    position = folded.find(needle)
                    if len(folded) != len(text):
                        remaining = position
                        position = 0
                        while remaining > 0:
                            remaining -= len(text[position].casefold())
                            position += 1
                        if remaining < 0:
                            position -= 1
                    hit["text"] = text[max(0, position - 100):position + 400]
                hits.append(hit)
                cursor = {"after_path": path, "after_line": line}
            cursor = {"after_path": path, "after_line": 0}
    return {"hits": hits, "next": None}


def _line_hash_tag(number: int, line: str) -> str:
    tag = zlib.crc32(line.strip().encode("utf-8")) & 0xFF
    return f"{number}:{tag:02x}|"


def read_workspace_ranges(
    store: Path,
    ranges: list[dict],
    *,
    reader=None,
    stream_reader=None,
    include_line_hashes: bool = False,
    snippet_chars: int = MAX_SNIPPET_CHARS,
) -> list[dict]:
    if not 1 <= len(ranges) <= 8:
        raise ValueError("request 1 to 8 file ranges")
    if not 1 <= snippet_chars <= MAX_SNIPPET_CHARS:
        raise ValueError("invalid snippet character budget")
    results = []
    total_remaining = MAX_TOTAL_READ_CHARS
    file_cache: dict[str, tuple[str, list[str]]] = {}
    large_paths: set[str] = set()
    with ExitStack() as stack:
        connection = None
        if reader is None:
            connection = stack.enter_context(closing(connect(store)))
            stack.enter_context(connection)
            connection.execute("BEGIN")
        for entry in ranges:
            path_name, start, end = entry["path"], entry["start_line"], entry["end_line"]
            column = entry.get("start_column", 1)
            negative_mode = start < 0 and end < 0
            if negative_mode:
                if not start <= end or end - start >= MAX_READ_LINES or column != 1:
                    raise ValueError(
                        f"negative tail ranges must satisfy start_line <= end_line < 0 (at most {MAX_READ_LINES} lines, start_column=1)"
                    )
            elif not 1 <= start <= end or end - start >= MAX_READ_LINES or column < 1:
                raise ValueError(f"each range must contain 1 to {MAX_READ_LINES} lines, numbered from 1")

            range_budget = min(snippet_chars, total_remaining)
            if path_name in large_paths and stream_reader is not None:
                stream_res = stream_reader(
                    store, path_name, start, end, column, range_budget, include_line_hashes,
                )
                total_remaining = max(0, total_remaining - len(stream_res["text"]))
                results.append(stream_res)
                continue

            if path_name not in file_cache:
                try:
                    content = reader(store, path_name) if reader is not None else exported_content(connection, path_name)
                except ValueError as err:
                    if stream_reader is not None and "too large" in str(err).casefold():
                        large_paths.add(path_name)
                        stream_res = stream_reader(
                            store, path_name, start, end, column, range_budget, include_line_hashes,
                        )
                        total_remaining = max(0, total_remaining - len(stream_res["text"]))
                        results.append(stream_res)
                        continue
                    raise
                ver = digest(content) if content is not None else "missing"
                cached_lines = decode_text(content).splitlines(keepends=True) if content is not None else []
                file_cache[path_name] = (ver, cached_lines)

            version, lines = file_cache[path_name]
            if negative_mode:
                eff_start = max(1, len(lines) + start + 1)
                eff_end = len(lines) + end + 1
            else:
                eff_start, eff_end = start, end
            if column != 1 and (eff_start > len(lines) or column > len(lines[eff_start - 1])):
                raise ValueError("start column is outside the requested line")
            show = []
            remaining = range_budget
            last_line = None
            continuation = None
            if eff_end >= eff_start and eff_end >= 1 and eff_start <= len(lines):
                for number in range(eff_start, min(eff_end, len(lines)) + 1):
                    offset = column - 1 if number == eff_start else 0
                    raw_part = lines[number - 1][offset:]
                    prefix = _line_hash_tag(number, lines[number - 1]) if (include_line_hashes and offset == 0) else ""
                    part = prefix + raw_part
                    if remaining:
                        show.append(part[:remaining])
                        last_line = number
                    if len(part) > remaining:
                        if include_line_hashes and offset == 0 and remaining <= len(prefix):
                            next_col = 1
                        else:
                            consumed_raw = max(0, remaining - len(prefix))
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
            consumed = range_budget - remaining
            total_remaining = max(0, total_remaining - consumed)
            results.append({
                "path": path_name,
                "version": version,
                "start_line": eff_start if negative_mode else start,
                "start_column": column,
                "end_line": last_line,
                "total_lines": len(lines),
                "text": "".join(show),
                "next": continuation,
                "truncated": continuation is not None,
            })
    return results

def propose_workspace_patch(store: Path, name: str, version: str, old_text: str, new_text: str) -> dict:
    from synthetic_edits import propose_edit

    if not old_text or len(old_text) > 16000 or len(new_text) > 16000:
        raise ValueError("provide nonempty old text and at most 16000 characters per fragment")
    snapshot = read_workspace_text(store, name)
    if version == "missing" or snapshot["version"] != version:
        raise ValueError("snapshot version changed or file does not exist")
    text = snapshot["text"]
    primary_nl = detect_newline(text)
    matched_old = old_text
    start = text.find(matched_old)
    if start < 0 and primary_nl == "\r\n" and "\n" in old_text:
        candidate_old = normalize_newlines(old_text, "\r\n")
        if candidate_old != old_text:
            start = text.find(candidate_old)
            if start >= 0:
                matched_old = candidate_old
    if start < 0:
        raise ValueError("edits[0]: old_text not found")
    pos = text.find(matched_old, start + 1)
    if pos >= 0:
        count = 1
        while pos >= 0:
            count += 1
            pos = text.find(matched_old, pos + 1)
        raise ValueError(f"edits[0]: old_text matched {count} times (must be unique; must match exactly once)")
    normalized_new = normalize_newlines(new_text, primary_nl) if ("\n" in new_text or "\r\n" in new_text) else new_text
    revised = text[:start] + normalized_new + text[start + len(matched_old):]
    return propose_edit(store, name, version, revised, **PROPOSAL_SETTINGS)


def exported_content(connection, name: str) -> bytes | None:
    target = workspace_path(Path(), name)
    row = connection.execute("SELECT target, content FROM exports WHERE path=?", (name,)).fetchone()
    if row is None or row[0] != str(target):
        raise ValueError("select this path with the local share command first")
    return row[1]


def snapshot_version(connection, name: str) -> str:
    content = exported_content(connection, name)
    return digest(content) if content is not None else "missing"


@contextmanager
def windows_path_guard(store: Path, name: str, *, share_delete: bool = True):
    target = resolve_workspace_target(store, name)
    with pin_windows_path(target, share_mode=5 if share_delete else 1):
        yield resolve_workspace_target(store, name)


@contextmanager
def pin_windows_path(target: Path, *, share_mode: int):
    """Hold handles to a caller-validated path and its ancestors until the read finishes."""
    if os.name != "nt":
        raise RuntimeError("workspace file actions require Windows")
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel.CreateFileW
    create_file.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create_file.restype = wintypes.HANDLE
    close_handle = kernel.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    with ExitStack() as pins:
        for directory in (*reversed(target.parent.parents), target.parent):
            handle = create_file(str(directory), 1, 3, None, 3, 0x02200000, None)
            if handle == ctypes.c_void_p(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            pins.callback(close_handle, handle)
            attributes = directory.lstat()
            if not stat.S_ISDIR(attributes.st_mode) or reparse(attributes):
                raise ValueError("workspace directory changed")
        if target.exists():
            handle = create_file(str(target), 0x80000000, share_mode, None, 3, 0x00200000, None)
            if handle == ctypes.c_void_p(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            pins.callback(close_handle, handle)
        yield


def share_workspace_text(store: Path, name: str) -> dict:
    with windows_path_guard(store, name) as target:
        data = read_bytes(target, MAX_TEXT_BYTES)
    if data is not None:
        decode_text(data)
    with closing(connect(store)) as connection, connection:
        connection.execute("INSERT INTO exports VALUES (?, ?, ?) ON CONFLICT(path) DO UPDATE SET "
                           "target=excluded.target, content=excluded.content", (name, str(target), data))
    return {"path": name, "version": digest(data) if data is not None else "missing", "status": "shared"}


def replace_preserving_acl(staged: Path, target: Path) -> None:
    from ctypes import wintypes

    replace_file = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
    replace_file.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
                             wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID)
    replace_file.restype = wintypes.BOOL
    if not replace_file(str(target), str(staged), None, 0, None, None):
        raise ctypes.WinError(ctypes.get_last_error())


def guarded_write(store: Path, name: str, data: bytes, expected: str) -> None:
    with windows_path_guard(store, name) as target:
        current = read_bytes(target, MAX_TEXT_BYTES)
        if (digest(current) if current is not None else "missing") != expected:
            raise ValueError("workspace file changed before writing")
        atomic_write(target, data, create=current is None, replace=replace_preserving_acl)


EDIT_SETTINGS = {"resolve_target": resolve_workspace_target, "limit": MAX_TEXT_BYTES,
                 "scope": "workspaces-v1", "guarded_write": guarded_write}
PROPOSAL_SETTINGS = {"resolve_target": workspace_path, "limit": MAX_TEXT_BYTES,
                     "scope": "workspaces-v1", "snapshot_version": snapshot_version}
