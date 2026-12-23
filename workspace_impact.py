"""Read optional two-hop call evidence from an existing Codegraph workspace index."""

from collections import deque
from contextlib import ExitStack, closing, contextmanager
from io import BytesIO
from itertools import islice
import json
from pathlib import Path
import sqlite3
import stat
import time

import live_workspaces as live
from synthetic_edits import decode_text, digest, offline_placeholder, regular_file, reparse
from workspace_files import is_protected_rel_parts, pin_windows_path


# Codegraph 1.6.x. Use fixed queries only. No source text, signatures or paths from
# the database go directly into a response without checking the live source.
_DEFINITION = """
    SELECT n.id, f.content_hash FROM nodes n JOIN files f ON f.path=n.file_path
    WHERE n.name=? AND n.file_path=? AND n.start_line=? AND n.kind IN ('function','method','class','variable')
    LIMIT 2
"""
_CALLERS = """
    SELECT n.id, n.file_path, n.name, n.start_line, e.line, f.content_hash
    FROM edges e JOIN nodes n ON n.id=e.source JOIN files f ON f.path=n.file_path
    WHERE e.target=? AND e.kind='calls' AND n.kind IN ('function','method')
    LIMIT 51
"""


@contextmanager
def _open_index(root: Path, deadline: float):
    directory = root / ".codegraph"
    db = directory / "codegraph.db"
    with ExitStack() as pins:
        for parent in (*reversed(directory.parents), directory):
            attrs = parent.lstat()
            if reparse(attrs) or offline_placeholder(attrs) or not stat.S_ISDIR(attrs.st_mode):
                raise ValueError("invalid index directory")
        sizes = {}
        for suffix in ("", "-wal", "-shm", "-journal"):
            file = directory / (db.name + suffix)
            if suffix and not regular_file(file):
                continue
            pins.enter_context(pin_windows_path(file, share_mode=1))
            if not regular_file(file) or file.resolve(strict=True) != file:
                raise ValueError("invalid index path")
            sizes[suffix] = file.lstat().st_size
        # A normal read-only SQLite open can create WAL sidecars. Only open a
        # journaled snapshot when both existing sidecars are pinned read-only.
        if sizes.get("-journal") or (sizes.get("-wal") and not sizes.get("-shm")):
            raise ValueError("index has pending journal data")
        options = "?mode=ro" if sizes.get("-wal") else "?mode=ro&immutable=1"
        conn = pins.enter_context(closing(sqlite3.connect(db.as_uri() + options, uri=True, timeout=0.15)))
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1024 * 1024)
        conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 2000)
        conn.execute("BEGIN")
        yield conn


def query_impact(store: Path, workspace: str, directory: str, definitions: list[dict], suffixes: list[str],
                 limit: int, budget: int) -> dict:
    if not definitions:
        return {"status": "no_live_definition", "edges": []}
    directory = live.normalize_rel_dir(directory)
    deadline = time.monotonic() + 1.5
    edges = []
    pending = deque()
    visited = set()
    sources: dict[str, bytes] = {}
    bytes_left = 8 * 1024 * 1024
    partial = False

    def source_for(path, expected):
        nonlocal bytes_left
        if path not in sources:
            if len(sources) >= 50 or bytes_left <= 0:
                return None
            data = live.read_live(store, f"{workspace}/{path}")
            if data is None or len(data) > bytes_left:
                return None
            bytes_left -= len(data)
            decode_text(data)
            sources[path] = data
        data = sources[path]
        return data if digest(data) == expected else None

    try:
        root = live.WORKSPACES[workspace]
        prefix = ""
        if directory:
            folder = live.live_target(store, f"{workspace}/{directory}/impact-scope.txt").parent
            prefix = folder.resolve(strict=True).relative_to(root).as_posix() + "/"
        with _open_index(root, deadline) as conn:
            for definition in definitions:
                if time.monotonic() >= deadline:
                    return {"status": "partial", "edges": edges}
                name, line = definition["name"], definition["line"]
                target = live.live_target(store, definition["path"])
                path = target.resolve(strict=True).relative_to(root).as_posix()
                rows = conn.execute(_DEFINITION, (name, path, line)).fetchall()
                if len(rows) != 1 or source_for(path, rows[0][1]) is None:
                    partial = True
                    continue
                pending.append((rows[0][0], name, path, line, 1))
            while pending:
                target, name, path, line, depth = pending.popleft()
                if target in visited:
                    continue
                visited.add(target)
                for index, row in enumerate(conn.execute(_CALLERS, (target,))):
                    if index == 50 or time.monotonic() >= deadline or len(edges) >= limit:
                        return {"status": "partial", "edges": edges}
                    source, rel, caller, start, call, expected = row
                    if not rel.startswith(prefix) or Path(rel).suffix[1:].lower() not in suffixes:
                        continue
                    if is_protected_rel_parts(rel.split("/")):
                        continue
                    if not caller.replace("$", "_").isidentifier() or len(caller) > 120:
                        partial = True
                        continue
                    try:
                        data = source_for(rel, expected)
                    except (OSError, ValueError):
                        partial = True
                        continue
                    if not data or not 1 <= start <= call <= data.count(b"\n") + int(not data.endswith(b"\n")):
                        partial = True
                        continue
                    signature = next(islice(BytesIO(data), start - 1, start), b"")
                    if caller.encode("utf-8") not in signature:
                        partial = True
                        continue
                    edge = {"depth": depth, "caller": caller, "path": f"{workspace}/{rel}", "line": call,
                            "callee": name, "target_path": f"{workspace}/{path}", "target_line": line}
                    budget -= len(json.dumps(edge, ensure_ascii=False).encode("utf-8")) + 2
                    if budget < 0:
                        return {"status": "partial", "edges": edges}
                    edges.append(edge)
                    if depth == 1:
                        pending.append((source, caller, rel, start, 2))
    except (OSError, ValueError, sqlite3.Error, TypeError, AttributeError):
        return {"status": "unavailable", "edges": []}
    return {"status": "partial" if partial else "matched", "edges": edges}
