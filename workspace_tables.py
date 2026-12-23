"""Safe read-only generalized DuckDB querying over workspace CSV/TSV/Parquet/JSONL/DuckDB files."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import ctypes
import json
import math
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import threading

from synthetic_edits import offline_placeholder, regular_file, reparse
from workspace_files import (
    WORKSPACES,
    is_protected_rel_parts,
    reserved_windows_name,
)

TABLE_SUFFIXES = frozenset({".csv", ".tsv", ".parquet", ".jsonl", ".ndjson", ".json", ".duckdb"})
MAX_TABLES_PER_QUERY = 4
MAX_TABLE_FILE_BYTES = 128 * 1024 * 1024  # 128 MiB cap per bound file
MAX_TABLE_ROWS = 200
MAX_SCHEMA_COLUMNS_PER_TABLE = 120
MAX_TABLE_RESPONSE_CHARS = 24 * 1024
TABLE_CELL_CHARS = 500
TABLE_QUERY_SECONDS = 10
_ALIAS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,40}$")
_RESERVED_ALIASES = frozenset({
    "select", "from", "where", "join", "with", "table", "view", "main", "temp", "memory", "system",
})
_FORBIDDEN_PATH_CHARS = set('<>:"\\|?*[]')


def _validate_ordinary_file(target: Path, label: str) -> os.stat_result:
    try:
        attrs = target.lstat()
    except FileNotFoundError:
        raise ValueError(f"table file not found: {label}") from None
    except OSError:
        raise ValueError(f"table file is unavailable: {label}") from None
    if reparse(attrs) or offline_placeholder(attrs) or not stat.S_ISREG(attrs.st_mode) or not regular_file(target):
        raise ValueError(f"table file is not an ordinary local file: {label}")
    return attrs


def _resolve_table_file(path_name: str) -> tuple[Path, str]:
    """Validate and resolve a workspace-relative table file path without allowing protected, glob, or symlinked paths."""
    workspace, sep, relative = path_name.partition("/")
    root = WORKSPACES.get(workspace)
    if root is None or not sep or len(relative) > 1000:
        raise ValueError("each table path must use 'workspace/rel' forward-slash format")
    parts = relative.split("/")
    for part in parts:
        if (
            not part
            or part != part.strip()
            or part.endswith(".")
            or reserved_windows_name(part)
            or any((ch in _FORBIDDEN_PATH_CHARS) or ord(ch) < 32 for ch in part)
        ):
            raise ValueError("invalid or protected workspace path")
    if is_protected_rel_parts(parts, is_leaf=True):
        raise ValueError("invalid or protected workspace path")
    suffix = PureWindowsPath(parts[-1]).suffix.casefold()
    if suffix not in TABLE_SUFFIXES:
        raise ValueError(f"unsupported table file extension: {suffix or '(none)'}")

    target = root.joinpath(*parts)
    try:
        for directory in (*reversed(target.parent.parents), target.parent):
            attrs = directory.lstat()
            if not stat.S_ISDIR(attrs.st_mode) or reparse(attrs):
                raise ValueError("workspace path must use ordinary directories")
    except FileNotFoundError:
        raise ValueError(f"table directory not found: {path_name}") from None
    except OSError:
        raise ValueError(f"table directory is unavailable: {path_name}") from None

    if target.resolve(strict=False) != target:
        raise ValueError("workspace path must use its canonical name")
    attrs = _validate_ordinary_file(target, path_name)
    if attrs.st_size > MAX_TABLE_FILE_BYTES:
        raise ValueError(f"table file exceeds {MAX_TABLE_FILE_BYTES // (1024 * 1024)} MiB limit: {path_name}")
    if suffix == ".duckdb":
        _validate_duckdb_wal(target, path_name)
    return target, suffix


def _validate_duckdb_wal(target: Path, label: str) -> Path | None:
    wal = Path(f"{target}.wal")
    try:
        wal_attrs = wal.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError(f"duckdb WAL file is unavailable: {label}") from None
    if (
        reparse(wal_attrs)
        or offline_placeholder(wal_attrs)
        or not stat.S_ISREG(wal_attrs.st_mode)
        or not regular_file(wal)
    ):
        raise ValueError(f"duckdb WAL file is not an ordinary local file: {label}")
    return wal


@contextmanager
def _pin_table_path(target: Path, label: str, suffix: str):
    """Pin all ancestor directories and target (plus sibling .wal for duckdb) across DuckDB load."""
    if os.name != "nt":
        yield
        return
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel.CreateFileW
    create_file.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    create_file.restype = wintypes.HANDLE
    close_handle = kernel.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    invalid = ctypes.c_void_p(-1).value
    share_read_only = 0x00000001  # FILE_SHARE_READ (blocks rename/delete/write swaps during load)
    share_read_write = 0x00000003
    open_existing = 3
    dir_flags = 0x02200000        # BACKUP_SEMANTICS | OPEN_REPARSE_POINT
    file_flags = 0x00200000       # OPEN_REPARSE_POINT

    with ExitStack() as pins:
        for directory in (*reversed(target.parent.parents), target.parent):
            handle = create_file(str(directory), 0x01, share_read_write, None, open_existing, dir_flags, None)
            if handle == invalid:
                raise ValueError(f"table directory is unavailable: {label}")
            pins.callback(close_handle, handle)
            attrs = directory.lstat()
            if not stat.S_ISDIR(attrs.st_mode) or reparse(attrs) or offline_placeholder(attrs):
                raise ValueError(f"table directory changed or is not ordinary: {label}")
        file_handle = create_file(str(target), 0x80000000, share_read_only, None, open_existing, file_flags, None)
        if file_handle == invalid:
            raise ValueError(f"table file is unavailable: {label}")
        pins.callback(close_handle, file_handle)
        if target.resolve(strict=False) != target:
            raise ValueError(f"table file path changed: {label}")
        file_attrs = _validate_ordinary_file(target, label)
        if file_attrs.st_size > MAX_TABLE_FILE_BYTES:
            raise ValueError(f"table file exceeds {MAX_TABLE_FILE_BYTES // (1024 * 1024)} MiB limit: {label}")
        if suffix == ".duckdb":
            wal = _validate_duckdb_wal(target, label)
            if wal is not None:
                wal_handle = create_file(str(wal), 0x80000000, share_read_only, None, open_existing, file_flags, None)
                if wal_handle == invalid:
                    raise ValueError(f"duckdb WAL file is unavailable: {label}")
                pins.callback(close_handle, wal_handle)
                _validate_duckdb_wal(target, label)
        yield


def _sql_quote_path(path: Path) -> str:
    return str(path).replace("'", "''")


def _format_cell(value: object, cell_cap: int = TABLE_CELL_CHARS) -> object:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    text = str(value)
    return text[:cell_cap] + "..." if len(text) > cell_cap else text


def _payload_chars(schemas: dict, columns: list[str], rows: list, truncated: bool = False) -> int:
    return len(json.dumps(
        {"schemas": schemas, "columns": columns, "rows": rows, "truncated": truncated},
        ensure_ascii=False,
    ))


def _fit_table_metadata(
    schemas: dict[str, list[dict[str, str]]],
    columns: list[str],
    *,
    max_total: int,
    reserve_rows: int = 0,
) -> tuple[dict[str, list[dict[str, str]]], list[str], bool]:
    """Trim schemas (and columns if extremely wide) so JSON payload strictly fits max_total."""
    trimmed = False
    target_meta = max(64, max_total - reserve_rows)
    aliases = list(schemas.keys())

    if _payload_chars(schemas, columns, [], False) > target_meta:
        while _payload_chars(schemas, columns, [], False) > target_meta:
            progressed = False
            for alias in aliases:
                entries = schemas[alias]
                if len(entries) > 1:
                    schemas[alias] = entries[: max(1, len(entries) // 2)]
                    trimmed = True
                    progressed = True
            if not progressed:
                break
        for alias in aliases:
            if _payload_chars(schemas, columns, [], False) <= target_meta:
                break
            if schemas[alias]:
                schemas[alias] = []
                trimmed = True

    col_cap = target_meta if (reserve_rows > 0 and len(columns) > 40) else max_total
    if columns and _payload_chars(schemas, columns, [], False) > col_cap:
        trimmed = True
        lo, hi = 0, len(columns)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if _payload_chars(schemas, columns[:mid], [], False) <= col_cap:
                lo = mid
            else:
                hi = mid - 1
        columns = columns[:lo]

    return schemas, columns, trimmed


def query_workspace_tables(
    tables: dict[str, str],
    sql: str = "",
    limit: int = 50,
) -> dict:
    """Bind 1-4 validated local table files into an isolated in-memory DuckDB instance,
    lock down external access, and run one read-only SELECT/WITH query (or schema inspection if sql is empty)."""
    if not isinstance(tables, dict) or not (1 <= len(tables) <= MAX_TABLES_PER_QUERY):
        raise ValueError(f"provide 1 to {MAX_TABLES_PER_QUERY} alias->'workspace/rel' table entries")
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_TABLE_ROWS):
        raise ValueError(f"limit must be an integer between 1 and {MAX_TABLE_ROWS}")
    if len(sql) > 4000:
        raise ValueError("sql must be at most 4000 characters")

    resolved_tables: list[tuple[str, str, Path, str]] = []
    seen_lower: set[str] = set()
    for alias, path_name in tables.items():
        if not isinstance(alias, str) or not _ALIAS_RE.fullmatch(alias) or alias.casefold() in _RESERVED_ALIASES:
            raise ValueError(f"invalid table alias: {alias!r}")
        if alias.casefold() in seen_lower:
            raise ValueError(f"duplicate table alias (case-insensitive): {alias!r}")
        seen_lower.add(alias.casefold())
        if not isinstance(path_name, str) or not path_name.strip():
            raise ValueError(f"missing path for table alias {alias!r}")
        target, suffix = _resolve_table_file(path_name)
        resolved_tables.append((alias, path_name, target, suffix))

    try:
        import duckdb
    except ImportError:
        raise ValueError("the duckdb python package is unavailable") from None

    from live_workspaces import DRIVE_PATH, validate_readonly_sql

    statement = validate_readonly_sql(duckdb, sql) if sql.strip() else ""
    schema_only = not statement
    limit_zero = " LIMIT 0" if schema_only else ""

    connection = duckdb.connect(
        ":memory:",
        config={
            "memory_limit": "512MB",
            "threads": "2",
            "autoinstall_known_extensions": "false",
            "autoload_known_extensions": "false",
            "allow_community_extensions": "false",
        },
    )
    timer = threading.Timer(TABLE_QUERY_SECONDS, connection.interrupt)
    timer.daemon = True
    timer.start()
    try:
        schemas: dict[str, list[dict[str, str]]] = {}
        schema_truncated = False
        try:
            with ExitStack() as pin_stack:
                for alias, path_name, target, suffix in resolved_tables:
                    pin_stack.enter_context(_pin_table_path(target, path_name, suffix))
                    quoted = _sql_quote_path(target)
                    if suffix == ".duckdb":
                        connection.execute(f'ATTACH \'{quoted}\' AS "{alias}" (READ_ONLY)')
                        tbl_rows = connection.execute(
                            "SELECT table_name, column_name, data_type "
                            "FROM information_schema.columns WHERE table_catalog = ? "
                            "ORDER BY table_name, ordinal_position LIMIT ?",
                            [alias, MAX_SCHEMA_COLUMNS_PER_TABLE + 1],
                        ).fetchall()
                        if len(tbl_rows) > MAX_SCHEMA_COLUMNS_PER_TABLE:
                            schema_truncated = True
                            tbl_rows = tbl_rows[:MAX_SCHEMA_COLUMNS_PER_TABLE]
                        schemas[alias] = [
                            {"table": str(r[0])[:80], "column": str(r[1])[:80], "type": str(r[2])[:40]}
                            for r in tbl_rows
                        ]
                    elif suffix == ".parquet":
                        connection.execute(
                            f'CREATE TEMP TABLE "{alias}" AS SELECT * FROM read_parquet(\'{quoted}\'){limit_zero}'
                        )
                        desc = connection.execute(f'DESCRIBE "{alias}"').fetchall()
                        if len(desc) > MAX_SCHEMA_COLUMNS_PER_TABLE:
                            schema_truncated = True
                            desc = desc[:MAX_SCHEMA_COLUMNS_PER_TABLE]
                        schemas[alias] = [{"column": str(r[0])[:80], "type": str(r[1])[:40]} for r in desc]
                    elif suffix in {".jsonl", ".ndjson", ".json"}:
                        connection.execute(
                            f'CREATE TEMP TABLE "{alias}" AS SELECT * FROM read_json_auto(\'{quoted}\', maximum_object_size=16777216){limit_zero}'
                        )
                        desc = connection.execute(f'DESCRIBE "{alias}"').fetchall()
                        if len(desc) > MAX_SCHEMA_COLUMNS_PER_TABLE:
                            schema_truncated = True
                            desc = desc[:MAX_SCHEMA_COLUMNS_PER_TABLE]
                        schemas[alias] = [{"column": str(r[0])[:80], "type": str(r[1])[:40]} for r in desc]
                    else:
                        delim = ", delim='\\t'" if suffix == ".tsv" else ""
                        connection.execute(
                            f'CREATE TEMP TABLE "{alias}" AS SELECT * FROM read_csv_auto(\'{quoted}\'{delim}, ignore_errors=false){limit_zero}'
                        )
                        desc = connection.execute(f'DESCRIBE "{alias}"').fetchall()
                        if len(desc) > MAX_SCHEMA_COLUMNS_PER_TABLE:
                            schema_truncated = True
                            desc = desc[:MAX_SCHEMA_COLUMNS_PER_TABLE]
                        schemas[alias] = [{"column": str(r[0])[:80], "type": str(r[1])[:40]} for r in desc]

            # Seal sandbox completely before running user SQL.
            connection.execute("SET enable_external_access = false")
            connection.execute("SET lock_configuration = true")

            if schema_only:
                schemas, _, meta_trimmed = _fit_table_metadata(
                    schemas, [], max_total=MAX_TABLE_RESPONSE_CHARS, reserve_rows=0,
                )
                return {
                    "schemas": schemas,
                    "columns": [],
                    "rows": [],
                    "truncated": schema_truncated or meta_trimmed,
                }

            cursor = connection.execute(statement)
            columns = [str(col[0])[:100] for col in (cursor.description or ())]
            raw_rows = cursor.fetchmany(limit + 1)
        except duckdb.InterruptException:
            raise ValueError(f"query exceeded {TABLE_QUERY_SECONDS} seconds") from None
        except duckdb.Error as error:
            detail = DRIVE_PATH.sub("<path>", str(error).strip().splitlines()[0])[:240]
            raise ValueError(f"query failed: {detail}") from None
        finally:
            timer.cancel()
    finally:
        connection.close()

    truncated = schema_truncated or len(raw_rows) > limit
    reserve_rows = min(4096, MAX_TABLE_RESPONSE_CHARS // 2)
    schemas, columns, meta_trimmed = _fit_table_metadata(
        schemas, columns, max_total=MAX_TABLE_RESPONSE_CHARS, reserve_rows=reserve_rows,
    )
    if meta_trimmed:
        truncated = True
    col_count = len(columns)
    overhead = _payload_chars(schemas, columns, [], False)
    budget = max(0, MAX_TABLE_RESPONSE_CHARS - overhead)

    rows: list[list[object]] = []
    for row in raw_rows[:limit]:
        formatted = [_format_cell(value) for value in row[:col_count]]
        sep_cost = 2 if rows else 0
        row_size = len(json.dumps(formatted, ensure_ascii=False)) + sep_cost
        if row_size > budget:
            if not rows and budget > 16 and col_count > 0:
                # Shrink cells to fit row 0 strictly inside budget.
                per_cell = max(16, (budget // col_count) - 8)
                formatted = [_format_cell(value, cell_cap=per_cell) for value in row[:col_count]]
                row_size = len(json.dumps(formatted, ensure_ascii=False))
                if row_size <= budget:
                    rows.append(formatted)
                truncated = True
                break
            truncated = True
            break
        rows.append(formatted)
        budget -= row_size

    return {
        "schemas": schemas,
        "columns": columns,
        "rows": rows,
        "truncated": truncated,
    }
