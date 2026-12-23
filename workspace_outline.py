"""Fast batch structural outline extractor for workspace source and document files."""

from __future__ import annotations

import ast
import json
from pathlib import Path, PureWindowsPath
import re

from synthetic_edits import decode_text, digest

MAX_OUTLINE_FILES = 16
MAX_OUTLINE_ITEMS_PER_FILE = 120
MAX_OUTLINE_RESPONSE_CHARS = 24 * 1024
MAX_SYMBOL_NAME_CHARS = 120
_MAX_BRACE_LOOKAHEAD_LINES = 3

_MD_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*#*$")
_MD_OPEN_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_MD_CLOSE_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
_PS_SYMBOL_RE = re.compile(r"^\s*(function|filter|class|enum)\s+([A-Za-z0-9_:-]+)", re.I)
_JS_TS_SYMBOL_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?"
    r"(?:(function)\s+([A-Za-z_$][\w$]*)|(class|interface|type|enum)\s+([A-Za-z_$][\w$]*)"
    r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)"
)
_GO_SYMBOL_RE = re.compile(r"^\s*(func(?:\s*\([^)]*\))?\s+[A-Za-z_]\w*|type\s+[A-Za-z_]\w*\s+(?:struct|interface))")
_RS_SYMBOL_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(fn|struct|enum|trait|impl|mod)\s+([A-Za-z_]\w*)")
_TOML_SECTION_RE = re.compile(r"^\s*(\[{1,2}[^\[\]\r\n]+\]{1,2})\s*$")
_YAML_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:\s*(?:#.*)?$")
_JSON_KEY_RE = re.compile(r'^  "([^"\\]{1,120})"\s*:')


def _outline_python(text: str) -> list[dict]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    items: list[dict] = []
    for node in tree.body:
        if len(items) >= MAX_OUTLINE_ITEMS_PER_FILE:
            break
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            kind = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            items.append({
                "kind": kind,
                "name": node.name[:MAX_SYMBOL_NAME_CHARS],
                "start_line": node.lineno,
                "end_line": getattr(node, "end_lineno", node.lineno) or node.lineno,
            })
        elif isinstance(node, ast.ClassDef):
            items.append({
                "kind": "class",
                "name": node.name[:MAX_SYMBOL_NAME_CHARS],
                "start_line": node.lineno,
                "end_line": getattr(node, "end_lineno", node.lineno) or node.lineno,
            })
            for child in node.body:
                if len(items) >= MAX_OUTLINE_ITEMS_PER_FILE:
                    break
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    ckind = "async method" if isinstance(child, ast.AsyncFunctionDef) else "method"
                    items.append({
                        "kind": ckind,
                        "name": f"{node.name}.{child.name}"[:MAX_SYMBOL_NAME_CHARS],
                        "start_line": child.lineno,
                        "end_line": getattr(child, "end_lineno", child.lineno) or child.lineno,
                    })
    return items


def _outline_markdown(lines: list[str]) -> list[dict]:
    headings: list[tuple[int, int, str]] = []
    fence_char = ""
    fence_len = 0
    for idx, line in enumerate(lines, 1):
        raw_line = line.rstrip("\r\n")
        if not fence_char:
            fm = _MD_OPEN_FENCE_RE.match(raw_line)
            if fm:
                marker, info = fm.group(1), fm.group(2)
                if marker[0] != "`" or "`" not in info:
                    fence_char = marker[0]
                    fence_len = len(marker)
                    continue
        else:
            fm = _MD_CLOSE_FENCE_RE.match(raw_line)
            if fm and fm.group(1)[0] == fence_char and len(fm.group(1)) >= fence_len:
                fence_char = ""
                fence_len = 0
            continue
        m = _MD_HEADING_RE.match(line)
        if m:
            headings.append((idx, len(m.group(1)), m.group(2).strip()[:MAX_SYMBOL_NAME_CHARS]))
            if len(headings) >= MAX_OUTLINE_ITEMS_PER_FILE + 1:
                break
    total = len(lines)
    items: list[dict] = []
    for pos, (start, level, title) in enumerate(headings[:MAX_OUTLINE_ITEMS_PER_FILE]):
        end = total
        for next_start, next_level, _ in headings[pos + 1:]:
            if next_level <= level:
                end = next_start - 1
                break
        items.append({"kind": f"h{level}", "name": title, "start_line": start, "end_line": max(start, end)})
    return items


def _brace_end_line(lines: list[str], start_idx: int) -> int:
    """Find matching closing brace only if an opening brace appears within the declaration header."""
    depth = 0
    seen_open = False
    header_limit = min(len(lines), start_idx + _MAX_BRACE_LOOKAHEAD_LINES)
    for idx in range(start_idx, len(lines)):
        if not seen_open and idx >= header_limit:
            return start_idx + 1
        line = lines[idx]
        for ch in line:
            if not seen_open and ch == ";":
                return idx + 1
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return idx + 1
        if not seen_open and "=>" in line and "{" not in line and not line.rstrip().endswith(("(", ",")):
            return idx + 1
    return start_idx + 1


def _outline_generic(suffix: str, lines: list[str]) -> list[dict]:
    items: list[dict] = []
    if suffix == ".ps1":
        for idx, line in enumerate(lines):
            if len(items) >= MAX_OUTLINE_ITEMS_PER_FILE:
                break
            m = _PS_SYMBOL_RE.match(line)
            if m:
                items.append({
                    "kind": m.group(1).lower(),
                    "name": m.group(2)[:MAX_SYMBOL_NAME_CHARS],
                    "start_line": idx + 1,
                    "end_line": _brace_end_line(lines, idx),
                })
    elif suffix in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        for idx, line in enumerate(lines):
            if len(items) >= MAX_OUTLINE_ITEMS_PER_FILE:
                break
            m = _JS_TS_SYMBOL_RE.match(line)
            if m:
                if m.group(1):
                    kind, name = m.group(1), m.group(2)
                elif m.group(3):
                    kind, name = m.group(3), m.group(4)
                else:
                    kind, name = "const=>", m.group(5)
                items.append({
                    "kind": kind,
                    "name": name[:MAX_SYMBOL_NAME_CHARS],
                    "start_line": idx + 1,
                    "end_line": _brace_end_line(lines, idx),
                })
    elif suffix == ".go":
        for idx, line in enumerate(lines):
            if len(items) >= MAX_OUTLINE_ITEMS_PER_FILE:
                break
            m = _GO_SYMBOL_RE.match(line)
            if m:
                items.append({
                    "kind": "go",
                    "name": m.group(1)[:MAX_SYMBOL_NAME_CHARS],
                    "start_line": idx + 1,
                    "end_line": _brace_end_line(lines, idx),
                })
    elif suffix == ".rs":
        for idx, line in enumerate(lines):
            if len(items) >= MAX_OUTLINE_ITEMS_PER_FILE:
                break
            m = _RS_SYMBOL_RE.match(line)
            if m:
                items.append({
                    "kind": m.group(1),
                    "name": m.group(2)[:MAX_SYMBOL_NAME_CHARS],
                    "start_line": idx + 1,
                    "end_line": _brace_end_line(lines, idx),
                })
    elif suffix == ".toml":
        starts: list[tuple[int, str]] = []
        for idx, line in enumerate(lines, 1):
            m = _TOML_SECTION_RE.match(line)
            if m:
                starts.append((idx, m.group(1)[:MAX_SYMBOL_NAME_CHARS]))
                if len(starts) >= MAX_OUTLINE_ITEMS_PER_FILE + 1:
                    break
        for pos, (start, name) in enumerate(starts[:MAX_OUTLINE_ITEMS_PER_FILE]):
            end = starts[pos + 1][0] - 1 if pos + 1 < len(starts) else len(lines)
            items.append({"kind": "section", "name": name, "start_line": start, "end_line": max(start, end)})
    elif suffix in {".yaml", ".yml"}:
        starts = []
        for idx, line in enumerate(lines, 1):
            m = _YAML_KEY_RE.match(line)
            if m:
                starts.append((idx, m.group(1)[:MAX_SYMBOL_NAME_CHARS]))
                if len(starts) >= MAX_OUTLINE_ITEMS_PER_FILE + 1:
                    break
        for pos, (start, name) in enumerate(starts[:MAX_OUTLINE_ITEMS_PER_FILE]):
            end = starts[pos + 1][0] - 1 if pos + 1 < len(starts) else len(lines)
            items.append({"kind": "key", "name": name, "start_line": start, "end_line": max(start, end)})
    elif suffix == ".json":
        for idx, line in enumerate(lines, 1):
            if len(items) >= MAX_OUTLINE_ITEMS_PER_FILE:
                break
            m = _JSON_KEY_RE.match(line)
            if m:
                items.append({"kind": "key", "name": m.group(1)[:MAX_SYMBOL_NAME_CHARS], "start_line": idx, "end_line": idx})
    return items


def outline_workspace_files(store: Path, paths: list[str]) -> dict:
    """Extract structural symbol/section line ranges for 1 to 16 workspace text files in one call."""
    if not isinstance(paths, list) or not (1 <= len(paths) <= MAX_OUTLINE_FILES):
        raise ValueError(f"provide 1 to {MAX_OUTLINE_FILES} workspace file paths")
    from live_workspaces import read_live

    results: list[dict] = []
    truncated = False
    budget = MAX_OUTLINE_RESPONSE_CHARS
    for path_name in paths:
        if not isinstance(path_name, str) or not path_name.strip():
            raise ValueError("each path must be a non-empty 'workspace/rel' string")
        raw = read_live(store, path_name)
        if raw is None:
            entry = {"path": path_name, "version": "missing", "total_lines": 0, "items": []}
        else:
            text = decode_text(raw)
            lines = text.splitlines()
            suffix = PureWindowsPath(path_name.rsplit("/", 1)[-1]).suffix.casefold()
            if suffix == ".py":
                items = _outline_python(text)
            elif suffix in {".md", ".markdown"}:
                items = _outline_markdown(lines)
            else:
                items = _outline_generic(suffix, lines)
            entry = {
                "path": path_name,
                "version": digest(raw),
                "total_lines": len(lines),
                "items": items,
            }

        entry_size = len(json.dumps(entry, ensure_ascii=False))
        if entry_size > budget:
            # Trim items cleanly to stay strictly within MAX_OUTLINE_RESPONSE_CHARS even on file 0.
            kept: list[dict] = []
            shell_size = len(json.dumps({**entry, "items": []}, ensure_ascii=False))
            rem = budget - shell_size
            for item in entry["items"]:
                item_size = len(json.dumps(item, ensure_ascii=False)) + 2
                if item_size > rem:
                    break
                kept.append(item)
                rem -= item_size
            if kept or not results:
                entry = {**entry, "items": kept}
                results.append(entry)
            truncated = True
            break
        results.append(entry)
        budget -= entry_size

    return {"files": results, "truncated": truncated}
