"""Bounded, syntax-based symbol lookups over guarded workspace text."""

from collections import Counter
import json
from pathlib import Path
import time

from ast_grep_py import SgRoot

import live_workspaces as live
from workspace_impact import query_impact
from synthetic_edits import decode_text


_LANGUAGES = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "tsx",
}
_SCOPES = {
    "class_definition", "function_definition", "function_declaration", "generator_function_declaration",
    "class_declaration", "method_definition", "interface_declaration", "abstract_class_declaration",
}
_DECLARATIONS = _SCOPES | {"type_alias_declaration", "enum_declaration", "variable_declarator",
                           "method_signature", "function_signature", "public_field_definition"}
_CALLS = {"call", "call_expression", "new_expression"}
_MEMBERS = {"attribute": "attribute", "member_expression": "property"}
_MAX_BYTES = 24 * 1024


def _scope(node) -> str:
    names = []
    for parent in node.ancestors():
        if parent.kind() in _SCOPES:
            name = parent.field("name")
        elif parent.kind() in {"arrow_function", "function_expression", "lambda", "generator_function"}:
            binding = parent.parent()
            name = binding.field("name") or binding.field("left") or binding.field("key") or binding.field("property")
            if not name:
                return "<anonymous>"
        else:
            continue
        if name:
            names.append(name.text()[:100])
    return ".".join(reversed(names))[-180:] or "<module>"


def _definition(node, parent) -> bool:
    if parent.kind() in _DECLARATIONS:
        return parent.field("name") == node
    if parent.kind() == "field_definition":
        return parent.field("property") == node
    if parent.kind() == "member_expression" and parent.field("property") == node:
        assignment = parent.parent()
        return assignment.kind() == "assignment_expression" and assignment.field("left") == parent
    if parent.kind() in {"assignment", "assignment_expression"}:
        return parent.field("left") == node
    return parent.kind() == "pair" and parent.field("key") == node


def _target(call):
    target = call.field("function") or call.field("constructor")
    if target and target.kind() in _MEMBERS:
        target = target.field(_MEMBERS[target.kind()])
    if target and target.kind() in {"identifier", "property_identifier", "type_identifier"}:
        return target
    return None


def _occurrences(root, language: str, symbol: str):
    python = language == "python"
    aliases = set()
    for spec in root.find_all(kind="aliased_import" if python else "import_specifier"):
        name, alias = spec.field("name"), spec.field("alias")
        if name and alias and name.text() == symbol:
            aliases.add(alias.text())

    kinds = ["identifier", "call"] if python else [
        "identifier", "property_identifier", "shorthand_property_identifier", "call_expression", "new_expression",
    ]
    if language in {"typescript", "tsx"}:
        kinds.append("type_identifier")
    for node in root.find_all(any=[{"kind": kind} for kind in kinds]):
        if node.kind() in _CALLS:
            target = _target(node)
            if target is None:
                continue
            scope = _scope(node)
            name = target.text()
            if name == symbol or (name in aliases and target.parent() == node):
                yield "callers", target, scope
            if scope.rsplit(".", 1)[-1] == symbol:
                yield "callees", target, scope
            continue
        parent = node.parent()
        name = node.text()
        member = _MEMBERS.get(parent.kind())
        if name != symbol and (name not in aliases or (member and parent.field(member) == node)):
            continue
        # Direct calls are already represented by the caller edge.
        container = parent.parent() if member else parent
        if container and container.kind() in _CALLS and _target(container) == node:
            continue
        if _definition(node, parent):
            if name == symbol:
                yield "definitions", node, _scope(parent)
        elif parent.kind() not in {"import_specifier", "aliased_import"} or parent.field("alias") != node:
            yield "references", node, _scope(node)


def query_symbol(store: Path, workspace: str, symbol: str, directory: str = "", language: str = "auto",
                 limit: int = 12, include_impact: bool = False) -> dict:
    if not symbol or len(symbol) > 120 or not symbol.replace("$", "_").isidentifier():
        raise ValueError("use a single identifier, e.g. calculate or save, without the receiver")
    if not live.valid_limit(limit):
        raise ValueError("limit must be between 1 and 50")
    suffixes = [ext[1:] for ext, lang in _LANGUAGES.items()
                if language in {"auto", lang} or (language == "typescript" and lang == "tsx")]
    if not suffixes:
        raise ValueError("unsupported language")
    glob = "*." + (suffixes[0] if len(suffixes) == 1 else "{" + ",".join(suffixes) + "}")
    candidates = live.search_content(store, workspace, symbol, directory, 50, case_sensitive=True,
                                     glob=glob, output_mode="files_with_matches")
    result = {
        "symbol": symbol, "definitions": [], "references": [], "callers": [], "callees": [],
        "scanned_files": 0, "skipped": candidates["skipped"], "parse_errors": 0,
        "truncated": candidates["truncated"],
        "scope": "Static name candidates, including named import aliases. References exclude calls. "
                 "Same names may have different bindings. Dynamic dispatch is unresolved.",
    }
    remaining = _MAX_BYTES - 1024
    deadline = time.monotonic() + 6
    for path in sorted(candidates["paths"]):
        if time.monotonic() >= deadline:
            result["truncated"] = True
            break
        try:
            data = live.read_live(store, path)
            if data is None:
                result["skipped"] += 1
                continue
            text = decode_text(data)
        except (OSError, ValueError):
            result["skipped"] += 1
            continue
        lang = _LANGUAGES[Path(path).suffix.lower()]
        root = SgRoot(text, lang).root()
        result["scanned_files"] += 1
        if root.find(kind="ERROR"):
            result["parse_errors"] += 1
        lines = text.splitlines()
        for group, node, scope in _occurrences(root, lang, symbol):
            if len(result[group]) >= limit:
                result["truncated"] = True
                continue
            pos = node.range().start
            snippet = lines[pos.line].strip() if pos.line < len(lines) else ""
            item = {"path": path, "line": pos.line + 1, "column": pos.column + 1,
                    "name": node.text()[:120], "scope": scope, "text": snippet[:200]}
            cost = len(json.dumps(item, ensure_ascii=False).encode("utf-8")) + 2
            if cost > remaining:
                result["truncated"] = True
                continue
            result[group].append(item)
            remaining -= cost
    if include_impact:
        impact = query_impact(store, workspace, directory, result["definitions"], suffixes, limit, remaining)
        if impact["status"] == "matched":
            direct = Counter((edge["path"].casefold(), edge["line"], edge["caller"])
                             for edge in impact["edges"] if edge["depth"] == 1)
            observed = Counter((row["path"].casefold(), row["line"], row["scope"].rsplit(".", 1)[-1])
                               for row in result["callers"])
            if observed - direct or result["truncated"] or result["parse_errors"] or result["skipped"]:
                impact["status"] = "partial"
        result["impact"] = impact
    return result
