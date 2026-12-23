"""Read-only bounded document inspector for local workspace Office, PDF, and image files."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import ctypes
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import struct
import xml.etree.ElementTree as ET
from xml.parsers import expat
import zipfile
import zlib

from synthetic_edits import offline_placeholder, regular_file, reparse
from workspace_files import WORKSPACES, is_protected_rel_parts, reserved_windows_name

OFFICE_SUFFIXES = frozenset({".xlsx", ".docx", ".pptx"})
IMAGE_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"})
DOC_SUFFIXES = OFFICE_SUFFIXES | IMAGE_SUFFIXES | frozenset({".pdf"})

MAX_DOC_FILE_BYTES = 64 * 1024 * 1024
MAX_ZIP_ENTRY_BYTES = 16 * 1024 * 1024
MAX_ZIP_MEMBERS = 20_000
MAX_TOTAL_DECOMPRESSED_BYTES = 24 * 1024 * 1024
MAX_DOC_RESPONSE_CHARS = 24 * 1024
MAX_SHARED_STRINGS = 200_000
MAX_SHEET_NAME_CHARS = 120
MAX_CELL_CHARS = 400
MAX_BLOCK_CHARS = 2000
_FORBIDDEN_PATH_CHARS = set('<>:"\\|?*')
_CELL_REF_RE = re.compile(r"^([A-Za-z]{1,3})(\d+)$")
_SLIDE_NAME_RE = re.compile(r"^ppt/slides/slide(\d+)\.xml$")
_PDF_PAGE_RE = re.compile(rb"/Type\s*/Page(?![a-zA-Z0-9_])")
_PDF_VER_RE = re.compile(rb"%PDF-(\d+\.\d+)")


def _validate_ordinary_doc(target: Path, label: str) -> os.stat_result:
    try:
        attrs = target.lstat()
    except FileNotFoundError:
        raise ValueError(f"document not found: {label}") from None
    except OSError:
        raise ValueError(f"document is unavailable: {label}") from None
    if reparse(attrs) or offline_placeholder(attrs) or not stat.S_ISREG(attrs.st_mode) or not regular_file(target):
        raise ValueError(f"document is not an ordinary local file: {label}")
    if attrs.st_size > MAX_DOC_FILE_BYTES:
        raise ValueError(f"document exceeds {MAX_DOC_FILE_BYTES // (1024 * 1024)} MiB limit: {label}")
    return attrs


def _resolve_doc_file(path_name: str) -> tuple[Path, str]:
    workspace, sep, relative = path_name.partition("/")
    root = WORKSPACES.get(workspace)
    if root is None or not sep or len(relative) > 1000:
        raise ValueError("document path must use 'workspace/rel' forward-slash format")
    parts = relative.split("/")
    for part in parts:
        if (
            not part or part != part.strip() or part.endswith(".")
            or reserved_windows_name(part)
            or any((ch in _FORBIDDEN_PATH_CHARS) or ord(ch) < 32 for ch in part)
        ):
            raise ValueError("invalid or protected workspace path")
    if is_protected_rel_parts(parts, is_leaf=True):
        raise ValueError("invalid or protected workspace path")
    suffix = PureWindowsPath(parts[-1]).suffix.casefold()
    if suffix not in DOC_SUFFIXES:
        raise ValueError(f"unsupported document extension: {suffix or '(none)'}")

    target = root.joinpath(*parts)
    try:
        for directory in (*reversed(target.parent.parents), target.parent):
            attrs = directory.lstat()
            if not stat.S_ISDIR(attrs.st_mode) or reparse(attrs) or offline_placeholder(attrs):
                raise ValueError("workspace path must use ordinary directories")
    except FileNotFoundError:
        raise ValueError(f"document directory not found: {path_name}") from None
    except OSError:
        raise ValueError(f"document directory is unavailable: {path_name}") from None

    if target.resolve(strict=False) != target:
        raise ValueError("workspace path must use its canonical name")
    _validate_ordinary_doc(target, path_name)
    return target, suffix


@contextmanager
def _pin_doc_path(target: Path, label: str):
    """Pin ancestor directories and target file handle on Windows to eliminate TOCTOU."""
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
    with ExitStack() as pins:
        for directory in (*reversed(target.parent.parents), target.parent):
            handle = create_file(str(directory), 0x01, 0x03, None, 3, 0x02200000, None)
            if handle == invalid:
                raise ValueError(f"document directory is unavailable: {label}")
            pins.callback(close_handle, handle)
            attrs = directory.lstat()
            if not stat.S_ISDIR(attrs.st_mode) or reparse(attrs) or offline_placeholder(attrs):
                raise ValueError(f"document directory changed or is not ordinary: {label}")
        file_handle = create_file(str(target), 0x80000000, 0x01, None, 3, 0x00200000, None)
        if file_handle == invalid:
            raise ValueError(f"document is unavailable: {label}")
        pins.callback(close_handle, file_handle)
        if target.resolve(strict=False) != target:
            raise ValueError(f"document path changed: {label}")
        _validate_ordinary_doc(target, label)
        yield


def _open_zip_safe(target: Path, fmt: str) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(target, "r")
    except (zipfile.BadZipFile, OSError):
        raise ValueError(f"invalid {fmt} archive") from None
    if len(zf.infolist()) > MAX_ZIP_MEMBERS:
        zf.close()
        raise ValueError("document archive exceeds maximum member limit")
    return zf


def _read_zip_member_bounded(zf: zipfile.ZipFile, member: str, budget: list[int]) -> bytes:
    info = zf.NameToInfo.get(member)
    if info is None:
        raise ValueError(f"missing archive entry: {member}")
    if info.file_size > MAX_ZIP_ENTRY_BYTES:
        raise ValueError("document archive entry exceeds decompression limit")
    chunks: list[bytes] = []
    entry_read = 0
    try:
        with zf.open(info, "r") as fh:
            while True:
                remaining = min(MAX_ZIP_ENTRY_BYTES - entry_read, budget[0])
                part = fh.read(min(65536, max(1, remaining + 1)))
                if not part:
                    break
                entry_read += len(part)
                budget[0] -= len(part)
                if entry_read > MAX_ZIP_ENTRY_BYTES or budget[0] < 0:
                    raise ValueError("document archive exceeds decompression limit")
                chunks.append(part)
    except ValueError:
        raise
    except (zipfile.BadZipFile, RuntimeError, zlib.error, EOFError, NotImplementedError, OSError):
        raise ValueError("document archive could not be decompressed") from None
    return b"".join(chunks)


def _parse_xml_safe(raw: bytes) -> ET.Element:
    """Parse XML across all encodings (UTF-8/UTF-16/UTF-32) while blocking DTD/ENTITY at Expat level."""
    builder = ET.TreeBuilder()
    parser = expat.ParserCreate(namespace_separator="}")
    parser.buffer_text = True

    def _forbid(*_args, **_kwargs):
        raise ValueError("XML DOCTYPE/ENTITY declarations are not permitted")

    parser.StartDoctypeDeclHandler = _forbid
    parser.EntityDeclHandler = _forbid
    parser.UnparsedEntityDeclHandler = _forbid
    parser.ExternalEntityRefHandler = _forbid
    parser.NotationDeclHandler = _forbid
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(raw, True)
    except ValueError:
        raise
    except expat.ExpatError:
        raise ValueError("document contains malformed XML") from None
    root = builder.close()
    if root is None:
        raise ValueError("document contains empty XML")
    return root


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _normalize_zip_target(base_dir: str, rel_target: str) -> str:
    cleaned = rel_target.replace("\\", "/")
    joined = PurePosixPath(cleaned.lstrip("/")) if cleaned.startswith("/") else (PurePosixPath(base_dir) / PurePosixPath(cleaned))
    parts: list[str] = []
    for part in joined.parts:
        if part in {"", "."}:
            continue
        if part == "..":
            if not parts:
                raise ValueError("invalid archive target path")
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts)


def _fit_json_list(base_payload: dict, key: str, items: list, *, max_chars: int) -> tuple[list, bool]:
    kept: list = []
    truncated = False
    base_len = len(json.dumps({**base_payload, key: [], "truncated": False}, ensure_ascii=False))
    budget = max(0, max_chars - base_len)
    for item in items:
        cost = len(json.dumps(item, ensure_ascii=False)) + (2 if kept else 0)
        if cost > budget:
            truncated = True
            break
        kept.append(item)
        budget -= cost
    return kept, truncated


def _inspect_xlsx(target: Path, path_name: str, sheet: str, start_row: int, max_items: int, max_cols: int) -> dict:
    budget = [MAX_TOTAL_DECOMPRESSED_BYTES]
    with _open_zip_safe(target, "xlsx") as zf:
        wb_root = _parse_xml_safe(_read_zip_member_bounded(zf, "xl/workbook.xml", budget))
        rels_map: dict[str, str] = {}
        if "xl/_rels/workbook.xml.rels" in zf.NameToInfo:
            rels_root = _parse_xml_safe(_read_zip_member_bounded(zf, "xl/_rels/workbook.xml.rels", budget))
            for rel in rels_root:
                if _local_tag(rel.tag) == "Relationship":
                    if rel.attrib.get("TargetMode", "").casefold() == "external":
                        continue
                    rid, tgt = rel.attrib.get("Id", ""), rel.attrib.get("Target", "")
                    if rid and tgt:
                        rels_map[rid] = _normalize_zip_target("xl", tgt)
        sheets_info: list[tuple[str, str, str]] = []
        for elem in wb_root.iter():
            if _local_tag(elem.tag) == "sheet":
                raw_name = elem.attrib.get("name", "")
                disp_name = raw_name[:MAX_SHEET_NAME_CHARS]
                rid = next((v for k, v in elem.attrib.items() if _local_tag(k) == "id"), "")
                sheets_info.append((raw_name, disp_name, rels_map.get(rid, f"xl/worksheets/sheet{len(sheets_info) + 1}.xml")))
        if not sheets_info:
            raise ValueError("xlsx workbook has no worksheets")
        shown_sheets: list[str] = []
        sheets_budget = MAX_DOC_RESPONSE_CHARS // 4
        for _, disp_name, _ in sheets_info[:50]:
            cost = len(json.dumps(disp_name, ensure_ascii=False)) + 2
            if cost > sheets_budget:
                break
            shown_sheets.append(disp_name)
            sheets_budget -= cost
        sheets_truncated = len(shown_sheets) < len(sheets_info)

        selected_idx = 0
        if sheet.strip():
            wanted = sheet.strip()
            matched = (
                [i for i, (rn, dn, _) in enumerate(sheets_info) if rn == wanted or dn == wanted]
                or [i for i, (rn, dn, _) in enumerate(sheets_info) if rn.casefold() == wanted.casefold() or dn.casefold() == wanted.casefold()]
            )
            if matched:
                selected_idx = matched[0]
            elif wanted.isascii() and wanted.isdigit() and 1 <= int(wanted) <= len(sheets_info):
                selected_idx = int(wanted) - 1
            else:
                preview = [s[:60] for s in shown_sheets[:10]]
                raise ValueError(f"sheet not found: {wanted[:80]!r}; available: {preview}")
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.NameToInfo:
            ss_root = _parse_xml_safe(_read_zip_member_bounded(zf, "xl/sharedStrings.xml", budget))
            for si in ss_root:
                if _local_tag(si.tag) != "si":
                    continue
                if len(shared_strings) >= MAX_SHARED_STRINGS:
                    break
                shared_strings.append("".join(t.text or "" for t in si.iter() if _local_tag(t.tag) == "t")[: MAX_CELL_CHARS + 16])
        _, sel_disp, sel_xml = sheets_info[selected_idx]
        ws_root = _parse_xml_safe(_read_zip_member_bounded(zf, sel_xml, budget))
        rows_out: list[dict] = []
        total_rows, more_rows, end_row = 0, False, start_row + max_items - 1
        for row_elem in ws_root.iter():
            if _local_tag(row_elem.tag) != "row":
                continue
            r_attr = row_elem.attrib.get("r", "")
            r_num = int(r_attr) if (r_attr.isascii() and r_attr.isdigit()) else (total_rows + 1)
            total_rows = max(total_rows, r_num)
            if r_num < start_row:
                continue
            if r_num > end_row:
                more_rows = True
                continue
            values: dict[int, str] = {}
            next_col = 0
            for cell in row_elem:
                if _local_tag(cell.tag) != "c":
                    continue
                m = _CELL_REF_RE.match(cell.attrib.get("r", ""))
                col_idx = _col_letters_to_index(m.group(1)) if m else next_col
                next_col = col_idx + 1
                if col_idx >= max_cols:
                    continue
                ctype = cell.attrib.get("t", "")
                if ctype == "inlineStr":
                    val = "".join(t.text or "" for t in cell.iter() if _local_tag(t.tag) == "t")
                else:
                    v_node = next((ch for ch in cell if _local_tag(ch.tag) == "v"), None)
                    raw_val = (v_node.text or "") if v_node is not None else ""
                    if ctype == "s" and raw_val.isascii() and raw_val.isdigit():
                        s_idx = int(raw_val)
                        val = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else ""
                    elif ctype == "b":
                        val = "TRUE" if raw_val == "1" else "FALSE"
                    else:
                        val = raw_val
                if val:
                    values[col_idx] = val[:MAX_CELL_CHARS] + ("..." if len(val) > MAX_CELL_CHARS else "")
            if values:
                width = min(max_cols, max(values) + 1)
                rows_out.append({"row": r_num, "values": [values.get(c, "") for c in range(width)]})

    base = {
        "path": path_name, "format": "xlsx", "sheets": shown_sheets,
        "sheet": sel_disp, "start_row": start_row, "total_rows": total_rows,
    }
    kept, fit_trunc = _fit_json_list(base, "rows", rows_out, max_chars=MAX_DOC_RESPONSE_CHARS)
    return {**base, "rows": kept, "truncated": more_rows or fit_trunc or sheets_truncated}


def _inspect_docx(target: Path, path_name: str, start_block: int, max_items: int) -> dict:
    budget = [MAX_TOTAL_DECOMPRESSED_BYTES]
    with _open_zip_safe(target, "docx") as zf:
        doc_root = _parse_xml_safe(_read_zip_member_bounded(zf, "word/document.xml", budget))

    body = next((el for el in doc_root if _local_tag(el.tag) == "body"), None)
    blocks: list[dict] = []
    if body is not None:
        for child in body:
            tag = _local_tag(child.tag)
            if tag == "p":
                style = ""
                for el in child.iter():
                    if _local_tag(el.tag) == "pStyle":
                        style = next((v[:40] for k, v in el.attrib.items() if _local_tag(k) == "val"), "")
                        break
                parts: list[str] = []
                for el in child.iter():
                    lt = _local_tag(el.tag)
                    if lt == "t" and el.text:
                        parts.append(el.text)
                    elif lt == "tab":
                        parts.append("\t")
                    elif lt == "br":
                        parts.append("\n")
                text = "".join(parts).strip()
                if text:
                    item: dict = {"kind": "paragraph", "text": text[:MAX_BLOCK_CHARS]}
                    if style:
                        item["style"] = style
                    blocks.append(item)
            elif tag == "tbl":
                tbl_rows: list[list[str]] = []
                tbl_budget = MAX_DOC_RESPONSE_CHARS // 2
                tbl_truncated = False
                for tr in child:
                    if _local_tag(tr.tag) != "tr":
                        continue
                    if len(tbl_rows) >= 30:
                        tbl_truncated = True
                        break
                    cells = [
                        "".join(t.text or "" for t in tc.iter() if _local_tag(t.tag) == "t").strip()[:300]
                        for tc in tr if _local_tag(tc.tag) == "tc"
                    ][:20]
                    if any(cells):
                        cost = len(json.dumps(cells, ensure_ascii=False)) + 2
                        if cost > tbl_budget:
                            tbl_truncated = True
                            break
                        tbl_rows.append(cells)
                        tbl_budget -= cost
                if tbl_rows:
                    tbl_block: dict = {"kind": "table", "rows": tbl_rows}
                    if tbl_truncated:
                        tbl_block["truncated"] = True
                    blocks.append(tbl_block)

    total_blocks = len(blocks)
    sliced = blocks[start_block - 1 : start_block - 1 + max_items]
    more = (start_block - 1 + len(sliced)) < total_blocks
    base = {"path": path_name, "format": "docx", "start_item": start_block, "total_items": total_blocks}
    kept, fit_trunc = _fit_json_list(base, "items", sliced, max_chars=MAX_DOC_RESPONSE_CHARS)
    return {**base, "items": kept, "truncated": more or fit_trunc}


def _inspect_pptx(target: Path, path_name: str, start_slide: int, max_items: int) -> dict:
    budget = [MAX_TOTAL_DECOMPRESSED_BYTES]
    with _open_zip_safe(target, "pptx") as zf:
        slide_entries = sorted(
            (int(m.group(1)), name) for name in zf.NameToInfo if (m := _SLIDE_NAME_RE.match(name))
        )
        total_slides = len(slide_entries)
        selected = slide_entries[start_slide - 1 : start_slide - 1 + min(max_items, 20)]
        slides_out: list[dict] = []
        for num, member in selected:
            root = _parse_xml_safe(_read_zip_member_bounded(zf, member, budget))
            texts = [t.text.strip() for t in root.iter() if _local_tag(t.tag) == "t" and t.text and t.text.strip()]
            slides_out.append({"slide": num, "text": "\n".join(texts)[:MAX_BLOCK_CHARS]})

    more = (start_slide - 1 + len(selected)) < total_slides
    base = {"path": path_name, "format": "pptx", "start_slide": start_slide, "total_slides": total_slides}
    kept, fit_trunc = _fit_json_list(base, "slides", slides_out, max_chars=MAX_DOC_RESPONSE_CHARS)
    return {**base, "slides": kept, "truncated": more or fit_trunc}


def _inspect_image(target: Path, path_name: str, suffix: str) -> dict:
    size_bytes = target.lstat().st_size
    with target.open("rb") as fh:
        head = fh.read(262144)
    width = height = None
    fmt = suffix.lstrip(".")
    if head.startswith(b"\x89PNG\r\n\x1a\n") and len(head) >= 24:
        fmt = "png"
        width, height = struct.unpack(">II", head[16:24])
    elif head[:6] in (b"GIF87a", b"GIF89a") and len(head) >= 10:
        fmt = "gif"
        width, height = struct.unpack("<HH", head[6:10])
    elif head[:2] == b"BM" and len(head) >= 26:
        fmt = "bmp"
        w, h = struct.unpack("<ii", head[18:26])
        width, height = abs(w), abs(h)
    elif head[:4] == b"RIFF" and head[8:12] == b"WEBP" and len(head) >= 30:
        fmt = "webp"
        chunk = head[12:16]
        if chunk == b"VP8X" and len(head) >= 30:
            width = 1 + int.from_bytes(head[24:27], "little")
            height = 1 + int.from_bytes(head[27:30], "little")
        elif chunk == b"VP8 " and len(head) >= 30:
            w, h = struct.unpack("<HH", head[26:30])
            width, height = w & 0x3FFF, h & 0x3FFF
        elif chunk == b"VP8L" and len(head) >= 25:
            bits = struct.unpack("<I", head[21:25])[0]
            width, height = (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    elif head[:2] == b"\xff\xd8":
        fmt, pos = "jpeg", 2
        while pos + 4 <= len(head):
            while pos < len(head) and head[pos] != 0xFF:
                pos += 1
            while pos < len(head) and head[pos] == 0xFF:
                pos += 1
            if pos >= len(head):
                break
            marker = head[pos]
            pos += 1
            if marker in (0xD9, 0xDA):
                break
            if marker == 0xD8 or (0xD0 <= marker <= 0xD7):
                continue
            if pos + 2 > len(head):
                break
            seg_len = struct.unpack(">H", head[pos : pos + 2])[0]
            if seg_len < 2 or pos + seg_len > len(head):
                break
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                if seg_len >= 7 and pos + 7 <= len(head):
                    height, width = struct.unpack(">HH", head[pos + 3 : pos + 7])
                break
            pos += seg_len
    return {"path": path_name, "format": fmt, "width": width, "height": height, "size_bytes": size_bytes, "truncated": False}


def _inspect_pdf(target: Path, path_name: str, start_page: int, max_items: int, text_offset: int) -> dict:
    size_bytes = target.lstat().st_size
    limit = min(max_items, 10)
    try:
        import pypdf
    except ImportError:
        pypdf = None
    if pypdf is not None:
        try:
            with target.open("rb") as fh:
                reader = pypdf.PdfReader(fh)
                total_pages = len(reader.pages)
                end_idx = min(total_pages, start_page - 1 + limit)
                pages_out = []
                for idx in range(start_page - 1, end_idx):
                    text = (reader.pages[idx].extract_text() or "").strip()
                    offset = text_offset if idx == start_page - 1 else 0
                    end = offset + MAX_BLOCK_CHARS
                    pages_out.append({"page": idx + 1, "text": text[offset:end], "text_length": len(text),
                                      "next_offset": end if end < len(text) else None})
        except Exception:
            raise ValueError(f"expected a valid PDF with readable pages: {path_name}") from None
        base = {
            "path": path_name, "format": "pdf", "size_bytes": size_bytes,
            "start_page": start_page, "total_pages": total_pages, "text_extractor_available": True,
        }
        kept, fit_trunc = _fit_json_list(base, "pages", pages_out, max_chars=MAX_DOC_RESPONSE_CHARS)
        clipped = any(page["next_offset"] is not None for page in kept)
        return {**base, "pages": kept, "truncated": end_idx < total_pages or fit_trunc or clipped}

    with target.open("rb") as fh:
        sample = fh.read(4 * 1024 * 1024)
    ver_m = _PDF_VER_RE.match(sample[:32])
    if not ver_m:
        raise ValueError("file does not have a valid PDF header")
    est_pages = len(_PDF_PAGE_RE.findall(sample))
    return {
        "path": path_name, "format": "pdf",
        "pdf_version": ver_m.group(1).decode("ascii", errors="replace"),
        "size_bytes": size_bytes,
        "estimated_pages": est_pages if est_pages > 0 else None,
        "text_extractor_available": False, "pages": [],
        "truncated": size_bytes > len(sample),
        "note": "pypdf is not installed in the MCP server venv; run Python via run_workspace_command with a workspace venv for full PDF text extraction.",
    }


def inspect_workspace_document(
    path: str,
    *,
    sheet: str = "",
    start_row: int = 1,
    max_items: int = 50,
    max_cols: int = 30,
    text_offset: int = 0,
) -> dict:
    """Strictly read-only bounded inspection for workspace .xlsx, .docx, .pptx, .pdf, and image files."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty 'workspace/rel' string")
    if isinstance(start_row, bool) or not isinstance(start_row, int) or not (1 <= start_row <= 1_000_000):
        raise ValueError("start_row must be an integer between 1 and 1000000")
    if isinstance(max_items, bool) or not isinstance(max_items, int) or not (1 <= max_items <= 200):
        raise ValueError("max_items must be an integer between 1 and 200")
    if isinstance(max_cols, bool) or not isinstance(max_cols, int) or not (1 <= max_cols <= 100):
        raise ValueError("max_cols must be an integer between 1 and 100")
    if not isinstance(sheet, str) or len(sheet) > 120:
        raise ValueError("sheet must be a string of at most 120 characters")

    target, suffix = _resolve_doc_file(path)
    if type(text_offset) is not int or text_offset < 0 or (text_offset and suffix != ".pdf"):
        raise ValueError("text_offset must be a non-negative integer for PDF pages only")
    with _pin_doc_path(target, path):
        if suffix == ".xlsx":
            return _inspect_xlsx(target, path, sheet, start_row, max_items, max_cols)
        if suffix == ".docx":
            return _inspect_docx(target, path, start_row, max_items)
        if suffix == ".pptx":
            return _inspect_pptx(target, path, start_row, max_items)
        if suffix in IMAGE_SUFFIXES:
            return _inspect_image(target, path, suffix)
        return _inspect_pdf(target, path, start_row, max_items, text_offset)
