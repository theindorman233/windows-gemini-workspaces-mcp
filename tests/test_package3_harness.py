import asyncio
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from fastmcp import Client
import pytest

import live_workspaces as live
import oauth_probe
import workspace_commands as cmds
import workspace_docs as wdocs
import workspace_files as wf


@pytest.fixture()
def p3_roots(tmp_path, monkeypatch):
    store = Path(tempfile.mkdtemp(prefix="gemini-edit-fixture-")).resolve()
    ws = tmp_path / "ws"
    ws.mkdir()
    ws_map = {"ws": ws}
    monkeypatch.setattr(wf, "WORKSPACES", ws_map)
    monkeypatch.setattr(live, "WORKSPACES", ws_map)
    monkeypatch.setattr(cmds, "WORKSPACES", ws_map)
    monkeypatch.setattr(wdocs, "WORKSPACES", ws_map)
    try:
        yield store, ws
    finally:
        shutil.rmtree(store, ignore_errors=True)


def _make_xlsx(path: Path, *, malicious_xml: bytes | None = None, bad_rel: bool = False, extra_rows: int = 0) -> None:
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Summary" sheetId="1" r:id="rId1"/>'
        '<sheet name="Data" sheetId="2" r:id="rId2"/></sheets></workbook>'
    ).encode("utf-8")
    rel_target = "../../../etc/passwd" if bad_rel else "worksheets/sheet1.xml"
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Target="{rel_target}"/>'
        '<Relationship Id="rId2" Target="worksheets/sheet2.xml"/>'
        '</Relationships>'
    ).encode("utf-8")
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<si><t>Dept</t></si><si><t>Safety</t></si></sst>'
    ).encode("utf-8")
    row_lines = [
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>Score</t></is></c></row>',
        '<row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2" t="b"><v>1</v></c><c r="C2"><v>95</v></c></row>',
    ]
    for i in range(3, 3 + extra_rows):
        row_lines.append(f'<row r="{i}"><c r="A{i}" t="inlineStr"><is><t>Row{i}_' + ("x" * 120) + '</t></is></c></row>')
    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        + "".join(row_lines)
        + "</sheetData></worksheet>"
    ).encode("utf-8")
    sheet2_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>SheetTwoVal</t></is></c></row>'
        "</sheetData></worksheet>"
    ).encode("utf-8")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", malicious_xml or wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1_xml)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2_xml)


def _make_docx(path: Path, *, malicious_xml: bytes | None = None, extra_paras: int = 0) -> None:
    paras = [
        '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Report Title</w:t></w:r></w:p>',
        '<w:p><w:r><w:t>Hello</w:t><w:tab/><w:t>World</w:t></w:r></w:p>',
        '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>K</w:t></w:r></w:p></w:tc>'
        '<w:tc><w:p><w:r><w:t>V</w:t></w:r></w:p></w:tc></w:tr></w:tbl>',
    ]
    for i in range(extra_paras):
        paras.append(f'<w:p><w:r><w:t>Para{i}: ' + ("p" * 180) + '</w:t></w:r></w:p>')
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body>" + "".join(paras) + "</w:body></w:document>"
    ).encode("utf-8")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", malicious_xml or doc_xml)


def _make_pptx(path: Path) -> None:
    s1 = (
        '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        '<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide One</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>'
    ).encode("utf-8")
    s2 = s1.replace(b"Slide One", b"Slide Two")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("ppt/slides/slide2.xml", s2)
        zf.writestr("ppt/slides/slide1.xml", s1)


def test_load_workspaces_config_valid_and_rejected(tmp_path):
    extra = tmp_path / "extra_ws"
    extra.mkdir()
    loaded = wf.load_workspaces_config(json.dumps({"extra_1": str(extra)}), strict=True)
    assert loaded["extra_1"] == extra.resolve()
    assert set(wf.DEFAULT_WORKSPACES).issubset(loaded.keys())

    # Rejects bad names, drive roots, non-existent dirs, self MCP project dir, protected dir.
    bad_cases = [
        json.dumps({"Bad Name": str(extra)}),
        json.dumps({"rel": "relative/path"}),
        json.dumps({"root": "C:\\"}),
        json.dumps({"missing": str(tmp_path / "nope")}),
        json.dumps({"selfproj": str(Path(__file__).resolve().parent.parent)}),
    ]
    cred = tmp_path / "credentials"
    cred.mkdir()
    bad_cases.append(json.dumps({"cred": str(cred)}))
    for payload in bad_cases:
        with pytest.raises(ValueError):
            wf.load_workspaces_config(payload, strict=True)
        # Non-strict skips bad entries gracefully without crashing server boot.
        fallback = wf.load_workspaces_config(payload, strict=False)
        assert set(fallback.keys()) == set(wf.DEFAULT_WORKSPACES.keys())


def test_enhanced_edit_live_file_line_scope_replace_all_hash_and_unlocked_hint(p3_roots, monkeypatch):
    store, ws = p3_roots
    target = ws / "code.py"
    target.write_text("x = 1\ny = 1\nz = 1\n", encoding="utf-8", newline="\n")

    # Line-scoped unique edit disambiguates repeated '= 1'.
    res = live.edit_live_file(store, "ws/code.py", [
        {"old_text": "= 1", "new_text": "= 2", "start_line": 2, "end_line": 2},
    ])
    assert res["ok"] is True
    assert target.read_text(encoding="utf-8") == "x = 1\ny = 2\nz = 1\n"

    # line_hash verification succeeds with matching hash and fails when drifted.
    line1_tag = wf._line_hash_tag(1, "x = 1\n").rstrip("|")
    hex_only = line1_tag.partition(":")[2]
    bad = live.edit_live_file(store, "ws/code.py", [
        {"old_text": "x = 1", "new_text": "x = 9", "start_line": 1, "end_line": 1, "line_hash": "ff"},
    ])
    assert bad["ok"] is False and "line_hash mismatch" in bad["error"]

    good = live.edit_live_file(store, "ws/code.py", [
        {"old_text": "x = 1", "new_text": "x = 9", "start_line": 1, "end_line": 1, "line_hash": hex_only},
    ])
    assert good["ok"] is True

    # replace_all scoped to lines 1..2 leaves line 3 intact.
    target.write_text("foo = foo\nfoo = foo\nfoo = foo\n", encoding="utf-8", newline="\n")
    rep = live.edit_live_file(store, "ws/code.py", [
        {"old_text": "foo", "new_text": "bar", "start_line": 1, "end_line": 2, "replace_all": True},
    ])
    assert rep["ok"] is True
    assert target.read_text(encoding="utf-8") == "bar = bar\nbar = bar\nfoo = foo\n"

    # Closest-match hint runs strictly OUTSIDE local_direct_lock.
    lock_state = {"held": False, "hint_saw_lock": None}
    orig_lock = live.local_direct_lock
    orig_hint = live._closest_match_hint
    from contextlib import contextmanager
    @contextmanager
    def tracked_lock(s):
        with orig_lock(s):
            lock_state["held"] = True
            try:
                yield
            finally:
                lock_state["held"] = False
    def tracked_hint(orig, needle):
        lock_state["hint_saw_lock"] = lock_state["held"]
        return orig_hint(orig, needle)
    monkeypatch.setattr(live, "local_direct_lock", tracked_lock)
    monkeypatch.setattr(live, "_closest_match_hint", tracked_hint)
    miss = live.edit_live_file(store, "ws/code.py", [{"old_text": "bar = baz", "new_text": "nope"}])
    assert miss["ok"] is False and "closest match" in miss["error"]
    assert lock_state["hint_saw_lock"] is False


def test_batch_edit_atomic_dry_run_best_effort_rollback_and_mcp_verify(p3_roots, monkeypatch):
    store, ws = p3_roots
    a = ws / "a.py"
    b = ws / "b.py"
    a.write_text("VAL = 1\n", encoding="utf-8", newline="\n")
    b.write_text("NAME = 'old'\n", encoding="utf-8", newline="\n")

    # 1. All-or-nothing abort: newdir/c.py must NOT be created when b.py fails!
    aborted = live.batch_edit_live_files(store, [
        {"path": "ws/newdir/c.py", "content": "C = 1\n", "version": "missing"},
        {"path": "ws/b.py", "edits": [{"old_text": "MISSING_TEXT", "new_text": "x"}]},
    ])
    assert aborted["ok"] is False and aborted["applied"] == []
    assert len(aborted["failed"]) == 1 and aborted["failed"][0]["path"] == "ws/b.py"
    assert not (ws / "newdir").exists()

    # 2. dry_run previews diffs without touching disk or creating parent directories.
    dry = live.batch_edit_live_files(store, [
        {"path": "ws/a.py", "edits": [{"old_text": "VAL = 1", "new_text": "VAL = 2"}]},
        {"path": "ws/drydir/new.txt", "content": "hello\n", "version": "missing"},
    ], dry_run=True)
    assert dry["ok"] is True and dry["dry_run"] is True and len(dry["applied"]) == 2
    assert "+VAL = 2" in dry["applied"][0]["diff"]
    assert a.read_text(encoding="utf-8") == "VAL = 1\n"
    assert not (ws / "drydir").exists()

    # 3. best_effort applies valid file while reporting failed file.
    partial = live.batch_edit_live_files(store, [
        {"path": "ws/a.py", "edits": [{"old_text": "VAL = 1", "new_text": "VAL = 2"}]},
        {"path": "ws/.env", "content": "SECRET=1\n"},
    ], best_effort=True)
    assert partial["ok"] is False
    assert len(partial["applied"]) == 1 and partial["applied"][0]["path"] == "ws/a.py"
    assert len(partial["failed"]) == 1 and partial["failed"][0]["path"] == "ws/.env"
    assert a.read_text(encoding="utf-8") == "VAL = 2\n"

    # 4. Duplicate case-insensitive paths rejected.
    dup = live.batch_edit_live_files(store, [
        {"path": "ws/a.py", "content": "1\n"},
        {"path": "ws/A.py", "content": "2\n"},
    ])
    assert dup["ok"] is False and "duplicate" in dup["failed"][0]["error"]

    # 5. Mid-batch write failure rolls back earlier written file in all-or-nothing mode.
    orig_atomic = live.atomic_write
    def fail_b_write(target, data, **kwargs):
        if target.name == "b.py":
            raise OSError("simulated disk error")
        return orig_atomic(target, data, **kwargs)
    monkeypatch.setattr(live, "atomic_write", fail_b_write)
    rolled = live.batch_edit_live_files(store, [
        {"path": "ws/a.py", "edits": [{"old_text": "VAL = 2", "new_text": "VAL = 99"}]},
        {"path": "ws/b.py", "edits": [{"old_text": "'old'", "new_text": "'new'"}]},
    ])
    monkeypatch.setattr(live, "atomic_write", orig_atomic)
    assert rolled["ok"] is False and rolled["applied"] == []
    assert oauth_probe._batch_result(rolled)["outcome"] == "rolled_back"
    assert a.read_text(encoding="utf-8") == "VAL = 2\n"
    assert b.read_text(encoding="utf-8") == "NAME = 'old'\n"

    # 6. MCP end-to-end batch_edit_workspace_files with inline verify_command.
    async def call_batch_mcp():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            bad_v = (await client.call_tool("batch_edit_workspace_files", {
                "file_edits": [{"path": "ws/a.py", "edits": [{"old_text": "VAL = 2", "new_text": "VAL = 3"}]}],
                "verify_command": "print('hi')", "verify_workspace": "nope", "verify_runner": "python",
            })).data
            assert bad_v["ok"] is False
            assert a.read_text(encoding="utf-8") == "VAL = 2\n"

            res = (await client.call_tool("batch_edit_workspace_files", {
                "file_edits": [
                    {"path": "ws/a.py", "edits": [{"old_text": "VAL = 2", "new_text": "VAL = 7"}]},
                    {"path": "ws/newdir/c.py", "content": "C = 7\n", "version": "missing"},
                ],
                "verify_command": "import a; assert a.VAL == 7; print('VERIFY_OK')",
                "verify_workspace": "ws",
                "verify_runner": "python",
            })).data
            return res

    mcp_res = asyncio.run(call_batch_mcp())
    assert mcp_res["ok"] is True and len(mcp_res["applied"]) == 2
    assert mcp_res["verify"]["ok"] is True and "VERIFY_OK" in mcp_res["verify"]["stdout"]
    assert (ws / "newdir" / "c.py").read_text(encoding="utf-8") == "C = 7\n"


def test_directory_context_mcp_and_plain_pagination(p3_roots):
    store, ws = p3_roots
    folder = ws / "project"
    folder.mkdir()
    subprocess.run([str(live.GIT), "init", "-q", str(ws)], check=True, creationflags=live.CREATE_NO_WINDOW)
    (ws / "outside.py").write_text("marker")
    (folder / ".env").write_text("marker hidden")
    (folder / "a.py").write_text("marker = 42\n# 中文\nprint(marker)\n", encoding="utf-8")
    (folder / "b.py").write_text("x\n" * 81)
    (folder / "c.py").write_bytes(bytes([255]))
    (folder / "d.txt").write_text("plain")

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            args = {"workspace": "ws", "directory": "project", "depth": 1}
            plain = (await client.call_tool("list_workspace_dir", args)).data
            assert plain == live.list_dir(**args)
            rich = (await client.call_tool("list_workspace_dir", {
                **args, "preview_glob": "*.py", "query": "marker", "include_git": True,
            })).data
            assert rich["entries"] == plain["entries"]
            assert "outside.py" not in str(rich) and ".env" not in str(rich)
            first, second, bad = rich["previews"]
            assert first["text"].splitlines()[1] == "# 中文"
            assert first["version"] == wf.digest((folder / "a.py").read_bytes())
            assert second["truncated"] and second["next"]["start_line"] == 81
            assert bad["skipped"]
            hit = rich["search"]["files"]["ws/project/a.py"]
            assert hit["matches"] == [1, 3] and len(hit["lines"]) == 3
            assert hit["lines"]["2"] == "# 中文"
            assert any(c["repo_path"] == "project/a.py" for c in rich["git"]["changes"])
            page = (await client.call_tool("list_workspace_dir", {
                **args, "limit": 1, "after_path": first["path"], "preview_glob": "*.py",
            })).data
            assert page["truncated"] and page["previews"] == [second]

    asyncio.run(exercise())


def test_directory_preview_caps_and_continuation(p3_roots):
    store, ws = p3_roots
    for index in range(10):
        (ws / f"{index}.md").write_text("a" * 3000)
    result = live.list_with_previews(store, "ws", "", 1, 100, "", "name", "*.md")
    assert result["previews_truncated"] and 1 <= len(result["previews"]) <= 8
    first = result["previews"][0]
    rest, = wf.read_workspace_ranges(store, [first["next"]], reader=live.read_live)
    assert first["text"] + rest["text"] == "a" * 3000
    assert live._json_size(result["previews"]) <= 18 * 1024
    for index in range(8):
        (ws / f"{index}.txt").write_bytes(b"x" * 2048)
    (ws / "0.txt").write_bytes(b"x" * 1584 + bytes([92]) * 464)
    escaped = live.list_with_previews(store, "ws", "", 1, 100, "", "name", "*.txt")
    assert live._json_size(escaped["previews"]) <= 18 * 1024
    assert escaped["previews_truncated"]


def test_batch_outcome_skipped_partial_and_timeout(p3_roots):
    store, ws = p3_roots
    failed = oauth_probe._batch_result({
        "ok": True, "dry_run": False,
        "verify": {"ok": False, "returncode": 2, "stderr": "  ", "stdout": "FAIL"},
    })
    assert failed["failure_summary"] == "FAIL"

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            async def edit(**kwargs):
                return (await client.call_tool("batch_edit_workspace_files", kwargs)).data

            files = [{"path": "ws/new.py", "content": "a = 1"}]
            preview = await edit(file_edits=files, dry_run=True)
            assert preview["outcome"] == "preview_only" and not (ws / "new.py").exists()
            partial = await edit(file_edits=files + [{"path": "ws/.env", "content": "bad"}], best_effort=True)
            assert partial["outcome"] == "partially_applied" and not partial["overall_ok"]
            assert (ws / "new.py").read_text() == "a = 1"
            files[0]["content"] = "a = 2"
            assert (await edit(file_edits=files))["outcome"] == "applied_unverified"
            files[0]["content"] = "a = 3"
            timed = await edit(file_edits=files, verify_command="import time; time.sleep(5)",
                               verify_workspace="ws", verify_runner="python", verify_timeout_seconds=1)
            assert timed["ok"] and not timed["overall_ok"] and timed["outcome"] == "verification_timed_out"
            assert (ws / "new.py").read_text() == "a = 3" and timed["applied"][0]["backup_id"]

    asyncio.run(exercise())


def test_run_workspace_checks_concurrent_bounded_and_mcp(p3_roots):
    store, ws = p3_roots
    t0 = time.monotonic()
    res = asyncio.run(cmds.run_workspace_checks_async(
        store, "ws",
        [
            {"name": "c1", "command": "import time; time.sleep(0.35); print('ONE')", "runner": "python"},
            {"name": "c2", "command": "import time; time.sleep(0.35); print('TWO')", "runner": "python"},
            {"name": "c3", "command": "import sys, time; time.sleep(0.35); print('ERR', file=sys.stderr); sys.exit(2)", "runner": "python"},
        ],
        timeout_seconds=10,
    ))
    elapsed = time.monotonic() - t0
    assert elapsed < 1.8  # Concurrent execution (far below serial + startup overhead).
    assert res["ok"] is False and res["passed"] == 2 and res["failed"] == 1
    assert [r["name"] for r in res["results"]] == ["c1", "c2", "c3"]
    assert res["results"][0]["ok"] is True and "ONE" in res["results"][0]["stdout"]
    assert res["results"][2]["ok"] is False and res["results"][2]["returncode"] == 2

    # Invalid args rejected before starting processes.
    bad = asyncio.run(cmds.run_workspace_checks_async(store, "ws", [], timeout_seconds=10))
    assert bad["ok"] is False
    bad_to = asyncio.run(cmds.run_workspace_checks_async(
        store, "ws", [{"name": "a", "command": "print(1)", "runner": "python"}], timeout_seconds=61,
    ))
    assert bad_to["ok"] is False

    # End-to-end MCP tool call.
    async def call_checks_mcp():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            return (await client.call_tool("run_workspace_checks", {
                "workspace": "ws",
                "commands": [
                    {"name": "ok1", "command": "print('OK1')", "runner": "python"},
                    {"name": "ok2", "command": "print('OK2')", "runner": "python"},
                ],
            })).data

    mcp_checks = asyncio.run(call_checks_mcp())
    assert mcp_checks["ok"] is True and mcp_checks["passed"] == 2


def test_project_discovery_and_node_undo_via_mcp(p3_roots):
    store, ws = p3_roots
    folder = ws / "demo"
    folder.mkdir()
    (folder / "package.json").write_text(json.dumps({
        "packageManager": "pnpm@10", "main": "./lib.cjs", "scripts": {"test": "never_run", "dev": "custom"},
    }))
    (folder / "pyproject.toml").write_text('[tool.pytest.ini_options]\n[project.scripts]\ndemo="app:main"')
    (folder / "uv.lock").touch()
    target = folder / "lib.cjs"
    target.write_text("module.exports = 18")

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            scope = {"workspace": "ws", "directory": "demo"}
            project = (await client.call_tool("list_workspace_dir", {**scope, "include_project": True})).data["project"]
            assert project["python"]["package_managers"] == ["uv"]
            assert project["python"]["console_scripts"] == ["demo"]
            assert project["node"]["entry_file"] == "lib.cjs" and project["node"]["entry_scripts"] == ["dev"]
            assert [check["name"] for check in project["checks"]] == ["pytest", "test"]
            assert project["checks"][1]["command"] == "pnpm run test" and "never_run" not in str(project)
            if not cmds.NODE.is_file():
                pytest.skip("Node.js is unavailable")
            edit = (await client.call_tool("batch_edit_workspace_files", {
                "file_edits": [{"path": "ws/demo/lib.cjs", "content": "module.exports = 21"}],
                "verify_workspace": "ws", "verify_directory": "demo", "verify_runner": "node",
                "verify_command": "import value from './lib.cjs'; console.log('结果', value*2)",
            })).data
            assert edit["outcome"] == "verified" and "结果 42" in edit["verify"]["stdout"]
            backup = {"backup_id": edit["applied"][0]["backup_id"]}
            target.write_text("later edit")
            blocked = await client.call_tool("restore_workspace_backup", backup, raise_on_error=False)
            assert blocked.is_error and target.read_text() == "later edit"
            target.write_text("module.exports = 21")
            undo = (await client.call_tool("restore_workspace_backup", backup)).data
            assert undo["status"] == "restored" and target.read_text() == "module.exports = 18"
            checks = (await client.call_tool("run_workspace_checks", {
                **scope, "commands": [{"name": "js", "runner": "node", "command": "console.log(require('./lib.cjs'))"}],
            })).data
            assert checks["ok"] and "18" in checks["results"][0]["stdout"]

    asyncio.run(exercise())


def test_pytest_dependency_discovery(p3_roots):
    store, ws = p3_roots
    (ws / "tests").mkdir()
    (ws / "tests" / "__init__.py").touch()
    (ws / "requirements.txt").write_text("pytest>=8\n")
    assert cmds.inspect_project(store, "ws", "")["checks"][0]["name"] == "pytest"
    (ws / "requirements.txt").write_text("pytest-other-package\n")
    assert cmds.inspect_project(store, "ws", "")["checks"] == []
    (ws / "pyproject.toml").write_text('[project]\ndependencies=["pytest"]')
    assert cmds.inspect_project(store, "ws", "")["checks"][0]["name"] == "pytest"


def test_backup_retry_cannot_revert_subsequent_edit(p3_roots, monkeypatch):
    store, ws = p3_roots
    target = ws / "demo.txt"
    target.write_text("before")
    backup_id = live.write_live_file(store, "ws/demo.txt", "after")["backup_id"]
    write = live.atomic_write

    def fail_receipt(path, data, **kwargs):
        if path.suffix == ".json" and json.loads(data).get("restored"):
            raise OSError("receipt busy")
        write(path, data, **kwargs)

    with monkeypatch.context() as limited:
        limited.setattr(live, "atomic_write", fail_receipt)
        assert live.restore_direct_backup(store, backup_id)["status"] == "restored_receipt_pending"
    assert target.read_text() == "before"
    fresh = live.write_live_file(store, "ws/demo.txt", "after")["backup_id"]
    with pytest.raises(ValueError, match="refusing to overwrite"):
        live.restore_direct_backup(store, backup_id)
    assert target.read_text() == "after"
    assert live.restore_direct_backup(store, fresh)["status"] == "restored"
    assert live.restore_direct_backup(store, backup_id)["status"] == "restored"


def test_node_job_error_summary(p3_roots):
    if not cmds.NODE.is_file():
        pytest.skip("Node.js is unavailable")
    store, ws = p3_roots
    result = cmds.run_workspace_command(store, "ws", "throw new Error('missing input')", runner="node")
    assert not result["ok"] and result["failure_summary"] == "Error: missing input"
    group = asyncio.run(cmds.summarize_jobs([result["job_id"]], 0))
    assert group["jobs"][0]["failure_summary"] == "Error: missing input"


def test_background_job_group_wait_and_stable_elapsed(p3_roots):
    store, ws = p3_roots

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            ids = []
            for script in ("import time; print('started',flush=True); time.sleep(0.5)", "raise ValueError('broken')"):
                started = (await client.call_tool("run_workspace_command", {
                    "workspace": "ws", "runner": "python", "command": script, "background": True,
                })).data
                ids.append(started["job_id"])
            info = (await client.call_tool("read_command_job", {})).data
            assert set(ids) <= {job["job_id"] for job in info["jobs"]} and "stdout_tail" not in str(info)
            done = (await client.call_tool("read_command_job", {"job_ids": ids + ["unknown"], "wait_seconds": 5})).data
            first, second, unknown = done["jobs"]
            assert first["returncode"] == 0 and first["stdout_tail"].strip() == "started"
            assert second["returncode"] != 0 and "broken" in second["failure_summary"]
            assert unknown["status"] == "unknown"
            await asyncio.sleep(0.05)
            single = (await client.call_tool("read_command_job", {"job_id": ids[0]})).data
            assert single["elapsed_seconds"] == first["elapsed_seconds"]

    asyncio.run(exercise())


def test_pdf_text_read_and_resume_via_mcp(p3_roots):
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    store, ws = p3_roots
    writer = PdfWriter()
    writer.add_blank_page(width=400, height=400)
    page = writer.add_blank_page(width=400, height=400)
    font = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
                             NameObject("/BaseFont"): NameObject("/Helvetica")})
    page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})})
    content = DecodedStreamObject()
    content.set_data(b"BT /F1 12 Tf 10 100 Td (" + b"X" * 2000 + b"end) Tj ET")
    page[NameObject("/Contents")] = content
    writer.write(ws / "paper.pdf")

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            args = {"path": "ws/paper.pdf", "start_row": 2, "max_items": 1}
            first = (await client.call_tool("inspect_workspace_document", args)).data
            assert first["total_pages"] == 2 and first["truncated"]
            assert first["pages"][0]["next_offset"] == 2000
            tail = (await client.call_tool("inspect_workspace_document", {**args, "text_offset": 2000})).data
            assert tail["pages"][0]["text"] == "end" and not tail["truncated"]

    asyncio.run(exercise())


def test_inspect_workspace_document_formats_security_and_caps(p3_roots, monkeypatch):
    store, ws = p3_roots
    _make_xlsx(ws / "book.xlsx")
    _make_docx(ws / "memo.docx")
    _make_pptx(ws / "deck.pptx")

    # Minimal valid PNG (320x240), GIF (16x8), BMP (64x32), JPEG (100x50), PDF (2 pages).
    png = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 320, 240) + b"\x08\x02\x00\x00\x00"
    (ws / "img.png").write_bytes(png)
    (ws / "anim.gif").write_bytes(b"GIF89a" + struct.pack("<HH", 16, 8) + b"\x00\x00\x00")
    (ws / "pic.bmp").write_bytes(b"BM" + b"\x00" * 16 + struct.pack("<ii", 64, -32))
    (ws / "photo.jpg").write_bytes(b"\xff\xd8\xff\xc0" + struct.pack(">HBHH", 11, 8, 50, 100) + b"\x01\x01\x11\x00\xff\xd9")
    (ws / "paper.pdf").write_bytes(b"%PDF-1.7\n1 0 obj << /Type /Page >> endobj\n2 0 obj << /Type /Page >> endobj\n")

    # XLSX inspection (default sheet + named sheet).
    x1 = wdocs.inspect_workspace_document("ws/book.xlsx")
    assert x1["format"] == "xlsx" and x1["sheets"] == ["Summary", "Data"] and x1["sheet"] == "Summary"
    assert x1["rows"][0] == {"row": 1, "values": ["Dept", "", "Score"]}
    assert x1["rows"][1] == {"row": 2, "values": ["Safety", "TRUE", "95"]}
    x2 = wdocs.inspect_workspace_document("ws/book.xlsx", sheet="Data")
    assert x2["sheet"] == "Data" and x2["rows"] == [{"row": 1, "values": ["SheetTwoVal"]}]

    # DOCX + PPTX + Images + PDF.
    dx = wdocs.inspect_workspace_document("ws/memo.docx")
    assert dx["format"] == "docx" and dx["items"][0]["style"] == "Heading1" and dx["items"][0]["text"] == "Report Title"
    assert dx["items"][1]["text"] == "Hello\tWorld"
    assert dx["items"][2] == {"kind": "table", "rows": [["K", "V"]]}

    px = wdocs.inspect_workspace_document("ws/deck.pptx")
    assert px["total_slides"] == 2 and [s["text"] for s in px["slides"]] == ["Slide One", "Slide Two"]

    assert wdocs.inspect_workspace_document("ws/img.png")["width"] == 320
    assert wdocs.inspect_workspace_document("ws/anim.gif")["height"] == 8
    assert wdocs.inspect_workspace_document("ws/pic.bmp")["height"] == 32
    jp = wdocs.inspect_workspace_document("ws/photo.jpg")
    assert jp["width"] == 100 and jp["height"] == 50
    with monkeypatch.context() as fallback:
        fallback.setitem(sys.modules, "pypdf", None)
        pdf = wdocs.inspect_workspace_document("ws/paper.pdf")
    assert pdf["format"] == "pdf" and pdf["pdf_version"] == "1.7" and pdf["estimated_pages"] == 2

    # Security: protected paths, DOCTYPE/XXE XML, ZIP traversal rel, ZIP decompression bomb.
    (ws / "secret_budget.xlsx").write_bytes((ws / "book.xlsx").read_bytes())
    with pytest.raises(ValueError, match="protected"):
        wdocs.inspect_workspace_document("ws/secret_budget.xlsx")

    _make_xlsx(ws / "xxe.xlsx", malicious_xml=b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "a">]><workbook/>')
    with pytest.raises(ValueError, match="DOCTYPE"):
        wdocs.inspect_workspace_document("ws/xxe.xlsx")

    _make_xlsx(ws / "badrel.xlsx", bad_rel=True)
    with pytest.raises(ValueError, match="invalid archive target"):
        wdocs.inspect_workspace_document("ws/badrel.xlsx")

    monkeypatch.setattr(wdocs, "MAX_ZIP_ENTRY_BYTES", 100)
    with pytest.raises(ValueError, match="decompression limit"):
        wdocs.inspect_workspace_document("ws/book.xlsx")
    monkeypatch.setattr(wdocs, "MAX_ZIP_ENTRY_BYTES", 16 * 1024 * 1024)

    # Strict 24 KiB JSON response cap on large xlsx & docx.
    _make_xlsx(ws / "big.xlsx", extra_rows=260)
    big_x = wdocs.inspect_workspace_document("ws/big.xlsx", max_items=200)
    assert big_x["truncated"] is True
    assert len(json.dumps(big_x, ensure_ascii=False)) <= wdocs.MAX_DOC_RESPONSE_CHARS

    _make_docx(ws / "big.docx", extra_paras=200)
    big_d = wdocs.inspect_workspace_document("ws/big.docx", max_items=200)
    assert big_d["truncated"] is True
    assert len(json.dumps(big_d, ensure_ascii=False)) <= wdocs.MAX_DOC_RESPONSE_CHARS

    # MCP end-to-end inspect_workspace_document.
    async def call_doc_mcp():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            return (await client.call_tool("inspect_workspace_document", {"path": "ws/book.xlsx", "sheet": "2"})).data

    mcp_doc = asyncio.run(call_doc_mcp())
    assert mcp_doc["sheet"] == "Data" and mcp_doc["rows"][0]["values"] == ["SheetTwoVal"]


def test_p3_security_unc_reparse_amplification_and_canonical_dedup(p3_roots, tmp_path, monkeypatch):
    store, ws = p3_roots
    # 1. UNC, extended-length \\?\, MCP state dir, and reparse directory rejected by load_workspaces_config.
    safe_override = tmp_path / "safe_ai"
    safe_override.mkdir()
    overridden = wf.load_workspaces_config(json.dumps({"ai": str(safe_override)}), strict=True)
    assert overridden["ai"] == safe_override.resolve()

    for bad_path in (
        f"\\\\?\\{Path(__file__).resolve().parent.parent}",
        "\\\\localhost\\c$\\Windows",
        "//server/share/dir",
    ):
        with pytest.raises(ValueError):
            wf.load_workspaces_config(json.dumps({"bad": bad_path}), strict=True)

    monkeypatch.setattr(wf, "reparse", lambda attrs: True)
    with pytest.raises(ValueError, match="ordinary"):
        wf.load_workspaces_config(json.dumps({"rep": str(safe_override)}), strict=True)
    monkeypatch.setattr(wf, "reparse", lambda attrs: False)

    # 2. apply_replacements: CRLF + "line:2hex" hash, whitespace hash rejection, >200 matches,
    # output-size amplification guard, and overlap with replace_all.
    crlf_text = "alpha = 1\r\nbeta = 1\r\ngamma = 1\r\n"
    tag2 = wf._line_hash_tag(2, "beta = 1\r\n").rstrip("|")
    out_crlf = live.apply_replacements(crlf_text, [
        {"old_text": "= 1", "new_text": "= 9", "start_line": 2, "end_line": 3, "replace_all": True, "line_hash": tag2},
    ])
    assert out_crlf == "alpha = 1\r\nbeta = 9\r\ngamma = 9\r\n"

    for bad_hash in ("   ", "|||", "2:"):
        with pytest.raises(ValueError, match="line_hash"):
            live.apply_replacements(crlf_text, [{"old_text": "alpha", "new_text": "x", "line_hash": bad_hash}])

    with pytest.raises(ValueError, match="200"):
        live.apply_replacements("a" * 205, [{"old_text": "a", "new_text": "b", "replace_all": True}])

    monkeypatch.setattr(live, "MAX_TEXT_BYTES", 4096)
    with pytest.raises(ValueError, match="limit"):
        live.apply_replacements("a" * 100, [{"old_text": "a", "new_text": "x" * 100, "replace_all": True}])
    monkeypatch.setattr(live, "MAX_TEXT_BYTES", 1024 * 1024)

    with pytest.raises(ValueError, match="overlap"):
        live.apply_replacements("ab ab", [
            {"old_text": "ab", "new_text": "cd", "replace_all": True},
            {"old_text": "b a", "new_text": "x"},
        ])

    # 3. Overlapping workspaces canonical path deduplication + hardlink rejection + self-edit block.
    sub = ws / "sub"
    sub.mkdir()
    shared = sub / "shared.py"
    shared.write_text("X = 1\n", encoding="utf-8", newline="\n")
    ws_map = {"ws": ws, "subws": sub, "ai": Path(__file__).resolve().parent.parent.parent}
    monkeypatch.setattr(wf, "WORKSPACES", ws_map)
    monkeypatch.setattr(live, "WORKSPACES", ws_map)

    canon_dup = live.batch_edit_live_files(store, [
        {"path": "ws/sub/shared.py", "edits": [{"old_text": "X = 1", "new_text": "X = 2"}]},
        {"path": "subws/shared.py", "edits": [{"old_text": "X = 1", "new_text": "X = 3"}]},
    ])
    assert canon_dup["ok"] is False and "duplicate canonical" in canon_dup["failed"][0]["error"]
    assert shared.read_text(encoding="utf-8") == "X = 1\n"

    hlink = ws / "hard.py"
    hlink.hardlink_to(shared)
    hl_res = live.batch_edit_live_files(store, [{"path": "ws/hard.py", "content": "H = 1\n"}])
    assert hl_res["ok"] is False
    hlink.unlink()

    self_rel = f"ai/{Path(__file__).resolve().parent.parent.name}/README.md"
    self_res = live.batch_edit_live_files(store, [{"path": self_rel, "content": "pwn"}])
    assert self_res["ok"] is False and "not editable" in self_res["failed"][0]["error"]


def test_p3_batch_rollback_failure_verify_wait_and_checks_resilience(p3_roots, monkeypatch):
    store, ws = p3_roots
    f1 = ws / "f1.py"
    f2 = ws / "f2.py"
    f1.write_text("A = 1\n", encoding="utf-8", newline="\n")
    f2.write_text("B = 1\n", encoding="utf-8", newline="\n")

    # 1. Rollback failure MUST report rollback_failed with backup_id preserved on disk.
    orig_atomic = live.atomic_write
    state = {"f1_writes": 0}
    def fail_f2_and_f1_rollback(target, data, **kwargs):
        if target.name == "f2.py":
            raise OSError("f2 disk full")
        if target.name == "f1.py":
            state["f1_writes"] += 1
            if state["f1_writes"] >= 2:
                raise OSError("f1 locked during rollback")
        return orig_atomic(target, data, **kwargs)
    monkeypatch.setattr(live, "atomic_write", fail_f2_and_f1_rollback)
    rb = live.batch_edit_live_files(store, [
        {"path": "ws/f1.py", "edits": [{"old_text": "A = 1", "new_text": "A = 2"}]},
        {"path": "ws/f2.py", "edits": [{"old_text": "B = 1", "new_text": "B = 2"}]},
    ])
    monkeypatch.setattr(live, "atomic_write", orig_atomic)
    assert rb["ok"] is False and rb["applied"] == []
    assert "rollback_failed" in rb and len(rb["rollback_failed"]) == 1
    assert oauth_probe._batch_result(rb)["outcome"] == "rollback_failed"
    preserved_bid = rb["rollback_failed"][0]["backup_id"]
    assert preserved_bid and (store / "direct-backups" / f"{preserved_bid}.bak").is_file()
    # Caller can recover f1.py cleanly using preserved backup_id!
    restored = live.restore_direct_backup(store, preserved_bid)
    assert restored["status"] == "restored" and f1.read_text(encoding="utf-8") == "A = 1\n"

    # 2. batch_edit_workspace_files pre-validates verify_directory & waits past SYNC_WAIT_CAP_SECONDS.
    monkeypatch.setattr(cmds, "SYNC_WAIT_CAP_SECONDS", 1)
    async def test_verify_mcp():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            bad_dir = (await client.call_tool("batch_edit_workspace_files", {
                "file_edits": [{"path": "ws/f1.py", "edits": [{"old_text": "A = 1", "new_text": "A = 9"}]}],
                "verify_command": "print('x')", "verify_workspace": "ws",
                "verify_directory": "../escape", "verify_runner": "python",
            })).data
            assert bad_dir["ok"] is False and f1.read_text(encoding="utf-8") == "A = 1\n"
            assert not bad_dir["overall_ok"] and bad_dir["outcome"] == "edit_failed"

            slow_ok = (await client.call_tool("batch_edit_workspace_files", {
                "file_edits": [{"path": "ws/f1.py", "edits": [{"old_text": "A = 1", "new_text": "A = 3"}]}],
                "verify_command": "import time; time.sleep(1.3); print('WAITED_FULL')",
                "verify_workspace": "ws", "verify_runner": "python", "verify_timeout_seconds": 5,
            })).data
            assert slow_ok["ok"] is True
            assert slow_ok["overall_ok"] and slow_ok["outcome"] == "verified"
            assert slow_ok["verify"]["status"] == "completed" and slow_ok["verify"]["ok"] is True
            assert "WAITED_FULL" in slow_ok["verify"]["stdout"]

            fail_v = (await client.call_tool("batch_edit_workspace_files", {
                "file_edits": [{"path": "ws/f1.py", "edits": [{"old_text": "A = 3", "new_text": "A = 4"}]}],
                "verify_command": "import sys; sys.exit(3)",
                "verify_workspace": "ws", "verify_runner": "python", "verify_timeout_seconds": 5,
            })).data
            assert fail_v["ok"] is True and fail_v["verify"]["ok"] is False and fail_v["verify"]["returncode"] == 3
            assert not fail_v["overall_ok"] and fail_v["outcome"] == "verification_failed"
            assert "exit code 3" in fail_v["failure_summary"]
            assert f1.read_text(encoding="utf-8") == "A = 4\n"

    asyncio.run(test_verify_mcp())

    # 3. run_workspace_checks_async: output cap + stderr budget + timeout expiry + cancel cleanup.
    noisy = asyncio.run(cmds.run_workspace_checks_async(
        store, "ws",
        [
            {"name": "err_only", "command": "import sys; sys.stderr.write('E' * 7000)", "runner": "python"},
            {"name": "timed", "command": "import time; time.sleep(5)", "runner": "python", "timeout_seconds": 1},
        ],
        timeout_seconds=5,
    ))
    assert noisy["ok"] is False and noisy["failed"] == 1
    assert noisy["results"][0]["ok"] is True and len(noisy["results"][0]["stderr"]) > 4000
    assert noisy["results"][1]["status"] == "timed_out" and noisy["results"][1]["ok"] is False

    # Cancellation during gather terminates running jobs without hanging.
    async def cancel_checks():
        before_ids = set(cmds._JOBS.keys())
        task = asyncio.create_task(cmds.run_workspace_checks_async(
            store, "ws",
            [
                {"name": "s1", "command": "import time; time.sleep(10)", "runner": "python"},
                {"name": "s2", "command": "import time; time.sleep(10)", "runner": "python"},
            ],
            timeout_seconds=15,
        ))
        await asyncio.sleep(0.35)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.4)
        new_jobs = [cmds._JOBS[jid] for jid in set(cmds._JOBS.keys()) - before_ids]
        assert len(new_jobs) >= 1
        assert all(j.done.is_set() for j in new_jobs)

    asyncio.run(cancel_checks())


    # 4. CRLF normalization pushing content past MAX_TEXT_BYTES must be rejected (never swallowed).
    crlf_file = ws / "crlf.txt"
    crlf_file.write_bytes(b"a\r\nb\r\n")
    monkeypatch.setattr(live, "MAX_TEXT_BYTES", 100)
    oversized_lf = "x\n" * 40  # 80 bytes LF -> 120 bytes CRLF (> 100!)
    ov_res = live.batch_edit_live_files(store, [{"path": "ws/crlf.txt", "content": oversized_lf}])
    monkeypatch.setattr(live, "MAX_TEXT_BYTES", 1024 * 1024)
    assert ov_res["ok"] is False and "exceeds" in ov_res["failed"][0]["error"]
    assert crlf_file.read_bytes() == b"a\r\nb\r\n"

    # 5. Mid-spawn cancellation (via asyncio.shield) must still terminate the late-spawned CommandJob.
    async def cancel_mid_spawn():
        before_ids = set(cmds._JOBS.keys())
        orig_start = cmds._start_command_job
        def slow_start(*args, **kwargs):
            time.sleep(0.25)
            return orig_start(*args, **kwargs)
        monkeypatch.setattr(cmds, "_start_command_job", slow_start)
        task = asyncio.create_task(cmds.run_workspace_checks_async(
            store, "ws",
            [{"name": "late", "command": "import time; time.sleep(10)", "runner": "python"}],
            timeout_seconds=15,
        ))
        await asyncio.sleep(0.08)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.55)
        monkeypatch.setattr(cmds, "_start_command_job", orig_start)
        late_jobs = [cmds._JOBS[jid] for jid in set(cmds._JOBS.keys()) - before_ids]
        assert len(late_jobs) == 1 and late_jobs[0].done.is_set()

    asyncio.run(cancel_mid_spawn())


def test_p3_docs_utf16_xxe_forged_zip_sheet_cap_and_win_lock(p3_roots, monkeypatch):
    store, ws = p3_roots
    # 1. UTF-16LE and UTF-16BE XML DOCTYPE/ENTITY must be blocked by Expat parser.
    for enc in ("utf-16-le", "utf-16-be", "utf-16"):
        payload = '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY b "PWN">]><workbook>&b;</workbook>'.encode(enc)
        p = ws / f"xxe_{enc}.xlsx"
        _make_xlsx(p, malicious_xml=payload)
        with pytest.raises(ValueError, match="DOCTYPE"):
            wdocs.inspect_workspace_document(f"ws/{p.name}")

    # 2. Forged info.file_size ZIP bomb caught by streaming byte counter (bypassing header pre-check),
    # plus cumulative MAX_TOTAL_DECOMPRESSED_BYTES across multiple valid ZIP entries.
    import io
    from types import SimpleNamespace
    class _ForgedZip:
        NameToInfo = {"xl/workbook.xml": SimpleNamespace(file_size=10)}
        def open(self, info, mode="r"):
            return io.BytesIO(b"<workbook>" + (b"A" * 50000) + b"</workbook>")
    monkeypatch.setattr(wdocs, "MAX_ZIP_ENTRY_BYTES", 4096)
    with pytest.raises(ValueError, match="decompression limit"):
        wdocs._read_zip_member_bounded(_ForgedZip(), "xl/workbook.xml", [100_000])  # type: ignore[arg-type]
    monkeypatch.setattr(wdocs, "MAX_ZIP_ENTRY_BYTES", 16 * 1024 * 1024)

    bomb = ws / "cumul.xlsx"
    _make_xlsx(bomb, extra_rows=60)
    monkeypatch.setattr(wdocs, "MAX_TOTAL_DECOMPRESSED_BYTES", 2048)
    with pytest.raises(ValueError, match="decompression limit"):
        wdocs.inspect_workspace_document("ws/cumul.xlsx")
    monkeypatch.setattr(wdocs, "MAX_TOTAL_DECOMPRESSED_BYTES", 24 * 1024 * 1024)

    # 3. Oversized XLSX sheet names + external hyperlink TargetMode="External" strictly <= 24 KiB.
    huge_sheets = "".join(f'<sheet name="S{i}_' + ("N" * 5000) + f'" sheetId="{i}" r:id="rId1"/>' for i in range(1, 55))
    wb_big = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets>{huge_sheets}</sheets></workbook>'
    ).encode("utf-8")
    rels_ext = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rIdExt" Target="https://example.com/../foo" TargetMode="External"/>'
        '<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>'
        '</Relationships>'
    ).encode("utf-8")
    sheet_ok = b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>'
    huge_book = ws / "huge_names.xlsx"
    with zipfile.ZipFile(huge_book, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb_big)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_ext)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_ok)
    res_big = wdocs.inspect_workspace_document("ws/huge_names.xlsx")
    assert res_big["truncated"] is True
    assert len(json.dumps(res_big, ensure_ascii=False)) <= wdocs.MAX_DOC_RESPONSE_CHARS
    assert all(len(s) <= wdocs.MAX_SHEET_NAME_CHARS for s in res_big["sheets"])

    # 4. Corrupt ZIP and corrupt PDF raise clean ValueError.
    corrupt_zip = ws / "corrupt.docx"
    corrupt_zip.write_bytes(b"not a zip at all")
    with pytest.raises(ValueError, match="invalid docx"):
        wdocs.inspect_workspace_document("ws/corrupt.docx")
    corrupt_pdf = ws / "bad.pdf"
    corrupt_pdf.write_bytes(b"NOTPDF12345")
    with pytest.raises(ValueError, match="valid PDF"):
        wdocs.inspect_workspace_document("ws/bad.pdf")

    # 5. Windows kernel share-mode lock in _pin_doc_path actively blocks concurrent write opens!
    import ctypes
    from ctypes import wintypes
    target = ws / "huge_names.xlsx"
    with wdocs._pin_doc_path(target, "ws/huge_names.xlsx"):
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = (
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        )
        k32.CreateFileW.restype = wintypes.HANDLE
        h = k32.CreateFileW(str(target), 0x40000000, 0x03, None, 3, 0x80, None)
        err = ctypes.get_last_error()
        assert h == ctypes.c_void_p(-1).value and err == 32  # ERROR_SHARING_VIOLATION

