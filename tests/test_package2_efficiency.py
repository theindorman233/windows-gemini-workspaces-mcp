import asyncio
import json
import math
import shutil
import subprocess
import sys
import time
from pathlib import Path

from fastmcp import Client
import duckdb
import pytest

import live_workspaces as live
import oauth_probe
import workspace_commands as cmds
import workspace_files as wf
import workspace_outline
import workspace_tables


@pytest.fixture()
def p2_roots(tmp_path, monkeypatch):
    store = tmp_path / "store"
    store.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    ws_map = {"ws": ws}
    monkeypatch.setattr(wf, "WORKSPACES", ws_map)
    monkeypatch.setattr(live, "WORKSPACES", ws_map)
    monkeypatch.setattr(cmds, "WORKSPACES", ws_map)
    monkeypatch.setattr(workspace_tables, "WORKSPACES", ws_map)
    return store, ws


def test_query_workspace_tables_csv_jsonl_join_and_sandbox(p2_roots):
    _store, ws = p2_roots
    (ws / "scores.csv").write_text("id,dept,score\n1,safety,90\n2,housing,75\n3,safety,85\n", encoding="utf-8")
    (ws / "meta.jsonl").write_text('{"id":1,"city":"GZ"}\n{"id":2,"city":"SZ"}\n', encoding="utf-8")
    cred_dir = ws / ".agents" / "credentials"
    cred_dir.mkdir(parents=True)
    (cred_dir / "leak.csv").write_text("k,v\napi,secret\n", encoding="utf-8")

    # Empty SQL returns schema inspection only.
    schema_only = workspace_tables.query_workspace_tables({"s": "ws/scores.csv"})
    assert schema_only["rows"] == []
    assert [c["column"] for c in schema_only["schemas"]["s"]] == ["id", "dept", "score"]

    # Join CSV + JSONL with aggregation.
    joined = workspace_tables.query_workspace_tables(
        {"s": "ws/scores.csv", "m": "ws/meta.jsonl"},
        "SELECT s.dept, m.city, s.score FROM s JOIN m ON s.id = m.id ORDER BY s.id",
    )
    assert joined["columns"] == ["dept", "city", "score"]
    assert joined["rows"] == [["safety", "GZ", 90], ["housing", "SZ", 75]]
    assert joined["truncated"] is False

    # Protected path & SQL escape attempts must be rejected.
    with pytest.raises(ValueError, match="protected"):
        workspace_tables.query_workspace_tables({"c": "ws/.agents/credentials/leak.csv"})
    with pytest.raises(ValueError, match="forbidden"):
        workspace_tables.query_workspace_tables(
            {"s": "ws/scores.csv"},
            "SELECT * FROM read_csv_auto('scores.csv')",
        )
    with pytest.raises(ValueError, match="SELECT or WITH"):
        workspace_tables.query_workspace_tables({"s": "ws/scores.csv"}, "COPY s TO 'out.csv'")


def test_outline_workspace_files_python_markdown_ps1_and_protected(p2_roots):
    store, ws = p2_roots
    (ws / "mod.py").write_text(
        "class Alpha:\n    def run(self):\n        return 1\n\nasync def worker():\n    return 2\n",
        encoding="utf-8",
    )
    (ws / "doc.md").write_text(
        "# Title\nIntro\n```python\n# fake heading inside fence\n```\n## Section Two\nBody\n",
        encoding="utf-8",
    )
    (ws / "script.ps1").write_text("function Invoke-Check {\n    Write-Output 'ok'\n}\n", encoding="utf-8")
    (ws / ".env").write_text("TOKEN=secret\n", encoding="utf-8")

    res = workspace_outline.outline_workspace_files(store, ["ws/mod.py", "ws/doc.md", "ws/script.ps1", "ws/missing.py"])
    assert len(res["files"]) == 4
    py_names = [(i["kind"], i["name"], i["start_line"]) for i in res["files"][0]["items"]]
    assert ("class", "Alpha", 1) in py_names
    assert ("method", "Alpha.run", 2) in py_names
    assert ("async def", "worker", 5) in py_names

    md_names = [i["name"] for i in res["files"][1]["items"]]
    assert md_names == ["Title", "Section Two"]

    ps_names = [(i["kind"], i["name"]) for i in res["files"][2]["items"]]
    assert ps_names == [("function", "Invoke-Check")]
    assert res["files"][3]["version"] == "missing"

    with pytest.raises(ValueError, match="protected"):
        workspace_outline.outline_workspace_files(store, ["ws/.env"])


@pytest.mark.parametrize("opening,inner,closing", [
    ("````md", "```", "`````"),
    ("~~~", "```", "~~~~"),
    ("   ```python", "    ```", "   ```\t"),
    ("~~~a`b", "~~~ trailing", "~~~"),
])
def test_markdown_fence_boundaries(p2_roots, opening, inner, closing):
    store, ws = p2_roots
    lines = ["# Intro", opening, inner, "# Hidden", closing, "## Visible", "```", "# Unclosed"]
    (ws / "doc.md").write_text("\n".join(lines), encoding="utf-8")
    doc = workspace_outline.outline_workspace_files(store, ["ws/doc.md"])["files"][0]
    assert [(item["name"], item["start_line"], item["end_line"]) for item in doc["items"]] == [
        ("Intro", 1, 8), ("Visible", 6, 8),
    ]


def test_read_workspace_ranges_per_call_cache_and_large_file_streaming(p2_roots):
    store, ws = p2_roots
    small = ws / "small.txt"
    small.write_text("".join(f"L{i}\n" for i in range(1, 21)), encoding="utf-8", newline="\n")

    read_calls = {"n": 0}
    def counting_reader(s, p):
        read_calls["n"] += 1
        return live.read_live(s, p)

    out = wf.read_workspace_ranges(
        store,
        [
            {"path": "ws/small.txt", "start_line": 1, "end_line": 3},
            {"path": "ws/small.txt", "start_line": 10, "end_line": 12},
            {"path": "ws/small.txt", "start_line": -2, "end_line": -1},
        ],
        reader=counting_reader,
        stream_reader=live.read_live_stream_range,
    )
    assert read_calls["n"] == 1
    assert out[0]["text"] == "L1\nL2\nL3\n"
    assert out[1]["text"] == "L10\nL11\nL12\n"
    assert out[2]["text"] == "L19\nL20\n"

    # Large >1 MiB file streams cleanly for both head and tail ranges.
    large = ws / "large.log"
    line_body = "x" * 100
    large.write_text("".join(f"row-{i:05d} {line_body}\n" for i in range(1, 11001)), encoding="utf-8")
    assert large.stat().st_size > wf.MAX_TEXT_BYTES

    stream_out = wf.read_workspace_ranges(
        store,
        [
            {"path": "ws/large.log", "start_line": 1, "end_line": 2},
            {"path": "ws/large.log", "start_line": -2, "end_line": -1},
        ],
        reader=live.read_live,
        stream_reader=live.read_live_stream_range,
    )
    assert stream_out[0]["version"] == "unhashed-large"
    assert stream_out[0]["text"].startswith("row-00001 ")
    assert stream_out[1]["version"] == "unhashed-large"
    assert stream_out[1]["total_lines"] == 11000
    assert "row-11000 " in stream_out[1]["text"]


def test_search_content_regex_glob_context_modes_and_agents_parity(p2_roots):
    store, ws = p2_roots
    (ws / "a.py").write_text("alpha = 1\ndef TargetFunc():\n    return alpha\n", encoding="utf-8")
    (ws / "b.md").write_text("TargetFunc mentioned twice\nTargetFunc again\n", encoding="utf-8")
    handoffs = ws / ".agents" / "handoffs"
    handoffs.mkdir(parents=True)
    (handoffs / "cur.md").write_text("TargetFunc in handoff\n", encoding="utf-8")
    creds = ws / ".agents" / "credentials"
    creds.mkdir(parents=True)
    (creds / "key.txt").write_text("TargetFunc leaked secret\n", encoding="utf-8")
    (ws / ".env").write_text("TargetFunc=secret\n", encoding="utf-8")

    # Allowlisted .agents/handoffs IS searchable; .agents/credentials and .env remain blocked even with glob="*".
    files_res = live.search_content(store, "ws", "TargetFunc", glob="*", output_mode="files_with_matches")
    assert set(files_res["paths"]) == {"ws/a.py", "ws/b.md", "ws/.agents/handoffs/cur.md"}

    # Regex + case_sensitive + glob + context_lines.
    ctx_res = live.search_content(
        store, "ws", r"def Target\w+\(", regex=True, case_sensitive=True, glob="*.py", context_lines=1,
    )
    assert len(ctx_res["hits"]) == 1
    hit = ctx_res["hits"][0]
    assert hit["path"] == "ws/a.py" and hit["line"] == 2
    assert hit["context_before"] == [{"line": 1, "text": "alpha = 1"}]
    assert hit["context_after"] == [{"line": 3, "text": "    return alpha"}]

    # Count mode.
    cnt_res = live.search_content(store, "ws", "TargetFunc", glob="*.md", output_mode="count")
    counts = {item["path"]: item["count"] for item in cnt_res["counts"]}
    assert counts["ws/b.md"] == 2
    assert counts["ws/.agents/handoffs/cur.md"] == 1


def test_find_files_directory_glob_and_mtime_sort(p2_roots):
    store, ws = p2_roots
    sub = ws / "sub"
    sub.mkdir()
    older = sub / "older.py"
    newer = sub / "newer.py"
    other = sub / "note.md"
    older.write_text("x=1\n", encoding="utf-8")
    time.sleep(0.03)
    newer.write_text("x=2\n", encoding="utf-8")
    other.write_text("hi\n", encoding="utf-8")

    res = live.find_files(store, "ws", directory="sub", glob="*.py", sort="mtime")
    assert res["paths"] == ["ws/sub/newer.py", "ws/sub/older.py"]


def test_git_query_expanded_readonly_ops(p2_roots):
    store, ws = p2_roots
    repo = ws / "repo"
    repo.mkdir()
    subprocess.run([str(live.GIT), "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run([str(live.GIT), "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
    subprocess.run([str(live.GIT), "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
    f = repo / "app.py"
    f.write_text("a = 1\nb = 2\n", encoding="utf-8")
    subprocess.run([str(live.GIT), "add", "app.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run([str(live.GIT), "commit", "-m", "initial"], cwd=repo, check=True, capture_output=True)

    f.write_text("a = 1\nb = 3\n", encoding="utf-8")
    subprocess.run([str(live.GIT), "add", "app.py"], cwd=repo, check=True, capture_output=True)

    assert "+b = 3" in live.git_query(store, "ws", "diff_staged", directory="repo")["output"]
    assert "app.py" in live.git_query(store, "ws", "diff_stat", directory="repo", rev="staged")["output"]
    assert "initial" in live.git_query(store, "ws", "show", directory="repo")["output"]
    assert "main" in live.git_query(store, "ws", "branch", directory="repo")["output"]
    assert "worktree" in live.git_query(store, "ws", "worktree", directory="repo")["output"]
    blame = live.git_query(store, "ws", "blame", path="ws/repo/app.py", start_line=1, end_line=2)
    assert "a = 1" in blame["output"]

    with pytest.raises(ValueError, match="revision"):
        live.git_query(store, "ws", "log", directory="repo", rev="--exec=calc")


def test_commands_large_ps1_python_runner_tail_and_async_nonblocking(p2_roots, monkeypatch):
    store, ws = p2_roots
    # 1. Direct Python runner (skips pwsh cold start) + temp script cleanup.
    py_res = cmds.run_workspace_command(
        store, "ws", "print('PY_DIRECT_OK', 2 + 2)", runner="python", timeout_seconds=10,
    )
    assert py_res["ok"] is True
    assert "PY_DIRECT_OK 4" in py_res["stdout"]
    spill_dir = store / cmds._SPILL_DIR_NAME
    assert not list(spill_dir.glob("*.cmd.py"))

    # 2. Large >10,000-char PowerShell command succeeds without WinError 206.
    if cmds.PWSH.is_file():
        padding = "# " + ("a" * 10000) + "\n"
        ps_res = cmds.run_workspace_command(
            store, "ws", padding + "Write-Output 'BIG_PS_OK'", runner="pwsh", timeout_seconds=15,
        )
        assert ps_res["ok"] is True
        assert "BIG_PS_OK" in ps_res["stdout"]
        assert not list(spill_dir.glob("*.cmd.ps1"))

    # 3. tail_chars jumps straight to end of output and uses redacted cache.
    long_res = cmds.run_workspace_command(
        store, "ws", "print('HEAD_' + 'x'*9000 + '_TAIL_MARKER')", runner="python", timeout_seconds=10,
    )
    tail_res = cmds.read_command_job(long_res["job_id"], stream="stdout", tail_chars=40)
    assert tail_res["ok"] is True
    assert "_TAIL_MARKER" in tail_res["text"]
    assert tail_res["truncated"] is False

    # 4. Async wait does NOT block _BLOCKING_SEMAPHORE when waiting on slow command.
    monkeypatch.setenv("MCP_MAX_CONCURRENT_BLOCKING", "1")
    async def exercise_async():
        bg = await cmds.run_workspace_command_async(
            store, "ws", "import time; time.sleep(0.4); print('DONE')", runner="python", background=True,
        )
        wait_task = asyncio.create_task(cmds.read_command_job_async(bg["job_id"], wait_seconds=5))
        await asyncio.sleep(0.05)
        # While read_command_job_async is awaiting, _run_blocking(limit=1) must remain free!
        fast = await asyncio.wait_for(oauth_probe._run_blocking(lambda: "FREE"), timeout=0.3)
        final = await wait_task
        return fast, final

    fast_val, final_job = asyncio.run(exercise_async())
    assert fast_val == "FREE"
    assert final_job["status"] == "completed" and "DONE" in final_job["stdout"]


def test_query_workspace_tables_formats_security_and_mcp_e2e(p2_roots, monkeypatch):
    store, ws = p2_roots
    (ws / "items.tsv").write_text("id\tval\n1\t10.5\n2\t20.0\n", encoding="utf-8")
    (ws / "records.json").write_text(json.dumps([{"id": 1, "name": "A"}, {"id": 2, "name": "B"}]), encoding="utf-8")
    parquet_path = ws / "metrics.parquet"
    db_path = ws / "local.duckdb"
    con = duckdb.connect()
    try:
        con.execute(f"COPY (SELECT 1 AS id, CAST('nan' AS DOUBLE) AS score UNION ALL SELECT 2, CAST('inf' AS DOUBLE)) TO '{parquet_path.as_posix()}' (FORMAT PARQUET)")
    finally:
        con.close()
    db_con = duckdb.connect(str(db_path))
    try:
        db_con.execute("CREATE TABLE t (id INTEGER, label VARCHAR); INSERT INTO t VALUES (1, 'ok')")
    finally:
        db_con.close()

    # TSV + JSON + Parquet (with NaN/Inf coerced to None) + DuckDB attachment.
    res = workspace_tables.query_workspace_tables(
        {"t": "ws/items.tsv", "j": "ws/records.json", "p": "ws/metrics.parquet", "d": "ws/local.duckdb"},
        "SELECT t.id, j.name, p.score, d_t.label FROM t JOIN j ON t.id = j.id JOIN p ON t.id = p.id LEFT JOIN d.t AS d_t ON t.id = d_t.id ORDER BY t.id",
    )
    assert res["rows"] == [[1, "A", None, "ok"], [2, "B", None, None]]
    json.dumps(res, allow_nan=False)  # Strictly valid JSON (no NaN/Inf).

    # Glob metacharacters (including [ ]) and missing files/dirs rejected cleanly.
    with pytest.raises(ValueError):
        workspace_tables.query_workspace_tables({"g": "ws/[i]tems.tsv"})
    with pytest.raises(ValueError, match="not found"):
        workspace_tables.query_workspace_tables({"m": "ws/no_such_dir/missing.csv"})


def test_query_workspace_tables_caps_and_mcp_client(p2_roots, monkeypatch):
    store, ws = p2_roots
    (ws / "tiny.csv").write_text("k,v\n1,hello\n", encoding="utf-8")
    (ws / "wide.csv").write_text("a,b\n1," + ("x" * 200) + "\n2," + ("y" * 200) + "\n", encoding="utf-8")

    # Size limit test cleanly isolated.
    monkeypatch.setattr(workspace_tables, "MAX_TABLE_FILE_BYTES", 10)
    with pytest.raises(ValueError, match="limit"):
        workspace_tables.query_workspace_tables({"w": "ws/wide.csv"})
    monkeypatch.setattr(workspace_tables, "MAX_TABLE_FILE_BYTES", 128 * 1024 * 1024)

    # Budget cap truncates even on row 0 when budget is tight.
    monkeypatch.setattr(workspace_tables, "MAX_TABLE_RESPONSE_CHARS", 80)
    capped = workspace_tables.query_workspace_tables({"w": "ws/wide.csv"}, "SELECT a, b FROM w")
    assert capped["truncated"] is True
    assert len(capped["rows"]) == 0
    assert len(json.dumps(capped, ensure_ascii=False)) <= 80
    monkeypatch.setattr(workspace_tables, "MAX_TABLE_RESPONSE_CHARS", 24 * 1024)

    # Wide multi-table schema_only AND wide-column SQL strictly stay <= MAX_TABLE_RESPONSE_CHARS (24 KiB).
    wide_cols = [f"very_long_column_name_number_{i:03d}" for i in range(260)]
    wide_header = ",".join(wide_cols) + "\n"
    wide_row = ",".join(str(i) for i in range(260)) + "\n"
    for idx in range(1, 5):
        (ws / f"wide_{idx}.csv").write_text(wide_header + wide_row, encoding="utf-8")
    schema_res = workspace_tables.query_workspace_tables(
        {f"t{i}": f"ws/wide_{i}.csv" for i in range(1, 5)}, sql="",
    )
    assert schema_res["truncated"] is True
    assert len(json.dumps(schema_res, ensure_ascii=False)) <= workspace_tables.MAX_TABLE_RESPONSE_CHARS

    wide_sql = workspace_tables.query_workspace_tables(
        {"t1": "ws/wide_1.csv", "t2": "ws/wide_2.csv"},
        "SELECT * FROM t1",
    )
    assert wide_sql["truncated"] is True
    assert len(json.dumps(wide_sql, ensure_ascii=False)) <= workspace_tables.MAX_TABLE_RESPONSE_CHARS
    if wide_sql["rows"]:
        assert len(wide_sql["rows"][0]) == len(wide_sql["columns"])

    # End-to-end MCP tool call for query_workspace_tables and outline_workspace_files.
    (ws / "sample.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    async def call_mcp():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            t_res = await client.call_tool("query_workspace_tables", {
                "tables": {"t": "ws/tiny.csv"}, "sql": "SELECT k, v FROM t",
            })
            o_res = await client.call_tool("outline_workspace_files", {"paths": ["ws/sample.py"]})
            return t_res.data, o_res.data

    t_data, o_data = asyncio.run(call_mcp())
    assert t_data["rows"] == [[1, "hello"]]
    assert o_data["files"][0]["items"][0]["name"] == "greet"


def test_outline_polyglot_braceless_ts_and_budget(p2_roots, monkeypatch):
    store, ws = p2_roots
    (ws / "app.ts").write_text(
        "export type UserId = string;\n"
        "export const add = (a: number, b: number) => a + b;\n"
        "export function run(x: number) {\n"
        "  return x * 2;\n"
        "}\n",
        encoding="utf-8",
    )
    (ws / "main.go").write_text("type Server struct {\n\tport int\n}\nfunc (s *Server) Start() {\n}\n", encoding="utf-8")
    (ws / "lib.rs").write_text("pub struct Engine {\n    id: u32,\n}\npub async fn boot() {\n}\n", encoding="utf-8")
    (ws / "cfg.toml").write_text("[server]\nhost = '127.0.0.1'\n[logging]\nlevel = 'info'\n", encoding="utf-8")
    (ws / "cfg.yaml").write_text("database:\n  host: localhost\ncache:\n  ttl: 30\n", encoding="utf-8")
    (ws / "pkg.json").write_text(json.dumps({"name": "demo", "scripts": {"test": "pytest"}}, indent=2) + "\n", encoding="utf-8")
    (ws / "bin.txt").write_bytes(b"hello\x00world")

    res = workspace_outline.outline_workspace_files(
        store,
        ["ws/app.ts", "ws/main.go", "ws/lib.rs", "ws/cfg.toml", "ws/cfg.yaml", "ws/pkg.json"],
    )
    ts_items = {item["name"]: item for item in res["files"][0]["items"]}
    # Braceless type/arrow must not swallow subsequent `run` function.
    assert ts_items["UserId"]["end_line"] == 1
    assert ts_items["add"]["end_line"] == 2
    assert ts_items["run"]["start_line"] == 3 and ts_items["run"]["end_line"] == 5
    assert any("Server" in i["name"] for i in res["files"][1]["items"])
    assert any("Start" in i["name"] for i in res["files"][1]["items"])
    assert any(i["name"] == "Engine" for i in res["files"][2]["items"])
    assert any(i["name"] == "boot" for i in res["files"][2]["items"])
    assert [i["name"] for i in res["files"][3]["items"]] == ["[server]", "[logging]"]
    assert [i["name"] for i in res["files"][4]["items"]] == ["database", "cache"]
    assert [i["name"] for i in res["files"][5]["items"]] == ["name", "scripts"]

    # Binary NUL file rejected cleanly without crashing decode_text.
    with pytest.raises(ValueError):
        workspace_outline.outline_workspace_files(store, ["ws/bin.txt"])

    # Tight budget truncates even inside file 0.
    (ws / "many.py").write_text("".join(f"def fn_{i}():\n    return {i}\n" for i in range(40)), encoding="utf-8")
    monkeypatch.setattr(workspace_outline, "MAX_OUTLINE_RESPONSE_CHARS", 320)
    capped = workspace_outline.outline_workspace_files(store, ["ws/many.py"])
    assert capped["truncated"] is True
    assert len(capped["files"][0]["items"]) < 40


def test_read_live_missing_hashes_columns_and_stream_edge_cases(p2_roots):
    store, ws = p2_roots
    # Missing file in existing directory returns None from read_live and version='missing' from ranges.
    assert live.read_live(store, "ws/does_not_exist.py") is None
    missing_out = wf.read_workspace_ranges(
        store, [{"path": "ws/does_not_exist.py", "start_line": 1, "end_line": 5}],
        reader=live.read_live, stream_reader=live.read_live_stream_range,
    )
    assert missing_out[0]["version"] == "missing" and missing_out[0]["text"] == ""

    # include_line_hashes + start_column on normal file.
    (ws / "col.txt").write_text("0123456789abcdef\nsecond line\n", encoding="utf-8", newline="\n")
    col_out = wf.read_workspace_ranges(
        store, [{"path": "ws/col.txt", "start_line": 1, "end_line": 2, "start_column": 6}],
        reader=live.read_live, stream_reader=live.read_live_stream_range,
    )
    assert col_out[0]["text"].startswith("56789abcdef")
    hashed_out = wf.read_workspace_ranges(
        store, [{"path": "ws/col.txt", "start_line": 1, "end_line": 2}],
        reader=live.read_live, stream_reader=live.read_live_stream_range, include_line_hashes=True,
    )
    assert hashed_out[0]["text"].startswith(wf._line_hash_tag(1, "0123456789abcdef\n"))

    # Large streamed file: start_column + include_line_hashes + huge negative offset.
    large = ws / "stream.log"
    large.write_text("".join(f"LN{i:05d}:" + ("z" * 100) + "\n" for i in range(1, 11001)), encoding="utf-8")
    assert large.stat().st_size > wf.MAX_TEXT_BYTES
    stream_out = wf.read_workspace_ranges(
        store,
        [
            {"path": "ws/stream.log", "start_line": 1, "end_line": 1, "start_column": 4},
            {"path": "ws/stream.log", "start_line": -500000, "end_line": -499999},
            {"path": "ws/stream.log", "start_line": -11000, "end_line": -10999},
        ],
        reader=live.read_live,
        stream_reader=live.read_live_stream_range,
    )
    assert stream_out[0]["text"].startswith("0001:")
    assert stream_out[1]["start_line"] == 1 and stream_out[1]["text"] == ""
    assert stream_out[2]["start_line"] == 1 and stream_out[2]["text"].startswith("LN00001:")
    stream_hashed = wf.read_workspace_ranges(
        store, [{"path": "ws/stream.log", "start_line": 1, "end_line": 1}],
        reader=live.read_live, stream_reader=live.read_live_stream_range, include_line_hashes=True,
    )
    assert stream_hashed[0]["text"].startswith(wf._line_hash_tag(1, "LN00001:" + ("z" * 100) + "\n"))

    # Large streamed file containing NUL byte must be rejected.
    bad_large = ws / "bad_stream.log"
    bad_large.write_bytes((b"a" * 100 + b"\n") * 11000 + b"bad\x00line\n")
    with pytest.raises(ValueError, match="UTF-8"):
        wf.read_workspace_ranges(
            store, [{"path": "ws/bad_stream.log", "start_line": -2, "end_line": -1}],
            reader=live.read_live, stream_reader=live.read_live_stream_range,
        )


def test_search_content_adjacent_context_and_zero_oracle_and_find_files_fallback(p2_roots, monkeypatch):
    store, ws = p2_roots
    (ws / "adj.py").write_text("line1\nNEEDLE one\nbetween\nNEEDLE two\nline5\n", encoding="utf-8")
    # Windows case-insensitive protected filenames and dirs must be silently blocked with skipped == 0,
    # while ordinary code like tokenizer.py stays searchable.
    (ws / "tokenizer.py").write_text("NEEDLE_TOKENIZER = 1\n", encoding="utf-8")
    (ws / ".ENV").write_text("NEEDLE=secret\n", encoding="utf-8")
    (ws / ".private.md").write_text("NEEDLE private\n", encoding="utf-8")
    cred_dir = ws / "Credentials"
    cred_dir.mkdir()
    (cred_dir / "leak.txt").write_text("NEEDLE cred\n", encoding="utf-8")

    tok_res = live.search_content(store, "ws", "NEEDLE_TOKENIZER")
    assert len(tok_res["hits"]) == 1 and tok_res["hits"][0]["path"] == "ws/tokenizer.py"

    res = live.search_content(store, "ws", "NEEDLE", context_lines=1)
    assert res["skipped"] == 0
    assert len(res["hits"]) == 3  # 2 in adj.py + 1 in tokenizer.py (NEEDLE_TOKENIZER)
    adj_hits = [h for h in res["hits"] if h["path"] == "ws/adj.py"]
    assert len(adj_hits) == 2
    assert adj_hits[0]["line"] == 2
    assert adj_hits[0]["context_after"] == [{"line": 3, "text": "between"}]
    assert adj_hits[1]["line"] == 4
    assert adj_hits[1]["context_before"] == [{"line": 3, "text": "between"}]
    assert adj_hits[1]["context_after"] == [{"line": 5, "text": "line5"}]

    # Whitespace-only query with glob succeeds and name sort is deterministic.
    (ws / "z_file.py").write_text("x=1\n", encoding="utf-8")
    (ws / "a_file.py").write_text("x=2\n", encoding="utf-8")
    ws_res = live.find_files(store, "ws", query="   ", glob="*.py", sort="name")
    assert ws_res["paths"] == ["ws/a_file.py", "ws/adj.py", "ws/tokenizer.py", "ws/z_file.py"]

    # Everything 512 non-text saturation falls back to ripgrep --files.
    fake_pngs = "\n".join(str(ws / f"img_{i}.png") for i in range(live.EVERYTHING_LIMIT)).encode("utf-8")
    orig_run_cli = live._run_cli
    def fake_run_cli(args, *, timeout, check=False):
        if Path(args[0]) == live.EVERYTHING:
            return subprocess.CompletedProcess(args, 0, stdout=fake_pngs, stderr=b"")
        return orig_run_cli(args, timeout=timeout, check=check)
    monkeypatch.setattr(live, "_run_cli", fake_run_cli)
    sat_res = live.find_files(store, "ws", query="file", limit=10)
    assert "ws/a_file.py" in sat_res["paths"] and "ws/z_file.py" in sat_res["paths"]


def test_git_query_security_blocks_staged_secrets_blobs_and_invalid_ranges(p2_roots):
    store, ws = p2_roots
    repo = ws / "repo"
    repo.mkdir()
    subprocess.run([str(live.GIT), "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run([str(live.GIT), "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
    subprocess.run([str(live.GIT), "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
    (repo / "app.py").write_text("v = 1\n", encoding="utf-8")
    (repo / ".env").write_text("API_SECRET=TOP_SECRET_VALUE\n", encoding="utf-8")
    subprocess.run([str(live.GIT), "add", "-f", "app.py", ".env"], cwd=repo, check=True, capture_output=True)
    subprocess.run([str(live.GIT), "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    # Raw blob SHA of .env must be rejected by `show` commit-only verification.
    blob_sha = subprocess.run(
        [str(live.GIT), "rev-parse", "HEAD:.env"], cwd=repo, check=True, capture_output=True, text=True,
    ).stdout.strip()
    with pytest.raises(ValueError, match="commit"):
        live.git_query(store, "ws", "show", directory="repo", rev=blob_sha)
    with pytest.raises(ValueError, match="revision"):
        live.git_query(store, "ws", "show", directory="repo", rev="HEAD:.env")
    with pytest.raises(ValueError, match="revision"):
        live.git_query(store, "ws", "show", directory="repo", rev=":0:.env")

    # Staged .env MUST be filtered out of diff_staged; only safe staged files appear.
    (repo / ".env").write_text("API_SECRET=NEW_STAGED_SECRET\n", encoding="utf-8")
    subprocess.run([str(live.GIT), "add", "-f", ".env"], cwd=repo, check=True, capture_output=True)
    only_secret = live.git_query(store, "ws", "diff_staged", directory="repo")
    assert only_secret["output"] == ""

    (repo / "app.py").write_text("v = 2\n", encoding="utf-8")
    subprocess.run([str(live.GIT), "add", "app.py"], cwd=repo, check=True, capture_output=True)
    mixed = live.git_query(store, "ws", "diff_staged", directory="repo")
    assert "+v = 2" in mixed["output"]
    assert "NEW_STAGED_SECRET" not in mixed["output"] and ".env" not in mixed["output"]

    # `rev=".env"` must NOT be interpreted as a pathspec in log or diff_stat.
    with pytest.raises(ValueError, match="git reported an error"):
        live.git_query(store, "ws", "log", directory="repo", rev=".env")
    with pytest.raises(ValueError, match="git reported an error"):
        live.git_query(store, "ws", "diff_stat", directory="repo", rev=".env")

    # Invalid blame line ranges rejected strictly.
    for s_line, e_line in [(-1, 2), (1, -1), (2, 0), (0, 2), (5, 2), (1, 301)]:
        with pytest.raises(ValueError):
            live.git_query(store, "ws", "blame", path="ws/repo/app.py", start_line=s_line, end_line=e_line)


def test_commands_python_safepath_venv_guard_cache_and_async_cancel(p2_roots, monkeypatch):
    store, ws = p2_roots
    # Local module in cwd is importable, while cmd-outputs/ is NOT in sys.path.
    (ws / "local_helper_mod.py").write_text("VALUE = 42\n", encoding="utf-8")
    res = cmds.run_workspace_command(
        store, "ws",
        "import sys, local_helper_mod; print(local_helper_mod.VALUE, any('cmd-outputs' in p for p in sys.path))",
        runner="python", timeout_seconds=10,
    )
    assert res["ok"] is True
    assert "42 False" in res["stdout"]

    # _resolve_python_exe rejects reparse .venv and falls back to sys.executable.
    fake_venv = ws / ".venv" / "Scripts"
    fake_venv.mkdir(parents=True)
    (ws / ".venv" / "pyvenv.cfg").write_text("home = C:\\Python\n", encoding="utf-8")
    (fake_venv / "python.exe").write_bytes(b"MZ")
    monkeypatch.setattr(cmds, "reparse", lambda st: True)
    assert cmds._resolve_python_exe(ws, ws) == Path(sys.executable)
    monkeypatch.setattr(cmds, "reparse", lambda st: False)
    shutil.rmtree(ws / ".venv")

    # Spill-eviction OSError fallback must NOT poison _cached_full; valid read DOES hit cache.
    spill_file = store / "evicted.log"
    cap = cmds.StreamCapture(spill_path=spill_file)
    cap.append(b"head-data\n")
    cap.finish()
    spill_file.unlink()
    orig_read = cmds._read_bounded_bytes
    monkeypatch.setattr(cmds, "_read_bounded_bytes", lambda p, m: (_ for _ in ()).throw(OSError("gone")))
    # Simulate spill_path appearing present then vanishing on open.
    spill_file.write_text("disk-full\n", encoding="utf-8")
    text1, _ = cmds._read_full_stream(cap)
    assert "head-data" in text1
    assert cap._cached_full is None  # Fallback result was NOT cached!

    # Now restore reader: full stream caches and avoids re-running redact_secrets on second read.
    monkeypatch.setattr(cmds, "_read_bounded_bytes", orig_read)
    redact_calls = {"n": 0}
    orig_redact = cmds.redact_secrets
    def counting_redact(s):
        redact_calls["n"] += 1
        return orig_redact(s)
    monkeypatch.setattr(cmds, "redact_secrets", counting_redact)
    text2, _ = cmds._read_full_stream(cap)
    text3, _ = cmds._read_full_stream(cap)
    assert text2 == text3 and redact_calls["n"] == 1

    # await_job_done_async timeout and cancellation clean up async_waiters.
    async def check_waiter_cleanup():
        bg = await cmds.run_workspace_command_async(
            store, "ws", "import time; time.sleep(0.5)", runner="python", background=True,
        )
        job = cmds._JOBS[bg["job_id"]]
        timed_out = await cmds.await_job_done_async(job, timeout=0.05)
        assert timed_out is False
        assert len(job.async_waiters) == 0

        task = asyncio.create_task(cmds.await_job_done_async(job, timeout=5.0))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(job.async_waiters) == 0
        cmds.stop_command_job(bg["job_id"])

    asyncio.run(check_waiter_cleanup())
