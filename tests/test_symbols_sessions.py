import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3
from contextlib import closing

import pytest
from fastmcp import Client

import oauth_probe
import workspace_files
import workspace_sessions as sessions
import workspace_symbols as symbols


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = tmp_path / "demo"
    root.mkdir()
    monkeypatch.setitem(workspace_files.WORKSPACES, "demo", root)
    return root


def test_symbol_edges_aliases_and_scope(project, tmp_path):
    code = project / "src"
    code.mkdir()
    (project / "outside.py").write_text("calculate()")
    (code / "credentials.py").write_text("calculate()")
    (code / "calc.py").write_text(
        "def calculate(x):\n    return adjust(x)\n\nhandler = calculate\n"
        "# calculate(5)\nmessage = 'calculate()'\n", encoding="utf-8")
    (code / "api.py").write_text(
        "from calc import calculate as total\nclass Cart:\n    def cost(self):\n        return total(5)\n")
    result = symbols.query_symbol(tmp_path, "demo", "calculate", "src", "python")
    assert len(result["definitions"]) == 1 and result["definitions"][0]["line"] == 1
    assert [row["name"] for row in result["callees"]] == ["adjust"]
    assert [(row["scope"], row["name"]) for row in result["callers"]] == [("Cart.cost", "total")]
    assert sorted(row["line"] for row in result["references"]) == [1, 4]
    assert "outside.py" not in str(result) and "credentials.py" not in str(result)
    assert not result["truncated"]
    (code / "api.py").write_text("def rerun():\n    calculate(1)\n    calculate(2)")
    again = symbols.query_symbol(tmp_path, "demo", "calculate", "src", limit=1)
    assert again["truncated"] and again["callers"][0]["scope"] == "rerun"
    with pytest.raises(ValueError):
        symbols.query_symbol(tmp_path, "demo", "calculate", "../outside")


@pytest.mark.parametrize("extension", ["js", "ts", "tsx"])
def test_symbol_js_ts(project, tmp_path, extension):
    (project / f"demo.{extension}").write_text(
        "export const cost = (v) => update(v);\nclass Basket { total() { return cost(1); } }\n"
        "const callback = cost; // cost()\n")
    result = symbols.query_symbol(tmp_path, "demo", "cost")
    assert result["definitions"][0]["line"] == 1
    assert result["references"][0]["line"] == 3
    assert result["callees"][0]["name"] == "update"
    assert result["callers"][0]["scope"] == "Basket.total"
    assert len(result["callers"]) == 1


@pytest.mark.parametrize("extension,source", [
    ("py", "from pkg import calc as f\nf.run()\nobj.f()"),
    ("ts", "import {calc as f} from 'pkg';\nf.run();\nobj.f();"),
])
def test_alias_receiver(project, tmp_path, extension, source):
    (project / f"app.{extension}").write_text(source)
    result = symbols.query_symbol(tmp_path, "demo", "calc")
    assert [ref["line"] for ref in result["references"]] == [1, 2]
    assert not result["callers"]


def test_js_field_and_export(project, tmp_path):
    (project / "api.js").write_text("class A { calc = () => helper(); }\nexports.calc = () => fallback();")
    result = symbols.query_symbol(tmp_path, "demo", "calc")
    assert [ref["line"] for ref in result["definitions"]] == [1, 2]
    assert [ref["name"] for ref in result["callees"]] == ["helper", "fallback"]
    assert result["callees"][0]["scope"] == "A.calc"


def test_optional_codegraph_impact_and_stale_paths(project, tmp_path):
    code = project / "src"
    code.mkdir()
    files = {
        "src/core.py": "def price(x):\n    return x * 7\n",
        "src/shop.py": "def buy(x):\n    return price(x)\n",
        "src/view.py": "def show(x):\n    return buy(x)\n",
        "outside.py": "def external(x):\n    return buy(x)\n",
        "src/credentials.py": "def private(x):\n    return buy(x)\n",
    }
    for name, content in files.items():
        (project / name).write_bytes(content.encode())
    original = symbols.query_symbol(tmp_path, "demo", "price", "src")
    assert "impact" not in original
    args = {"workspace": "demo", "symbol": "price", "directory": "src", "include_impact": True}
    missing = symbols.query_symbol(tmp_path, **args)
    assert missing.pop("impact")["status"] == "unavailable" and missing == original
    folder = project / ".codegraph"
    assert not folder.exists()
    folder.mkdir()
    db = folder / "codegraph.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
            CREATE TABLE files(path TEXT PRIMARY KEY, content_hash TEXT);
            CREATE TABLE nodes(id INTEGER PRIMARY KEY, name TEXT, file_path TEXT, start_line INTEGER, kind TEXT);
            CREATE TABLE edges(source INTEGER, target INTEGER, kind TEXT, line INTEGER);
        """)
        for idx, (name, content) in enumerate(files.items()):
            conn.execute("INSERT INTO files VALUES (?, ?)", (name, workspace_files.digest(content.encode())))
            func = content.split("(")[0].split()[1]
            conn.execute("INSERT INTO nodes VALUES (?, ?, ?, 1, 'function')", (idx, func, name))
        conn.executemany("INSERT INTO edges VALUES (?, ?, 'calls', 2)", [(1, 0), (2, 1), (3, 1), (4, 1)])
        conn.commit()
    before = db.read_bytes()
    assert [f.name for f in folder.iterdir()] == [db.name]

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=tmp_path, live=True)) as client:
            result = (await client.call_tool("query_workspace_symbol", args)).data
            assert [(r["depth"], r["caller"]) for r in result["impact"]["edges"]] == [(1, "buy"), (2, "show")]
            assert "credentials" not in str(result) and "outside.py" not in str(result)
            assert len(json.dumps(result, ensure_ascii=False).encode()) <= 24 * 1024

    asyncio.run(exercise())
    upper = symbols.query_symbol(tmp_path, **{**args, "directory": "SRC"})
    assert upper["impact"]["status"] == "matched" and len(upper["impact"]["edges"]) == 2
    (code / "new.py").write_text("def late(): return price(2)")
    assert symbols.query_symbol(tmp_path, **args)["impact"]["status"] == "partial"
    (code / "shop.py").write_text("def order(x):\n    return price(x)\n")
    stale = symbols.query_symbol(tmp_path, **args)
    assert stale["impact"] == {"status": "partial", "edges": []}
    assert {row["scope"] for row in stale["callers"]} == {"late", "order"}
    assert db.read_bytes() == before
    assert [f.name for f in folder.iterdir()] == [db.name]
    db.write_bytes(b"not sqlite")
    assert symbols.query_symbol(tmp_path, **args)["impact"]["status"] == "unavailable"


def test_impact_detects_missing_call_on_same_line(project, tmp_path, monkeypatch):
    (project / "demo.ts").write_text("function price(x) {return x}\nfunction one(){return price(1)} price(2);")
    edge = {"path": "demo/demo.ts", "line": 2, "caller": "one", "depth": 1}
    monkeypatch.setattr(symbols, "query_impact", lambda *args: {"status": "matched", "edges": [edge]})
    result = symbols.query_symbol(tmp_path, "demo", "price", include_impact=True)
    assert len(result["callers"]) == 2 and result["impact"]["status"] == "partial"


def test_symbol_and_session_mcp(project, tmp_path):
    (project / "lib.py").write_text("def price(n):\n    return n * 7\n")

    async def check():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=tmp_path, live=True)) as client:
            lookup = await client.call_tool("query_workspace_symbol", {"workspace": "demo", "symbol": "price"})
            assert lookup.data["definitions"][0]["path"] == "demo/lib.py"

            async def cell(action, code="", session_id=""):
                response = await client.call_tool("python_session", {
                    "workspace": "demo", "action": action, "code": code, "session_id": session_id,
                })
                return response.data

            start = await cell("start", "from lib import price\nrows = [price(n) for n in range(10)]\nsum(rows)")
            sid = start["session_id"]
            assert start["active"] and start["output"].strip() == "315"
            error = await cell("run", "1/0", sid)
            assert not error["ok"] and error["active"] and "ZeroDivisionError" in error["output"]
            follow = await cell("run", "print('中文', len(rows), end='')", sid)
            assert follow["output"] == "中文 10" and follow["cell"] == 3
            await cell("run", "class C: pass", sid)
            reuse = await cell("run", "import pickle\nfrom __main__ import C\nisinstance(pickle.loads(pickle.dumps(C())), C)", sid)
            assert reuse["output"].strip() == "True"
            other = await cell("start", "'rows' in globals()")
            assert other["output"].strip() == "False"
            large = await cell("run", "print('x' * 100000)", sid)
            assert large["truncated"] and len(large["output"]) < 8300
            assert (await cell("close", session_id=sid))["status"] == "closed"

    asyncio.run(check())


def test_busy_scope_timeout_and_cleanup(project, tmp_path, monkeypatch):
    async def check():
        pool = sessions.PythonSessions(tmp_path)
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=1))
        try:
            start = await pool.invoke("demo", "start", "x = 1")
            sid = start["session_id"]
            with pytest.raises(ValueError):
                await pool.invoke("ai", "run", "x", sid)
            with pytest.raises(ValueError):
                await pool.invoke("demo", "run", "x", sid, directory="other")
            worker = pool.sessions[sid]
            code = "import time; time.sleep(2.1); open('late.txt','w').close()"
            slow = asyncio.create_task(pool.invoke("demo", "run", code, sid, timeout_seconds=1))
            for _ in range(100):
                if worker.number == 2:
                    break
                await asyncio.sleep(0.01)
            assert (await pool.invoke("demo", "run", "x", sid))["status"] == "busy"
            result = await slow
            assert result["status"] == "timed_out" and not result["active"]
            assert not (project / "late.txt").exists()
            assert worker.process.poll() is not None
            monkeypatch.setattr(sessions, "IDLE_SECONDS", 0.1)
            idle = await pool.invoke("demo", "start", "x = 10")
            worker = pool.sessions[idle["session_id"]]
            for _ in range(100):
                if worker.process.poll() is not None:
                    break
                await asyncio.sleep(0.02)
            assert not pool.sessions and worker.process.poll() is not None
        finally:
            await pool.shutdown()

    asyncio.run(check())
