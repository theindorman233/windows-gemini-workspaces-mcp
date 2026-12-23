import asyncio
import tempfile
import threading
from pathlib import Path

from fastmcp import Client
import pytest

import live_workspaces as live
import oauth_probe
import workspace_files
import workspace_tasks


@pytest.fixture
def roots(tmp_path, monkeypatch):
    root = tmp_path / "demo"
    root.mkdir()
    monkeypatch.setitem(workspace_files.WORKSPACES, "demo", root)
    with tempfile.TemporaryDirectory(prefix="gemini-edit-fixture-") as tmp:
        yield Path(tmp).resolve(), root


def step(name, command, **kwargs):
    return {"name": name, "runner": "python", "command": command, **kwargs}


def test_edit_preview_and_verification(roots):
    store, root = roots
    file = root / "data.txt"
    file.write_text("7")
    edits = [{"path": "demo/data.txt", "version": workspace_files.digest(file.read_bytes()),
              "edits": [{"old_text": "7", "new_text": "21"}]}]
    steps = [step("build", "open('out.txt','w').write(str(int(open('data.txt').read())*2))"),
             step("verify", "assert open('out.txt').read() == '42'", kind="check")]

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            async def submit(**kwargs):
                body = {"workspace": "demo", "file_edits": edits, "steps": steps, **kwargs}
                return (await client.call_tool("run_workspace_task", body)).data

            preview = await submit(dry_run=True)
            assert preview["outcome"] == "preview_only" and preview["edits"]["applied"][0]["diff"]
            assert file.read_text() == "7" and not (root / "out.txt").exists()
            invalid = await submit(steps=steps + [step("late", "pass", directory="../escape")])
            assert invalid["outcome"] == "invalid_plan" and file.read_text() == "7"
            result = await submit(request_id="run-1")
            assert result["outcome"] == "verified" and result["passed"] == 2
            assert result["steps"][1]["depends_on"] == ["build"]
            assert result["edits"]["applied"][0]["backup_id"]
            assert (root / "out.txt").read_text() == "42"
            assert (await submit(request_id="run-1"))["job_id"] == result["job_id"]
            stale = await submit()
            assert stale["outcome"] == "edit_failed" and stale["skipped"] == ["build", "verify"]
            failed = await submit(file_edits=[{"path": "demo/data.txt", "content": "8"}])
            assert failed["outcome"] == "verification_failed" and failed["failed"] == ["verify"]
            assert file.read_text() == "8" and failed["edits"]["applied"][0]["backup_id"]
            assert "AssertionError" in failed["failure_summary"]

    asyncio.run(exercise())


def test_graph_branch_failure_and_output_budget(roots):
    store, root = roots
    steps = [
        step("publish", "open('bad.txt', 'w').close()", depends_on=["unit", "lint"]),
        step("unit", "raise RuntimeError('broken')", depends_on=["prepare"], kind="check"),
        step("lint", "print('X'*50000)", depends_on=["prepare"], kind="check"),
        step("prepare", "print(1)", depends_on=[]),
        step("downstream", "open('bad.txt', 'w').close()", depends_on=["publish"]),
    ]

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            task = (await client.call_tool("run_workspace_task", {"workspace": "demo", "steps": steps})).data
            assert task["done"] and not task["ok"] and task["outcome"] == "verification_failed"
            assert task["failed"] == ["unit"] and "broken" in task["failure_summary"]
            assert task["skipped"] == ["publish", "downstream"]
            assert task["steps"][0]["blocked_by"] == ["unit"]
            assert task["steps"][2]["status"] == "passed" and task["steps"][2]["truncated"]
            assert sum(len(s.get(k, "")) for s in task["steps"] for k in ("stdout", "stderr")) <= 16000
            assert not (root / "bad.txt").exists()

    asyncio.run(exercise())


def test_background_resume_stop_and_replay(roots):
    store, root = roots
    source = "import time; open('count.txt', 'a').write('x'); time.sleep(8)"
    body = {"workspace": "demo", "steps": [step("build", source), step("after", "open('late','w').close()")],
            "wait_seconds": 0, "request_id": "same-submission"}

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            first, duplicate = await asyncio.gather(*(client.call_tool("run_workspace_task", body) for _ in range(2)))
            key = first.data["job_id"]
            assert not first.data["done"] and duplicate.data["job_id"] == key
            conflict = await client.call_tool("run_workspace_task", {**body, "dry_run": True}, raise_on_error=False)
            assert conflict.is_error
            for _ in range(150):
                if (root / "count.txt").exists() and (root / "count.txt").read_text() == "x":
                    break
                await asyncio.sleep(0.02)
            current = (await client.call_tool("read_command_job", {"job_id": key})).data
            cmd_id = current["steps"][0]["job_id"]
            group = (await client.call_tool("read_command_job", {"job_ids": [key, "unknown" * 15, cmd_id]})).data
            assert [item["job_id"] for item in group["jobs"]] == [key, ("unknown" * 15)[:80], cmd_id]
            stopped = (await client.call_tool("stop_command_job", {"job_id": key})).data
            assert stopped["done"] and stopped["outcome"] == "stopped"
            assert stopped["skipped"] == ["after"] and not (root / "late").exists()
            assert (root / "count.txt").read_text() == "x"
            assert (await client.call_tool("read_command_job", {"job_id": cmd_id})).data["status"] == "stopped"
            assert (await client.call_tool("run_workspace_task", body)).data["outcome"] == "stopped"

    asyncio.run(exercise())


def test_invalid_plans_and_terminal_checks(roots):
    store, root = roots
    first = step("one", "open('side-effect','w').close()")

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            for invalid in ([first, first], [first, step("two", "pass", depends_on=["unknown"])],
                            [{**first, "depends_on": ["two"]}, step("two", "pass")],
                            [first, step("two", "pass", timeout_seconds=61)], [first, step("two", "  ")]):
                result = (await client.call_tool("run_workspace_task", {"workspace": "demo", "steps": invalid})).data
                assert result["outcome"] == "invalid_plan" and not (root / "side-effect").exists()
            bad = await client.call_tool("run_workspace_task", {
                "workspace": "demo", "steps": [{**first, "depends": ["typo"]}],
            }, raise_on_error=False)
            assert bad.is_error and not (root / "side-effect").exists()
            original = root / "original.txt"
            original.write_text("before")
            for malformed in (
                {"steps": [{**first, "timeout_seconds": True}]},
                {"file_edits": [{"path": "demo/original.txt", "content": "after", "verison": "missing"}]},
                {"file_edits": [{"path": "demo/original.txt", "edits": [
                    {"old_text": "before", "new_text": "after", "start_lien": 2}]}]},
            ):
                bad = await client.call_tool("run_workspace_task", {
                    "workspace": "demo", "steps": [first], **malformed,
                }, raise_on_error=False)
                assert bad.is_error and not (root / "side-effect").exists() and original.read_text() == "before"
            mixed = [step("precheck", "pass", kind="check"), step("run", "pass")]
            plain = (await client.call_tool("run_workspace_task", {"workspace": "demo", "steps": mixed})).data
            assert plain["ok"] and plain["outcome"] == "completed_unverified"

    asyncio.run(exercise())


def test_stop_while_waiting_for_edit_lock(roots, monkeypatch):
    store, root = roots
    manager = workspace_tasks.TaskManager(store)
    entered = threading.Event()
    original = live.batch_edit_live_files

    def edit(*args, **kwargs):
        entered.set()
        return original(*args, **kwargs)

    monkeypatch.setattr(live, "batch_edit_live_files", edit)
    edits = [{"path": "demo/proof.txt", "content": "new"}]
    steps = [step("verify", "pass", kind="check")]

    async def exercise():
        with live.local_direct_lock(store):
            job = manager.submit("demo", "", steps, edits, False, "")
            assert await asyncio.to_thread(entered.wait, 3)
            with pytest.raises(ValueError, match="another active"):
                manager.submit("demo", "", steps, edits, False, "")
            await job.stop()
        assert (await job.wait(5))["outcome"] == "stopped"
        assert not (root / "proof.txt").exists()
        await manager.shutdown()

    asyncio.run(exercise())


def test_changed_edit_cannot_be_reported_as_verified(roots):
    store, root = roots
    steps = [step("verify", "open('proof.txt', 'w').write('newer')", kind="check")]
    edits = [{"path": "demo/proof.txt", "content": "before"}]

    async def exercise():
        manager = workspace_tasks.TaskManager(store)
        job = manager.submit("demo", "", steps, edits, False, "")
        result = await job.wait(5)
        assert not result["ok"] and result["outcome"] == "edits_changed"
        assert result["edits"]["changed_after_write"] == ["demo/proof.txt"]
        assert (root / "proof.txt").read_text() == "newer"
        await manager.shutdown()

    asyncio.run(exercise())


def test_stop_during_version_check(roots, monkeypatch):
    store, _ = roots
    entered, release = threading.Event(), threading.Event()
    original = live.read_live

    def read(store, path):
        entered.set()
        assert release.wait(5)
        return original(store, path)

    monkeypatch.setattr(live, "read_live", read)

    async def exercise():
        manager = workspace_tasks.TaskManager(store)
        job = manager.submit("demo", "", [step("verify", "pass", kind="check")],
                             [{"path": "demo/check.txt", "content": "new"}], False, "")
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            await job.stop()
            assert job.snapshot()["outcome"] == "stopping"
        finally:
            release.set()
        assert (await job.wait(5))["outcome"] == "stopped"
        await manager.shutdown()

    asyncio.run(exercise())


def test_parallel_execution_timeout_and_resume(roots):
    store, root = roots
    steps = [step("slow", "import time; time.sleep(10)", timeout_seconds=1),
             step("peer", "print('done')", depends_on=[], kind="check"),
             step("blocked", "pass", depends_on=["slow"], kind="check")]

    async def exercise():
        async with Client(oauth_probe.create_probe("fixture-only", workspace_store=store, live=True)) as client:
            first = await client.call_tool("run_workspace_task", {"workspace": "demo", "steps": steps, "wait_seconds": 0})
            result = (await client.call_tool("read_command_job", {"job_id": first.data["job_id"], "wait_seconds": 5})).data
            assert result["outcome"] == "timed_out" and result["failed"] == ["slow"]
            assert result["steps"][1]["status"] == "passed" and result["skipped"] == ["blocked"]

    asyncio.run(exercise())
