"""Dependency-aware, bounded multi-command runs for one live workspace."""

import asyncio
from graphlib import CycleError, TopologicalSorter
import hashlib
import json
import logging
from pathlib import Path
import secrets
import threading
import time

import anyio

import live_workspaces as live
from synthetic_edits import digest
import workspace_commands as commands


MAX_STEPS = 8
MAX_ACTIVE = 2
MAX_RETAINED = 16
_STOP_LIMITER = anyio.CapacityLimiter(commands.MAX_RUNNING_JOBS)
logger = logging.getLogger(__name__)


def _plan(store: Path, workspace: str, directory: str, steps: list[dict], edits: list[dict] | None) -> tuple[dict, tuple]:
    if not 1 <= len(steps) <= MAX_STEPS:
        raise ValueError(f"provide 1 to {MAX_STEPS} steps")
    if edits is not None:
        if not 1 <= len(edits) <= live.MAX_BATCH_FILES:
            raise ValueError("provide 1 to 8 file edits or omit file_edits")
        if any(edit["path"].partition("/")[0] != workspace for edit in edits):
            raise ValueError("all edits must belong to the task workspace")
    plan = {}
    previous = []
    for step in steps:
        name = step["name"].strip()
        if not name or len(name) > 60 or not name.isprintable() or name in plan:
            raise ValueError("step names must be unique printable strings of 1 to 60 characters")
        needs = step.get("depends_on", previous)
        if len(set(needs)) != len(needs) or name in needs:
            raise ValueError(f"{name}: duplicate or self dependency")
        spec = {"name": name, "depends_on": needs, "kind": step.get("kind", "run"),
                "directory": step.get("directory") or directory, "command": step["command"],
                "runner": step.get("runner", "pwsh"), "timeout_seconds": step.get("timeout_seconds", 30)}
        error = commands.validate_command_inputs(
            store, workspace, spec["command"], spec["directory"], spec["timeout_seconds"], spec["runner"],
            max_timeout=commands.MAX_CHECK_TIMEOUT_SECONDS,
        )
        if error:
            raise ValueError(f"{name}: {error}")
        plan[name] = spec
        previous = [name]
    graph = {name: spec["depends_on"] for name, spec in plan.items()}
    for name, needs in graph.items():
        if any(dep not in graph for dep in needs):
            raise ValueError(f"{name}: unknown dependency")
    try:
        order = tuple(TopologicalSorter(graph).static_order())
    except CycleError:
        raise ValueError("cyclic task dependencies") from None
    return plan, order


async def _stop_command(job_id: str):
    await anyio.to_thread.run_sync(commands.stop_command_job, job_id, limiter=_STOP_LIMITER)


def _changed_edits(store: Path, applied: list[dict]) -> list[str]:
    changed = []
    for item in applied:
        try:
            data = live.read_live(store, item["path"])
        except (OSError, ValueError):
            data = None
        if data is None or digest(data) != item["version"]:
            changed.append(item["path"])
    return changed


class WorkspaceTask:
    def __init__(self, store: Path, workspace: str, request_id: str, fingerprint: str, edit_paths: set[str]):
        self.store = store
        self.workspace = workspace
        self.request_id = request_id
        self.fingerprint = fingerprint
        self.edit_paths = edit_paths
        self.job_id = "task-" + secrets.token_hex(12)
        self.started = time.monotonic()
        self.finished = None
        self.worker: asyncio.Task
        self.stop_requested = threading.Event()
        self.outcome = "running"
        self.results: dict[str, dict] = {}
        self.edits = None
        self.error = ""

    def snapshot(self, *, summary=False) -> dict:
        failed = [row for row in self.results.values() if row["status"] in {"failed", "timed_out"}]
        outcome = self.outcome
        if self.finished is None and self.stop_requested.is_set():
            outcome = "stopping"
        response = {
            "job_id": self.job_id, "workspace": self.workspace, "outcome": outcome,
            "status": outcome if outcome in {"running", "stopping", "stopped", "timed_out"} else "completed",
            "ok": outcome in {"verified", "completed_unverified", "preview_only"},
            "done": self.finished is not None,
            "elapsed_seconds": round((self.finished or time.monotonic()) - self.started, 3),
            "passed": sum(row["status"] == "passed" for row in self.results.values()),
            "failed": [row["name"] for row in failed],
            "skipped": [row["name"] for row in self.results.values() if row["status"] == "skipped"],
        }
        if self.error:
            response["failure_summary"] = self.error
        elif failed:
            response["failure_summary"] = failed[0]["name"] + ": " + failed[0].get("failure_summary", failed[0]["status"])
        if not summary:
            rows = [row.copy() for row in self.results.values()]
            if rows:
                commands.trim_check_output(rows)
            response["steps"] = rows
            if self.edits is not None:
                response["edits"] = self.edits
        return response

    async def wait(self, seconds: int) -> dict:
        # A request timeout must not cancel a submitted task or reapply its edits.
        if seconds and not self.worker.done():
            await asyncio.wait({self.worker}, timeout=seconds)
        return self.snapshot()

    async def stop(self):
        if self.finished is not None:
            return
        self.stop_requested.set()
        await asyncio.gather(*(_stop_command(row["job_id"]) for row in self.results.values()
                               if row["status"] == "running" and "job_id" in row))

    async def _step(self, spec: dict):
        row = self.results[spec["name"]]
        row["status"] = "running"

        async def started(job_id: str):
            row["job_id"] = job_id
            if self.stop_requested.is_set():
                await _stop_command(job_id)

        try:
            result = await commands.run_workspace_command_wait_async(
                self.store, self.workspace, spec["command"], spec["directory"], spec["timeout_seconds"],
                spec["runner"], on_started=started, stop_requested=self.stop_requested,
            )
        except Exception:
            logger.exception("Task step could not finish")
            result = {"ok": False, "error": "step execution unavailable"}
        row.update(result)
        if result.get("status") == "completed" and result.get("returncode") == 0 and result.get("ok"):
            row["status"] = "passed"
        elif result.get("status") not in {"timed_out", "stopped"}:
            row["status"] = "failed"
            row.setdefault("failure_summary", result.get("error") or "command failed")

    async def _execute(self, plan: dict, order: tuple):
        limit = asyncio.Semaphore(commands.MAX_CONCURRENT_CHECKS)
        tasks = {}

        async def run_step(name: str):
            row = self.results[name]
            for dep in row["depends_on"]:
                await tasks[dep]
            blocked = [dep for dep in row["depends_on"] if self.results[dep]["status"] != "passed"]
            if blocked:
                row.update(status="skipped", blocked_by=blocked)
                return
            async with limit:
                if self.stop_requested.is_set():
                    row.update(status="skipped", reason="stopped")
                    return
                await self._step(plan[name])

        async with asyncio.TaskGroup() as group:
            for name in order:
                tasks[name] = group.create_task(run_step(name))
        rows = list(self.results.values())
        if self.stop_requested.is_set() or any(row["status"] == "stopped" for row in rows):
            return "stopped"
        if any(row["status"] == "timed_out" for row in rows):
            return "timed_out"
        failures = [row for row in rows if row["status"] == "failed"]
        if failures:
            return "execution_failed" if any(row["kind"] == "run" for row in failures) else "verification_failed"
        prerequisites = {dep for row in rows for dep in row["depends_on"]}
        leaves = [row for row in rows if row["name"] not in prerequisites]
        if all(row["kind"] == "check" and row["status"] == "passed" for row in leaves):
            return "verified"
        return "completed_unverified"

    async def run(self, directory, steps, file_edits, dry_run):
        try:
            try:
                plan, order = await asyncio.to_thread(_plan, self.store, self.workspace, directory, steps, file_edits)
            except ValueError as exc:
                self.outcome = "invalid_plan"
                self.error = str(exc)[:400]
                return
            self.results = {key: {"name": key, "kind": spec["kind"], "depends_on": spec["depends_on"],
                                  "runner": spec["runner"], "status": "pending"} for key, spec in plan.items()}
            if file_edits and not self.stop_requested.is_set():
                self.edits = await asyncio.to_thread(live.batch_edit_live_files, self.store, file_edits,
                                                     dry_run=dry_run, stop_requested=self.stop_requested)
                if self.edits.get("stopped"):
                    self.outcome = "stopped"
                    return
                if not self.edits["ok"]:
                    self.outcome = "rollback_failed" if self.edits.get("rollback_failed") else "edit_failed"
                    self.error = self.edits["failed"][0]["error"]
                    return
            if self.stop_requested.is_set():
                self.outcome = "stopped"
            elif dry_run:
                self.outcome = "preview_only"
            else:
                outcome = await self._execute(plan, order)
                if outcome == "verified" and self.edits:
                    changed = await asyncio.to_thread(_changed_edits, self.store, self.edits["applied"])
                    if changed:
                        self.edits["changed_after_write"] = changed
                        self.error = "Edited files changed or became unreadable during verification"
                        outcome = "edits_changed"
                self.outcome = "stopped" if self.stop_requested.is_set() and outcome == "verified" else outcome
        except Exception:
            logger.exception("Workspace task failed")
            self.outcome = "internal_error"
            self.error = "Task interrupted. Inspect applied edits and step results before retrying."
        finally:
            for row in self.results.values():
                if row["status"] == "pending":
                    row.update(status="skipped", reason=self.outcome)
            self.finished = time.monotonic()


class TaskManager:
    """One bounded registry per MCP application, owned by its event loop."""

    def __init__(self, store: Path):
        self.store = store
        self.jobs: dict[str, WorkspaceTask] = {}
        self.closed = False

    def submit(self, workspace, directory, steps, file_edits, dry_run, request_id) -> WorkspaceTask:
        if self.closed:
            raise ValueError("server shutting down")
        fingerprint = ""
        if request_id:
            if len(request_id) > 120 or not request_id.strip():
                raise ValueError("invalid request_id")
            body = json.dumps([workspace, directory, steps, file_edits, dry_run], sort_keys=True)
            fingerprint = hashlib.sha256(body.encode()).hexdigest()
            for task in self.jobs.values():
                if task.request_id == request_id and task.workspace == workspace:
                    if task.fingerprint != fingerprint:
                        raise ValueError("request_id already used with a different task")
                    return task
        if sum(task.finished is None for task in self.jobs.values()) >= MAX_ACTIVE:
            raise ValueError("two workspace tasks are already running")
        edit_paths = {edit["path"].casefold() for edit in file_edits or []} if not dry_run else set()
        if any(task.finished is None and task.edit_paths & edit_paths for task in self.jobs.values()):
            raise ValueError("another active task is editing one of these files")
        if len(self.jobs) >= MAX_RETAINED:
            oldest = next(key for key, task in self.jobs.items() if task.finished is not None)
            del self.jobs[oldest]
        job = WorkspaceTask(self.store, workspace, request_id, fingerprint, edit_paths)
        self.jobs[job.job_id] = job
        job.worker = asyncio.create_task(job.run(directory, steps, file_edits, dry_run))
        return job

    async def read(self, job_id: str, job_ids: list[str] | None, seconds: int) -> dict:
        if not commands.valid_int_range(seconds, 0, 20):
            raise ValueError("wait_seconds must be between 0 and 20")
        if job_id:
            job = self.jobs.get(job_id)
            if job is None:
                return {"ok": False, "error": "unknown workspace task ID"}
            return await job.wait(seconds)
        if job_ids is not None and not 1 <= len(job_ids) <= commands.MAX_RUNNING_JOBS:
            raise ValueError("provide 1 to 8 job IDs")
        if job_ids is None:
            selected = list(reversed(self.jobs.values()))
            command_ids = None
        else:
            keys = dict.fromkeys(job_ids)
            selected = [self.jobs[key] for key in keys if key in self.jobs]
            command_ids = [key for key in keys if key not in self.jobs]
        if not selected:
            return await commands.summarize_jobs(command_ids, seconds)
        async def wait_for_tasks():
            if seconds:
                await asyncio.wait([job.worker for job in selected], timeout=seconds)

        if command_ids == []:
            await wait_for_tasks()
            rows = []
        else:
            group, _ = await asyncio.gather(commands.summarize_jobs(command_ids, seconds), wait_for_tasks())
            rows = group["jobs"]
        summaries = {job.job_id: job.snapshot(summary=True) for job in selected}
        if job_ids is None:
            return {"jobs": [*rows, *summaries.values()]}
        summaries.update(zip(command_ids, rows))
        return {"jobs": [summaries[key] for key in keys]}

    async def shutdown(self):
        self.closed = True
        jobs = list(self.jobs.values())
        await asyncio.gather(*(job.stop() for job in jobs))
        await asyncio.gather(*(job.worker for job in jobs), return_exceptions=True)
        self.jobs.clear()
