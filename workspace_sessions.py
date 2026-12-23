"""Short-lived, process-isolated Python sessions owned by a single MCP server."""

import asyncio
from dataclasses import dataclass
import json
from pathlib import Path
import secrets
import subprocess
import time

import anyio

import live_workspaces as live
import workspace_commands as commands


MAX_SESSIONS = 3
IDLE_SECONDS = 20 * 60
MAX_CELL_SECONDS = 60
_KERNEL = Path(__file__).with_name("workspace_kernel.py")
_CONTROL_LIMIT = anyio.CapacityLimiter(MAX_SESSIONS)


@dataclass
class _Session:
    workspace: str
    directory: str
    cwd: Path
    process: subprocess.Popen
    handle: int
    number: int = 0
    idle_timer: asyncio.TimerHandle | None = None

    def stop(self):
        live.terminate_process_tree(self.process.pid, job_handle=self.handle, process=self.process)
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=3)
        finally:
            self.process.stdin.close()
            self.process.stdout.close()

    def exchange(self, code: str) -> dict:
        marker = secrets.token_hex(24)
        payload = {"number": self.number, "code": code, "marker": marker}
        self.process.stdin.write(json.dumps(payload).encode("ascii") + b"\n")
        self.process.stdin.flush()
        # The worker writes a fresh delimiter on its own line even after print(end='').
        end = {f"{marker}:{status}\n".encode("ascii"): status for status in ("completed", "error")}
        capture = commands.StreamCapture()
        pending = b""
        while True:
            chunk = self.process.stdout.readline(8192)
            if not chunk:
                raise EOFError("worker exited")
            if chunk in end:
                capture.append(pending.removesuffix(b"\n"))
                break
            capture.append(pending)
            pending = chunk
        capture.finish()
        text, truncated, redactions = capture.render()
        return {"ok": end[chunk] == "completed", "status": end[chunk], "output": text,
                "truncated": truncated, "redactions": redactions, "cell": self.number}


async def _stop_worker(session: _Session):
    # Never queue a kill behind the cell I/O that depends on it to finish.
    await anyio.to_thread.run_sync(session.stop, limiter=_CONTROL_LIMIT)


def _spawn(workspace: str, directory: str, cwd: Path) -> _Session:
    python = commands._resolve_python_exe(cwd, commands.WORKSPACES[workspace])
    process = subprocess.Popen(
        [str(python), "-I", "-B", "-u", "-X", "utf8", str(_KERNEL)],
        cwd=cwd, env=commands._build_command_env(), creationflags=live.CREATE_NO_WINDOW,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    handle = live._create_and_assign_job_object(process)
    if not handle:
        process.kill()
        process.wait()
        process.stdin.close()
        process.stdout.close()
        raise RuntimeError("could not attach the Python session to a Windows job")
    return _Session(workspace, directory, cwd, process, handle)


class PythonSessions:
    """Registry operations run on the server event loop. Only subprocess I/O uses threads."""

    def __init__(self, store: Path):
        self.store = store
        self.sessions: dict[str, _Session] = {}
        self.starting = 0
        self.closed = False

    async def _close(self, key: str):
        session = self.sessions.pop(key, None)
        if session:
            if session.idle_timer:
                session.idle_timer.cancel()
            await asyncio.shield(_stop_worker(session))

    async def shutdown(self):
        self.closed = True
        await asyncio.gather(*(self._close(key) for key in list(self.sessions)))

    async def _start(self, workspace: str, directory: str, cwd: Path) -> _Session:
        if self.closed or len(self.sessions) + self.starting >= MAX_SESSIONS:
            raise ValueError("session pool unavailable or full, close an idle session first")
        self.starting += 1
        launch = asyncio.create_task(asyncio.to_thread(_spawn, workspace, directory, cwd))
        try:
            try:
                session = await asyncio.shield(launch)
            except asyncio.CancelledError:
                def stop_late(task):
                    if not task.cancelled() and task.exception() is None:
                        asyncio.create_task(_stop_worker(task.result()))
                launch.add_done_callback(stop_late)
                raise
            if self.closed:
                await _stop_worker(session)
                raise ValueError("service is shutting down")
            return session
        finally:
            self.starting -= 1

    async def invoke(self, workspace: str, action: str, code: str = "", session_id: str = "",
                     directory: str = "", timeout_seconds: int = 20) -> dict:
        if action not in {"start", "run", "close"}:
            raise ValueError("choose start, run or close")
        if action == "start" and session_id:
            raise ValueError("start creates a new ID, use run to continue")
        directory = live.normalize_rel_dir(directory)
        if action != "start":
            session = self.sessions.get(session_id)
            if session is None or session.workspace != workspace or (directory and directory != session.directory):
                raise ValueError("unknown, expired or out-of-scope Python session")
            if action == "close":
                if code:
                    raise ValueError("close does not accept code")
                await self._close(session_id)
                return {"ok": True, "status": "closed", "session_id": session_id, "active": False}
            if session.idle_timer is None:
                return {"ok": False, "status": "busy", "session_id": session_id, "active": True}
            directory = session.directory
        if not code.strip() or len(code) > commands.MAX_COMMAND_CHARS:
            raise ValueError("provide Python source of 1 to 16000 characters")
        if not commands.valid_int_range(timeout_seconds, 1, MAX_CELL_SECONDS):
            raise ValueError("timeout_seconds must be between 1 and 60")
        cwd = await asyncio.to_thread(commands.resolve_command_cwd, self.store, workspace, directory)
        if action == "start":
            session_id = "py-" + secrets.token_hex(16)
            session = await self._start(workspace, directory, cwd)
            self.sessions[session_id] = session
        else:
            if self.sessions.get(session_id) is not session or session.cwd != cwd:
                raise ValueError("session closed or directory changed")
            if session.idle_timer is None:
                return {"ok": False, "status": "busy", "session_id": session_id, "active": True}
            session.idle_timer.cancel()
            session.idle_timer = None
        session.number += 1
        started = time.monotonic()
        _, digest = commands._command_preview(code)
        audit = {"event": "python_cell", "workspace": workspace, "directory": directory,
                 "cell": session.number, "command_sha256": digest, "status": "cancelled"}
        result = {"ok": False, "status": "cancelled"}
        try:
            result = await asyncio.wait_for(asyncio.to_thread(session.exchange, code), timeout_seconds)
            if self.sessions.get(session_id) is not session:
                result = {"ok": False, "status": "closed"}
            else:
                session.idle_timer = asyncio.get_running_loop().call_later(
                    IDLE_SECONDS, lambda: asyncio.create_task(self._close(session_id)),
                )
        except (asyncio.TimeoutError, EOFError, OSError, ValueError) as exc:
            status = "timed_out" if isinstance(exc, asyncio.TimeoutError) else "worker_exited"
            if session_id not in self.sessions:
                status = "closed"
            await self._close(session_id)
            result = {"ok": False, "status": status}
        except BaseException:
            await self._close(session_id)
            raise
        finally:
            audit["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
            audit["status"] = result["status"]
            await asyncio.to_thread(commands._write_command_audit, self.store, audit)
        return {**result, "session_id": session_id, "active": session_id in self.sessions,
                "idle_timeout_seconds": IDLE_SECONDS, "duration_ms": audit["duration_ms"]}
