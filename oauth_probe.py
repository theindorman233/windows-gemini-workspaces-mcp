import argparse
import asyncio
from collections import OrderedDict
import faulthandler
import hashlib
import logging
import os
import secrets
import sys
import time
import weakref
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import anyio
import httpx2
from cryptography.fernet import Fernet
from fastmcp import FastMCP
from fastmcp.server.auth.auth import AccessToken, TokenVerificationError
from fastmcp.server.auth.jwt_issuer import derive_jwt_key
from fastmcp.server.auth.providers.github import (
    GitHubProvider,
    GitHubTokenVerifier,
    _is_transient as _github_is_transient,
)
from fastmcp.server.middleware import Middleware, MiddlewareContext
from key_value.aio.protocols import AsyncKeyValue
from key_value.aio.stores.filetree import (
    FileTreeStore,
    FileTreeV1CollectionSanitizationStrategy,
    FileTreeV1KeySanitizationStrategy,
)
from key_value.aio.stores.memory import MemoryStore
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper
from mcp.server.auth.provider import RegistrationError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import Field, StrictBool, StrictInt, with_config
from starlette.middleware import Middleware as ASGIMiddleware
from starlette.responses import JSONResponse
from typing_extensions import NotRequired, TypedDict

import synthetic_edits
import workspace_commands
import workspace_docs
import workspace_files
import workspace_outline
import workspace_sessions
import workspace_symbols
import workspace_tables
import workspace_tasks
import live_workspaces


# When the server is launched detached it owns no console, so stdout/stderr have no
# valid destination and every log line would be dropped. Reopen both onto the file
# named by MCP_LOG_FILE before FastMCP installs its own handlers.
LOG_FILE = os.environ.get("MCP_LOG_FILE", "").strip()
if LOG_FILE:
    try:
        log_stream = open(LOG_FILE, "a", buffering=1, encoding="utf-8", errors="replace")
        sys.stdout = log_stream
        sys.stderr = log_stream
        try:
            faulthandler.enable(file=log_stream, all_threads=True)
        except Exception:
            pass
    except OSError:
        pass


PLACEHOLDER_VALUES = frozenset({
    "123456789",
    "example-github-oauth-client-id",
    "your_github_oauth_client_id",
    "https://your-node.ts.net",
    "https://mcp.example.com",
})
DEFAULT_MAX_REGISTERED_CLIENTS = 32


def _read_required_setting(env_var: str, fallback: str = "") -> str:
    value = os.environ.get(env_var, fallback).strip().rstrip("/")
    if not value or value in PLACEHOLDER_VALUES:
        raise ValueError(f"{env_var} must be configured with a real non-placeholder value")
    return value


PUBLIC_BASE = os.environ.get("MCP_PUBLIC_BASE", "").strip().rstrip("/")
PUBLIC_HOST = urlsplit(PUBLIC_BASE).hostname if PUBLIC_BASE else None
CLIENT_ID = os.environ.get("MCP_GITHUB_CLIENT_ID", "").strip()
OWNER_ID = os.environ.get("MCP_GITHUB_OWNER_ID", "").strip()
GOOGLE_CALLBACKS = [
    f"https://oauth-redirect{environment}.googleusercontent.com/{route}/*"
    for environment in ("", "-sandbox", "-test")
    for route in ("r", "a")
]
logger = logging.getLogger(__name__)


class _BenignWinResetFilter(logging.Filter):
    """Drop benign Windows WinError 10054 tracebacks from ProactorBasePipeTransport cleanup."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name != "asyncio":
            return True
        exc = record.exc_info[1] if isinstance(record.exc_info, tuple) and len(record.exc_info) >= 2 else None
        if isinstance(exc, ConnectionResetError) and getattr(exc, "winerror", None) == 10054:
            msg = record.getMessage()
            if "_call_connection_lost" in msg or "ProactorBasePipeTransport" in msg:
                return False
        return True


def _install_asyncio_noise_filter() -> None:
    asyncio_logger = logging.getLogger("asyncio")
    if not any(isinstance(f, _BenignWinResetFilter) for f in asyncio_logger.filters):
        asyncio_logger.addFilter(_BenignWinResetFilter())


def _is_dcr_allowed() -> bool:
    raw = os.environ.get("MCP_ALLOW_DCR", "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _max_registered_clients() -> int:
    raw = os.environ.get("MCP_MAX_REGISTERED_CLIENTS", str(DEFAULT_MAX_REGISTERED_CLIENTS)).strip()
    if not raw:
        return DEFAULT_MAX_REGISTERED_CLIENTS
    try:
        return max(0, int(raw))
    except ValueError:
        logger.warning("Invalid MCP_MAX_REGISTERED_CLIENTS=%r; falling back to %d", raw, DEFAULT_MAX_REGISTERED_CLIENTS)
        return DEFAULT_MAX_REGISTERED_CLIENTS


class WorkspaceRange(TypedDict):
    path: Annotated[str, Field(description="Workspace-relative forward-slash text file path ('workspace/rel').")]
    start_line: Annotated[int, Field(description="Inclusive 1-based start line number (or negative tail offset).")]
    end_line: Annotated[int, Field(description="Inclusive 1-based end line number (at most 500 lines per range).")]
    start_column: NotRequired[Annotated[int, Field(description="Optional 1-based character column offset on start_line for continuing truncated reads via 'next'.")]]


class Replacement(TypedDict):
    old_text: Annotated[str, Field(description="Exact existing substring to replace; must match uniquely in scope unless replace_all=True.")]
    new_text: Annotated[str, Field(description="Replacement UTF-8 text for old_text.")]
    start_line: NotRequired[Annotated[int, Field(description="Optional 1-based inclusive start line to scope matching.")]]
    end_line: NotRequired[Annotated[int, Field(description="Optional 1-based inclusive end line to scope matching.")]]
    replace_all: NotRequired[Annotated[bool, Field(description="Set True to replace every occurrence within scope (default False).")] ]
    line_hash: NotRequired[Annotated[str, Field(description="Optional line hash tag ('2hex' with start_line, or 'line:2hex') from read_workspace_ranges(include_line_hashes=True) to guard against drift.")]]


class BatchFileEdit(TypedDict):
    path: Annotated[str, Field(description="Target UTF-8 file path in 'workspace/rel' forward-slash format.")]
    edits: NotRequired[Annotated[list[Replacement], Field(description="1 to 12 exact replacements on an existing file (mutually exclusive with content).")]]
    content: NotRequired[Annotated[str, Field(description="Complete UTF-8 file content to create or overwrite (mutually exclusive with edits).")]]
    version: NotRequired[Annotated[str, Field(description="Optional expected SHA-256 version (or 'missing' when creating a new file).")]]


class CheckCommand(TypedDict):
    name: Annotated[str, Field(description="Short check label (e.g. 'pytest', 'ruff', 'typecheck').")]
    command: Annotated[str, Field(description="Command or Python snippet to run.")]
    directory: NotRequired[Annotated[str, Field(description="Optional forward-slash relative directory override inside workspace.")]]
    runner: NotRequired[Annotated[Literal["pwsh", "python", "node"], Field(description="Runner: pwsh (default), python or node.")]]
    timeout_seconds: NotRequired[Annotated[int, Field(description="Optional per-check timeout in seconds, 1 to 60.")]]


@with_config(extra="forbid", strict=True)
class TaskReplacement(Replacement):
    """Reject misspelled edit constraints before any task side effects."""


@with_config(extra="forbid", strict=True)
class TaskFileEdit(TypedDict):
    path: Annotated[str, Field(description="File in this workspace, using workspace/rel syntax.")]
    edits: NotRequired[list[TaskReplacement]]
    content: NotRequired[str]
    version: NotRequired[Annotated[str, Field(description="Expected version, or missing for create-only.")]]


@with_config(extra="forbid", strict=True)
class TaskStep(CheckCommand):
    kind: NotRequired[Annotated[Literal["run", "check"], Field(description="Default run. Mark actual validation commands as check. Fail checks with nonzero exit.")]]
    depends_on: NotRequired[Annotated[list[str], Field(description="Names of required successful steps. Omit to follow previous step, [] for independent work.")]]


GitOperation = Literal["status", "log", "diff", "diff_staged", "diff_stat", "show", "branch", "worktree", "blame"]
SearchOutputMode = Literal["content", "files_with_matches", "count"]
CommandRunner = Literal["pwsh", "python", "node"]
AstLanguage = Literal[
    "python", "javascript", "typescript", "tsx", "go", "rust", "java", "kotlin",
    "c", "cpp", "csharp", "php", "ruby", "bash", "yaml", "json", "html", "css",
]


def _tool_annotations(title: str, *, read_only: bool, destructive: bool, idempotent: bool, open_world: bool = False) -> dict:
    return {
        "title": title,
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    }


DEFAULT_MAX_CONCURRENT_BLOCKING = 16
_BLOCKING_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, tuple[int, anyio.Semaphore]] = (
    weakref.WeakKeyDictionary()
)


def _max_concurrent_blocking() -> int:
    raw = os.environ.get("MCP_MAX_CONCURRENT_BLOCKING", str(DEFAULT_MAX_CONCURRENT_BLOCKING)).strip()
    if not raw:
        return DEFAULT_MAX_CONCURRENT_BLOCKING
    try:
        return max(1, min(128, int(raw)))
    except ValueError:
        logger.warning(
            "Invalid MCP_MAX_CONCURRENT_BLOCKING=%r; falling back to %d",
            raw,
            DEFAULT_MAX_CONCURRENT_BLOCKING,
        )
        return DEFAULT_MAX_CONCURRENT_BLOCKING


def _get_blocking_semaphore() -> anyio.Semaphore:
    limit = _max_concurrent_blocking()
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return anyio.Semaphore(limit)
    cached = _BLOCKING_SEMAPHORES.get(loop)
    if cached is None or cached[0] != limit:
        sem = anyio.Semaphore(limit)
        _BLOCKING_SEMAPHORES[loop] = (limit, sem)
        return sem
    return cached[1]


async def _run_blocking(func, *args, **kwargs):
    """Run blocking local I/O or subprocess work in a worker thread with bounded concurrency."""
    async with _get_blocking_semaphore():
        if kwargs:
            return await anyio.to_thread.run_sync(lambda: func(*args, **kwargs), abandon_on_cancel=True)
        return await anyio.to_thread.run_sync(func, *args, abandon_on_cancel=True)


def _batch_result(result: dict) -> dict:
    """Keep the original edit-only ok flag. Report the requested operation as a whole first."""
    verification = result.get("verify")
    failure = ""
    if result.get("rollback_failed"):
        outcome = "rollback_failed"
        failure = result["rollback_failed"][0]["error"]
    elif not result["ok"]:
        if result.get("rolled_back"):
            outcome = "rolled_back"
        elif result["dry_run"]:
            outcome = "preview_failed"
        elif any(not item.get("unchanged") for item in result["applied"]):
            outcome = "partially_applied"
        else:
            outcome = "edit_failed"
        failure = result["failed"][0]["error"] if result["failed"] else "No edits applied"
    elif result["dry_run"]:
        outcome = "preview_only"
    elif verification is None:
        outcome = "applied_unverified"
    elif verification.get("ok") and verification.get("status") == "completed" and verification.get("returncode") == 0:
        outcome = "verified"
    else:
        outcome = "verification_timed_out" if verification.get("status") == "timed_out" else "verification_failed"
        for field in ("error", "failure_summary", "stderr", "stdout"):
            failure = (verification.get(field) or "").strip()
            if failure:
                break
        if not failure:
            failure = f"Verification did not pass (exit code {verification.get('returncode')})"
    summary = {"overall_ok": outcome in {"preview_only", "applied_unverified", "verified"}, "outcome": outcome}
    if failure:
        summary["failure_summary"] = failure.strip()[:400]
    return {**summary, **result}


class _OperationalLogMiddleware(Middleware):
    """Log desensitized MCP request metadata (tool name, outcome, elapsed ms) without payloads."""

    async def on_initialize(self, context: MiddlewareContext, call_next):
        t0 = time.perf_counter()
        result = await call_next(context)
        logger.info("MCP initialize elapsed_ms=%.1f", (time.perf_counter() - t0) * 1000)
        return result

    async def on_list_tools(self, context: MiddlewareContext, call_next):
        t0 = time.perf_counter()
        tools = await call_next(context)
        logger.info("MCP tools/list count=%d elapsed_ms=%.1f", len(tools), (time.perf_counter() - t0) * 1000)
        return tools

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        name = context.message.name
        t0 = time.perf_counter()
        status = "ok"
        logger.info("MCP tools/call start tool=%s", name)
        try:
            return await call_next(context)
        except anyio.get_cancelled_exc_class():
            status = "cancelled"
            raise
        except BaseException:
            status = "error"
            raise
        finally:
            logger.info("MCP tools/call done tool=%s status=%s elapsed_ms=%.1f", name, status, (time.perf_counter() - t0) * 1000)


class _SafeAccessLogMiddleware:
    """ASGI access logger that logs method, path, status, and latency without query strings or headers."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        t0 = time.perf_counter()
        status_code = 500

        async def send_wrapper(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            logger.info(
                "HTTP %s %s status=%d elapsed_ms=%.1f",
                scope.get("method", "?"),
                scope.get("path", "/"),
                status_code,
                (time.perf_counter() - t0) * 1000,
            )


DEFAULT_LIVE_TOKEN_GRACE_TTL_SECONDS = 21600
DEFAULT_GRACE_PROBE_COOLDOWN_SECONDS = 45
MAX_GRACE_CACHE_ENTRIES = 64
_CONTROL_THREAD_LIMITER = anyio.CapacityLimiter(4)


def _live_token_grace_ttl() -> int:
    raw = os.environ.get("MCP_TOKEN_GRACE_TTL_SECONDS", str(DEFAULT_LIVE_TOKEN_GRACE_TTL_SECONDS)).strip()
    if not raw:
        return DEFAULT_LIVE_TOKEN_GRACE_TTL_SECONDS
    try:
        return max(0, min(86400, int(raw)))
    except ValueError:
        logger.warning(
            "Invalid MCP_TOKEN_GRACE_TTL_SECONDS=%r; falling back to %d",
            raw,
            DEFAULT_LIVE_TOKEN_GRACE_TTL_SECONDS,
        )
        return DEFAULT_LIVE_TOKEN_GRACE_TTL_SECONDS


class OwnerGitHubTokenVerifier(GitHubTokenVerifier):
    """Skips /user/repos when scopes are empty, retries once on transport errors,
    and supports a bounded transient-error grace cache with probe backoff for the pinned owner."""

    def __init__(
        self,
        *,
        required_scopes: list[str] | None = None,
        timeout_seconds: int = 10,
        cache_ttl_seconds: int | None = None,
        max_cache_size: int | None = None,
        http_client: httpx2.AsyncClient | None = None,
        grace_ttl_seconds: int = 0,
        grace_probe_cooldown_seconds: float = DEFAULT_GRACE_PROBE_COOLDOWN_SECONDS,
    ):
        super().__init__(
            required_scopes=required_scopes,
            timeout_seconds=timeout_seconds,
            cache_ttl_seconds=cache_ttl_seconds,
            max_cache_size=max_cache_size,
            http_client=http_client,
        )
        self._grace_ttl_seconds = max(0, int(grace_ttl_seconds))
        self._grace_probe_cooldown = max(0.0, float(grace_probe_cooldown_seconds))
        self._grace_cache: OrderedDict[str, tuple[float, AccessToken]] = OrderedDict()
        self._grace_backoff_until: dict[str, float] = {}

    @staticmethod
    def _token_key(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8", errors="replace")).hexdigest()

    def _grace_evict(self, token_key: str) -> None:
        self._grace_cache.pop(token_key, None)
        self._grace_backoff_until.pop(token_key, None)

    def _grace_get(self, token_key: str) -> AccessToken | None:
        if self._grace_ttl_seconds <= 0:
            return None
        entry = self._grace_cache.get(token_key)
        if entry is None:
            return None
        stored_at, access_token = entry
        if (time.monotonic() - stored_at) > self._grace_ttl_seconds:
            self._grace_evict(token_key)
            return None
        expected_owner = os.environ.get("MCP_GITHUB_OWNER_ID", OWNER_ID).strip()
        if not expected_owner or expected_owner in PLACEHOLDER_VALUES:
            logger.warning("Rejected bearer access token: MCP_GITHUB_OWNER_ID is missing or placeholder")
            return None
        if access_token.subject != expected_owner:
            self._grace_evict(token_key)
            return None
        self._grace_cache.move_to_end(token_key)
        return access_token.model_copy(deep=True)

    def _grace_set(self, token_key: str, access_token: AccessToken) -> None:
        if self._grace_ttl_seconds <= 0:
            return
        expected_owner = os.environ.get("MCP_GITHUB_OWNER_ID", OWNER_ID).strip() or OWNER_ID
        if access_token.subject != expected_owner:
            return
        self._grace_cache[token_key] = (time.monotonic(), access_token.model_copy(deep=True))
        self._grace_cache.move_to_end(token_key)
        self._grace_backoff_until.pop(token_key, None)
        while len(self._grace_cache) > MAX_GRACE_CACHE_ENTRIES:
            oldest_key, _ = self._grace_cache.popitem(last=False)
            self._grace_backoff_until.pop(oldest_key, None)

    def _serve_grace_with_backoff(self, token_key: str, reason: str) -> AccessToken | None:
        grace = self._grace_get(token_key)
        if grace is None:
            return None
        if self._grace_probe_cooldown > 0:
            self._grace_backoff_until[token_key] = time.monotonic() + self._grace_probe_cooldown
        logger.warning("GitHub verification %s; serving owner grace cache", reason)
        return grace

    async def _fetch_user(self, headers: dict[str, str]) -> httpx2.Response:
        if self._http_client is not None:
            try:
                return await self._http_client.get("https://api.github.com/user", headers=headers)
            except httpx2.RequestError as first_err:
                logger.warning("Shared GitHub HTTP client failed (%s); retrying with fresh client", first_err)
        async with httpx2.AsyncClient(timeout=self.timeout_seconds) as fresh_client:
            return await fresh_client.get("https://api.github.com/user", headers=headers)

    async def verify_token(self, token: str) -> AccessToken | None:
        if self.required_scopes:
            return await super().verify_token(token)
        is_cached, cached_result = self._cache.get(token)
        if is_cached:
            return cached_result
        token_key = self._token_key(token)
        # During an active upstream outage, avoid repeating multi-second stalls on every request.
        backoff_until = self._grace_backoff_until.get(token_key, 0.0)
        if backoff_until > time.monotonic():
            grace = self._grace_get(token_key)
            if grace is not None:
                return grace
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "FastMCP-GitHub-OAuth",
        }
        try:
            response = await self._fetch_user(headers)
        except httpx2.RequestError as exc:
            grace = self._serve_grace_with_backoff(token_key, f"transport error ({exc})")
            if grace is not None:
                return grace
            logger.warning("GitHub token verification unavailable: %s", exc)
            raise TokenVerificationError("GitHub token verification unavailable due to a transport error") from exc

        if response.status_code != 200 and not _github_is_transient(response):
            self._grace_evict(token_key)
            return None

        if response.status_code != 200:
            grace = self._serve_grace_with_backoff(token_key, f"transient HTTP {response.status_code}")
            if grace is not None:
                return grace
            logger.warning("GitHub token verification unavailable: HTTP %d", response.status_code)
            raise TokenVerificationError(f"GitHub token verification unavailable: HTTP {response.status_code}")

        try:
            user_data = response.json()
            user_id = user_data["id"]
        except (ValueError, TypeError, KeyError) as exc:
            grace = self._serve_grace_with_backoff(token_key, f"invalid payload ({exc})")
            if grace is not None:
                return grace
            logger.warning("GitHub token verification returned invalid user data: %s", exc)
            raise TokenVerificationError("GitHub token verification returned an invalid user response") from exc

        oauth_scopes_header = response.headers.get("x-oauth-scopes", "").strip()
        token_scopes = [s.strip() for s in oauth_scopes_header.split(",") if s.strip()] if oauth_scopes_header else ["user"]
        result = AccessToken(
            token=token,
            client_id=str(user_id),
            scopes=token_scopes,
            expires_at=None,
            subject=str(user_id),
            claims={
                "sub": str(user_id),
                "login": user_data.get("login"),
                "name": user_data.get("name"),
                "email": user_data.get("email"),
                "avatar_url": user_data.get("avatar_url"),
                "github_user_data": user_data,
            },
        )
        self._cache.set(token, result)
        self._grace_set(token_key, result)
        return result


class OwnerGitHubProvider(GitHubProvider):
    def __init__(self, *args, grace_ttl_seconds: int = 0, **kwargs):
        super().__init__(*args, **kwargs)
        existing = self._token_validator
        cache = getattr(existing, "_cache", None)
        self._token_validator = OwnerGitHubTokenVerifier(
            required_scopes=list(existing.required_scopes or []),
            timeout_seconds=getattr(existing, "timeout_seconds", 10),
            cache_ttl_seconds=getattr(cache, "_ttl", None) if cache is not None else None,
            max_cache_size=getattr(cache, "_max_size", None) if cache is not None else None,
            http_client=getattr(existing, "_http_client", None),
            grace_ttl_seconds=grace_ttl_seconds,
        )
    @asynccontextmanager
    async def _acquire_token_lock(self, token: str):
        locks = getattr(self, "_token_verify_locks", None)
        if locks is None:
            locks = {}
            self._token_verify_locks = locks
        key = hashlib.sha256(token.encode("utf-8", errors="replace")).hexdigest()
        entry = locks.get(key)
        if entry is None:
            entry = [anyio.Lock(), 0]
            locks[key] = entry
        entry[1] += 1
        try:
            async with entry[0]:
                yield
        finally:
            entry[1] -= 1
            if entry[1] == 0:
                locks.pop(key, None)
    async def _count_registered_clients(self) -> int:
        collection = self._client_store._default_collection
        storage = getattr(self._client_storage, "key_value", self._client_storage)
        if hasattr(storage, "keys"):
            return len(await storage.keys(collection=collection))
        if isinstance(storage, FileTreeStore):
            sanitized = storage._sanitize_collection(collection)
            col_dir = Path(storage._data_directory) / sanitized
            if not col_dir.exists():
                return 0
            return sum(1 for entry in col_dir.iterdir() if entry.is_file())
        return len(getattr(self, "_registered_client_ids", set()))

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not _is_dcr_allowed():
            logger.warning("OAuth registration rejected: dynamic client registration is disabled (MCP_ALLOW_DCR)")
            raise RegistrationError("invalid_client_metadata", "Dynamic client registration is disabled.")
        existing = await self._client_store.get(key=client_info.client_id) if client_info.client_id else None
        if existing is None:
            max_clients = _max_registered_clients()
            current_count = await self._count_registered_clients()
            if current_count >= max_clients:
                logger.warning(
                    "OAuth registration rejected: registered client limit reached (%d/%d)",
                    current_count,
                    max_clients,
                )
                raise RegistrationError(
                    "invalid_client_metadata",
                    f"Maximum registered OAuth clients ({max_clients}) reached.",
                )
        try:
            await super().register_client(client_info)
        except RegistrationError as error:
            hosts = sorted({uri.host for uri in client_info.redirect_uris or [] if uri.host})
            logger.warning("OAuth registration rejected: %s; redirect hosts=%s", error.error, hosts[:10])
            raise
        if client_info.client_id:
            tracked = getattr(self, "_registered_client_ids", None)
            if tracked is None:
                tracked = set()
                self._registered_client_ids = tracked
            tracked.add(client_info.client_id)

    async def load_access_token(self, token: str) -> AccessToken | None:
        try:
            issuer = self.jwt_issuer
        except RuntimeError:
            issuer = None
        if issuer is not None:
            try:
                issuer.verify_token(token)
            except Exception:
                logger.warning("Rejected bearer access token: verification failed or expired")
                return None
        async with self._acquire_token_lock(token):
            verified = await super().load_access_token(token)
        if verified is None:
            logger.warning("Rejected bearer access token: verification failed or expired")
            return None
        expected_owner = os.environ.get("MCP_GITHUB_OWNER_ID", OWNER_ID).strip() or OWNER_ID
        if verified.subject != expected_owner:
            logger.warning("Rejected bearer access token for unexpected subject=%s", verified.subject)
            return None
        return verified


LIVE_ACCESS_TOKEN_EXPIRY_SECONDS = 30 * 86400
LIVE_FALLBACK_REFRESH_EXPIRY_SECONDS = 180 * 86400
DEFAULT_LIVE_TOKEN_CACHE_TTL_SECONDS = 3600


def _live_token_cache_ttl() -> int:
    raw = os.environ.get("MCP_TOKEN_CACHE_TTL_SECONDS", str(DEFAULT_LIVE_TOKEN_CACHE_TTL_SECONDS)).strip()
    if not raw:
        return DEFAULT_LIVE_TOKEN_CACHE_TTL_SECONDS
    try:
        return max(60, min(28800, int(raw)))
    except ValueError:
        logger.warning(
            "Invalid MCP_TOKEN_CACHE_TTL_SECONDS=%r; falling back to %d",
            raw,
            DEFAULT_LIVE_TOKEN_CACHE_TTL_SECONDS,
        )
        return DEFAULT_LIVE_TOKEN_CACHE_TTL_SECONDS


def _workspace_roots_hint() -> str:
    pairs = ", ".join(f"{ws}={root}" for ws, root in workspace_files.WORKSPACES.items())
    return f"Configured local Windows workspaces: {pairs}."


def build_live_oauth_storage(workspace_store: Path, client_secret: str) -> tuple[AsyncKeyValue, bytes]:
    """Create an encrypted on-disk OAuth store and deterministic JWT key for live restarts."""
    oauth_dir = workspace_store / "oauth-proxy"
    oauth_dir.mkdir(parents=True, exist_ok=True)
    jwt_signing_key = derive_jwt_key(high_entropy_material=client_secret, salt="fastmcp-jwt-signing-key")
    storage_key = derive_jwt_key(high_entropy_material=client_secret, salt="fastmcp-storage-encryption-key")
    file_store = FileTreeStore(
        data_directory=oauth_dir,
        key_sanitization_strategy=FileTreeV1KeySanitizationStrategy(oauth_dir),
        collection_sanitization_strategy=FileTreeV1CollectionSanitizationStrategy(oauth_dir),
    )
    encrypted_store = FernetEncryptionWrapper(
        key_value=file_store,
        fernet=Fernet(key=storage_key),
        raise_on_decryption_error=False,
    )
    return encrypted_store, jwt_signing_key


def create_probe(client_secret: str, *, synthetic_read: bool = False, edit_workspace: Path | None = None,
                 workspace_store: Path | None = None, live: bool = False) -> FastMCP:
    if not client_secret:
        raise ValueError("GitHub OAuth client secret is required")
    if live and workspace_store is not None:
        client_storage, jwt_signing_key = build_live_oauth_storage(workspace_store, client_secret)
        access_expiry = LIVE_ACCESS_TOKEN_EXPIRY_SECONDS
        refresh_expiry = LIVE_FALLBACK_REFRESH_EXPIRY_SECONDS
        expiry_threshold = 300
        cache_ttl: int | None = _live_token_cache_ttl()
        grace_ttl = _live_token_grace_ttl()
    else:
        client_storage = MemoryStore(max_entries_per_collection=256)
        jwt_signing_key = secrets.token_urlsafe(48)
        access_expiry = 600
        refresh_expiry = 3600
        expiry_threshold = 0
        cache_ttl = None
        grace_ttl = 0
    public_base = _read_required_setting("MCP_PUBLIC_BASE", PUBLIC_BASE)
    client_id = _read_required_setting("MCP_GITHUB_CLIENT_ID", CLIENT_ID)
    _read_required_setting("MCP_GITHUB_OWNER_ID", OWNER_ID)
    provider = OwnerGitHubProvider(
        client_id=client_id,
        client_secret=client_secret,
        base_url=public_base,
        redirect_path="/auth/callback",
        allowed_client_redirect_uris=GOOGLE_CALLBACKS,
        required_scopes=[],
        require_authorization_consent=True,
        client_storage=client_storage,
        jwt_signing_key=jwt_signing_key,
        fastmcp_access_token_expiry_seconds=access_expiry,
        fallback_refresh_token_expiry_seconds=refresh_expiry,
        token_expiry_threshold_seconds=expiry_threshold,
        cache_ttl_seconds=cache_ttl,
        grace_ttl_seconds=grace_ttl,
        enable_cimd=False,
    )

    sessions = workspace_sessions.PythonSessions(workspace_store) if live and workspace_store is not None else None
    tasks = workspace_tasks.TaskManager(workspace_store) if live and workspace_store is not None else None

    @asynccontextmanager
    async def _provider_lifespan(_app):
        verifier = getattr(provider, "_token_validator", None)
        created_client = None
        if verifier is not None and getattr(verifier, "_http_client", None) is None:
            # limits must be passed to AsyncHTTPTransport; AsyncClient ignores limits when transport is explicit.
            created_client = httpx2.AsyncClient(
                timeout=getattr(verifier, "timeout_seconds", 10),
                transport=httpx2.AsyncHTTPTransport(
                    retries=1,
                    limits=httpx2.Limits(keepalive_expiry=30.0),
                ),
            )
            verifier._http_client = created_client
        if live and workspace_store is not None:
            workspace_commands.cleanup_stale_spills(workspace_store)
            sessions.closed = False
            tasks.closed = False
        try:
            yield {}
        finally:
            try:
                if live and workspace_store is not None:
                    try:
                        await asyncio.gather(tasks.shutdown(), sessions.shutdown())
                    finally:
                        workspace_commands.shutdown_all_jobs()
            except Exception:
                logger.exception("Error while shutting down active command jobs")
            finally:
                if created_client is not None:
                    if verifier is not None and verifier._http_client is created_client:
                        verifier._http_client = None
                    await created_client.aclose()

    name = ("Windows Gemini Workspaces Live" if live else "Windows Gemini Workspaces") if workspace_store is not None else "Windows Gemini OAuth Probe"
    ws_hint = _workspace_roots_hint()
    instructions = (
        f"Local Windows workspace harness. {ws_hint} "
        "Whenever the user references these Windows directories, local files, git repos, Office/PDF docs, datasets, or local scripts, "
        "use dedicated tools directly. Batch known paths into read_workspace_ranges. For unfamiliar code use "
        "list_workspace_dir with preview_glob and optional query/include_git in one call. When table fields are known, "
        "query_workspace_tables directly with SQL. Combine edits and tests via batch_edit_workspace_files and check outcome. "
        "Use list_workspace_dir with include_project for environment and test discovery. Use run_workspace_checks "
        "for independent checks, runner=python for Python and runner=node for JavaScript. "
        "Use run_workspace_task for dependent commands and multi-step verification, then poll its job_id instead of resubmitting. "
        "Group independent read-only calls in one turn. Use query_workspace_symbol for code navigation, "
        "adding include_impact only for change impact. Use python_session only "
        "for authorized multi-step computations sharing Python variables. Close it when done. "
        "Do not call these tools for pure conceptual chat unrelated to local files."
    ) if (live and workspace_store is not None) else None
    server = FastMCP(name, instructions=instructions, auth=provider, middleware=[_OperationalLogMiddleware()], lifespan=_provider_lifespan)

    @server.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def healthz(_request):
        return JSONResponse({"status": "ok"})

    @server.tool(annotations=_tool_annotations("Server Health Probe", read_only=True, destructive=False, idempotent=True))
    def probe() -> str:
        """Return a fixed marker to verify that Gemini can call this MCP server."""
        return "WG-MCP-OAUTH-PROBE-001"

    if synthetic_read:
        @server.tool(annotations=_tool_annotations("Read Synthetic Fixture", read_only=True, destructive=False, idempotent=True))
        def read_synthetic_fixture() -> str:
            """Read the single synthetic text file used for this connectivity test."""
            fixture = Path(__file__).parent / "fixture" / "test.md"
            with fixture.open("rb") as source:
                content = source.read(128)
            normalized = content.replace(b"\r\n", b"\n")
            if normalized != b"Windows Gemini MCP synthetic fixture.\n\nMarker: WG-MCP-PROBE-001\n":
                raise ValueError("synthetic fixture does not match the approved sample")
            return normalized.decode("utf-8")

    if edit_workspace is not None:
        @server.tool(annotations=_tool_annotations("Synthetic File Version", read_only=True, destructive=False, idempotent=True))
        def synthetic_file_version(
            path: Annotated[str, Field(description="Fixture filename ('sample.txt' or 'new.txt').")],
        ) -> dict:
            """Get the current version of sample.txt or new.txt in the synthetic workspace."""
            return synthetic_edits.fixture_version(edit_workspace, path)

        @server.tool(annotations=_tool_annotations("Propose Synthetic Edit", read_only=False, destructive=False, idempotent=True))
        def propose_edit(
            path: Annotated[str, Field(description="Fixture filename ('sample.txt' or 'new.txt').")],
            version: Annotated[str, Field(description="Expected SHA-256 version from synthetic_file_version, or 'missing'.")],
            replacement: Annotated[str, Field(description="Complete replacement UTF-8 text.")],
        ) -> dict:
            """Submit a synthetic file proposal for local review. This does not change the target file."""
            return synthetic_edits.propose_edit(edit_workspace, path, version, replacement)

    if workspace_store is not None:
        @server.tool(
            description=f"List the configured workspace names and their local roots. {ws_hint}",
            annotations=_tool_annotations("List Workspaces", read_only=True, destructive=False, idempotent=True),
        )
        def list_workspaces() -> dict[str, str]:
            return {name: str(path) for name, path in workspace_files.WORKSPACES.items()}

    if workspace_store is not None and live:
        @server.tool(
            description=(
                "List a directory (depth 2, limit 100). For code exploration get evidence in ONE call: "
                "set preview_glob='*.py' to read matching files, optionally add query for recursive context and include_git for changes. "
                f"{ws_hint} Supports 'after_path' pagination and 'sort' ('name' or 'mtime'); protected paths are skipped."
            ),
            annotations=_tool_annotations("List Workspace Directory", read_only=True, destructive=False, idempotent=True),
        )
        async def list_workspace_dir(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            directory: Annotated[str, Field(description="Forward-slash relative directory inside workspace (empty for root).")] = "",
            depth: Annotated[StrictInt, Field(description="Traversal depth from 1 to 5 (default 2).")] = 2,
            limit: Annotated[StrictInt, Field(description="Maximum entries to return, 1 to 500 (default 100).")] = 100,
            after_path: Annotated[str, Field(description="Optional cursor path from previous 'next_after_path' to continue listing.")] = "",
            sort: Annotated[Literal["name", "mtime"], Field(description="Sort order: 'name' (default, alphabetical DFS) or 'mtime' (newest first).")] = "name",
            preview_glob: Annotated[str, Field(description="Optional filename pattern on this page, e.g. '*.py'. Up to 8 text previews, 80 lines/2048 chars each, with version and next.")] = "",
            query: Annotated[str, Field(description="Optional recursive text search in directory, independent of the page and preview_glob. Up to 12 hits with 3 lines of merged context.")] = "",
            regex: Annotated[StrictBool, Field(description="Interpret query as a ripgrep regular expression.")] = False,
            include_git: Annotated[StrictBool, Field(description="Include filtered, directory-scoped Git status with repo-relative paths.")] = False,
            include_project: Annotated[StrictBool, Field(description="Detect Python interpreter, Node availability, package managers and candidate checks from project configuration in this directory without executing them.")] = False,
        ) -> dict:
            args = (workspace, directory, depth, limit, after_path, sort)
            if preview_glob:
                listing = _run_blocking(live_workspaces.list_with_previews, workspace_store, *args, preview_glob)
            else:
                listing = _run_blocking(live_workspaces.list_dir, *args)
            extras = {}
            if include_project:
                extras["project"] = _run_blocking(
                    workspace_commands.inspect_project, workspace_store, workspace, live_workspaces.normalize_rel_dir(directory),
                )
            if query:
                extras["search"] = _run_blocking(
                    live_workspaces.search_directory_context, workspace_store, workspace, directory, query, regex,
                )
            if include_git:
                extras["git"] = _run_blocking(
                    live_workspaces.git_query, workspace_store, workspace, "status", directory, scoped_status=True,
                )
            if not extras:
                return await listing
            result, *sections = await asyncio.gather(listing, *extras.values(), return_exceptions=True)
            if isinstance(result, BaseException):
                raise result
            for key, section in zip(extras, sections):
                if isinstance(section, (ValueError, OSError)):
                    result[key] = {"error": f"{key} unavailable, check directory and arguments"}
                elif isinstance(section, BaseException):
                    raise section
                else:
                    result[key] = section
            return result

        @server.tool(annotations=_tool_annotations("Find Workspace Files", read_only=True, destructive=False, idempotent=True))
        async def find_workspace_files(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            query: Annotated[str, Field(description="Optional case-insensitive literal filename fragment (1 to 120 chars; may be empty if glob is set).")] = "",
            limit: Annotated[StrictInt, Field(description="Maximum paths to return, 1 to 50 (default 20).")] = 20,
            directory: Annotated[str, Field(description="Optional forward-slash relative directory to narrow the search.")] = "",
            glob: Annotated[str, Field(description="Optional forward-slash glob filter (e.g. '*.py', '**/*handoff*.md').")] = "",
            sort: Annotated[Literal["name", "mtime"], Field(description="Sort order: 'name' (default) or 'mtime' (newest first).")] = "name",
        ) -> dict:
            """Find UTF-8 text file candidates in one workspace by filename fragment and/or glob, with optional directory scoping and mtime sorting."""
            return await _run_blocking(
                live_workspaces.find_files, workspace_store, workspace, query, limit, directory, glob, sort,
            )

        @server.tool(
            description=(
                f"Search current UTF-8 text in local Windows workspaces (literal or regex, optional glob, context_lines, output_mode). {ws_hint} "
                "Includes allowlisted .agents dirs; files >1 MiB and protected paths are skipped."
            ),
            annotations=_tool_annotations("Search Workspace Content", read_only=True, destructive=False, idempotent=True),
        )
        async def search_workspace_content(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            query: Annotated[str, Field(description="Single-line literal or regex pattern (1 to 300 characters).")],
            directory: Annotated[str, Field(description="Optional forward-slash relative directory to narrow the search.")] = "",
            limit: Annotated[StrictInt, Field(description="Maximum hits/files to return, 1 to 50 (default 20).")] = 20,
            regex: Annotated[StrictBool, Field(description="Set True to interpret query as a ripgrep regular expression (default False = literal).")] = False,
            case_sensitive: Annotated[StrictBool, Field(description="Set True for case-sensitive matching (default False).")] = False,
            glob: Annotated[str, Field(description="Optional positive forward-slash glob filter (e.g. '*.py', '*.md').")] = "",
            context_lines: Annotated[StrictInt, Field(description="Optional context lines before/after each match in content mode, 0 to 5 (default 0).")] = 0,
            output_mode: Annotated[SearchOutputMode, Field(description="Output mode: 'content' (default), 'files_with_matches', or 'count'.")] = "content",
        ) -> dict:
            return await _run_blocking(
                live_workspaces.search_content,
                workspace_store, workspace, query, directory, limit,
                regex=regex, case_sensitive=case_sensitive, glob=glob,
                context_lines=context_lines, output_mode=output_mode,
            )

        @server.tool(
            description=(
                f"Read up to 8 inclusive one-based (or negative tail) ranges from current local Windows UTF-8 files without sharing snapshots. {ws_hint} "
                "Paths use 'workspace/rel' format; each range returns up to 500 lines and 16384 chars (36 KiB cross-range budget). "
                "Files >1 MiB (up to 50 MiB) stream read-only with version 'unhashed-large'; missing files return version 'missing'."
            ),
            annotations=_tool_annotations("Read Workspace File Ranges", read_only=True, destructive=False, idempotent=True),
        )
        async def read_workspace_ranges(
            ranges: Annotated[list[WorkspaceRange], Field(description="1 to 8 inclusive 1-based line ranges (or negative tail ranges like start_line=-50, end_line=-1).")],
            include_line_hashes: Annotated[StrictBool, Field(description="Set True to prefix each line with 'line:2hex|' content hashes for safer editing.")] = False,
        ) -> list[dict]:
            return await _run_blocking(
                lambda: workspace_files.read_workspace_ranges(
                    workspace_store, ranges,
                    reader=live_workspaces.read_live,
                    stream_reader=live_workspaces.read_live_stream_range,
                    include_line_hashes=include_line_hashes,
                )
            )

        @server.tool(
            description=(
                f"Batch-extract top-level structural outlines (classes, functions, methods, headings, keys) with exact 1-based line ranges for 1 to 16 local files. {ws_hint} "
                "Use before read_workspace_ranges when exploring unfamiliar >300-line code or markdown files."
            ),
            annotations=_tool_annotations("Outline Workspace Files", read_only=True, destructive=False, idempotent=True),
        )
        async def outline_workspace_files(
            paths: Annotated[list[str], Field(description="1 to 16 workspace file paths in 'workspace/rel' forward-slash format.")],
        ) -> dict:
            return await _run_blocking(workspace_outline.outline_workspace_files, workspace_store, paths)

        @server.tool(annotations=_tool_annotations("Query Workspace Git", read_only=True, destructive=False, idempotent=True))
        async def query_workspace_git(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            operation: Annotated[GitOperation, Field(description="Read-only git operation: 'status', 'log', 'diff', 'diff_staged', 'diff_stat', 'show', 'branch', 'worktree', or 'blame'.")] = "status",
            directory: Annotated[str, Field(description="Optional forward-slash relative directory for nested git repositories.")] = "",
            path: Annotated[str, Field(description="Optional workspace file path ('workspace/rel'); required for 'diff' and 'blame'.")] = "",
            limit: Annotated[StrictInt, Field(description="Maximum log commits to return, 1 to 50 (default 20).")] = 20,
            rev: Annotated[str, Field(description="Optional revision/range (e.g. 'HEAD~3..HEAD', 'staged' for diff_stat, commit SHA for show).")] = "",
            start_line: Annotated[StrictInt, Field(description="Optional 1-based start line for 'blame' (max 300 lines with end_line).")] = 0,
            end_line: Annotated[StrictInt, Field(description="Optional 1-based end line for 'blame'.")] = 0,
        ) -> dict:
            """Read-only git status, log, diff, diff_staged, diff_stat, show, branch, worktree, or blame inside one workspace. Use directory for nested repositories."""
            return await _run_blocking(
                live_workspaces.git_query,
                workspace_store, workspace, operation, directory, path, limit, rev, start_line, end_line,
            )

        @server.tool(annotations=_tool_annotations("Search Workspace AST", read_only=True, destructive=False, idempotent=True))
        async def search_workspace_ast(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            pattern: Annotated[str, Field(description="ast-grep structural pattern (1 to 500 characters), e.g. 'def $NAME($$$): $$$'.")],
            language: Annotated[AstLanguage, Field(description="Target programming language supported by ast-grep.")],
            directory: Annotated[str, Field(description="Optional forward-slash relative directory to narrow large trees.")] = "",
            limit: Annotated[StrictInt, Field(description="Maximum structural matches to return, 1 to 50 (default 20).")] = 20,
        ) -> dict:
            """Search code structure with ast-grep, for example pattern 'def $NAME($$$): $$$' in language python. Returns 'workspace/rel' forward-slash paths, one-based lines and matched text (files >1 MiB and protected paths are skipped). Use a forward-slash relative directory to narrow large trees."""
            return await _run_blocking(live_workspaces.search_ast, workspace_store, workspace, pattern, language, directory, limit)

        @server.tool(annotations=_tool_annotations("Query Workspace Symbol", read_only=True, destructive=False, idempotent=True))
        async def query_workspace_symbol(
            workspace: Annotated[str, Field(description="Configured workspace name.")],
            symbol: Annotated[str, Field(description="One case-sensitive identifier without receiver or parentheses, e.g. calculate.")],
            directory: Annotated[str, Field(description="Project-relative directory within the workspace. Narrow if truncated.")] = "",
            language: Annotated[Literal["auto", "python", "javascript", "typescript", "tsx"], Field(description="Auto scans Python, JS/JSX, TS/TSX. TypeScript includes TSX.")] = "auto",
            limit: Annotated[StrictInt, Field(description="Per category result limit (1–50). Up to 50 candidate files, 1 MiB each.")] = 12,
            include_impact: Annotated[StrictBool, Field(description="Request two levels of callers from an existing workspace-root Codegraph index. Check impact.status before use.")] = False,
        ) -> dict:
            """Get definitions, non-call references, callers and callees with file/line evidence in one read. Static name matches can be ambiguous. Check truncation and parse errors."""
            return await _run_blocking(workspace_symbols.query_symbol, workspace_store, workspace, symbol, directory, language, limit, include_impact)

        @server.tool(
            description=(
                f"Run one read-only DuckDB SELECT/WITH query (or omit sql to inspect schemas) over 1 to 4 local CSV, TSV, Parquet, JSONL, or DuckDB files. {ws_hint} "
                "For known columns, pass SQL immediately without reading headers. Use SUM(SUM(amount)) OVER () for a grand total with GROUP BY."
            ),
            annotations=_tool_annotations("Query Workspace Tables", read_only=True, destructive=False, idempotent=True),
        )
        async def query_workspace_tables(
            tables: Annotated[dict[str, str], Field(description="1 to 4 entries mapping SQL table alias -> 'workspace/rel' path (.csv/.tsv/.parquet/.jsonl/.json/.duckdb).")],
            sql: Annotated[str, Field(description="Optional single read-only SELECT/WITH SQL using the bound aliases (empty returns table schemas only).")] = "",
            limit: Annotated[StrictInt, Field(description="Maximum rows to return, 1 to 200 (default 50).")] = 50,
        ) -> dict:
            return await _run_blocking(workspace_tables.query_workspace_tables, tables, sql, limit)

        @server.tool(annotations=_tool_annotations("Edit Workspace File", read_only=False, destructive=False, idempotent=False))
        async def edit_workspace_file(
            path: Annotated[str, Field(description="Target UTF-8 file path in 'workspace/rel' forward-slash format.")],
            edits: Annotated[list[Replacement], Field(description="1 to 12 unique exact substring replacements to apply.")],
            version: Annotated[str, Field(description="Expected SHA-256 version from read_workspace_ranges to prevent concurrent overwrites (empty skips check).")] = "",
            dry_run: Annotated[StrictBool, Field(description="Set True to preview a unified diff without modifying the file or creating a backup.")] = False,
        ) -> dict:
            """Apply 1 to 12 unique exact replacements directly to an existing UTF-8 workspace file using a 'workspace/rel' forward-slash path (max file size 1 MiB; protected paths and the running MCP directory are blocked), saving an automatic backup before writing. Pass version from read_workspace_ranges to guard against concurrent edits, or dry_run=True to preview the diff."""
            return await _run_blocking(live_workspaces.edit_live_file, workspace_store, path, edits, version, dry_run)

        @server.tool(annotations=_tool_annotations("Write Workspace File", read_only=False, destructive=True, idempotent=False))
        async def write_workspace_file(
            path: Annotated[str, Field(description="Target UTF-8 file path in 'workspace/rel' forward-slash format.")],
            content: Annotated[str, Field(description="Complete UTF-8 file content to write (max 1 MiB).")],
            version: Annotated[str, Field(description="Expected SHA-256 version from read_workspace_ranges, or 'missing' to require creating a new file (empty overwrites unconditionally).")] = "",
        ) -> dict:
            """Create a new UTF-8 file or overwrite an entire existing UTF-8 file using a 'workspace/rel' forward-slash path (max 1 MiB; creates ordinary parent directories; protected paths and the running MCP directory are blocked), saving an automatic backup before overwriting. Prefer edit_workspace_file for partial modifications to existing files; pass version='missing' to require creating a new file."""
            return await _run_blocking(live_workspaces.write_live_file, workspace_store, path, content, version)

        @server.tool(
            description=(
                f"Apply 1 to 8 file edits/writes in one atomic (all-or-nothing, or best_effort=True) call with automatic backups, dry_run diff preview, and optional inline verify command. {ws_hint} "
                "Prefer for multi-file edits or edit + test. Check overall_ok and outcome first. ok covers edits only. "
                "Only outcome=verified means tests passed. Failed verification leaves edits on disk."
            ),
            annotations=_tool_annotations("Batch Edit Workspace Files", read_only=False, destructive=True, idempotent=False, open_world=True),
        )
        async def batch_edit_workspace_files(
            file_edits: Annotated[list[BatchFileEdit], Field(description="1 to 8 file edit/write specs ('path' plus either 'edits' or 'content', optional 'version').")],
            dry_run: Annotated[StrictBool, Field(description="Set True to validate and preview unified diffs without modifying files.")] = False,
            best_effort: Annotated[StrictBool, Field(description="Set True to apply valid files even if other files fail validation (default False = all-or-nothing).")] = False,
            verify_command: Annotated[str, Field(description="Optional verification command executed after writes succeed (skipped on dry_run or failed edits).")] = "",
            verify_workspace: Annotated[str, Field(description="Workspace name for verify_command (required when verify_command is set).")] = "",
            verify_directory: Annotated[str, Field(description="Optional forward-slash relative directory inside verify_workspace.")] = "",
            verify_runner: Annotated[CommandRunner, Field(description="Runner for verify_command: pwsh (default), python or node.")] = "pwsh",
            verify_timeout_seconds: Annotated[StrictInt, Field(description="Timeout for verify_command in seconds, 1 to 60 (default 30).")] = 30,
        ) -> dict:
            if verify_command.strip():
                if verify_workspace not in workspace_files.WORKSPACES:
                    return _batch_result({"ok": False, "dry_run": dry_run, "best_effort": best_effort, "applied": [],
                                          "failed": [{"path": "", "error": "verify_workspace must be a valid workspace name when verify_command is set"}]})
                v_err = workspace_commands.validate_command_inputs(
                    workspace_store, verify_workspace, verify_command, verify_directory,
                    verify_timeout_seconds, verify_runner, max_timeout=workspace_commands.MAX_CHECK_TIMEOUT_SECONDS,
                )
                if v_err is not None:
                    return _batch_result({"ok": False, "dry_run": dry_run, "best_effort": best_effort, "applied": [],
                                          "failed": [{"path": "", "error": f"invalid verify_command: {v_err}"}]})
            result = await _run_blocking(
                lambda: live_workspaces.batch_edit_live_files(
                    workspace_store, file_edits, dry_run=dry_run, best_effort=best_effort,
                )
            )
            if verify_command.strip() and not dry_run and result.get("ok"):
                try:
                    result["verify"] = await workspace_commands.run_workspace_command_wait_async(
                        workspace_store, verify_workspace, verify_command, verify_directory,
                        verify_timeout_seconds, verify_runner,
                    )
                except Exception:
                    logger.error("Inline verification unavailable after batch edits")
                    result["verify"] = {"ok": False, "error": "Verification unavailable after applying edits"}
            return _batch_result(result)

        @server.tool(annotations=_tool_annotations("Restore Workspace Backup", read_only=False, destructive=True, idempotent=False))
        async def restore_workspace_backup(
            backup_id: Annotated[str, Field(description="Exact backup_id returned by a previous successful overwrite or edit.")],
        ) -> dict:
            """Undo one authorized edit by backup_id. Restores the original file only if it still matches that edit. New files have no backup."""
            return await _run_blocking(live_workspaces.restore_direct_backup, workspace_store, backup_id)

        @server.tool(
            description=(
                f"Inspect read-only local Office (.xlsx, .docx, .pptx), PDF, or image (.png/.jpg/.gif/.webp/.bmp) files with strict size and 24 KiB output caps. {ws_hint} "
                "Use for Excel rows, Word paragraphs/tables, PowerPoint slides, image dimensions, or PDF text (up to 10 pages, 2000 chars/page, no OCR)."
            ),
            annotations=_tool_annotations("Inspect Workspace Document", read_only=True, destructive=False, idempotent=True),
        )
        async def inspect_workspace_document(
            path: Annotated[str, Field(description="Document file path in 'workspace/rel' forward-slash format (.xlsx/.docx/.pptx/.pdf/.png/.jpg/.gif/.webp/.bmp).")],
            sheet: Annotated[str, Field(description="Optional Excel sheet name or 1-based index (empty selects first sheet and lists all sheets).")] = "",
            start_row: Annotated[StrictInt, Field(description="1-based start row (xlsx), block (docx), slide (pptx), or page (pdf), default 1.")] = 1,
            max_items: Annotated[StrictInt, Field(description="Maximum rows/blocks (1 to 200, default 50) or slides/pages to return.")] = 50,
            max_cols: Annotated[StrictInt, Field(description="Maximum columns per Excel row (1 to 100, default 30).")] = 30,
            text_offset: Annotated[StrictInt, Field(description="Resume the first PDF page at this zero-based character offset using its next_offset.")] = 0,
        ) -> dict:
            return await _run_blocking(
                workspace_docs.inspect_workspace_document,
                path, sheet=sheet, start_row=start_row, max_items=max_items, max_cols=max_cols, text_offset=text_offset,
            )

        @server.tool(
            description=(
                f"Run 1 to 4 independent check commands concurrently inside one workspace with bounded combined output (max 60s timeout). {ws_hint} "
                "Prefer this over sequential run_workspace_command calls when running multiple tests, linters, or diagnostic checks."
            ),
            annotations=_tool_annotations("Run Workspace Checks", read_only=False, destructive=True, idempotent=False, open_world=True),
        )
        async def run_workspace_checks(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            commands: Annotated[list[CheckCommand], Field(description="1 to 4 independent check commands to execute concurrently.")],
            directory: Annotated[str, Field(description="Optional default forward-slash relative directory inside workspace.")] = "",
            timeout_seconds: Annotated[StrictInt, Field(description="Default per-check timeout in seconds, 1 to 60 (default 30).")] = 30,
        ) -> dict:
            return await workspace_commands.run_workspace_checks_async(
                workspace_store, workspace, commands, directory, timeout_seconds,
            )

        @server.tool(annotations=_tool_annotations("Run Workspace Task", read_only=False, destructive=True, idempotent=False, open_world=True))
        async def run_workspace_task(
            workspace: Annotated[str, Field(description="One workspace for every edit and step.")],
            steps: Annotated[list[TaskStep], Field(description="1–8 named commands. Use depends_on for prerequisites and kind=check on final validation steps.")],
            directory: Annotated[str, Field(description="Default working directory relative to workspace, must already exist.")] = "",
            file_edits: Annotated[list[TaskFileEdit] | None, Field(description="Optional atomic edits before all steps. Use versions from previous reads. Check failure leaves edits and backup IDs in edits.applied.")] = None,
            dry_run: Annotated[StrictBool, Field(description="Validate the plan and preview optional file edits without running commands or writing files.")] = False,
            request_id: Annotated[str, Field(description="Optional unique submission key. Reuse unchanged on transport retry while the task is retained.")] = "",
            wait_seconds: Annotated[StrictInt, Field(description="Return after 0–20 seconds. While done is false, poll read_command_job with the returned job_id.")] = 15,
        ) -> dict:
            """Run one authorized task with dependencies, optional edits and verification. Up to four independent steps run concurrently. Failed prerequisites block descendants. Only outcome=verified means all final branches passed checks."""
            if not workspace_commands.valid_int_range(wait_seconds, 0, 20):
                raise ValueError("wait_seconds must be between 0 and 20")
            job = tasks.submit(workspace, directory, steps, file_edits, dry_run, request_id)
            return await job.wait(wait_seconds)

        @server.tool(annotations=_tool_annotations("Run Workspace Command", read_only=False, destructive=True, idempotent=False, open_world=True))
        async def run_workspace_command(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            command: Annotated[str, Field(description="PowerShell, Python or JavaScript source to run inside the workspace directory (max 16000 characters).")],
            directory: Annotated[str, Field(description="Optional forward-slash relative working directory inside workspace.")] = "",
            timeout_seconds: Annotated[StrictInt, Field(description="Command timeout in seconds, 1 to 600 (default 20).")] = 20,
            background: Annotated[StrictBool, Field(description="Set True to immediately return a background job_id and poll via read_command_job.")] = False,
            runner: Annotated[CommandRunner, Field(description="Execution runner: pwsh (default), python or node. Pass JavaScript source directly for node, imports resolve from directory.")] = "pwsh",
        ) -> dict:
            """Run tests, builds, scripts or specialized CLIs. Do NOT use this tool to replace dedicated file, search, outline, DuckDB table, or read-only git tools. Prefer direct python/node snippets. Use background=True for long jobs."""
            return await workspace_commands.run_workspace_command_async(
                workspace_store, workspace, command, directory, timeout_seconds, background, runner,
            )

        @server.tool(annotations=_tool_annotations("Python Session", read_only=False, destructive=True, idempotent=False, open_world=True))
        async def python_session(
            workspace: Annotated[str, Field(description="Same workspace for all cells.")],
            action: Annotated[Literal["start", "run", "close"], Field(description="Start with code, run more code by ID, or close by ID without code.")],
            code: Annotated[str, Field(description="Python source up to 16000 chars. Prints and final expression are returned in output.")] = "",
            session_id: Annotated[str, Field(description="Use only the exact session_id from your own start result for run/close.")] = "",
            directory: Annotated[str, Field(description="Relative project directory on start. Omit thereafter to use the same interpreter and directory.")] = "",
            timeout_seconds: Annotated[StrictInt, Field(description="Per-cell deadline 1–60 seconds. A timeout closes the session.")] = 20,
        ) -> dict:
            """Execute approved multi-step analysis in a dedicated Python process. Variables persist across calls, including changes before a Python exception. Check active. Close when done. Idle sessions expire after 20 minutes. Prefer query_workspace_tables for ordinary SQL."""
            return await sessions.invoke(workspace, action, code, session_id, directory, timeout_seconds)

        @server.tool(annotations=_tool_annotations("Read Command Job", read_only=True, destructive=False, idempotent=True))
        async def read_command_job(
            job_id: Annotated[str, Field(description="One job ID for detailed output. Omit both ID fields to list retained jobs.")] = "",
            wait_seconds: Annotated[StrictInt, Field(description="Optional seconds to wait for completion before returning snapshot, 0 to 20 (default 0).")] = 0,
            stream: Annotated[Literal["both", "stdout", "stderr"], Field(description="Stream to inspect when paging/searching: 'both', 'stdout', or 'stderr' (default 'both').")] = "both",
            offset: Annotated[StrictInt, Field(description="Optional 0-based character offset to page through full spilled output.")] = 0,
            query: Annotated[str, Field(description="Optional case-insensitive substring to search across full spilled output.")] = "",
            since_offset: Annotated[StrictInt | None, Field(description="Optional 0-based character offset to fetch only newly appended tail delta output.")] = None,
            tail_chars: Annotated[StrictInt, Field(description="Optional trailing char count (1 to 8000) to jump directly to the end of spilled output.")] = 0,
            job_ids: Annotated[list[str] | None, Field(description="Poll 1–8 IDs together for status, redacted tails and failure summaries. Use instead of job_id.")] = None,
        ) -> dict:
            """List jobs including retained tasks, poll a group, or read one job. Use a task- ID for all step results, a cmd- ID for detailed output filtering. Wait up to 20 seconds."""
            if job_id and job_ids is not None:
                raise ValueError("choose job_id or job_ids")
            if not job_id or job_id.startswith("task-"):
                if stream != "both" or offset or query or since_offset is not None or tail_chars:
                    raise ValueError("output filters require one command job ID")
                return await tasks.read(job_id, job_ids, wait_seconds)
            return await workspace_commands.read_command_job_async(
                job_id, wait_seconds, stream, offset, query, since_offset, tail_chars,
            )

        @server.tool(annotations=_tool_annotations("Stop Command Job", read_only=False, destructive=True, idempotent=True))
        async def stop_command_job(
            job_id: Annotated[str, Field(description="Running background job ID to terminate.")],
        ) -> dict:
            """Stop one command or an entire task by job_id. A task stop prevents further steps and retains already applied edits."""
            if job_id.startswith("task-"):
                job = tasks.jobs.get(job_id)
                if job is None:
                    return {"ok": False, "error": "unknown workspace task ID"}
                await job.stop()
                return await job.wait(5)
            # Bypass _BLOCKING_SEMAPHORE and default threadpool so saturated workers cannot deadlock stop.
            return await anyio.to_thread.run_sync(
                workspace_commands.stop_command_job, job_id, limiter=_CONTROL_THREAD_LIMITER,
            )

    if workspace_store is not None and not live:

        @server.tool(annotations=_tool_annotations("Read Workspace Snapshot", read_only=True, destructive=False, idempotent=True))
        def read_workspace_text(
            path: Annotated[str, Field(description="Shared workspace file path in 'workspace/rel' forward-slash format.")],
        ) -> dict:
            """Read a locally shared workspace text snapshot and its version, such as work/notes.md."""
            return workspace_files.read_workspace_text(workspace_store, path)

        @server.tool(annotations=_tool_annotations("Search Shared Snapshots", read_only=True, destructive=False, idempotent=True))
        def search_workspace(
            query: Annotated[str, Field(description="Case-insensitive literal single-line query.")],
            workspace: Annotated[str, Field(description="Optional workspace name filter.")] = "",
            mode: Annotated[Literal["content", "path"], Field(description="Search mode: 'content' or 'path'.")] = "content",
            limit: Annotated[int, Field(description="Maximum matches to return (1 to 50).")] = 20,
            after_path: Annotated[str, Field(description="Pagination cursor path from previous 'next'.")] = "",
            after_line: Annotated[int, Field(description="Pagination cursor line from previous 'next'.")] = 0,
        ) -> dict:
            """Search shared snapshots for a case-insensitive literal. Use content or path mode; pass next as pagination arguments."""
            return workspace_files.search_workspace(workspace_store, query, workspace, mode, limit, after_path, after_line)

        @server.tool(annotations=_tool_annotations("Read Snapshot Ranges", read_only=True, destructive=False, idempotent=True))
        def read_workspace_ranges(
            ranges: Annotated[list[WorkspaceRange], Field(description="1 to 8 inclusive 1-based line ranges to read.")],
        ) -> list[dict]:
            """Read up to eight inclusive, one-based ranges of shared snapshots. Use a result's next range to continue truncated text."""
            return workspace_files.read_workspace_ranges(workspace_store, ranges)

        @server.tool(annotations=_tool_annotations("Propose Workspace Patch", read_only=False, destructive=False, idempotent=True))
        def propose_workspace_patch(
            path: Annotated[str, Field(description="Shared workspace file path ('workspace/rel').")],
            version: Annotated[str, Field(description="Expected snapshot SHA-256 version.")],
            old_text: Annotated[str, Field(description="Exact unique excerpt to replace.")],
            new_text: Annotated[str, Field(description="Replacement text.")],
        ) -> dict:
            """Propose replacing one exact, unique excerpt in a shared snapshot. Does not change the file until local approval."""
            return workspace_files.propose_workspace_patch(workspace_store, path, version, old_text, new_text)

        @server.tool(annotations=_tool_annotations("Propose Workspace Edit", read_only=False, destructive=False, idempotent=True))
        def propose_workspace_edit(
            path: Annotated[str, Field(description="Shared workspace file path ('workspace/rel').")],
            version: Annotated[str, Field(description="Expected snapshot SHA-256 version, or 'missing' for new files.")],
            replacement: Annotated[str, Field(description="Complete UTF-8 replacement text.")],
        ) -> dict:
            """Propose complete UTF-8 text for a locally shared path using its snapshot version. A local approval step applies the proposal."""
            return synthetic_edits.propose_edit(workspace_store, path, version, replacement,
                                                **workspace_files.PROPOSAL_SETTINGS)

    return server


def resolve_probe_path(options: argparse.Namespace) -> str:
    if options.live_workspaces_store:
        path = "/mcp-workspaces-live"
    elif options.workspace_store:
        path = "/mcp-workspaces-v2"
    elif options.edit_workspace:
        path = "/mcp-edit-fixture"
    else:
        path = "/mcp-fixture" if options.synthetic_read else "/mcp"
    raw = os.environ.get("MCP_PROBE_PATH")
    resolved = raw.strip() if raw is not None else ""
    if not resolved:
        return path
    if not resolved.startswith("/") or resolved.startswith("//") or any(ch in resolved for ch in "?# \t\r\n"):
        raise ValueError("MCP_PROBE_PATH must be a single path starting with '/'")
    return resolved


DEFAULT_UVICORN_KEEP_ALIVE_SECONDS = 120


def build_uvicorn_config() -> dict[str, object]:
    raw = os.environ.get("MCP_KEEP_ALIVE_SECONDS")
    if raw is None or not raw.strip():
        keep_alive = DEFAULT_UVICORN_KEEP_ALIVE_SECONDS
    else:
        try:
            keep_alive = int(raw.strip())
        except ValueError:
            raise ValueError("MCP_KEEP_ALIVE_SECONDS must be an integer between 1 and 600") from None
        if keep_alive < 1 or keep_alive > 600:
            raise ValueError("MCP_KEEP_ALIVE_SECONDS must be an integer between 1 and 600")
    return {
        "access_log": False,
        "proxy_headers": False,
        "timeout_keep_alive": keep_alive,
    }


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    _install_asyncio_noise_filter()
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--synthetic-read", action="store_true")
    modes.add_argument("--edit-workspace", type=Path)
    modes.add_argument("--workspace-store", type=Path)
    modes.add_argument("--live-workspaces-store", type=Path)
    options = parser.parse_args()
    if options.live_workspaces_store:
        with closing(synthetic_edits.connect(options.live_workspaces_store)):
            pass
    path = resolve_probe_path(options)
    public_base = _read_required_setting("MCP_PUBLIC_BASE", PUBLIC_BASE)
    public_host = urlsplit(public_base).hostname
    create_probe(
        sys.stdin.readline().strip(),
        synthetic_read=options.synthetic_read,
        edit_workspace=options.edit_workspace,
        workspace_store=options.live_workspaces_store or options.workspace_store,
        live=options.live_workspaces_store is not None,
    ).run(
        transport="streamable-http",
        host="127.0.0.1",
        port=int(os.environ.get("MCP_PROBE_PORT", "8765")),
        path=path,
        stateless_http=True,
        json_response=True,
        middleware=[ASGIMiddleware(_SafeAccessLogMiddleware)],
        host_origin_protection=True,
        allowed_hosts=[public_host],
        allowed_origins=[public_base],
        uvicorn_config=build_uvicorn_config(),
    )


if __name__ == "__main__":
    main()
