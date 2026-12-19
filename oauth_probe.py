import argparse
import hashlib
import logging
import os
import secrets
import sys
import time
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import anyio
import httpx2
from cryptography.fernet import Fernet
from fastmcp import FastMCP
from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.auth.jwt_issuer import derive_jwt_key
from fastmcp.server.auth.providers.github import GitHubProvider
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
from pydantic import Field, StrictBool, StrictInt
from starlette.middleware import Middleware as ASGIMiddleware
from typing_extensions import NotRequired, TypedDict

import synthetic_edits
import workspace_commands
import workspace_files
import live_workspaces


# When the server is hosted detached it owns no console, so stdout/stderr have no
# valid destination and every log line would be dropped. Reopen both onto the file
# named by MCP_LOG_FILE before FastMCP installs its own handlers.
LOG_FILE = os.environ.get("MCP_LOG_FILE", "").strip()
if LOG_FILE:
    try:
        log_stream = open(LOG_FILE, "a", buffering=1, encoding="utf-8", errors="replace")
        sys.stdout = log_stream
        sys.stderr = log_stream
    except OSError:
        pass


PLACEHOLDER_VALUES = frozenset({
    "123456789",
    "example-github-oauth-client-id",
    "your_github_oauth_client_id",
    "https://your-node.ts.net",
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
    start_line: Annotated[int, Field(description="Inclusive 1-based start line number.")]
    end_line: Annotated[int, Field(description="Inclusive 1-based end line number (at most 300 lines per range).")]
    start_column: NotRequired[Annotated[int, Field(description="Optional 1-based character column offset on start_line for continuing truncated reads via 'next'.")]]


class Replacement(TypedDict):
    old_text: Annotated[str, Field(description="Exact existing substring to replace; must match uniquely in the target file.")]
    new_text: Annotated[str, Field(description="Replacement UTF-8 text for old_text.")]


GitOperation = Literal["status", "log", "diff"]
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


async def _run_blocking(func, *args, **kwargs):
    """Run blocking local I/O or subprocess work in a worker thread, abandoning it on client cancellation."""
    if kwargs:
        return await anyio.to_thread.run_sync(lambda: func(*args, **kwargs), abandon_on_cancel=True)
    return await anyio.to_thread.run_sync(func, *args, abandon_on_cancel=True)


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


class OwnerGitHubProvider(GitHubProvider):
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
        expected_owner = os.environ.get("MCP_GITHUB_OWNER_ID", OWNER_ID).strip()
        if not expected_owner or expected_owner in PLACEHOLDER_VALUES:
            logger.warning("Rejected bearer access token: MCP_GITHUB_OWNER_ID is missing or placeholder")
            return None
        if verified.subject != expected_owner:
            logger.warning("Rejected bearer access token for unexpected subject=%s", verified.subject)
            return None
        return verified


LIVE_ACCESS_TOKEN_EXPIRY_SECONDS = 30 * 86400
LIVE_FALLBACK_REFRESH_EXPIRY_SECONDS = 180 * 86400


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
        cache_ttl: int | None = 300
    else:
        client_storage = MemoryStore(max_entries_per_collection=256)
        jwt_signing_key = secrets.token_urlsafe(48)
        access_expiry = 600
        refresh_expiry = 3600
        expiry_threshold = 0
        cache_ttl = None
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
        enable_cimd=False,
    )

    @asynccontextmanager
    async def _provider_lifespan(_app):
        verifier = getattr(provider, "_token_validator", None)
        created_client = None
        if verifier is not None and getattr(verifier, "_http_client", None) is None:
            created_client = httpx2.AsyncClient(timeout=getattr(verifier, "timeout_seconds", 10))
            verifier._http_client = created_client
        try:
            yield {}
        finally:
            if created_client is not None:
                if verifier is not None and verifier._http_client is created_client:
                    verifier._http_client = None
                await created_client.aclose()

    name = ("Windows Gemini Workspaces Live" if live else "Windows Gemini Workspaces") if workspace_store is not None else "Windows Gemini OAuth Probe"
    server = FastMCP(name, auth=provider, middleware=[_OperationalLogMiddleware()], lifespan=_provider_lifespan)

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
        @server.tool(annotations=_tool_annotations("List Workspaces", read_only=True, destructive=False, idempotent=True))
        def list_workspaces() -> dict[str, str]:
            """List the configured workspace names and their local roots."""
            return {name: str(path) for name, path in workspace_files.WORKSPACES.items()}

    if workspace_store is not None and live:
        @server.tool(annotations=_tool_annotations("List Workspace Directory", read_only=True, destructive=False, idempotent=True))
        async def list_workspace_dir(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            directory: Annotated[str, Field(description="Forward-slash relative directory inside workspace (empty for root).")] = "",
            depth: Annotated[StrictInt, Field(description="Traversal depth from 1 to 5 (default 2).")] = 2,
            limit: Annotated[StrictInt, Field(description="Maximum entries to return, 1 to 500 (default 100).")] = 100,
            after_path: Annotated[str, Field(description="Optional cursor path from previous 'next_after_path' to continue listing.")] = "",
            sort: Annotated[Literal["name", "mtime"], Field(description="Sort order: 'name' (default, alphabetical DFS) or 'mtime' (newest first).")] = "name",
        ) -> dict:
            """List files and subdirectories inside one workspace directory up to depth (default 2, limit 100). Supports 'after_path' pagination and 'sort' ('name' or 'mtime'); protected paths are skipped."""
            list_dir_fn = getattr(live_workspaces, "list_dir", None)
            if list_dir_fn is None:
                raise NotImplementedError("live_workspaces.list_dir is not available")
            return await _run_blocking(
                list_dir_fn, workspace, directory=directory, depth=depth, limit=limit,
                after_path=after_path, sort=sort,
            )

        @server.tool(annotations=_tool_annotations("Find Workspace Files", read_only=True, destructive=False, idempotent=True))
        async def find_workspace_files(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            query: Annotated[str, Field(description="Case-insensitive literal filename fragment (1 to 120 characters).")],
            limit: Annotated[StrictInt, Field(description="Maximum paths to return, 1 to 50 (default 20).")] = 20,
        ) -> dict:
            """Find UTF-8 text file candidates in one workspace using a literal filename fragment and Windows Everything."""
            return await _run_blocking(live_workspaces.find_files, workspace_store, workspace, query, limit)

        @server.tool(annotations=_tool_annotations("Search Workspace Content", read_only=True, destructive=False, idempotent=True))
        async def search_workspace_content(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            query: Annotated[str, Field(description="Case-insensitive literal single-line text to search (1 to 120 characters).")],
            directory: Annotated[str, Field(description="Optional forward-slash relative directory to narrow the search.")] = "",
            limit: Annotated[StrictInt, Field(description="Maximum matching lines to return, 1 to 50 (default 20).")] = 20,
        ) -> dict:
            """Search current UTF-8 text for a case-insensitive literal. Returns 'workspace/rel' forward-slash paths, one-based lines and snippets (files >1 MiB and protected paths are skipped). Use a forward-slash relative directory to narrow truncated scans."""
            return await _run_blocking(live_workspaces.search_content, workspace_store, workspace, query, directory, limit)

        @server.tool(annotations=_tool_annotations("Read Workspace File Ranges", read_only=True, destructive=False, idempotent=True))
        async def read_workspace_ranges(
            ranges: Annotated[list[WorkspaceRange], Field(description="1 to 8 inclusive 1-based line ranges to read.")],
        ) -> list[dict]:
            """Read up to 8 inclusive one-based ranges from current UTF-8 files without sharing snapshots. Paths must use 'workspace/rel' forward-slash format; max file size is 1 MiB, each range returns at most 300 lines and 12288 characters, with a 28 KiB cross-range response budget. Use returned versions for edits and next to continue; a missing file returns version 'missing'."""
            return await _run_blocking(workspace_files.read_workspace_ranges, workspace_store, ranges, reader=live_workspaces.read_live)

        @server.tool(annotations=_tool_annotations("Query Workspace Git", read_only=True, destructive=False, idempotent=True))
        async def query_workspace_git(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            operation: Annotated[GitOperation, Field(description="Read-only git operation: 'status', 'log', or 'diff'.")] = "status",
            directory: Annotated[str, Field(description="Optional forward-slash relative directory for nested git repositories.")] = "",
            path: Annotated[str, Field(description="Workspace file path ('workspace/rel') required when operation='diff'.")] = "",
            limit: Annotated[StrictInt, Field(description="Maximum log commits to return, 1 to 50 (default 20).")] = 20,
        ) -> dict:
            """Read-only git status, log or diff inside one workspace. diff needs a workspace file path and shows its unstaged changes. Use directory to select a nested repository."""
            return await _run_blocking(live_workspaces.git_query, workspace_store, workspace, operation, directory, path, limit)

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

        @server.tool(annotations=_tool_annotations("Run Workspace Command", read_only=False, destructive=True, idempotent=False, open_world=True))
        async def run_workspace_command(
            workspace: Annotated[str, Field(description="Workspace name from list_workspaces.")],
            command: Annotated[str, Field(description="PowerShell command to execute inside the workspace directory (max 16000 characters).")],
            directory: Annotated[str, Field(description="Optional forward-slash relative working directory inside workspace.")] = "",
            timeout_seconds: Annotated[StrictInt, Field(description="Command timeout in seconds, 1 to 600 (default 20).")] = 20,
            background: Annotated[StrictBool, Field(description="Set True to immediately return a background job_id and poll via read_command_job.")] = False,
        ) -> dict:
            """Run a PowerShell command inside one workspace directory for tests, builds, scripts, or specialized CLIs. Do NOT use this tool to replace dedicated file, search, or read-only git tools (list_workspace_dir, find_workspace_files, search_workspace_content, read_workspace_ranges, edit_workspace_file, write_workspace_file, query_workspace_git). Set background=True (or timeout_seconds>25) for long-running commands, then poll with read_command_job using its returned suggested_poll_seconds."""
            return await _run_blocking(
                workspace_commands.run_workspace_command,
                workspace_store, workspace, command, directory, timeout_seconds, background,
            )

        @server.tool(annotations=_tool_annotations("Read Command Job", read_only=True, destructive=False, idempotent=True))
        async def read_command_job(
            job_id: Annotated[str, Field(description="Job ID returned by run_workspace_command.")],
            wait_seconds: Annotated[StrictInt, Field(description="Optional seconds to wait for completion before returning snapshot, 0 to 20 (default 0).")] = 0,
            stream: Annotated[Literal["both", "stdout", "stderr"], Field(description="Stream to inspect when paging/searching: 'both', 'stdout', or 'stderr' (default 'both').")] = "both",
            offset: Annotated[StrictInt, Field(description="Optional 0-based character offset to page through full spilled output.")] = 0,
            query: Annotated[str, Field(description="Optional case-insensitive substring to search across full spilled output.")] = "",
            since_offset: Annotated[StrictInt | None, Field(description="Optional 0-based character offset to fetch only newly appended tail delta output.")] = None,
        ) -> dict:
            """Check status, elapsed/remaining time, char counts, and suggested_poll_seconds of a command job. Wait up to 20s, page with offset, tail with since_offset, or search full output with query."""
            return await _run_blocking(workspace_commands.read_command_job, job_id, wait_seconds, stream, offset, query, since_offset)

        @server.tool(annotations=_tool_annotations("Stop Command Job", read_only=False, destructive=True, idempotent=True))
        async def stop_command_job(
            job_id: Annotated[str, Field(description="Running background job ID to terminate.")],
        ) -> dict:
            """Stop a running background command job and return its captured output."""
            return await _run_blocking(workspace_commands.stop_command_job, job_id)

    if workspace_store is not None and not live:

        @server.tool(annotations=_tool_annotations("Read Workspace Snapshot", read_only=True, destructive=False, idempotent=True))
        def read_workspace_text(
            path: Annotated[str, Field(description="Shared workspace file path in 'workspace/rel' forward-slash format.")],
        ) -> dict:
            """Read a locally shared workspace text snapshot and its version, such as thesis/notes.md."""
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


DEFAULT_UVICORN_KEEP_ALIVE_SECONDS = 75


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
    public_base = os.environ.get("MCP_PUBLIC_BASE", PUBLIC_BASE).strip().rstrip("/") or PUBLIC_BASE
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
