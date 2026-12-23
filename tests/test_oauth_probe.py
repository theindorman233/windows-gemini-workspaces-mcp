import asyncio

from types import SimpleNamespace

import pytest
from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.auth.providers.github import GitHubProvider
from starlette.testclient import TestClient

from oauth_probe import create_probe, resolve_probe_path

TEST_PUBLIC_BASE = "https://fixture.example.invalid"
TEST_PUBLIC_HOST = "fixture.example.invalid"


@pytest.mark.parametrize("subject,accepted", [("fixture-owner-id", True), ("999999999", False), (None, False)])
def test_provider_requires_owner(monkeypatch, subject, accepted):
    async def verified_token(provider, token):
        return AccessToken(token=token, client_id="test", scopes=[], subject=subject)

    monkeypatch.setattr(GitHubProvider, "load_access_token", verified_token)
    provider = create_probe("fixture-only").auth
    assert (asyncio.run(provider.load_access_token("fixture")) is not None) is accepted


def test_probe_only_and_public_oauth_discovery():
    server = create_probe("fixture-only")
    assert [tool.name for tool in asyncio.run(server.list_tools())] == ["probe"]
    with TestClient(server.http_app()) as client:
        denied = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert denied.status_code == 401
        assert f'{TEST_PUBLIC_BASE}/.well-known/oauth-protected-resource/mcp' in denied.headers["www-authenticate"]
        resource = client.get("/.well-known/oauth-protected-resource/mcp")
        assert resource.status_code == 200
        assert resource.json()["resource"] == f"{TEST_PUBLIC_BASE}/mcp"
        metadata = client.get("/.well-known/oauth-authorization-server")
        assert metadata.status_code == 200
        assert metadata.json()["registration_endpoint"] == f"{TEST_PUBLIC_BASE}/register"
        assert metadata.json()["code_challenge_methods_supported"] == ["S256"]


def test_funnel_host_and_origin_are_allowed_without_disabling_guard():
    app = create_probe("fixture-only").http_app(
        host_origin_protection=True,
        allowed_hosts=[TEST_PUBLIC_HOST], allowed_origins=[TEST_PUBLIC_BASE],
    )
    path = "/mcp"
    with TestClient(app) as client:
        assert client.post(path, headers={"Host": TEST_PUBLIC_HOST, "Origin": TEST_PUBLIC_BASE}).status_code == 401
        assert client.post(path, headers={"Host": "unrelated.invalid"}).status_code == 421
        assert client.post(path, headers={"Host": TEST_PUBLIC_HOST, "Origin": "https://unrelated.invalid"}).status_code == 403


@pytest.mark.parametrize("environment", ["", "-sandbox", "-test"])
@pytest.mark.parametrize("route", ["a", "r"])
def test_google_redirect_registration(environment, route):
    redirect = f"https://oauth-redirect{environment}.googleusercontent.com/{route}/fixture"
    with TestClient(create_probe("fixture-only").http_app()) as client:
        response = client.post("/register", json={
            "redirect_uris": [redirect], "application_type": "web",
            "token_endpoint_auth_method": "none",
        })
    assert response.status_code == 201
    assert response.json()["redirect_uris"] == [redirect]


def test_registration_rejection_logs_host_only(caplog):
    with TestClient(create_probe("fixture-only").http_app()) as client:
        response = client.post("/register", json={
            "redirect_uris": ["https://unrelated.invalid/callback?state=fixture-private"],
            "application_type": "web", "token_endpoint_auth_method": "none",
        })
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_redirect_uri"
    assert "unrelated.invalid" in caplog.text
    assert "fixture-private" not in caplog.text


def test_probe_path_override_and_protected_resource_route(tmp_path, monkeypatch):
    def make_options(**overrides):
        base = {"live_workspaces_store": None, "workspace_store": None, "edit_workspace": None,
                "synthetic_read": False}
        base.update(overrides)
        return SimpleNamespace(**base)

    monkeypatch.delenv("MCP_PROBE_PATH", raising=False)
    assert resolve_probe_path(make_options()) == "/mcp"
    assert resolve_probe_path(make_options(synthetic_read=True)) == "/mcp-fixture"
    assert resolve_probe_path(make_options(edit_workspace=tmp_path)) == "/mcp-edit-fixture"
    assert resolve_probe_path(make_options(workspace_store=tmp_path)) == "/mcp-workspaces-v2"
    live_options = make_options(live_workspaces_store=tmp_path)
    assert resolve_probe_path(live_options) == "/mcp-workspaces-live"
    for blank in ("", "   "):
        monkeypatch.setenv("MCP_PROBE_PATH", blank)
        assert resolve_probe_path(live_options) == "/mcp-workspaces-live"
    for invalid in ("no-leading-slash", "//mcp-live-2", "/mcp-live-2?x=1", "/mcp live"):
        monkeypatch.setenv("MCP_PROBE_PATH", invalid)
        with pytest.raises(ValueError, match="single path"):
            resolve_probe_path(live_options)
    monkeypatch.setenv("MCP_PROBE_PATH", "/mcp-live-2")
    resolved = resolve_probe_path(live_options)
    assert resolved == "/mcp-live-2"
    app = create_probe("fixture-only", workspace_store=tmp_path, live=True).http_app(path=resolved)
    with TestClient(app) as client:
        denied = client.post(resolved, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert denied.status_code == 401
        assert f"{TEST_PUBLIC_BASE}/.well-known/oauth-protected-resource{resolved}" in denied.headers["www-authenticate"]
        resource = client.get(f"/.well-known/oauth-protected-resource{resolved}")
        assert resource.status_code == 200
        assert resource.json()["resource"] == f"{TEST_PUBLIC_BASE}{resolved}"


def test_live_probe_persists_oauth_clients_and_uses_long_ttls(tmp_path):
    first = create_probe("fixture-only", workspace_store=tmp_path, live=True)
    assert first.auth._fastmcp_access_token_expiry_seconds == 30 * 86400
    assert first.auth._fallback_refresh_token_expiry_seconds == 180 * 86400
    assert first.auth._token_expiry_threshold_seconds == 300
    redirect = "https://oauth-redirect.googleusercontent.com/r/persist-test"
    with TestClient(first.http_app(path="/mcp")) as client:
        registered = client.post("/register", json={
            "redirect_uris": [redirect], "application_type": "web",
            "token_endpoint_auth_method": "none",
        })
    assert registered.status_code == 201
    client_id = registered.json()["client_id"]

    restarted = create_probe("fixture-only", workspace_store=tmp_path, live=True)
    assert restarted.auth._jwt_signing_key == first.auth._jwt_signing_key
    loaded = asyncio.run(restarted.auth.get_client(client_id))
    assert loaded is not None
    assert [str(uri) for uri in loaded.redirect_uris] == [redirect]


@pytest.mark.parametrize("flag", ["0", "false", "FALSE"])
def test_dcr_disabled_blocks_new_registration(monkeypatch, caplog, flag):
    monkeypatch.setenv("MCP_ALLOW_DCR", flag)
    redirect = "https://oauth-redirect.googleusercontent.com/r/dcr-disabled"
    with caplog.at_level("WARNING"), TestClient(create_probe("fixture-only").http_app()) as client:
        response = client.post("/register", json={
            "redirect_uris": [redirect],
            "application_type": "web",
            "token_endpoint_auth_method": "none",
        })
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client_metadata"
    assert "dynamic client registration is disabled" in caplog.text


@pytest.mark.parametrize("live", [False, True])
def test_dcr_client_limit_rejects_excess_registrations(monkeypatch, caplog, tmp_path, live):
    monkeypatch.setenv("MCP_ALLOW_DCR", "1")
    monkeypatch.setenv("MCP_MAX_REGISTERED_CLIENTS", "2")
    server = create_probe("fixture-only", workspace_store=tmp_path if live else None, live=live)
    app = server.http_app(path="/mcp") if live else server.http_app()
    with caplog.at_level("WARNING"), TestClient(app) as client:
        for idx in range(2):
            resp = client.post("/register", json={
                "redirect_uris": [f"https://oauth-redirect.googleusercontent.com/r/limit-{idx}"],
                "application_type": "web",
                "token_endpoint_auth_method": "none",
            })
            assert resp.status_code == 201
        rejected = client.post("/register", json={
            "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/limit-overflow"],
            "application_type": "web",
            "token_endpoint_auth_method": "none",
        })
    assert rejected.status_code == 400
    assert rejected.json()["error"] == "invalid_client_metadata"
    assert "registered client limit reached (2/2)" in caplog.text


def test_live_mode_registers_list_workspace_dir_tool(tmp_path):
    server = create_probe("fixture-only", workspace_store=tmp_path, live=True)
    tool_names = {tool.name for tool in asyncio.run(server.list_tools())}
    assert {
        "list_workspace_dir", "outline_workspace_files", "query_workspace_tables",
        "batch_edit_workspace_files", "inspect_workspace_document", "run_workspace_checks",
        "restore_workspace_backup", "query_workspace_symbol", "python_session", "run_workspace_task",
    } <= tool_names
    assert len(tool_names) == 22


def test_fail_closed_rejects_missing_or_placeholder_config(monkeypatch):
    monkeypatch.delenv("MCP_GITHUB_OWNER_ID", raising=False)
    with pytest.raises(ValueError, match="MCP_GITHUB_OWNER_ID"):
        create_probe("fixture-only")

    monkeypatch.setenv("MCP_GITHUB_OWNER_ID", "123456789")
    with pytest.raises(ValueError, match="MCP_GITHUB_OWNER_ID"):
        create_probe("fixture-only")

    monkeypatch.setenv("MCP_GITHUB_OWNER_ID", "fixture-owner-id")
    monkeypatch.setenv("MCP_GITHUB_CLIENT_ID", "example-github-oauth-client-id")
    with pytest.raises(ValueError, match="MCP_GITHUB_CLIENT_ID"):
        create_probe("fixture-only")

    monkeypatch.setenv("MCP_GITHUB_CLIENT_ID", "fixture-client-id")
    monkeypatch.setenv("MCP_PUBLIC_BASE", "https://your-node.ts.net")
    with pytest.raises(ValueError, match="MCP_PUBLIC_BASE"):
        create_probe("fixture-only")


def test_live_tool_annotations_schemas_and_routing_descriptions(tmp_path):
    server = create_probe("fixture-only", workspace_store=tmp_path, live=True)
    tools = {tool.name: tool.to_mcp_tool() for tool in asyncio.run(server.list_tools())}

    read_only_tools = {
        "probe", "list_workspaces", "list_workspace_dir", "find_workspace_files",
        "search_workspace_content", "read_workspace_ranges", "outline_workspace_files",
        "query_workspace_git", "search_workspace_ast", "query_workspace_symbol",
        "query_workspace_tables", "inspect_workspace_document", "read_command_job",
    }
    open_world_tools = {
        "run_workspace_command", "run_workspace_checks", "run_workspace_task",
        "batch_edit_workspace_files", "python_session",
    }
    assert tools["run_workspace_task"].annotations.destructive_hint is True
    assert tools["run_workspace_task"].annotations.read_only_hint is False
    assert tools["python_session"].annotations.destructive_hint is True
    assert tools["python_session"].annotations.read_only_hint is False
    for name, tool in tools.items():
        ann = tool.annotations
        assert ann is not None and ann.title and tool.title == ann.title
        assert ann.open_world_hint is (name in open_world_tools)
        if name in read_only_tools:
            assert ann.read_only_hint is True
            assert ann.destructive_hint is False
            assert ann.idempotent_hint is True

    assert tools["edit_workspace_file"].annotations.destructive_hint is False
    assert tools["edit_workspace_file"].annotations.idempotent_hint is False
    assert tools["write_workspace_file"].annotations.destructive_hint is True
    assert tools["write_workspace_file"].annotations.idempotent_hint is False
    assert tools["batch_edit_workspace_files"].annotations.destructive_hint is True
    assert tools["batch_edit_workspace_files"].annotations.idempotent_hint is False
    assert tools["run_workspace_command"].annotations.destructive_hint is True
    assert tools["run_workspace_checks"].annotations.destructive_hint is True
    assert tools["stop_command_job"].annotations.destructive_hint is True
    assert tools["stop_command_job"].annotations.idempotent_hint is True
    assert tools["restore_workspace_backup"].annotations.destructive_hint is True
    assert tools["restore_workspace_backup"].annotations.read_only_hint is False

    git_props = tools["query_workspace_git"].input_schema["properties"]
    assert set(git_props["operation"]["enum"]) == {
        "status", "log", "diff", "diff_staged", "diff_stat", "show", "branch", "worktree", "blame",
    }
    ast_props = tools["search_workspace_ast"].input_schema["properties"]
    assert set(ast_props["language"]["enum"]) >= {"python", "typescript", "rust"}
    range_props = tools["read_workspace_ranges"].input_schema["properties"]["ranges"]["items"]["properties"]
    assert range_props["start_column"]["description"]
    assert tools["edit_workspace_file"].input_schema["properties"]["version"]["description"]
    assert tools["write_workspace_file"].input_schema["properties"]["version"]["description"]
    assert "Do NOT use this tool to replace" in tools["run_workspace_command"].description
    assert "Prefer edit_workspace_file" in tools["write_workspace_file"].description


def test_stateless_json_concurrent_duplicate_ids_and_safe_logging(tmp_path, monkeypatch, caplog):
    import httpx2
    import oauth_probe
    from starlette.middleware import Middleware as ASGIMiddleware

    monkeypatch.setattr(oauth_probe.OwnerGitHubProvider, "load_access_token",
                        lambda self, token: asyncio.sleep(0, result=AccessToken(
                            token=token, client_id="c1", scopes=[], subject="fixture-owner-id")))
    server = create_probe("fixture-only", workspace_store=tmp_path, live=True)
    app = server.http_app(
        path="/mcp",
        transport="streamable-http",
        stateless_http=True,
        json_response=True,
        middleware=[ASGIMiddleware(oauth_probe._SafeAccessLogMiddleware)],
    )

    async def exercise():
        async with app.lifespan(app):
            transport = httpx2.ASGITransport(app=app)
            async with httpx2.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
                headers = {
                    "Authorization": "Bearer valid",
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                }
                reqs = [
                    client.post("/mcp?secret=do-not-log", headers=headers,
                                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": "list_workspaces", "arguments": {}}}),
                    client.post("/mcp?secret=do-not-log", headers=headers,
                                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": "probe", "arguments": {}}}),
                ]
                return await asyncio.gather(*reqs)

    with caplog.at_level("INFO"):
        responses = asyncio.run(exercise())
    assert all(r.status_code == 200 and r.headers["content-type"].startswith("application/json") for r in responses)
    server_logs = "\n".join(r.getMessage() for r in caplog.records if r.name == "oauth_probe")
    assert "MCP tools/call done tool=list_workspaces status=ok" in server_logs
    assert "HTTP POST /mcp status=200" in server_logs
    assert "do-not-log" not in server_logs


def test_owner_provider_singleflight_deduplicates_concurrent_upstream_checks(tmp_path, monkeypatch):
    import sqlite3
    import time
    import httpx2
    from fastmcp.server.auth.oauth_proxy.models import JTIMapping, UpstreamTokenSet

    monkeypatch.setenv("MCP_GITHUB_OWNER_ID", "424242")
    with sqlite3.connect(tmp_path / "proposals.db") as conn:
        conn.execute("CREATE TABLE proposals (id TEXT PRIMARY KEY, body TEXT, state TEXT, approval TEXT)")
    server = create_probe("fixture-only", workspace_store=tmp_path, live=True)
    server.http_app(path="/mcp")
    provider = server.auth
    http_calls = 0

    async def mock_handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal http_calls
        http_calls += 1
        await asyncio.sleep(0.05)
        if request.url.path == "/user":
            return httpx2.Response(200, json={"id": 424242, "login": "owner"})
        return httpx2.Response(200, json=[], headers={"x-oauth-scopes": ""})

    mock_client = httpx2.AsyncClient(transport=httpx2.MockTransport(mock_handler))
    provider._token_validator._http_client = mock_client

    async def exercise():
        try:
            jti = "singleflight-jti"
            up_id = "singleflight-up"
            token = provider.jwt_issuer.issue_access_token(client_id="c1", scopes=[], jti=jti, expires_in=3600)
            await provider._jti_mapping_store.put(key=jti, value=JTIMapping(jti=jti, upstream_token_id=up_id, created_at=time.time()))
            await provider._upstream_token_store.put(
                key=up_id,
                value=UpstreamTokenSet(
                    upstream_token_id=up_id, access_token="gho_dummy", refresh_token=None,
                    refresh_token_expires_at=None, expires_at=time.time() + 3600,
                    token_type="Bearer", scope="", client_id="c1", created_at=time.time(),
                ),
            )
            valid_calls = [provider.load_access_token(token) for _ in range(4)]
            junk_calls = [provider.load_access_token(f"invalid.junk.{i}") for i in range(300)]
            return await asyncio.gather(*valid_calls, *junk_calls)
        finally:
            await mock_client.aclose()
            provider._token_validator._http_client = None

    results = asyncio.run(exercise())
    assert all(r is not None for r in results[:4])
    assert all(r is None for r in results[4:])
    assert http_calls == 1
    assert getattr(provider, "_token_verify_locks", {}) == {}


def test_lifespan_initializes_and_closes_shared_http_client(tmp_path):
    server = create_probe("fixture-only", workspace_store=tmp_path, live=True)
    app = server.http_app(path="/mcp", transport="streamable-http", stateless_http=True, json_response=True)
    verifier = server.auth._token_validator
    assert verifier._http_client is None

    async def cycle():
        async with app.lifespan(app):
            assert verifier._http_client is not None and not verifier._http_client.is_closed
            return verifier._http_client

    client_used = asyncio.run(cycle())
    assert client_used.is_closed
    assert verifier._http_client is None


def test_build_uvicorn_config_defaults_to_120s_and_honors_env_override(monkeypatch):
    import oauth_probe

    monkeypatch.delenv("MCP_KEEP_ALIVE_SECONDS", raising=False)
    cfg = oauth_probe.build_uvicorn_config()
    assert cfg == {"access_log": False, "proxy_headers": False, "timeout_keep_alive": 120}

    monkeypatch.setenv("MCP_KEEP_ALIVE_SECONDS", "95")
    assert oauth_probe.build_uvicorn_config()["timeout_keep_alive"] == 95

    monkeypatch.setenv("MCP_KEEP_ALIVE_SECONDS", "0")
    with pytest.raises(ValueError, match="MCP_KEEP_ALIVE_SECONDS"):
        oauth_probe.build_uvicorn_config()


def test_healthz_returns_minimal_ok_without_auth():
    app = create_probe("fixture-only").http_app(
        host_origin_protection=True,
        allowed_hosts=[TEST_PUBLIC_HOST], allowed_origins=[TEST_PUBLIC_BASE],
    )
    with TestClient(app) as client:
        resp = client.get("/healthz", headers={"Host": TEST_PUBLIC_HOST})
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_benign_win_reset_filter_is_narrow():
    import logging
    from oauth_probe import _BenignWinResetFilter

    flt = _BenignWinResetFilter()

    def make_record(name: str, msg: str, exc: BaseException | None):
        exc_info = (type(exc), exc, None) if exc is not None else None
        return logging.LogRecord(name, logging.ERROR, __file__, 1, msg, (), exc_info)

    win_reset = ConnectionResetError("connection reset")
    win_reset.winerror = 10054
    other_reset = ConnectionResetError("other reset")
    other_reset.winerror = 10053

    assert not flt.filter(make_record(
        "asyncio",
        "Exception in callback _ProactorBasePipeTransport._call_connection_lost()",
        win_reset,
    ))
    assert flt.filter(make_record("asyncio", "Exception in callback other_cb()", win_reset))
    assert flt.filter(make_record(
        "asyncio",
        "Exception in callback _ProactorBasePipeTransport._call_connection_lost()",
        other_reset,
    ))
    assert flt.filter(make_record(
        "asyncio",
        "Exception in callback _ProactorBasePipeTransport._call_connection_lost()",
        RuntimeError("boom"),
    ))
    assert flt.filter(make_record(
        "oauth_probe",
        "Exception in callback _ProactorBasePipeTransport._call_connection_lost()",
        win_reset,
    ))


def test_live_token_cache_ttl_defaults_to_3600_and_honors_env(monkeypatch, tmp_path):
    import oauth_probe

    monkeypatch.delenv("MCP_TOKEN_CACHE_TTL_SECONDS", raising=False)
    assert oauth_probe._live_token_cache_ttl() == 3600
    server = create_probe("fixture-only", workspace_store=tmp_path, live=True)
    assert server.auth._token_validator._cache._ttl == 3600

    monkeypatch.setenv("MCP_TOKEN_CACHE_TTL_SECONDS", "900")
    assert oauth_probe._live_token_cache_ttl() == 900

    monkeypatch.setenv("MCP_TOKEN_CACHE_TTL_SECONDS", "10")
    assert oauth_probe._live_token_cache_ttl() == 60

    monkeypatch.setenv("MCP_TOKEN_CACHE_TTL_SECONDS", "invalid")
    assert oauth_probe._live_token_cache_ttl() == 3600


def test_run_blocking_enforces_concurrency_limit(monkeypatch):
    import threading
    import time
    import oauth_probe

    monkeypatch.setenv("MCP_MAX_CONCURRENT_BLOCKING", "2")
    lock = threading.Lock()
    active = 0
    peak = 0

    def slow_work():
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        try:
            time.sleep(0.05)
        finally:
            with lock:
                active -= 1

    async def exercise():
        await asyncio.gather(*(oauth_probe._run_blocking(slow_work) for _ in range(6)))

    asyncio.run(exercise())
    assert peak == 2
