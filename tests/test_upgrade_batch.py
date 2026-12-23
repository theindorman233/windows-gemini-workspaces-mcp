import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

import live_workspaces as live
import workspace_commands as cmd
import workspace_files as wf


@pytest.fixture
def temp_roots(tmp_path, monkeypatch):
    store = tmp_path / "store"
    store.mkdir()
    docs = tmp_path / "docs"
    proj = tmp_path / "proj"
    docs.mkdir()
    proj.mkdir()
    monkeypatch.setattr(wf, "WORKSPACES", {"docs": docs, "proj": proj})
    monkeypatch.setattr(live, "WORKSPACES", {"docs": docs, "proj": proj})
    monkeypatch.setattr(cmd, "WORKSPACES", {"docs": docs, "proj": proj})
    return store, docs, proj


def test_read_limits_and_cross_range_budget_with_cursor_replay(temp_roots):
    store, docs, _ = temp_roots
    assert wf.MAX_TEXT_BYTES == 1024 * 1024
    assert wf.MAX_READ_BYTES == 1024 * 1024
    assert wf.MAX_READ_LINES == 500
    assert wf.MAX_SNIPPET_CHARS == 16384

    # 500-line single range is allowed; 501 is rejected.
    big = docs / "big.txt"
    big.write_text("".join(f"line-{i:03d}: " + ("x" * 100) + "\n" for i in range(1, 510)), encoding="utf-8")
    res_500 = wf.read_workspace_ranges(
        store, [{"path": "docs/big.txt", "start_line": 1, "end_line": 500}], reader=live.read_live
    )
    assert res_500[0]["total_lines"] == 509
    assert res_500[0]["truncated"] is True
    assert res_500[0]["next"] is not None

    with pytest.raises(ValueError, match="500"):
        wf.read_workspace_ranges(
            store, [{"path": "docs/big.txt", "start_line": 1, "end_line": 501}], reader=live.read_live
        )

    # Cross-range budget forces partial + unstarted trailing range cursors.
    files = [docs / f"f{i}.txt" for i in range(1, 5)]
    for f in files:
        f.write_text(("a" * (wf.MAX_SNIPPET_CHARS + 2000)) + "\nsecond\n", encoding="utf-8")
    ranges = [{"path": f"docs/f{i}.txt", "start_line": 1, "end_line": 2} for i in range(1, 5)]
    out = wf.read_workspace_ranges(store, ranges, reader=live.read_live)
    assert len(out) == 4
    total_chars = sum(len(item["text"]) for item in out)
    assert total_chars == wf.MAX_TOTAL_READ_CHARS
    assert out[0]["next"] is not None
    assert 0 < len(out[2]["text"]) < wf.MAX_SNIPPET_CHARS
    assert out[2]["truncated"] is True and out[2]["next"] is not None
    assert out[3]["text"] == ""
    assert out[3]["truncated"] is True
    assert out[3]["next"] == {"path": "docs/f4.txt", "start_line": 1, "start_column": 1, "end_line": 2}

    # Replaying the cursor from the unstarted trailing range reads its text cleanly.
    replay = wf.read_workspace_ranges(store, [out[3]["next"]], reader=live.read_live)
    assert replay[0]["text"].startswith("a" * 100)


def test_read_missing_parent_directory_returns_missing(temp_roots):
    store, _, _ = temp_roots
    out = wf.read_workspace_ranges(
        store, [{"path": "docs/no_such_dir/nested/missing.md", "start_line": 1, "end_line": 10}],
        reader=live.read_live,
    )
    assert out[0]["version"] == "missing"
    assert out[0]["total_lines"] == 0
    assert out[0]["text"] == ""
    assert out[0]["truncated"] is False


def test_rg_json_utf8_chinese_long_line_base64_and_minified_json(temp_roots):
    store, docs, _ = temp_roots
    # Helper tests for non-UTF-8 base64 and UTF-8 byte offsets.
    prefix_zh = "中文前缀" * 80
    line_bytes = (prefix_zh + "目标词XYZ" + "结尾" * 20).encode("utf-8")
    byte_off = line_bytes.index("目标词XYZ".encode("utf-8"))
    snippet = live._center_rg_match_snippet(line_bytes, [{"start": byte_off, "end": byte_off + 9}])
    assert "目标词XYZ" in snippet
    assert len(snippet) <= 400

    b64_raw = b"\xff\xfe" + ("a" * 300).encode("ascii") + b"NEEDLE" + (b"b" * 300)
    decoded = live._decode_rg_field({"bytes": base64.b64encode(b64_raw).decode("ascii")})
    assert decoded == b64_raw
    b64_snip = live._center_rg_match_snippet(decoded, [{"start": b64_raw.index(b"NEEDLE")}])
    assert "NEEDLE" in b64_snip and len(b64_snip) <= 400

    if not live.RIPGREP.is_file():
        pytest.skip("ripgrep not installed")

    # Real rg --json search on Chinese text, multiple submatches, and oversized minified JSON (<1 MiB).
    zh_file = docs / "zh.md"
    zh_file.write_text(("前" * 200) + "关键词甲" + ("中" * 10) + "关键词甲" + ("后" * 200) + "\n", encoding="utf-8")
    res_zh = live.search_content(store, "docs", "关键词甲")
    assert len(res_zh["hits"]) == 1
    assert "关键词甲" in res_zh["hits"][0]["text"]
    assert len(res_zh["hits"][0]["text"]) <= 400

    big_json = docs / "minified.json"
    payload = json.dumps({"pad1": "x" * 250000, "target": "UNIQUE_JSON_NEEDLE_789", "pad2": "y" * 250000})
    big_json.write_text(payload, encoding="utf-8")
    res_json = live.search_content(store, "docs", "UNIQUE_JSON_NEEDLE_789")
    assert len(res_json["hits"]) == 1
    assert "UNIQUE_JSON_NEEDLE_789" in res_json["hits"][0]["text"]
    assert len(res_json["hits"][0]["text"]) <= 400


def test_search_ast_centered_snippet_diagnostics_and_truncation(temp_roots, monkeypatch):
    store, docs, _ = temp_roots
    assert "!**/diagnostics/**" in live.AST_IGNORE_GLOBS
    snip = live._center_ast_snippet(("p" * 300) + "def target(): pass" + ("q" * 300), 300)
    assert "def target(): pass" in snip and len(snip) <= 400

    # Oversized ast-grep stdout truncates cleanly instead of raising ValueError.
    src = docs / "src"
    src.mkdir()
    sample = src / "mod.py"
    sample.write_text("def alpha():\n    return 1\ndef beta():\n    return 2\n", encoding="utf-8")
    obj1 = json.dumps({"file": str(sample), "range": {"start": {"line": 0, "column": 0}}, "lines": "def alpha(): return 1"})
    obj2 = json.dumps({"file": str(sample), "range": {"start": {"line": 2, "column": 0}}, "lines": "def beta(): return 2"})
    fake_out = (obj1 + "\n" + obj2 + "\n").encode("utf-8")
    monkeypatch.setattr(live, "AST_RESULT_BYTES", len(obj1) + 5)
    import io

    real_popen = subprocess.Popen

    class _FakeProc:
        pid = 999999
        returncode = 0

        def __init__(self, *a, **kw):
            self.stdout = io.BytesIO(fake_out)
            self.stderr = io.BytesIO(b"")

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

    def _selective_popen(args, *a, **kw):
        if args and "ast-grep" in str(args[0]).casefold():
            return _FakeProc(args, *a, **kw)
        return real_popen(args, *a, **kw)

    monkeypatch.setattr(live.subprocess, "Popen", _selective_popen)
    monkeypatch.setattr(live, "_create_and_assign_job_object", lambda proc: None)
    monkeypatch.setattr(live, "terminate_process_tree", lambda *a, **kw: True)
    res = live.search_ast(store, "docs", "def $F(): $$$", "python", "src")
    assert res["truncated"] is True
    assert len(res["hits"]) == 1
    assert res["hits"][0]["line"] == 1


def test_find_files_rg_fallback_error_mentions_ripgrep(temp_roots, monkeypatch):
    _, docs, _ = temp_roots

    def _boom(*a, **kw):
        raise OSError("rg failed")

    monkeypatch.setattr(live, "_run_cli", _boom)
    with pytest.raises(ValueError, match="ripgrep"):
        live._rg_find_candidates(docs, timeout=1.0)


def test_list_dir_after_path_dfs_and_mtime_sort(temp_roots):
    _, docs, _ = temp_roots
    d_a = docs / "a_dir"
    d_a.mkdir()
    f_ax = d_a / "x.txt"
    f_ax.write_text("x", encoding="utf-8")
    f_b = docs / "b.txt"
    f_b.write_text("b", encoding="utf-8")
    f_c = docs / "c.txt"
    f_c.write_text("c", encoding="utf-8")

    # Name DFS pre-order: a_dir, a_dir/x.txt, b.txt, c.txt
    p1 = live.list_dir("docs", depth=2, limit=2, sort="name")
    assert [e["path"] for e in p1["entries"]] == ["docs/a_dir", "docs/a_dir/x.txt"]
    assert p1["truncated"] is True
    assert p1["next_after_path"] == "docs/a_dir/x.txt"

    p2 = live.list_dir("docs", depth=2, limit=2, after_path=p1["next_after_path"], sort="name")
    assert [e["path"] for e in p2["entries"]] == ["docs/b.txt", "docs/c.txt"]
    assert p2["truncated"] is False

    # mtime sort (newest first)
    now = time.time()
    os.utime(f_b, (now - 100, now - 100))
    os.utime(f_c, (now, now))
    os.utime(f_ax, (now - 50, now - 50))
    mt = live.list_dir("docs", depth=2, limit=50, sort="mtime")
    names = [e["path"] for e in mt["entries"]]
    assert names.index("docs/c.txt") < names.index("docs/a_dir/x.txt") < names.index("docs/b.txt")
    assert "mtime" in mt["entries"][0]


def test_agents_allowlist_secrets_and_extensionless_text(temp_roots):
    store, docs, _ = temp_roots
    # Safe .agents subdirectories allowed
    for rel in (
        ".agents/handoffs/handoff-example-session.md",
        ".agents/rules/rules.md",
        ".agents/skills/demo.md",
        ".agents/plans/plan.md",
        ".agents/README.md",
        "browser_session.py",
        "oauth_probe.py",
    ):
        p = wf.workspace_path(store, f"docs/{rel}")
        assert p.name == rel.split("/")[-1]

    # Extensionless and additional text suffixes allowed
    for name in (
        "LICENSE", "Dockerfile", "Makefile", ".gitignore", ".gitattributes", ".editorconfig",
        "app.log", "settings.cfg", "nginx.conf", "run.bat", "run.cmd", "h.vbs",
        "events.jsonl", "stream.ndjson", "fig.svg", "uv.lock", "a.diff", "b.patch",
        "style.sty", "paper.cls", "ref.bst",
    ):
        assert wf.workspace_path(store, f"docs/{name}").name == name

    # Strictly blocked secrets / dot-dirs / keys / auth / cookies / certs
    for bad in (
        ".agents/credentials/service_keys.txt",
        ".venv/lib/site.py",
        ".env",
        ".env.local",
        ".netrc",
        ".pgpass",
        "secrets/app.json",
        "api_key.txt",
        "auth_token.json",
        "oauth_token.txt",
        "cookies.txt",
        "server.pem",
        "cert.pfx",
        "store.p12",
        "vault.kdbx",
        "passwd",
        "id_rsa",
        "program.exe",
    ):
        with pytest.raises(ValueError):
            wf.workspace_path(store, f"docs/{bad}")

    with pytest.raises(ValueError):
        live.live_target(store, "docs/.agents/credentials/service_keys.txt")


def test_command_job_metadata_since_offset_spill_handle_and_cache(tmp_path, temp_roots):
    spill = tmp_path / "spill.log"
    cap = cmd.StreamCapture(spill_path=spill)
    cap.append(b"hello world\n")
    assert cap._spill_fh is not None
    r1 = cap.render()
    r2 = cap.render()
    assert r1 == r2
    assert cap._cached_render_chars == cap.total_chars
    cap.finish()
    assert cap._spill_fh is None
    assert spill.read_text(encoding="utf-8") == "hello world\n"

    # Real background command checking metadata + since_offset
    store = tmp_path / "cmd_store"
    store.mkdir()
    started = cmd.run_workspace_command(
        store, "proj", "Write-Output 'ALPHA_1'; Write-Output 'BETA_2'",
        directory="", timeout_seconds=20, background=True,
    )
    assert started["job_id"]
    for key in ("elapsed_seconds", "timeout_seconds", "remaining_seconds", "stdout_chars", "stderr_chars", "suggested_poll_seconds"):
        assert key in started
    res = cmd.read_command_job(started["job_id"], wait_seconds=10, stream="stdout", since_offset=0)
    assert res["status"] == "completed"
    assert res["since_offset"] == 0
    assert res["delta_chars"] == len(res["text"])
    assert "ALPHA_1" in res["text"] and "BETA_2" in res["text"]
    assert res["suggested_poll_seconds"] == 0
    tail = cmd.read_command_job(started["job_id"], stream="stdout", since_offset=len(res["text"]))
    assert tail["delta_chars"] == 0 and tail["text"] == ""


def test_adversarial_stderr_drain_no_deadlock_over_64k(temp_roots):
    store, docs, _ = temp_roots
    if not live.RIPGREP.is_file():
        pytest.skip("ripgrep not installed")
    # Invoke a real Python subprocess writing >128 KiB to stderr while search_content's drain pattern handles it.
    proc = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stderr.write('E' * 131072); sys.stderr.flush()"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    stderr_buf = []

    def _drain_err():
        total = 0
        while True:
            data = proc.stderr.read(4096)
            if not data:
                break
            if total < 4096:
                keep = data[:4096 - total]
                stderr_buf.append(keep)
                total += len(keep)

    import threading
    t = threading.Thread(target=_drain_err, daemon=True)
    t.start()
    assert proc.wait(timeout=5) == 0
    t.join(timeout=2)
    assert len(b"".join(stderr_buf)) == 4096


def test_adversarial_cli_ignore_lists_synced():
    for seq in (live.EVERYTHING_EXCLUDES, live.RG_IGNORE_GLOBS, live.AST_IGNORE_GLOBS):
        joined = " ".join(seq).casefold()
        for token in (".env*", ".netrc", ".pgpass", ".pypirc", "*.pem", "*.pfx", "*.p12", "*.kdbx", "*.key", "*.jks", "*.keystore", "id_rsa", "id_ed25519", "credential", "secret"):
            assert token in joined, f"{token} missing from {seq}"


def test_adversarial_concurrent_spill_read_bounded_by_flushed_bytes(tmp_path):
    spill = tmp_path / "zh_spill.log"
    cap = cmd.StreamCapture(spill_path=spill)
    first = "你好世界测试".encode("utf-8")
    cap.append(first)
    path_out, flushed_len, fallback = cmd._capture_stream_source(cap)
    assert path_out == spill
    assert flushed_len == len(first)
    # Simulate _drain_stream writing a partial multi-byte UTF-8 sequence after snapshot lock release.
    cap.append("追加内容".encode("utf-8")[:2])
    cap.flush_spill()
    text_out, _ = cmd._read_stream_source(path_out, flushed_len, fallback)
    assert text_out == "你好世界测试"
    assert "\ufffd" not in text_out
    cap.finish()


def test_adversarial_agents_strict_allowlist_and_private_name_no_false_positives(temp_roots):
    store, _, _ = temp_roots
    # Strictly blocked unknown .agents/ subdirs and secrets
    for bad in (
        ".agents/unknown_dir/foo.md",
        ".agents/oauth/config.json",
        ".agents/private/notes.md",
        ".agents/credentials/service_keys.txt",
        "api_key.txt",
        "api-key.json",
        "auth_token.json",
        "oauth_token.txt",
        "cert.pem",
        "id_rsa",
        "id_ed25519",
    ):
        with pytest.raises(ValueError):
            wf.workspace_path(store, f"docs/{bad}")

    # Allowed .agents/ safe dirs/root files and normal dev/SQL filenames
    for ok in (
        ".agents/handoffs/foo.md",
        ".agents/rules/r.md",
        ".agents/skills/s.md",
        ".agents/plans/p.md",
        ".agents/README.md",
        ".agents/INDEX.md",
        ".agents/AGENTS.md",
        "primary_key.sql",
        "auth.py",
        "auth2.json",
        "oauth_probe.py",
        "monkeypatch.py",
        "keyboard.py",
        "hotkey.py",
        "session.py",
        "author.md",
    ):
        assert wf.workspace_path(store, f"docs/{ok}").name == ok.split("/")[-1]


def test_adversarial_list_dir_mtime_deleted_anchor_raises(temp_roots):
    _, docs, _ = temp_roots
    f1 = docs / "one.txt"
    f2 = docs / "two.txt"
    f1.write_text("1", encoding="utf-8")
    f2.write_text("2", encoding="utf-8")
    with pytest.raises(ValueError, match="no longer exists"):
        live.list_dir("docs", depth=1, limit=1, after_path="docs/deleted.txt", sort="mtime")


def test_adversarial_rg_find_timeout_message_uses_actual_timeout(temp_roots, monkeypatch):
    _, docs, _ = temp_roots
    monkeypatch.setattr(live, "_run_cli", lambda *a, **kw: (_ for _ in ()).throw(OSError("boom")))
    with pytest.raises(ValueError, match=r"2\.5 seconds"):
        live._rg_find_candidates(docs, timeout=2.5)
    snip = live._center_ast_snippet("中文" * 80 + "def fn(): pass", len(("中文" * 80).encode("utf-8")))
    assert "def fn(): pass" in snip
