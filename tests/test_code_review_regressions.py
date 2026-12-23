"""Regression tests for the two-axis Code Review findings."""

from __future__ import annotations

import base64
import gzip
import json
import shlex
import sqlite3
import tracemalloc
from pathlib import Path
from urllib.parse import urlencode

import pytest

from conftest import make_http_flow, write_capture
from mitm_inspect import auto_decode
from mitm_inspect.auto_decode import decode_value
from mitm_inspect.cache import ensure_index
from mitm_inspect.cli import main
from mitm_inspect.html_extract import extract_html
from mitm_inspect.overview import OverviewOptions, format_overview_text, query_overview
from mitm_inspect.schema import SCHEMA_VERSION, open_db
from mitm_inspect.search import find_value_in_artifact


def _extract_footer_command(text: str, prefix: str) -> list[str]:
    for line in text.splitlines():
        if prefix in line:
            return shlex.split(line.split(prefix, 1)[1].strip())
    raise AssertionError(f"Footer prefix {prefix!r} not found in output:\n{text}")


def test_decode_value_bounds_gzip_decompression_for_zip_bombs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = json.dumps({"ok": "small-gzip-value"}).encode("utf-8")
    encoded = base64.urlsafe_b64encode(gzip.compress(payload)).rstrip(b"=").decode("ascii")
    blob = decode_value(encoded)
    assert blob is not None
    assert blob.kind == "json"
    assert blob.decoded == {"ok": "small-gzip-value"}

    monkeypatch.setattr(auto_decode, "_MAX_DECOMPRESS_BYTES", 64 * 1024)
    bomb = gzip.compress(b"\x00" * (2 * 1024 * 1024))
    bomb_encoded = base64.urlsafe_b64encode(bomb).rstrip(b"=").decode("ascii")
    tracemalloc.start()
    try:
        assert decode_value(bomb_encoded) is None
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 512_000, f"Zip-bomb decode peaked at {peak} bytes"


def test_open_db_uri_and_cli_work_with_special_cache_path_characters(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    weird_dir = tmp_path / "cache#a?b%c d"
    weird_dir.mkdir()
    db_path = weird_dir / "idx#1?x%y.sqlite"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("CREATE TABLE meta (schema_version INTEGER)")
        conn.execute("INSERT INTO meta VALUES (?)", (SCHEMA_VERSION,))
        conn.commit()
    finally:
        conn.close()

    ro = open_db(db_path, read_only=True)
    try:
        assert ro.execute("SELECT schema_version FROM meta").fetchone()[0] == SCHEMA_VERSION
        with pytest.raises(sqlite3.OperationalError):
            ro.execute("INSERT INTO meta VALUES (?)", (SCHEMA_VERSION,))
    finally:
        ro.close()

    flow = make_http_flow(pretty_host="api.example.com", path="/v1/special")
    cap = write_capture(tmp_path / "special.mitm", [flow])
    rc = main(
        [
            "overview",
            str(cap),
            "--cache-dir",
            str(tmp_path / "cli-cache#?% space"),
            "--json",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["meta"]["total_flows"] == 1


def test_search_keyword_and_regex_find_prefix_and_infix_matches(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    f_prefix = make_http_flow(
        pretty_host="api.example.com",
        path="/v1/prefix",
        resp_headers={"content-type": "application/json"},
        resp_content=json.dumps({"token": "alpha"}).encode("utf-8"),
        ts_start=100.0,
    )
    f_infix = make_http_flow(
        pretty_host="api.example.com",
        path="/v1/infix",
        resp_headers={"content-type": "application/json"},
        resp_content=json.dumps({"csrftoken": "abc123"}).encode("utf-8"),
        ts_start=101.0,
    )
    cap = write_capture(tmp_path / "search-false-negative.mitm", [f_prefix, f_infix])
    cache_dir = tmp_path / "cache"

    rc = main(["search", str(cap), "token", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    kw_data = json.loads(capsys.readouterr().out)
    assert {m["flow_id"] for m in kw_data["matches"]} == {1, 2}

    rc = main(["search", str(cap), "token.*123", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    re_data = json.loads(capsys.readouterr().out)
    assert re_data["query"]["mode"] == "regex"
    assert {m["flow_id"] for m in re_data["matches"]} == {2}

    rc = main(
        ["search", str(cap), "token", "--regex", "--cache-dir", str(cache_dir), "--json"]
    )
    assert rc == 0
    explicit_re = json.loads(capsys.readouterr().out)
    assert {m["flow_id"] for m in explicit_re["matches"]} == {1, 2}

    rc = main(["search", str(cap), r"\btoken", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    boundary_re = json.loads(capsys.readouterr().out)
    assert {m["flow_id"] for m in boundary_re["matches"]} == {1}


def test_trace_field_resolves_bracketed_form_and_multipart_keys(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _b64_json(obj: dict[str, str]) -> str:
        raw = json.dumps(obj).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    form_body = urlencode({"a.b": _b64_json({"token": "tok-form-123"})}).encode("utf-8")
    f_form = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/form",
        req_headers={"content-type": "application/x-www-form-urlencoded"},
        req_content=form_body,
        resp_headers={"content-type": "application/json"},
        resp_content=b'{"ok":true}',
        ts_start=100.0,
    )

    boundary = "----mimbound"
    encoded_mp = _b64_json({"token": "tok-mp-456"})
    mp_body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="a.b"\r\n\r\n'
        f"{encoded_mp}\r\n"
        f"--{boundary}--\r\n"
    ).encode("utf-8")
    f_mp = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/multipart",
        req_headers={"content-type": f"multipart/form-data; boundary={boundary}"},
        req_content=mp_body,
        resp_headers={"content-type": "application/json"},
        resp_content=b'{"ok":true}',
        ts_start=101.0,
    )
    cap = write_capture(tmp_path / "trace-bracket.mitm", [f_form, f_mp])
    cache_dir = tmp_path / "cache"

    rc = main(
        [
            "trace",
            str(cap),
            "#1",
            "--field",
            '["a.b"].token',
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    form_data = json.loads(capsys.readouterr().out)
    assert form_data["query"]["value"] == "tok-form-123"
    assert "form a.b" in form_data["query"]["target_locator"]

    rc = main(
        [
            "trace",
            str(cap),
            "#2",
            "--field",
            '["a.b"].token',
            "--side",
            "req",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    mp_data = json.loads(capsys.readouterr().out)
    assert mp_data["query"]["value"] == "tok-mp-456"
    assert "multipart a.b" in mp_data["query"]["target_locator"]


def test_body_html_falls_back_for_soft_404_and_request_html(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    soft_html = (
        "<html><head><title>Page Not Found</title></head><body>"
        '<form action="/search"><input type="hidden" name="csrf" value="soft-token"></form>'
        "</body></html>"
    ).encode("utf-8")
    f404_a = make_http_flow(
        pretty_host="www.example.com",
        path="/en/not-found",
        resp_headers={"content-type": "text/html; charset=utf-8"},
        resp_content=soft_html,
        ts_start=100.0,
    )
    f404_b = make_http_flow(
        pretty_host="www.example.com",
        path="/en/not-found",
        resp_headers={"content-type": "text/html; charset=utf-8"},
        resp_content=soft_html,
        ts_start=101.0,
    )
    req_html = (
        "<html><body>"
        '<form action="/submit" method="POST">'
        '<input type="hidden" name="req_csrf" value="req-token-123">'
        "</form></body></html>"
    ).encode("utf-8")
    f_req = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/render",
        req_headers={"content-type": "text/html; charset=utf-8"},
        req_content=req_html,
        resp_headers={"content-type": "application/json"},
        resp_content=b'{"ok":true}',
        ts_start=102.0,
    )
    cap = write_capture(tmp_path / "soft404-req-html.mitm", [f404_a, f404_b, f_req])
    cache_dir = tmp_path / "cache"
    idx = ensure_index(cap, cache_dir=cache_dir)

    with open_db(idx.db_path) as conn:
        row = conn.execute("SELECT noise_reason FROM flows WHERE id = 1").fetchone()
    assert row is not None and row["noise_reason"] == "soft-404"

    rc = main(["body", str(cap), "#1", "--html", "--cache-dir", str(cache_dir)])
    assert rc == 0
    soft_out = capsys.readouterr().out
    assert "/search" in soft_out
    assert "csrf" in soft_out

    rc = main(
        ["body", str(cap), "#3", "--side", "req", "--html", "--cache-dir", str(cache_dir)]
    )
    assert rc == 0
    req_out = capsys.readouterr().out
    assert "/submit" in req_out
    assert "req_csrf" in req_out


def test_overview_pagination_footer_preserves_flags_and_rejects_zero_limit(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    flows = [
        make_http_flow(
            pretty_host="api.example.com",
            path=f"/v1/item/{i}",
            resp_headers={"content-type": "application/json"},
            resp_content=json.dumps({"i": i}).encode("utf-8"),
            ts_start=100.0 + i,
        )
        for i in range(5)
    ]
    cap = write_capture(tmp_path / "overview-flags.mitm", flows)
    cache_dir = tmp_path / "cache"

    rc = main(
        [
            "overview",
            str(cap),
            "--all",
            "--include-static",
            "--host",
            "api.example.com",
            "--exclude-host",
            "skip.example.com",
            "--limit",
            "2",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    next_line = [ln for ln in out.splitlines() if "Next page:" in ln]
    assert len(next_line) == 1
    cmd_text = next_line[0].split("Next page:", 1)[1].split("  (or narrow", 1)[0].strip()
    assert "--all" in cmd_text
    assert "--include-static" in cmd_text
    assert "--host api.example.com" in cmd_text
    assert "--exclude-host skip.example.com" in cmd_text
    assert "--offset 2 --limit 2" in cmd_text

    argv = shlex.split(cmd_text)
    assert argv[:2] == ["mitm-inspect", "overview"]
    rc = main(argv[1:] + ["--cache-dir", str(cache_dir)])
    assert rc == 0
    page2_out = capsys.readouterr().out
    assert "TIMELINE (3-4 of 5)" in page2_out

    rc = main(["overview", str(cap), "--limit", "0", "--cache-dir", str(cache_dir)])
    assert rc == 2
    assert "--limit must be >= 1" in capsys.readouterr().err

    idx = ensure_index(cap, cache_dir=cache_dir)
    conn = open_db(idx.db_path, read_only=True)
    try:
        report = query_overview(conn, OverviewOptions(limit=0))
    finally:
        conn.close()
    rendered = format_overview_text(report, display_file=str(cap))
    assert "Showing 1-0" not in rendered


def test_overview_html_form_feature_tag_uses_script_aware_artifacts(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    html_mixed = (
        "<html><body>"
        '<script type="text/x-template"><form action="/fake"><input name="x"></form></script>'
        '<form action="/real"><input type="hidden" name="csrf" value="abc"></form>'
        "</body></html>"
    ).encode("utf-8")
    html_template_only = (
        "<html><body>"
        '<script type="text/x-template"><form action="/fake-only"><input name="y"></form></script>'
        "</body></html>"
    ).encode("utf-8")
    f_mixed = make_http_flow(
        pretty_host="api.example.com",
        path="/checkout",
        resp_headers={"content-type": "text/html"},
        resp_content=html_mixed,
        ts_start=100.0,
    )
    f_template = make_http_flow(
        pretty_host="api.example.com",
        path="/vue",
        resp_headers={"content-type": "text/html"},
        resp_content=html_template_only,
        ts_start=101.0,
    )
    cap = write_capture(tmp_path / "form-tags.mitm", [f_mixed, f_template])
    cache_dir = tmp_path / "cache"

    rc = main(["overview", str(cap), "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    by_id = {entry["id"]: entry for entry in data["timeline"]}
    assert by_id[1]["feature_tags"] == ["HTML(form×1)"]
    assert by_id[2]["feature_tags"] == ["HTML"]

    rc = main(["body", str(cap), "#1", "--html", "--cache-dir", str(cache_dir)])
    assert rc == 0
    body_out = capsys.readouterr().out
    assert "/real" in body_out
    assert "/fake" not in body_out


def test_find_value_in_artifact_checks_js_redirect_url_key() -> None:
    decoded = json.dumps(
        {
            "expression": "location.href",
            "url": "https://pay.example.com/next",
            "query_params": {},
        }
    )
    hit = find_value_in_artifact(
        "js_redirect", "location.href", decoded, "https://pay.example.com/next"
    )
    assert hit == ("location.href", None)


def test_extract_html_js_literal_preserves_commas_inside_strings() -> None:
    html = (
        "<html><body><script>"
        'window.__INITIAL_STATE__ = {msg: "a, } b", items: [1, 2,], '
        "nested: {k: 'x, ] y',},};"
        "</script></body></html>"
    )
    res = extract_html(html)
    assert len(res.js_states) == 1
    state = res.js_states[0].value
    assert state["msg"] == "a, } b"
    assert state["items"] == [1, 2]
    assert state["nested"]["k"] == "x, ] y"


def test_html_in_json_standalone_input_and_large_json_prefilter(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    small_json = json.dumps(
        {
            "html": (
                "<input type='hidden' name='csrf_token' value='hidden-json-123'>"
            )
        }
    ).encode("utf-8")
    f_small = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/json-html",
        resp_headers={"content-type": "application/json"},
        resp_content=small_json,
        ts_start=100.0,
    )

    b64_html = base64.urlsafe_b64encode(
        b'<form action="/b64form"><input type="hidden" name="b64tok" value="b64-token-777"></form>'
    ).decode("ascii")
    b64_array = base64.urlsafe_b64encode(
        json.dumps([{"deep": "arr-val-888"}]).encode("utf-8")
    ).decode("ascii")
    large_payload = {
        "pad": "A" * 9000,
        "deep_html": (
            "<input type='hidden' name='deep_field' value='deep-val-555'>"
        ),
        "b64_html": b64_html,
        "b64_array": b64_array,
    }
    large_json = json.dumps(large_payload).encode("utf-8")
    assert len(large_json) > 8192
    f_large = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/large-json",
        resp_headers={"content-type": "application/json"},
        resp_content=large_json,
        ts_start=101.0,
    )
    cap = write_capture(tmp_path / "json-artifacts.mitm", [f_small, f_large])
    cache_dir = tmp_path / "cache"
    idx = ensure_index(cap, cache_dir=cache_dir)

    with open_db(idx.db_path) as conn:
        small_rows = conn.execute(
            "SELECT kind, locator, decoded_text FROM extracted_artifacts WHERE flow_id = 1"
        ).fetchall()
        large_rows = conn.execute(
            "SELECT kind, locator, decoded_text FROM extracted_artifacts WHERE flow_id = 2"
        ).fetchall()
    assert any(
        r["kind"] == "html_input" and "csrf_token" in r["locator"] and "hidden-json-123" in r["decoded_text"]
        for r in small_rows
    )
    assert any(
        r["kind"] == "html_input" and "deep_field" in r["locator"] and "deep-val-555" in r["decoded_text"]
        for r in large_rows
    )
    assert any(
        r["kind"] == "decoded_blob" and "b64-token-777" in r["decoded_text"]
        for r in large_rows
    )
    assert any(
        r["kind"] == "decoded_blob" and "arr-val-888" in r["decoded_text"]
        for r in large_rows
    )

    rc = main(["body", str(cap), "#1", "--html", "--cache-dir", str(cache_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "STANDALONE INPUTS" in out
    assert "csrf_token" in out


def test_trace_and_search_all_footer_commands_are_concrete_and_runnable(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    f_signal = make_http_flow(
        pretty_host="api.example.com",
        path="/v1/start",
        req_headers={"x-api-token": "tok-shared-777"},
        resp_headers={"content-type": "application/json"},
        resp_content=json.dumps({"seed": "tok-shared-777"}).encode("utf-8"),
        ts_start=100.0,
    )
    f_noise = make_http_flow(
        pretty_host="cdn.example.com",
        path="/static/app.js",
        req_headers={"x-api-token": "tok-shared-777"},
        resp_headers={"content-type": "application/javascript"},
        resp_content=b'var k="tok-shared-777";',
        ts_start=101.0,
    )
    cap = write_capture(tmp_path / "footer-commands.mitm", [f_signal, f_noise])
    cache_dir = tmp_path / "cache"

    # Trace by value: hidden noise consumer hint must be a concrete runnable command
    rc = main(["trace", str(cap), "tok-shared-777", "--cache-dir", str(cache_dir)])
    assert rc == 0
    trace_out = capsys.readouterr().out
    trace_cmd = _extract_footer_command(trace_out, "Include with:")
    assert "..." not in trace_cmd
    assert trace_cmd[:3] == ["mitm-inspect", "trace", str(cap)]
    assert trace_cmd[-1] == "--all"
    rc = main(trace_cmd[1:] + ["--cache-dir", str(cache_dir)])
    assert rc == 0
    assert "cdn.example.com" in capsys.readouterr().out

    # Trace by locator: reconstructs locator flags and resolved side
    rc = main(
        [
            "trace",
            str(cap),
            "#1",
            "--header",
            "x-api-token",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    loc_out = capsys.readouterr().out
    loc_cmd = _extract_footer_command(loc_out, "Include with:")
    assert "..." not in loc_cmd
    assert "#1" in loc_cmd and "--header" in loc_cmd and "x-api-token" in loc_cmd
    assert loc_cmd[-1] == "--all"

    # Search with active --host/--side filters preserved in hidden Noise hint
    rc = main(
        [
            "search",
            str(cap),
            "tok-shared-777",
            "--host",
            "cdn.example.com",
            "--side",
            "resp",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    search_out = capsys.readouterr().out
    search_cmd = _extract_footer_command(search_out, "Include with:")
    assert "..." not in search_cmd
    assert "--host" in search_cmd and "cdn.example.com" in search_cmd
    assert "--side" in search_cmd and "resp" in search_cmd
    assert search_cmd[-1] == "--all"
    rc = main(search_cmd[1:] + ["--cache-dir", str(cache_dir)])
    assert rc == 0
    assert "cdn.example.com" in capsys.readouterr().out


def test_user_facing_terminology_uses_index_not_cache_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    flow = make_http_flow(pretty_host="api.example.com", path="/v1/glossary")
    cap = write_capture(tmp_path / "glossary.mitm", [flow])
    cache_dir = tmp_path / "cache"
    ensure_index(cap, cache_dir=cache_dir)
    rc = main(["cache", "clear", str(cap), "--cache-dir", str(cache_dir)])
    assert rc == 0
    assert "cached Index(es)" in capsys.readouterr().out

    repo_root = Path(__file__).resolve().parents[1]
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    skill = (repo_root / "skills" / "mitm-inspect" / "SKILL.md").read_text(encoding="utf-8")
    assert "local SQLite Index" in readme
    assert "local SQLite cache" not in readme
    assert "raw payloads" in skill
    assert "raw dumps" not in skill
