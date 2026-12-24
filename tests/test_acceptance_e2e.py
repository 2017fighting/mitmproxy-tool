"""Full acceptance verification & end-to-end smoke tests (Spec Section 8.1, 8.2 & Ticket 08).

Covers:
1. Synthetic edge-case matrix (Spec 8.2) at the full CLI seam (empty/corrupt captures,
   invalid Content-Encoding + invalid UTF-8 with zero UTF-16 surrogates in `--json`,
   in-flight HTTP + open WebSocket, binary WS + heartbeat collapsing + SignalR in binary
   frame, >150 Signal flows pagination + complete Host Summary Table, cache invalidation
   on modification/schema bump + opportunistic LRU eviction under size cap).
2. End-to-end smoke test across ALL 9 subcommands in BOTH default text and `--json`
   modes verifying:
   - warm CLI execution < 50 ms per subcommand
   - zero `mitmproxy` import on cache hit
   - clean `stdout`/`stderr` separation on cold build, warm hits, and errors
3. Real-corpus 9-subcommand warm smoke test (gracefully skipped when the external
   Air Arabia sample capture is absent).
4. Companion Agent Skill (`skills/mitm-inspect/SKILL.md`) and `README.md` integrity checks.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import (
    REAL_CORPUS_PATH,
    make_http_flow,
    make_tcp_flow,
    make_ws_flow,
    real_corpus_available,
    write_capture,
)
from mitm_inspect.cache import ensure_index
from mitm_inspect.cli import main
from mitm_inspect.schema import SCHEMA_VERSION, open_db

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    rc = main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _build_comprehensive_synthetic_capture(dest: Path) -> tuple[Path, dict[str, str]]:
    """Build a multi-flow synthetic Capture exercising all 9 subcommands."""
    session_tok = "tok-e2e-7b9d4c1a-8f2e-4567-9abc-def012345678"
    trans_id = "11111111-2222-4333-8444-555555555555"
    fp_b64 = base64.b64encode(
        json.dumps({"threeDSServerTransID": trans_id, "step": "fp"}).encode("utf-8")
    ).decode("ascii")
    method_b64url = _b64url_nopad(
        json.dumps({"threeDSServerTransID": trans_id, "threeDSMethodNotificationURL": "https://pay.test/cb"}).encode(
            "utf-8"
        )
    )
    html_page = (
        "<html><head><script type='text/x-template' id='tpl'>"
        + ("<div>template</div>" * 40)
        + "</script><script>"
        + f'window.hydrateClient({{"fingerprintToken":"{fp_b64}"}});'
        + "</script></head><body>"
        + "<form name='acs' action='https://3ds.test/start' method='POST'>"
        + "<input type='hidden' name='MD' value='md-val-999'>"
        + "</form></body></html>"
    ).encode("utf-8")

    flows = [
        # #1: JSON login setting Set-Cookie + returning sessionToken
        make_http_flow(
            method="POST",
            pretty_host="api.travel.test",
            path="/api/login",
            req_headers={"Content-Type": "application/json"},
            req_content=b'{"user":"alice"}',
            resp_headers={
                "Content-Type": "application/json; charset=utf-8",
                "Set-Cookie": "SID=sid-abc-987654; Path=/; HttpOnly; Secure",
            },
            resp_content=json.dumps({"data": {"sessionToken": session_tok, "ok": True}}).encode(
                "utf-8"
            ),
            ts_start=1700000001.0,
            ts_end=1700000001.1,
        ),
        # #2: HTML 3DS page with template bloat, JS state containing Base64 fingerprintToken, and form
        make_http_flow(
            method="GET",
            pretty_host="3ds.travel.test",
            path="/3ds/challenge",
            req_headers={"Cookie": f"SID=sid-abc-987654; app_tok={session_tok}"},
            resp_headers={"Content-Type": "text/html; charset=utf-8"},
            resp_content=html_page,
            ts_start=1700000002.0,
            ts_end=1700000002.2,
        ),
        # #3: Form POST carrying unpadded Base64url threeDSMethodData + JS-written cookie
        make_http_flow(
            method="POST",
            pretty_host="3ds.travel.test",
            path="/3ds/method-start",
            req_headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": f"SID=sid-abc-987654; app_tok={session_tok}",
            },
            req_content=f"threeDSMethodData={method_b64url}".encode("ascii"),
            resp_headers={"Content-Type": "application/json"},
            resp_content=b'{"status":"started"}',
            ts_start=1700000003.0,
            ts_end=1700000003.1,
        ),
        # #4: WebSocket with SignalR text handshake, SignalR JSON in binary frame, and repeated heartbeats
        make_ws_flow(
            pretty_host="ws.travel.test",
            path=f"/hub?access_token={session_tok}",
            ts_start=1700000004.0,
            ws_ts_end=None,
            messages=[
                (True, True, b'{"protocol":"messagepack","version":1}\x1e', 1700000004.1),
                (False, False, b"{}\x1e", 1700000004.2),
                (False, True, b"\x02\x91\x06", 1700000010.0),
                (False, False, b"\x02\x91\x06", 1700000020.0),
                (False, True, b"\x02\x91\x06", 1700000030.0),
                (False, False, b"\x02\x91\x06", 1700000040.0),
            ],
        ),
        # #5: Static JS Noise flow
        make_http_flow(
            method="GET",
            pretty_host="cdn.travel.test",
            path="/static/app.js",
            resp_headers={"Content-Type": "application/javascript"},
            resp_content=b'const BUILD_KEY="static-key-001";',
            ts_start=1700000005.0,
            ts_end=1700000005.05,
        ),
        # #6: Raw TCPFlow Noise
        make_tcp_flow(sni="mtalk.google.com", ts_start=1700000006.0, ts_end=1700000006.5),
    ]
    write_capture(dest, flows)
    return dest, {"session_tok": session_tok, "trans_id": trans_id}


# ---------------------------------------------------------------------------
# Section 8.2: Synthetic Edge-Case Matrix (full CLI seam coverage)
# ---------------------------------------------------------------------------


def test_edge_matrix_empty_and_corrupt_capture_cli_separation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"

    # Empty capture (0 flows) succeeds across query commands in text and --json modes
    empty_cap = tmp_path / "empty.mitm"
    empty_cap.write_bytes(b"")

    for argv in [
        ["overview", str(empty_cap), "--cache-dir", str(cache_dir), "--json"],
        ["cookies", str(empty_cap), "--cache-dir", str(cache_dir), "--json"],
        ["search", str(empty_cap), "anything", "--cache-dir", str(cache_dir), "--json"],
        ["trace", str(empty_cap), "nonexistent-val", "--cache-dir", str(cache_dir), "--json"],
        ["cache", "list", "--cache-dir", str(cache_dir), "--json"],
    ]:
        rc, out, _err = _run_cli(argv, capsys)
        assert rc == 0, f"{argv} failed"
        json.loads(out)  # strict valid JSON on stdout

    # Corrupted tnetstring returns non-zero exit code, error on stderr, empty stdout
    corrupt_cap = tmp_path / "corrupt.mitm"
    corrupt_cap.write_bytes(b"999:not-valid-tnetstring")
    rc, out, err = _run_cli(
        ["overview", str(corrupt_cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert rc != 0
    assert out == ""
    assert "Failed to parse capture" in err


def test_edge_matrix_invalid_content_encoding_and_utf8_no_surrogates_in_cli_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "bad_enc.mitm",
        [
            make_http_flow(
                pretty_host="api.enc.test",
                path="/bad-gzip-utf8",
                resp_headers={
                    "Content-Type": "text/plain; charset=utf-8",
                    "Content-Encoding": "gzip",
                },
                raw_resp_content=b"marker_token \xff\xfe\x80 trailing",
                ts_start=10.0,
            ),
            make_http_flow(
                pretty_host="api.enc.test",
                path="/bad-json-utf8",
                resp_headers={"Content-Type": "application/json; charset=bogus-codec"},
                raw_resp_content=b'{"note":"hello \xff\xfe world"}',
                ts_start=11.0,
            ),
        ],
    )

    for argv in [
        ["show", str(cap), "#1", "--cache-dir", str(cache_dir), "--json"],
        ["body", str(cap), "#1", "--cache-dir", str(cache_dir), "--json"],
        ["body", str(cap), "#1", "--raw", "--cache-dir", str(cache_dir)],
        ["show", str(cap), "#2", "--cache-dir", str(cache_dir), "--json"],
        ["search", str(cap), "marker_token", "--cache-dir", str(cache_dir), "--json"],
    ]:
        rc, out, _err = _run_cli(argv, capsys)
        assert rc == 0, f"{argv} failed"
        # No unpaired UTF-16 surrogates anywhere in stdout, and strict UTF-8 encodable
        assert all(not (0xD800 <= ord(ch) <= 0xDFFF) for ch in out)
        out.encode("utf-8", errors="strict")
        if "--json" in argv:
            json.loads(out)


def test_edge_matrix_inflight_http_and_open_ws_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "inflight_ws.mitm",
        [
            make_http_flow(
                pretty_host="api.live.test",
                path="/pending",
                status_code=None,
                error_msg=None,
                ts_start=10.0,
                ts_end=None,
            ),
            make_ws_flow(
                pretty_host="ws.live.test",
                path="/stream",
                ts_start=11.0,
                ws_ts_end=None,
                messages=[
                    (False, False, b'{"type":1,"target":"notify"}\x1e', 11.1),
                    (False, True, b"\x02\x91\x06", 12.0),
                    (False, False, b"\x02\x91\x06", 13.0),
                    (False, True, b"\x02\x91\x06", 14.0),
                ],
            ),
        ],
    )

    # overview handles both in-flight HTTP and open WS cleanly
    rc, ov_out, _ = _run_cli(["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys)
    assert rc == 0
    ov = json.loads(ov_out)
    assert len(ov["timeline"]) == 2
    assert ov["timeline"][0]["status_code"] is None
    assert ov["timeline"][0]["error_msg"] is None
    assert ov["timeline"][1]["flow_type"] == "ws"

    # show & body on in-flight HTTP flow (no response) succeed cleanly
    rc, show_out, _ = _run_cli(["show", str(cap), "#1", "--cache-dir", str(cache_dir), "--json"], capsys)
    assert rc == 0
    assert json.loads(show_out)["flow"]["status_code"] is None

    rc, body_out, _ = _run_cli(["body", str(cap), "#1", "--cache-dir", str(cache_dir)], capsys)
    assert rc == 0
    assert body_out != ""

    # ws on open WebSocket decodes SignalR-in-binary and collapses heartbeats ×3
    rc, ws_out, _ = _run_cli(["ws", str(cap), "#2", "--cache-dir", str(cache_dir), "--json"], capsys)
    assert rc == 0
    ws_data = json.loads(ws_out)
    assert ws_data["flow"]["is_open"] is True
    assert ws_data["flow"]["ts_end"] is None
    assert ws_data["entries"][0]["decoded"]["format"] == "signalr-json"
    assert ws_data["entries"][1]["kind"] == "heartbeat_group"
    assert ws_data["entries"][1]["count"] == 3


def test_edge_matrix_over_150_signal_flows_pagination_and_complete_host_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    flows = [
        make_http_flow(
            pretty_host=f"svc{i % 3}.example.test",
            path=f"/v1/item/{i}",
            resp_headers={"Content-Type": "application/json"},
            resp_content=json.dumps({"i": i}).encode("utf-8"),
            ts_start=100.0 + i * 0.1,
        )
        for i in range(155)
    ]
    # Add a 156th flow on a distinct host beyond the 80-row cap
    flows.append(
        make_http_flow(
            pretty_host="late-host.example.test",
            path="/v1/final",
            resp_headers={"Content-Type": "application/json"},
            resp_content=b'{"done":true}',
            ts_start=200.0,
        )
    )
    cap = write_capture(tmp_path / "many.mitm", flows)

    rc, p1_out, _ = _run_cli(["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys)
    assert rc == 0
    p1 = json.loads(p1_out)
    assert len(p1["timeline"]) == 80
    assert p1["pagination"] == {
        "offset": 0,
        "limit": 80,
        "returned": 80,
        "total": 156,
        "has_more": True,
    }
    host_names = {h["host"] for h in p1["hosts"]}
    assert "late-host.example.test" in host_names

    rc, p2_out, _ = _run_cli(
        [
            "overview",
            str(cap),
            "--offset",
            "80",
            "--limit",
            "80",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert rc == 0
    p2 = json.loads(p2_out)
    assert len(p2["timeline"]) == 76
    assert p2["pagination"]["has_more"] is False
    assert p2["timeline"][-1]["host"] == "late-host.example.test"


def test_edge_matrix_cache_invalidation_schema_bump_and_opportunistic_lru_eviction(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    cap1 = write_capture(tmp_path / "cap1.mitm", [make_http_flow(path="/a", ts_start=1.0)])
    cap2 = write_capture(tmp_path / "cap2.mitm", [make_http_flow(path="/b", ts_start=2.0)])

    r1 = ensure_index(cap1, cache_dir=cache_dir)
    assert r1.rebuilt is True
    assert ensure_index(cap1, cache_dir=cache_dir).rebuilt is False

    # 1. Schema version bump triggers transparent rebuild
    with sqlite3.connect(r1.db_path) as conn:
        conn.execute("UPDATE meta SET schema_version = ?", (SCHEMA_VERSION - 1,))
        conn.commit()
    assert ensure_index(cap1, cache_dir=cache_dir).rebuilt is True

    # 2. Modification of .mitm triggers rebuild with new fingerprint
    write_capture(
        cap1,
        [make_http_flow(path="/a", ts_start=1.0), make_http_flow(path="/a2", ts_start=1.5)],
    )
    os.utime(cap1, (time.time() + 10, time.time() + 10))
    r1_mod = ensure_index(cap1, cache_dir=cache_dir)
    assert r1_mod.rebuilt is True
    assert r1_mod.db_path != r1.db_path

    # 3. Opportunistic LRU eviction triggers on new index creation under tight size cap
    old_ts = time.time() - 3600
    os.utime(r1.db_path, (old_ts, old_ts))
    os.utime(r1_mod.db_path, (old_ts + 60, old_ts + 60))
    r2 = ensure_index(cap2, cache_dir=cache_dir, max_cache_bytes=1024)
    assert r2.rebuilt is True
    assert r2.db_path.is_file()
    assert not r1.db_path.exists()
    assert not r1_mod.db_path.exists()


# ---------------------------------------------------------------------------
# End-to-End Smoke Test across ALL 9 Subcommands (Text & --json)
# ---------------------------------------------------------------------------


def test_e2e_smoke_all_9_subcommands_warm_under_50ms_zero_mitmproxy_and_stream_separation(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    cap, tokens = _build_comprehensive_synthetic_capture(tmp_path / "smoke.mitm")
    export_txt_path = tmp_path / "exp_txt.json"
    export_json_path = tmp_path / "exp_json.json"

    # 1. Cold build via CLI subprocess: build notice goes ONLY to stderr, stdout is pure JSON
    cold_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mitm_inspect.cli",
            "overview",
            str(cap),
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cold_proc.returncode == 0, cold_proc.stderr
    assert "Indexed 6 flows" in cold_proc.stderr
    cold_payload = json.loads(cold_proc.stdout)
    assert cold_payload["meta"]["total_flows"] == 6

    # 2. Error path check: missing file -> non-zero exit, error ONLY on stderr, stdout == ""
    err_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mitm_inspect.cli",
            "show",
            str(tmp_path / "missing.mitm"),
            "#1",
            "--cache-dir",
            str(cache_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert err_proc.returncode != 0
    assert err_proc.stdout == ""
    assert "Error:" in err_proc.stderr

    # 3. Warm cache smoke run across all warm subcommands (both text and --json) in a fresh process:
    #    - zero mitmproxy imports
    #    - stderr == "" for every command
    #    - valid JSON on stdout for every --json command
    #    - < 50 ms per command
    warm_commands: list[tuple[str, list[str], bool]] = [
        ("overview:text", ["overview", str(cap), "--cache-dir", str(cache_dir)], False),
        ("overview:json", ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], True),
        ("show:text", ["show", str(cap), "#1", "--cache-dir", str(cache_dir)], False),
        ("show:json", ["show", str(cap), "#1", "--cache-dir", str(cache_dir), "--json"], True),
        ("body:text", ["body", str(cap), "#2", "--html", "--cache-dir", str(cache_dir)], False),
        ("body:json", ["body", str(cap), "#1", "--path", ".data.sessionToken", "--cache-dir", str(cache_dir), "--json"], True),
        ("search:text", ["search", str(cap), "threeDSServerTransID", "--cache-dir", str(cache_dir)], False),
        ("search:json", ["search", str(cap), "threeDSServerTransID", "--cache-dir", str(cache_dir), "--json"], True),
        ("trace:text", ["trace", str(cap), "#3", "--field", "threeDSMethodData", "--cache-dir", str(cache_dir)], False),
        ("trace:json", ["trace", str(cap), "#3", "--field", "threeDSMethodData", "--cache-dir", str(cache_dir), "--json"], True),
        ("cookies:text", ["cookies", str(cap), "--host", "api.travel.test", "--cache-dir", str(cache_dir)], False),
        ("cookies:json", ["cookies", str(cap), "--host", "api.travel.test", "--cache-dir", str(cache_dir), "--json"], True),
        ("ws:text", ["ws", str(cap), "#4", "--cache-dir", str(cache_dir)], False),
        ("ws:json", ["ws", str(cap), "#4", "--cache-dir", str(cache_dir), "--json"], True),
        ("export:text", ["export", str(cap), "#1", "-o", str(export_txt_path), "--cache-dir", str(cache_dir)], False),
        ("export:json", ["export", str(cap), "#1", "-o", str(export_json_path), "--cache-dir", str(cache_dir), "--json"], True),
        ("cache_list:text", ["cache", "list", "--cache-dir", str(cache_dir)], False),
        ("cache_list:json", ["cache", "list", "--cache-dir", str(cache_dir), "--json"], True),
    ]

    smoke_script = f"""
import contextlib, io, json, sys, time
from mitm_inspect.cli import main

commands = {warm_commands!r}
timings = {{}}
for label, argv, is_json in commands:
    t0 = time.perf_counter()
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    ms = (time.perf_counter() - t0) * 1000.0
    assert rc == 0, f"{{label}} failed rc={{rc}} err={{err.getvalue()!r}}"
    assert err.getvalue() == "", f"{{label}} polluted stderr: {{err.getvalue()!r}}"
    stdout_val = out.getvalue()
    assert stdout_val.strip() != "", f"{{label}} produced empty stdout"
    if is_json:
        json.loads(stdout_val)
    timings[label] = round(ms, 2)

# Verify zero mitmproxy import across every warm command
loaded = [m for m in sys.modules if m == "mitmproxy" or m.startswith("mitmproxy.")]
assert not loaded, f"mitmproxy imported on warm cache hit: {{loaded}}"

# Verify cache clear (warm management, zero mitmproxy import)
out, err = io.StringIO(), io.StringIO()
with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
    rc = main(["cache", "clear", {str(cap)!r}, "--cache-dir", {str(cache_dir)!r}, "--json"])
assert rc == 0 and err.getvalue() == ""
assert json.loads(out.getvalue())["removed_count"] == 1
loaded_after = [m for m in sys.modules if m == "mitmproxy" or m.startswith("mitmproxy.")]
assert not loaded_after, f"mitmproxy imported on cache clear: {{loaded_after}}"

print(json.dumps(timings))
"""
    # Run once to prime bytecode/OS cache, then rebuild cache and measure fresh warm run
    prime = subprocess.run([sys.executable, "-c", smoke_script], capture_output=True, text=True, check=False)
    assert prime.returncode == 0, prime.stderr

    # Rebuild cache cleanly via `cache rebuild` (text + --json) and verify stream separation
    rb_txt = subprocess.run(
        [sys.executable, "-m", "mitm_inspect.cli", "cache", "rebuild", str(cap), "--cache-dir", str(cache_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert rb_txt.returncode == 0 and rb_txt.stderr == "" and "Rebuilt index" in rb_txt.stdout

    rb_json = subprocess.run(
        [
            sys.executable,
            "-m",
            "mitm_inspect.cli",
            "cache",
            "rebuild",
            str(cap),
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert rb_json.returncode == 0 and rb_json.stderr == ""
    assert json.loads(rb_json.stdout)["rebuilt"] is True

    # Measured warm run
    measured = subprocess.run([sys.executable, "-c", smoke_script], capture_output=True, text=True, check=False)
    assert measured.returncode == 0, measured.stderr
    timings = json.loads(measured.stdout)
    for label, ms in timings.items():
        assert ms < 50.0, f"Warm {label} took {ms:.2f} ms (>= 50 ms)"

    assert export_txt_path.is_file()
    assert json.loads(export_json_path.read_text(encoding="utf-8"))["data"]["sessionToken"] == tokens["session_tok"]


# ---------------------------------------------------------------------------
# Section 8.1: Real-Corpus 9-Subcommand Warm Smoke Test (skips if absent)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not real_corpus_available(),
    reason="Real Air Arabia reference capture not available in this environment",
)
def test_real_corpus_e2e_smoke_all_9_subcommands_warm_under_50ms_and_zero_mitmproxy(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)
    assert idx.build_ms is not None and idx.build_ms < 500.0

    with open_db(idx.db_path) as conn:
        seq = {
            int(r["file_seq"]): int(r["id"])
            for r in conn.execute("SELECT file_seq, id FROM flows").fetchall()
        }

    export_txt = tmp_path / "real_exp.json"
    export_json = tmp_path / "real_exp_meta.json"
    reserve_id = seq[154]
    threeds2_id = seq[156]
    ws_id = seq[175]
    sunrate_id = seq[177]

    commands: list[tuple[str, list[str], bool]] = [
        ("overview:text", ["overview", str(REAL_CORPUS_PATH), "--cache-dir", str(cache_dir)], False),
        ("overview:json", ["overview", str(REAL_CORPUS_PATH), "--cache-dir", str(cache_dir), "--json"], True),
        ("show:text", ["show", str(REAL_CORPUS_PATH), f"#{reserve_id}", "--cache-dir", str(cache_dir)], False),
        ("show:json", ["show", str(REAL_CORPUS_PATH), f"#{reserve_id}", "--cache-dir", str(cache_dir), "--json"], True),
        ("body:text", ["body", str(REAL_CORPUS_PATH), f"#{threeds2_id}", "--html", "--cache-dir", str(cache_dir)], False),
        ("body:json", ["body", str(REAL_CORPUS_PATH), f"#{threeds2_id}", "--html", "--cache-dir", str(cache_dir), "--json"], True),
        ("search:text", ["search", str(REAL_CORPUS_PATH), "threeDSServerTransID", "--cache-dir", str(cache_dir)], False),
        ("search:json", ["search", str(REAL_CORPUS_PATH), "threeDSServerTransID", "--cache-dir", str(cache_dir), "--json"], True),
        ("trace:text", ["trace", str(REAL_CORPUS_PATH), str(sunrate_id), "--field", "threeDSMethodData", "--cache-dir", str(cache_dir)], False),
        ("trace:json", ["trace", str(REAL_CORPUS_PATH), str(sunrate_id), "--field", "threeDSMethodData", "--cache-dir", str(cache_dir), "--json"], True),
        ("cookies:text", ["cookies", str(REAL_CORPUS_PATH), "--host", "www.airarabia.com", "--cache-dir", str(cache_dir)], False),
        ("cookies:json", ["cookies", str(REAL_CORPUS_PATH), "--host", "www.airarabia.com", "--cache-dir", str(cache_dir), "--json"], True),
        ("ws:text", ["ws", str(REAL_CORPUS_PATH), f"#{ws_id}", "--cache-dir", str(cache_dir)], False),
        ("ws:json", ["ws", str(REAL_CORPUS_PATH), f"#{ws_id}", "--cache-dir", str(cache_dir), "--json"], True),
        ("export:text", ["export", str(REAL_CORPUS_PATH), f"#{reserve_id}", "-o", str(export_txt), "--cache-dir", str(cache_dir)], False),
        ("export:json", ["export", str(REAL_CORPUS_PATH), f"#{reserve_id}", "-o", str(export_json), "--cache-dir", str(cache_dir), "--json"], True),
        ("cache_list:text", ["cache", "list", "--cache-dir", str(cache_dir)], False),
        ("cache_list:json", ["cache", "list", "--cache-dir", str(cache_dir), "--json"], True),
    ]

    smoke_script = f"""
import contextlib, io, json, sys, time
from mitm_inspect.cli import main

commands = {commands!r}
timings = {{}}
for label, argv, is_json in commands:
    t0 = time.perf_counter()
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    ms = (time.perf_counter() - t0) * 1000.0
    assert rc == 0, f"{{label}} failed rc={{rc}} err={{err.getvalue()!r}}"
    assert err.getvalue() == "", f"{{label}} polluted stderr: {{err.getvalue()!r}}"
    stdout_val = out.getvalue()
    assert stdout_val.strip() != "", f"{{label}} produced empty stdout"
    if is_json:
        json.loads(stdout_val)
    timings[label] = round(ms, 2)

loaded = [m for m in sys.modules if m == "mitmproxy" or m.startswith("mitmproxy.")]
assert not loaded, f"mitmproxy imported on real-corpus warm cache hit: {{loaded}}"
print(json.dumps(timings))
"""
    # Prime OS page cache then measure warm subprocess run
    subprocess.run([sys.executable, "-c", smoke_script], capture_output=True, text=True, check=True)
    proc = subprocess.run([sys.executable, "-c", smoke_script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    timings = json.loads(proc.stdout)
    for label, ms in timings.items():
        assert ms < 50.0, f"Real-corpus warm {label} took {ms:.2f} ms (>= 50 ms)"


# ---------------------------------------------------------------------------
# Companion Skill & README Verification
# ---------------------------------------------------------------------------


def test_companion_skill_and_readme_contract() -> None:
    skill_path = REPO_ROOT / "skills" / "mitm-inspect" / "SKILL.md"
    readme_path = REPO_ROOT / "README.md"
    assert skill_path.is_file()
    assert readme_path.is_file()

    skill_text = skill_path.read_text(encoding="utf-8")
    assert skill_text.startswith("---\n")
    frontmatter = skill_text.split("---\n", 2)[1]
    assert "name: mitm-inspect" in frontmatter
    assert "description:" in frontmatter
    # Canonical 5-step playbook & guardrails
    for token in (
        "overview",
        "cookies",
        "show",
        "trace",
        "body",
        "--path",
        "--html",
        "Skeleton",
        "FlowReader",
        "--raw",
    ):
        assert token in skill_text, f"SKILL.md missing expected guidance token: {token}"

    readme_text = readme_path.read_text(encoding="utf-8")
    for subcmd in ("overview", "show", "body", "search", "trace", "cookies", "ws", "export", "cache"):
        assert f"`{subcmd}`" in readme_text, f"README.md missing subcommand: {subcmd}"
    for skill_target in ("uv tool install", "skills/mitm-inspect", "pi", "Claude Code", "Codex", "chezmoi"):
        assert skill_target in readme_text, f"README.md missing required doc item: {skill_target}"
