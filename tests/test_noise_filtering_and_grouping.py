"""Tests for Ticket 02: Noise classification, Soft-404s, polling/duplicate collapsing,
redirect chains, failure visibility, and overview overrides.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import (
    REAL_CORPUS_PATH,
    make_http_flow,
    make_tcp_flow,
    real_corpus_available,
    write_capture,
)
from mitm_inspect.cli import main
from mitm_inspect.schema import open_db
from mitm_inspect.cache import ensure_index


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_default_noise_classification_and_signal_retention(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    error_html = b"<html><head><title>404 Page Not Found</title></head><body>Not found</body></html>"

    flows = [
        # Signal: business API JSON
        make_http_flow(
            method="POST",
            pretty_host="shop.example.com",
            path="/api/checkout",
            req_headers={"content-type": "application/json"},
            req_content=b'{"cart":1}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"orderId":"ORD-1"}',
            ts_start=1.0,
        ),
        # Signal: non-static third-party payment/3DS HTML page (must NOT be hidden)
        make_http_flow(
            method="POST",
            pretty_host="3ds.paygate.net",
            path="/acs/challenge",
            req_headers={"content-type": "application/x-www-form-urlencoded"},
            req_content=b"PaReq=abc&MD=123",
            resp_headers={"content-type": "text/html; charset=utf-8"},
            resp_content=b"<html><body><form action='/done'><input type='hidden' name='k' value='v'></form></body></html>",
            ts_start=2.0,
        ),
        # Noise: static asset by MIME (no extension)
        make_http_flow(
            method="GET",
            pretty_host="shop.example.com",
            path="/-/media/hero-banner",
            resp_headers={"content-type": "image/webp"},
            resp_content=b"RIFFwebp",
            ts_start=3.0,
        ),
        # Noise: static asset by extension (.js)
        make_http_flow(
            method="GET",
            pretty_host="cdn.example.com",
            path="/assets/app.min.js",
            resp_headers={"content-type": "application/javascript"},
            resp_content=b"console.log(1);",
            ts_start=4.0,
        ),
        # Noise: CORS preflight OPTIONS
        make_http_flow(
            method="OPTIONS",
            pretty_host="3ds.paygate.net",
            path="/acs/challenge",
            resp_headers={},
            resp_content=b"",
            ts_start=5.0,
        ),
        # Noise: telemetry / analytics / NEL / SafeBrowsing / client logs
        make_http_flow(
            method="POST",
            pretty_host="analytics.tracker.io",
            path="/submit",
            req_headers={"content-type": "application/json"},
            req_content=b'{"ev":"click"}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"ok":true}',
            ts_start=6.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="a.nel.cloudflare.com",
            path="/report/v4",
            req_headers={"content-type": "application/reports+json"},
            req_content=b"[]",
            resp_content=b"",
            ts_start=7.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="3ds.paygate.net",
            path="/v1/client/logs",
            req_headers={"content-type": "application/json"},
            req_content=b'{"lvl":"info"}',
            resp_headers={"content-type": "application/json"},
            resp_content=b"{}",
            ts_start=8.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="sb-ssl.google.com",
            path="/safebrowsing/clientreport/download",
            resp_headers={"content-type": "application/x-protobuf"},
            resp_content=b"\x01\x02",
            ts_start=9.0,
        ),
        # Noise: Google Pay HEAD probe + manifest
        make_http_flow(
            method="HEAD",
            pretty_host="google.com",
            path="/pay",
            status_code=301,
            resp_headers={"location": "https://www.google.com/pay", "content-type": "text/html"},
            resp_content=b"",
            ts_start=10.0,
        ),
        make_http_flow(
            method="GET",
            pretty_host="pay.google.com",
            path="/gp/p/payment_method_manifest.json",
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"default_applications":[]}',
            ts_start=11.0,
        ),
        # Noise: raw TCPFlow
        make_tcp_flow(sni="mtalk.google.com", ts_start=12.0),
        # Noise: static asset 302 -> Soft-404 200 OK HTML (even with non-obvious path)
        make_http_flow(
            method="GET",
            pretty_host="shop.example.com",
            path="/img/missing-card.svg",
            status_code=302,
            resp_headers={"location": "/fallback-page", "content-type": "text/html"},
            resp_content=b"moved",
            ts_start=13.0,
        ),
        make_http_flow(
            method="GET",
            pretty_host="shop.example.com",
            path="/fallback-page",
            status_code=200,
            resp_headers={"content-type": "text/html"},
            resp_content=b"<html><body>Oops missing</body></html>",
            ts_start=13.1,
        ),
        # Noise: repeated identical error HTML pages (no static trigger)
        make_http_flow(
            method="GET",
            pretty_host="shop.example.com",
            path="/oops-page",
            status_code=200,
            resp_headers={"content-type": "text/html"},
            resp_content=error_html,
            ts_start=14.0,
        ),
        make_http_flow(
            method="GET",
            pretty_host="shop.example.com",
            path="/oops-page",
            status_code=200,
            resp_headers={"content-type": "text/html"},
            resp_content=error_html,
            ts_start=15.0,
        ),
    ]

    cap = write_capture(tmp_path / "mixed.mitm", flows)
    code, out_json, err = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err
    data = json.loads(out_json)

    # All 16 flows are preserved in the Index, even Noise flows
    assert data["meta"]["total_flows"] == 16
    idx = ensure_index(cap, cache_dir=cache_dir)
    with open_db(idx.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 16

    # Only the 2 business/3DS Signal flows remain in the default timeline
    assert len(data["timeline"]) == 2
    assert [e["id"] for e in data["timeline"]] == [1, 2]
    assert data["timeline"][1]["host"] == "3ds.paygate.net"

    # Noise breakdown covers all 14 noise flows
    assert data["noise_summary"]["filtered_total"] == 14
    by_reason = data["noise_summary"]["by_reason"]
    assert by_reason["static"] == 3  # webp + js + missing svg 302
    assert by_reason["preflight"] == 1
    assert by_reason["telemetry"] == 4
    assert by_reason["probe"] == 2
    assert by_reason["tcp"] == 1
    assert by_reason["soft-404"] == 3  # 1 static-triggered + 2 repeated 404 HTML

    # Host Summary Table shows per-host Signal vs Noise counts accurately
    host_map = {h["host"]: h for h in data["hosts"]}
    assert host_map["shop.example.com"]["signal_count"] == 1
    assert host_map["shop.example.com"]["noise_count"] == 5
    assert host_map["3ds.paygate.net"]["signal_count"] == 1
    assert host_map["3ds.paygate.net"]["noise_count"] == 2

    # Text output prints the one-line noise suppression breakdown in the footer
    code_txt, out_txt, _ = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir)], capsys
    )
    assert code_txt == 0
    assert "Filtered 14 noise:" in out_txt
    assert "static" in out_txt
    assert "soft-404" in out_txt


def test_duplicate_and_interleaved_polling_collapsing_preserves_distinct_calls(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    flows = [
        # #1: duplicate business call (1st occurrence)
        make_http_flow(
            method="POST",
            pretty_host="api.airline.test",
            path="/api/profile/check",
            req_headers={"content-type": "application/json"},
            req_content=b'{"lang":"en"}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"loggedIn":false}',
            ts_start=1.0,
        ),
        # #2: interleaved polling #1 (empty content-type, varying small JSON + cache-buster _)
        make_http_flow(
            method="GET",
            pretty_host="bg.tab.test",
            path="/longpolling?method=onOpen&_=1700000001000",
            resp_headers={},
            resp_content=b'{"size":10,"type":"01"}',
            ts_start=2.0,
        ),
        # #3: distinct business call #1 (before baggage)
        make_http_flow(
            method="POST",
            pretty_host="api.airline.test",
            path="/api/extras/price",
            req_headers={"content-type": "application/json"},
            req_content=b'{"bags":0}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"total":100}',
            ts_start=3.0,
        ),
        # #4: interleaved polling #2
        make_http_flow(
            method="GET",
            pretty_host="bg.tab.test",
            path="/longpolling?method=onOpen&_=1700000004000",
            resp_headers={},
            resp_content=b'{"size":12,"orders":3}',
            ts_start=4.0,
        ),
        # #5: duplicate business call (2nd occurrence, non-adjacent, identical payload)
        make_http_flow(
            method="POST",
            pretty_host="api.airline.test",
            path="/api/profile/check",
            req_headers={"content-type": "application/json"},
            req_content=b'{"lang":"en"}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"loggedIn":false}',
            ts_start=5.0,
        ),
        # #6: interleaved polling #3
        make_http_flow(
            method="GET",
            pretty_host="bg.tab.test",
            path="/longpolling?method=onOpen&_=1700000006000",
            resp_headers={},
            resp_content=b'{"size":15,"type":"01"}',
            ts_start=6.0,
        ),
        # #7: distinct business call #2 (same endpoint as #3, DIFFERENT req/resp -> must stay separate!)
        make_http_flow(
            method="POST",
            pretty_host="api.airline.test",
            path="/api/extras/price",
            req_headers={"content-type": "application/json"},
            req_content=b'{"bags":2}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"total":180}',
            ts_start=7.0,
        ),
        # #8: interleaved polling #4
        make_http_flow(
            method="GET",
            pretty_host="bg.tab.test",
            path="/longpolling?method=onOpen&_=1700000008000",
            resp_headers={},
            resp_content=b'{"size":18,"orders":4,"extra":"payload"}',
            ts_start=8.0,
        ),
        # #9: duplicate business call (3rd occurrence, near-identical with volatile epoch ms timestamp)
        make_http_flow(
            method="POST",
            pretty_host="api.airline.test",
            path="/api/profile/check?_=1700000009000",
            req_headers={"content-type": "application/json"},
            req_content=b'{"lang": "en"}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"loggedIn": false}',
            ts_start=9.0,
        ),
        # #10: interleaved polling #5 (still in-flight at capture end, no error)
        make_http_flow(
            method="GET",
            pretty_host="bg.tab.test",
            path="/longpolling?method=onOpen&_=1700000010000",
            status_code=None,
            error_msg=None,
            ts_start=10.0,
            ts_end=None,
        ),
    ]

    cap = write_capture(tmp_path / "collapse.mitm", flows)
    code, out_json, err = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err
    data = json.loads(out_json)

    # Host Summary Table shows `polling` flag and counts for bg.tab.test
    host_map = {h["host"]: h for h in data["hosts"]}
    assert "polling" in host_map["bg.tab.test"]["flags"]
    assert host_map["bg.tab.test"]["noise_count"] == 5
    assert host_map["api.airline.test"]["signal_count"] == 5

    # Timeline should have exactly 4 rows:
    # 1) collapsed duplicate /api/profile/check ×3 [#1..#9]
    # 2) collapsed polling /longpolling ×5 [#2..#10]
    # 3) distinct /api/extras/price (#3)
    # 4) distinct /api/extras/price (#7)
    tl = data["timeline"]
    assert len(tl) == 4

    by_path = {}
    for entry in tl:
        by_path.setdefault(entry["path"], []).append(entry)

    # Identical/near-identical duplicates collapsed
    assert len(by_path["/api/profile/check"]) == 1
    dup = by_path["/api/profile/check"][0]
    assert dup["count"] == 3
    assert dup["flow_ids"] == [1, 5, 9]
    assert dup["collapsed_kind"] == "duplicate"

    # Interleaved polling collapsed into 1 summary entry
    assert len(by_path["/longpolling"]) == 1
    poll = by_path["/longpolling"][0]
    assert poll["count"] == 5
    assert poll["flow_ids"] == [2, 4, 6, 8, 10]
    assert poll["collapsed_kind"] == "polling"

    # Distinct req/resp calls stayed separate!
    assert len(by_path["/api/extras/price"]) == 2
    assert [e["id"] for e in by_path["/api/extras/price"]] == [3, 7]
    assert all(e["count"] == 1 for e in by_path["/api/extras/price"])

    # Text rendering includes ×N [#first..#last] format
    code_txt, out_txt, _ = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir)], capsys
    )
    assert code_txt == 0
    assert "×3 [#1..#9]" in out_txt
    assert "×5 [#2..#10]" in out_txt
    assert "polling" in out_txt


def test_redirect_chains_collapse_and_lift_intermediate_tags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    flows = [
        # Chain 1: 3-hop OAuth/payment redirect with intermediate Set-Cookie and query params
        make_http_flow(
            method="POST",
            pretty_host="auth.pay.test",
            path="/oauth/authorize",
            req_headers={"content-type": "application/x-www-form-urlencoded"},
            req_content=b"user=alice",
            status_code=302,
            resp_headers={
                "location": "https://shop.example.com/callback?code=AUTH123&state=ST99",
                "set-cookie": "AUTH_SID=s1; HttpOnly",
            },
            resp_content=b"",
            ts_start=1.0,
        ),
        make_http_flow(
            method="GET",
            pretty_host="shop.example.com",
            path="/callback?code=AUTH123&state=ST99",
            status_code=301,
            resp_headers={
                "location": "https://shop.example.com/en/booking/enter details",
                "set-cookie": "SESSION=abc; Path=/",
            },
            resp_content=b"",
            ts_start=1.2,
        ),
        make_http_flow(
            method="GET",
            pretty_host="shop.example.com",
            path="/en/booking/enter%20details",
            status_code=200,
            resp_headers={"content-type": "text/html; charset=utf-8"},
            resp_content=b"<html><body><form id='pax'></form></body></html>",
            ts_start=1.4,
        ),
    ]

    cap = write_capture(tmp_path / "redirects.mitm", flows)
    code, out_json, err = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err
    data = json.loads(out_json)

    assert len(data["timeline"]) == 1
    entry = data["timeline"][0]
    assert entry["collapsed_kind"] == "redirect"
    assert entry["flow_ids"] == [1, 2, 3]
    assert entry["count"] == 3
    assert entry["status_chain"] == [302, 301, 200]
    assert entry["host"] == "shop.example.com"
    assert entry["path"] == "/en/booking/enter%20details"
    # Lifted intermediate Set-Cookie (1 + 1 = 2), initial FORM, terminal HTML(form×1), and query params
    tags = entry["feature_tags"]
    assert "Set-Cookie×2" in tags
    assert "HTML(form×1)" in tags
    assert "FORM" in tags
    assert any(t.startswith("query:") and "code" in t and "state" in t for t in tags)

    # Text output displays every hop ID (#1→#2→#3) and status chain (302→301→200)
    code_txt, out_txt, _ = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir)], capsys
    )
    assert code_txt == 0
    assert "#1→#2→#3" in out_txt
    assert "302→301→200" in out_txt
    assert "Set-Cookie×2" in out_txt


def test_failures_aborted_and_retries_never_silently_collapse(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    flows = [
        # #1 & #2: two identical 500 Internal Server Error flows -> must stay separate
        make_http_flow(
            method="POST",
            pretty_host="api.pay.test",
            path="/api/charge",
            req_content=b'{"amt":10}',
            status_code=500,
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"err":"boom"}',
            ts_start=1.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="api.pay.test",
            path="/api/charge",
            req_content=b'{"amt":10}',
            status_code=500,
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"err":"boom"}',
            ts_start=2.0,
        ),
        # #3, #4, #5: three identical connection-closed callbacks -> must stay separate
        make_http_flow(
            method="GET",
            pretty_host="cb.pay.test",
            path="/callback/123",
            status_code=None,
            error_msg="connection closed",
            ts_start=3.0,
            ts_end=None,
        ),
        make_http_flow(
            method="GET",
            pretty_host="cb.pay.test",
            path="/callback/123",
            status_code=None,
            error_msg="connection closed",
            ts_start=4.0,
            ts_end=None,
        ),
        # #5: prior 200 OK on /api/balance, then #6 cancelled, then #7 retry 200 OK (identical to #5!)
        # #7 MUST NOT collapse with #5 because #7 is a retry following a failure!
        make_http_flow(
            method="POST",
            pretty_host="api.pay.test",
            path="/api/balance",
            req_headers={"content-type": "application/json"},
            req_content=b'{"pnr":"X1"}',
            status_code=200,
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"ok":true}',
            ts_start=5.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="api.pay.test",
            path="/api/balance",
            req_headers={"content-type": "application/json"},
            req_content=b'{"pnr":"X1"}',
            status_code=None,
            error_msg="stream reset by client (CANCEL)",
            ts_start=6.0,
            ts_end=None,
        ),
        make_http_flow(
            method="POST",
            pretty_host="api.pay.test",
            path="/api/balance",
            req_headers={"content-type": "application/json"},
            req_content=b'{"pnr":"X1"}',
            status_code=200,
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"ok":true}',
            ts_start=7.0,
        ),
    ]

    cap = write_capture(tmp_path / "failures.mitm", flows)
    code, out_json, err = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err
    data = json.loads(out_json)

    # All 7 flows must remain individually visible (NONE silently collapsed)
    assert len(data["timeline"]) == 7
    assert [e["id"] for e in data["timeline"]] == [1, 2, 3, 4, 5, 6, 7]
    assert all(e["count"] == 1 for e in data["timeline"])

    # Explicit error markers on 500, connection closed, and CANCEL; retry marker on #7
    assert "ERR:500" in data["timeline"][0]["feature_tags"]
    assert "ERR:500" in data["timeline"][1]["feature_tags"]
    assert "ERR:connection closed" in data["timeline"][2]["feature_tags"]
    assert "ERR:connection closed" in data["timeline"][3]["feature_tags"]
    assert "ERR:stream reset by client (CANCEL)" in data["timeline"][5]["feature_tags"]
    assert "retry" in data["timeline"][6]["feature_tags"]

    # Both hosts carry the ERR flag in Host Summary Table
    host_map = {h["host"]: h for h in data["hosts"]}
    assert "ERR" in host_map["api.pay.test"]["flags"]
    assert "ERR" in host_map["cb.pay.test"]["flags"]


def test_overview_all_include_static_and_feature_tags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from mitmproxy.test import tflow
    from mitmproxy.websocket import WebSocketMessage
    from wsproto.frame_protocol import Opcode

    cache_dir = tmp_path / "cache"
    ws_flow = tflow.twebsocketflow()
    ws_flow.request.host = "10.0.0.5"
    ws_flow.request.headers["host"] = "ws.app.test"
    ws_flow.request.path = "/hub"
    ws_flow.request.timestamp_start = 5.0
    assert ws_flow.websocket is not None
    ws_flow.websocket.messages = [
        WebSocketMessage(Opcode.TEXT, True, b"hi", 5.1 + i * 0.1) for i in range(30)
    ]

    flows = [
        # #1: JSON + Set-Cookie×2
        make_http_flow(
            method="POST",
            pretty_host="app.test",
            path="/api/login",
            req_headers={"content-type": "application/json"},
            req_content=b'{"u":"a"}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"ok":true}',
            ts_start=1.0,
        ),
        # #2: FORM + HTML(form×1)
        make_http_flow(
            method="POST",
            pretty_host="app.test",
            path="/checkout",
            req_headers={"content-type": "application/x-www-form-urlencoded"},
            req_content=b"a=1",
            resp_headers={"content-type": "text/html"},
            resp_content=b"<html><form action='/pay'><input name='x'></form></html>",
            ts_start=2.0,
        ),
        # #3: static JS asset
        make_http_flow(
            method="GET",
            pretty_host="app.test",
            path="/static/bundle.js",
            resp_headers={"content-type": "application/javascript"},
            resp_content=b"var x=1;",
            ts_start=3.0,
        ),
        # #4: telemetry noise
        make_http_flow(
            method="POST",
            pretty_host="analytics.track.test",
            path="/submit",
            req_headers={"content-type": "application/json"},
            req_content=b"{}",
            resp_headers={"content-type": "application/json"},
            resp_content=b"{}",
            ts_start=4.0,
        ),
        # #5: WS(30f)
        ws_flow,
        # #6: ERR:...
        make_http_flow(
            method="GET",
            pretty_host="app.test",
            path="/api/fail",
            status_code=None,
            error_msg="connection closed",
            ts_start=6.0,
            ts_end=None,
        ),
    ]
    # Add two Set-Cookie headers on #1
    assert flows[0].response is not None
    flows[0].response.headers.add("set-cookie", "A=1; Path=/")
    flows[0].response.headers.add("set-cookie", "B=2; Path=/")

    cap = write_capture(tmp_path / "tags.mitm", flows)

    # 1. Default: hides static (#3) and telemetry (#4)
    code, out_def, err = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0, err
    assert "/static/bundle.js" not in out_def
    assert "analytics.track.test/submit" not in out_def
    assert "JSON" in out_def
    assert "Set-Cookie×2" in out_def
    assert "HTML(form×1)" in out_def
    assert "FORM" in out_def
    assert "WS(30f)" in out_def
    assert "ERR:connection closed" in out_def
    assert "Filtered 2 noise:" in out_def

    # 2. --include-static: reveals static (#3) but still filters telemetry (#4)
    code, out_st, _ = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--include-static", "--json"],
        capsys,
    )
    assert code == 0
    data_st = json.loads(out_st)
    assert [e["id"] for e in data_st["timeline"]] == [1, 2, 3, 5, 6]
    assert data_st["noise_summary"]["filtered_total"] == 1
    assert data_st["noise_summary"]["by_reason"] == {"telemetry": 1}

    # 3. --all: reveals ALL 6 flows unhidden and uncollapsed
    code, out_all, _ = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--all", "--json"],
        capsys,
    )
    assert code == 0
    data_all = json.loads(out_all)
    assert [e["id"] for e in data_all["timeline"]] == [1, 2, 3, 4, 5, 6]
    assert data_all["noise_summary"]["filtered_total"] == 0


@pytest.mark.skipif(
    not real_corpus_available(),
    reason="Real Air Arabia reference capture not available in this environment",
)
def test_real_air_arabia_capture_noise_filtering_and_grouping(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    code, out_json, err = _run_cli(
        ["overview", str(REAL_CORPUS_PATH), "--cache-dir", str(cache_dir), "--json"],
        capsys,
    )
    assert code == 0, err
    data = json.loads(out_json)

    # 1. >= 200 Noise flows filtered/collapsed with accurate category breakdown
    noise = data["noise_summary"]
    assert noise["filtered_total"] >= 200
    by_reason = noise["by_reason"]
    assert by_reason["static"] >= 60
    assert by_reason["polling"] == 55
    assert by_reason["soft-404"] >= 12
    assert by_reason["probe"] == 37
    assert by_reason["tcp"] == 2

    # 2. Host Summary Table retains target business/3DS/callback Signal counts & role flags
    host_map = {h["host"]: h for h in data["hosts"]}
    assert host_map["www.airarabia.com"]["signal_count"] == 58
    assert host_map["checkoutshopper-live.adyen.com"]["signal_count"] == 5
    assert host_map["palauthentication-live.adyen.com"]["signal_count"] == 1
    assert host_map["3ds.sunrate.com"]["signal_count"] == 1
    assert (
        host_map["aero-pay-generic-callback-service-prod-airarabia.accelaero.com"][
            "signal_count"
        ]
        == 3
    )
    assert "polling" in host_map["tms.16view.com.cn"]["flags"]
    assert host_map["tms.16view.com.cn"]["noise_count"] == 55
    assert "WS" in host_map["vaultwarden.raenzo.com"]["flags"]
    assert "ERR" in host_map["www.airarabia.com"]["flags"]
    assert "ERR" in host_map["3ds.sunrate.com"]["flags"]
    assert (
        "ERR"
        in host_map["aero-pay-generic-callback-service-prod-airarabia.accelaero.com"][
            "flags"
        ]
    )

    # 3. Timeline fits under 80 rows, collapses polling & redirects, preserves failures & distinct calls
    tl = data["timeline"]
    assert len(tl) < 80
    assert data["pagination"]["has_more"] is False

    # 55 longpolling flows collapsed into 1 summary entry
    polling_entries = [e for e in tl if e["path"] == "/longpolling"]
    assert len(polling_entries) == 1
    assert polling_entries[0]["count"] == 55
    assert polling_entries[0]["collapsed_kind"] == "polling"

    # All 3 failed AccelAero callbacks explicitly visible and NOT collapsed
    cb_entries = [
        e
        for e in tl
        if e["host"] == "aero-pay-generic-callback-service-prod-airarabia.accelaero.com"
    ]
    assert len(cb_entries) == 3
    assert all(e["count"] == 1 and e["error_msg"] == "connection closed" for e in cb_entries)

    # Cancelled BalancePayment + retried 200 OK BalancePayment both explicitly visible
    bal_entries = [e for e in tl if e["path"] == "/api/payment/BalancePayment"]
    assert len(bal_entries) == 2
    assert bal_entries[0]["error_msg"] is not None
    assert bal_entries[1]["status_code"] == 200
    assert "retry" in bal_entries[1]["feature_tags"]

    # Distinct AncillariesPrice calls stay separate (2 identical collapsed + 1 distinct separate)
    price_entries = [e for e in tl if e["path"] == "/api/extras/AncillariesPrice"]
    assert len(price_entries) == 2
    assert sorted(e["count"] for e in price_entries) == [1, 2]

    # All 5 Air Arabia booking 301->200 redirects collapsed into Redirect Chain rows
    redirect_entries = [e for e in tl if e["collapsed_kind"] == "redirect"]
    assert len(redirect_entries) == 5
    assert all(e["status_chain"] == [301, 200] for e in redirect_entries)

    # 4. Text overview fits comfortably under 2,500 tokens (using conservative chars/4 estimate)
    code_txt, out_txt, _ = _run_cli(
        ["overview", str(REAL_CORPUS_PATH), "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code_txt == 0
    assert "×55 [#1..#296]" in out_txt
    assert "Filtered " in out_txt
    assert len(out_txt) / 4 < 2500





