"""Unit and integration tests for `mitm-inspect trace` (Ticket 07)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import make_http_flow, make_ws_flow, write_capture
from mitm_inspect.cli import main


def test_trace_raw_value_json_origin_and_deduplicated_consumers_with_noise_hiding(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Traces a dynamic JSON token to its earliest Signal origin, groups consumers, and hides telemetry Noise."""
    token = "tok-9f8e7d6c-5b4a-4321-8765-abcdef012345"
    flows = [
        make_http_flow(
            method="POST",
            pretty_host="api.shop.test",
            path="/api/login",
            resp_headers={"Content-Type": "application/json"},
            resp_content=json.dumps({"data": {"sessionToken": token}}).encode(),
            ts_start=1700000001.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="api.shop.test",
            path="/api/cart/add",
            req_headers={
                "Content-Type": "application/json",
                "Cookie": f"sid={token}",
            },
            req_content=json.dumps({"token": token, "sku": "A1"}).encode(),
            resp_headers={"Content-Type": "application/json"},
            resp_content=b'{"ok":true}',
            ts_start=1700000002.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="api.shop.test",
            path="/api/cart/add",
            req_headers={
                "Content-Type": "application/json",
                "Cookie": f"sid={token}",
            },
            req_content=json.dumps({"token": token, "sku": "A2"}).encode(),
            resp_headers={"Content-Type": "application/json"},
            resp_content=b'{"ok":true}',
            ts_start=1700000003.0,
        ),
        # Telemetry noise consumer leaking the token
        make_http_flow(
            method="POST",
            pretty_host="analytics.google-analytics.com",
            path="/g/collect",
            req_headers={"Content-Type": "application/json"},
            req_content=json.dumps({"leak": token}).encode(),
            resp_headers={"Content-Type": "application/json"},
            resp_content=b"{}",
            ts_start=1700000004.0,
        ),
    ]
    cap = write_capture(tmp_path / "shop.mitm", flows)
    cache_dir = tmp_path / "cache"

    # Default run hides telemetry noise consumers
    rc = main(["trace", str(cap), token, "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)

    assert data["origin"]["status"] == "signal"
    assert data["origin"]["occurrence"]["flow_id"] == 1
    assert data["origin"]["occurrence"]["channel"] == "resp.json"
    assert data["origin"]["occurrence"]["field_path"] == ".data.sessionToken"

    assert data["hidden_noise_consumers"] >= 1
    assert all(not c["is_noise"] for c in data["consumers"])
    channels = {(c["channel"], c["host"], c["path"]): c for c in data["consumers"]}
    assert ("req.cookie", "api.shop.test", "/api/cart/add") in channels
    assert channels[("req.cookie", "api.shop.test", "/api/cart/add")]["count"] == 2
    assert channels[("req.cookie", "api.shop.test", "/api/cart/add")]["flow_ids"] == [2, 3]
    assert ("req.json", "api.shop.test", "/api/cart/add") in channels
    assert channels[("req.json", "api.shop.test", "/api/cart/add")]["count"] == 2

    # --all reveals the hidden telemetry consumer
    rc = main(["trace", str(cap), token, "--all", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    all_data = json.loads(capsys.readouterr().out)
    assert any(
        c["is_noise"] and c["host"] == "analytics.google-analytics.com"
        for c in all_data["consumers"]
    )

    # Human-readable text output has compact 3-part structure
    rc = main(["trace", str(cap), token, "--cache-dir", str(cache_dir)])
    assert rc == 0
    text = capsys.readouterr().out
    assert "Origin:" in text
    assert "#1" in text
    assert ".data.sessionToken" in text
    assert "Consumers" in text
    assert "#2..#3" in text or "#2-#3" in text
    assert "--all" in text


def test_trace_set_cookie_deduplicates_refreshes_and_supports_location_and_ws_origins(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Traces Set-Cookie (with refresh dedup), Location header, and WS server->client origins."""
    cookie_val = "aaid-cookie-val-998877665544"
    redir_tok = "redir-code-445566778899"
    ws_tok = "ws-issued-token-1122334455"

    flows = [
        # #1 sets cookie initially
        make_http_flow(
            method="POST",
            pretty_host="app.example.test",
            path="/api/start",
            resp_headers={"Set-Cookie": f"SID={cookie_val}; HttpOnly; Secure; Path=/"},
            resp_content=b"{}",
            ts_start=1700000001.0,
        ),
        # #2 refreshes identical Set-Cookie and consumes it
        make_http_flow(
            method="GET",
            pretty_host="app.example.test",
            path="/api/next",
            req_headers={"Cookie": f"SID={cookie_val}"},
            resp_headers={"Set-Cookie": f"SID={cookie_val}; HttpOnly; Secure; Path=/"},
            resp_content=b"{}",
            ts_start=1700000002.0,
        ),
        # #3 returns Location with redir_tok in query
        make_http_flow(
            method="GET",
            pretty_host="auth.example.test",
            path="/authorize",
            status_code=302,
            resp_headers={"Location": f"https://app.example.test/callback?code={redir_tok}&state=xyz"},
            resp_content=b"",
            ts_start=1700000003.0,
        ),
        # #4 consumes redir_tok in query
        make_http_flow(
            method="GET",
            pretty_host="app.example.test",
            path=f"/callback?code={redir_tok}&state=xyz",
            resp_content=b"ok",
            ts_start=1700000004.0,
        ),
        # #5 WS server->client emits ws_tok in JSON frame (plus heartbeat frames)
        make_ws_flow(
            pretty_host="ws.example.test",
            path="/hub",
            ts_start=1700000005.0,
            messages=[
                (True, True, b"ping", 1700000005.1),
                (True, False, b"pong", 1700000005.2),
                (True, True, b"ping", 1700000005.3),
                (True, False, b"pong", 1700000005.4),
                (True, True, b"ping", 1700000005.5),
                (True, False, b"pong", 1700000005.6),
                (True, False, json.dumps({"event": "issued", "ticket": ws_tok}).encode(), 1700000005.7),
            ],
        ),
        # #6 consumes ws_tok in header
        make_http_flow(
            method="POST",
            pretty_host="app.example.test",
            path="/api/redeem",
            req_headers={"X-Ticket": ws_tok},
            resp_content=b"{}",
            ts_start=1700000006.0,
        ),
    ]
    cap = write_capture(tmp_path / "origins.mitm", flows)
    cache_dir = tmp_path / "cache"

    # 1. Set-Cookie origin deduplicates #1 and #2 refreshes back to #1
    rc = main(["trace", str(cap), cookie_val, "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    c_data = json.loads(capsys.readouterr().out)
    assert c_data["origin"]["status"] == "signal"
    assert c_data["origin"]["occurrence"]["flow_id"] == 1
    assert c_data["origin"]["occurrence"]["channel"] == "resp.set_cookie"
    assert c_data["origin"]["occurrence"]["field_path"] == "SID"
    assert c_data["origin"]["duplicate_set_cookie_count"] == 2

    # 2. Location header origin
    rc = main(["trace", str(cap), redir_tok, "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    l_data = json.loads(capsys.readouterr().out)
    assert l_data["origin"]["status"] == "signal"
    assert l_data["origin"]["occurrence"]["flow_id"] == 3
    assert l_data["origin"]["occurrence"]["channel"] == "resp.header"
    assert "Location" in l_data["origin"]["occurrence"]["field_path"]

    # 3. WS server->client origin
    rc = main(["trace", str(cap), ws_tok, "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    w_data = json.loads(capsys.readouterr().out)
    assert w_data["origin"]["status"] == "signal"
    assert w_data["origin"]["occurrence"]["flow_id"] == 5
    assert w_data["origin"]["occurrence"]["channel"] == "resp.ws"
    assert ".ticket" in w_data["origin"]["occurrence"]["field_path"]


def test_trace_flow_locators_multi_kb_and_structured_blob_unpacking(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tests --field, --cookie, --header (Bearer), --query, multi-KB tokens, and Base64/JWT unpacking."""
    import base64

    jwt_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(
        json.dumps({"sub": "usr-448899", "scope": "api"}).encode()
    ).decode().rstrip("=")
    jwt_sig = "A" * 64
    access_jwt = f"{jwt_hdr}.{jwt_pay}.{jwt_sig}"

    # Multi-KB opaque blob (~4 KB)
    big_pareq = "PQ" + ("AbCdEf0123456789-_" * 220)

    # Cross-encoded 3DS inner UUID: standard Base64 in HTML JS -> unpadded Base64url in form field
    tds_uuid = "a7480c25-9deb-451f-8828-7c32b3d9508b"
    notif_url = "https://adyen.example.test/notif?originKey=pub.v2.TEST"
    fp_b64 = base64.b64encode(
        json.dumps(
            {
                "threeDSServerTransID": tds_uuid,
                "threeDSMethodNotificationURL": notif_url,
                "threeDSMethodUrl": "https://3ds.example.test/start",
            }
        ).encode()
    ).decode()
    method_b64url = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "threeDSServerTransID": tds_uuid,
                    "threeDSMethodNotificationURL": notif_url,
                }
            ).encode()
        )
        .decode()
        .rstrip("=")
    )

    flows = [
        # #1 issues JWT in JSON response + multi-KB PaReq in HTML-in-JSON
        make_http_flow(
            method="POST",
            pretty_host="vault.example.test",
            path="/identity/connect/token",
            resp_headers={"Content-Type": "application/json"},
            resp_content=json.dumps(
                {
                    "access_token": access_jwt,
                    "formHtml": f'<form action="https://adyen.example.test/3ds" method="POST"><input type="hidden" name="PaReq" value="{big_pareq}"></form>',
                }
            ).encode(),
            ts_start=1700000001.0,
        ),
        # #2 WebSocket upgrade consuming JWT in query param
        make_ws_flow(
            pretty_host="vault.example.test",
            path=f"/notifications/hub?access_token={access_jwt}",
            ts_start=1700000002.0,
        ),
        # #3 API call consuming JWT via Authorization: Bearer and cookie
        make_http_flow(
            method="GET",
            pretty_host="vault.example.test",
            path="/api/accounts",
            req_headers={
                "Authorization": f"Bearer {access_jwt}",
                "Cookie": f"session_jwt={access_jwt}",
            },
            resp_headers={"Content-Type": "text/html"},
            resp_content=(
                f'<html><script>window.hydrateClient({{"fingerprintToken":"{fp_b64}"}});</script></html>'
            ).encode(),
            ts_start=1700000003.0,
        ),
        # #4 Form POST consuming multi-KB PaReq and unpadded Base64url threeDSMethodData
        make_http_flow(
            method="POST",
            pretty_host="3ds.example.test",
            path="/3ds-method-start",
            req_headers={"Content-Type": "application/x-www-form-urlencoded"},
            req_content=f"PaReq={big_pareq}&threeDSMethodData={method_b64url}".encode(),
            resp_content=b"ok",
            ts_start=1700000004.0,
        ),
    ]
    cap = write_capture(tmp_path / "locators.mitm", flows)
    cache_dir = tmp_path / "cache"

    # 1. Response-side --field .access_token on #1 links to #2 ws.upgrade.query & #3 Authorization
    rc = main(["trace", str(cap), "#1", "--field", ".access_token", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    j1 = json.loads(capsys.readouterr().out)
    assert j1["origin"]["status"] == "signal"
    assert j1["origin"]["occurrence"]["flow_id"] == 1
    assert j1["origin"]["occurrence"]["field_path"] == ".access_token"
    assert j1["query"]["value_encoding_tag"] == "[jwt]"
    cons_ch = {(c["channel"], c["flow_ids"][0]) for c in j1["consumers"]}
    assert ("ws.upgrade.query", 2) in cons_ch
    assert ("req.header", 3) in cons_ch

    # 2. --query access_token on #2 via MITM_FILE env var
    monkeypatch.setenv("MITM_FILE", str(cap))
    rc = main(["trace", "2", "--query", "access_token", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    j2 = json.loads(capsys.readouterr().out)
    assert j2["origin"]["occurrence"]["flow_id"] == 1
    assert j2["query"]["target_locator"] == "#2 ws.upgrade.query access_token"

    # 3. --header Authorization (Bearer) and --cookie session_jwt on #3
    rc = main(["trace", str(cap), "3", "--header", "Authorization", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    j3 = json.loads(capsys.readouterr().out)
    assert j3["origin"]["occurrence"]["flow_id"] == 1
    assert "Bearer" in j3["query"]["target_locator"]

    rc = main(["trace", str(cap), "3", "--cookie", "session_jwt", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    j3c = json.loads(capsys.readouterr().out)
    assert j3c["origin"]["occurrence"]["flow_id"] == 1

    # 4. Multi-KB PaReq extracted automatically via --field PaReq on #4 -> #1 html-in-json form
    rc = main(["trace", str(cap), "4", "--field", "PaReq", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    j4p = json.loads(capsys.readouterr().out)
    assert j4p["query"]["value_bytes"] > 3500
    assert j4p["origin"]["status"] == "signal"
    assert j4p["origin"]["occurrence"]["flow_id"] == 1
    assert j4p["origin"]["occurrence"]["channel"] == "resp.html.form"

    # 5. Structured Base64url blob automatic unpacking: --field threeDSMethodData on #4
    rc = main(["trace", str(cap), "4", "--field", "threeDSMethodData", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    j4m = json.loads(capsys.readouterr().out)
    assert j4m["origin"]["status"] == "unproduced"
    assert j4m["query"]["value_encoding_tag"] == "[b64url→json]"
    sub_by_path = {st["sub_path"]: st for st in j4m["sub_traces"]}
    assert ".threeDSServerTransID" in sub_by_path
    sub_td = sub_by_path[".threeDSServerTransID"]["trace"]
    assert sub_td["origin"]["status"] == "signal"
    assert sub_td["origin"]["occurrence"]["flow_id"] == 3
    assert "fingerprintToken" in sub_td["origin"]["occurrence"]["field_path"]
    assert sub_td["origin"]["occurrence"]["encoding_tag"] == "[b64→json]"
    assert any(
        c["channel"] == "req.form" and 4 in c["flow_ids"] and c["encoding_tag"] == "[b64url→json]"
        for c in sub_td["consumers"]
    )

    # 6. Direct nested sub-field drilling through Base64url blob: --field threeDSMethodData.threeDSServerTransID
    rc = main(
        [
            "trace",
            str(cap),
            "4",
            "--field",
            "threeDSMethodData.threeDSServerTransID",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    j4d = json.loads(capsys.readouterr().out)
    assert j4d["query"]["value"] == tds_uuid
    assert j4d["origin"]["occurrence"]["flow_id"] == 3


def test_trace_layered_fallback_large_static_js_later_flow_and_unproduced(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Tests Noise fallback (>64KB static JS after target), later-flow fallback, and unproduced state."""
    api_key = "2a109656-f0c7-4362-a123-6c61e18af314"
    later_tok = "late-issued-token-8877665544"
    client_nonce = "client-generated-nonce-0011223344"

    # Large (> 64 KB) static JS bundle skipped from FTS5, loaded AFTER flow #1
    big_js = (
        "var padding = '" + ("x" * 75000) + "';\n"
        f'var cfg = {{headers:{{"api-key":"{api_key}"}}}};\n'
    ).encode()

    flows = [
        # #1 uses api-key, later_tok, and client_nonce before any server response produces them
        make_http_flow(
            method="POST",
            pretty_host="www.airline.test",
            path="/api/offers",
            req_headers={
                "api-key": api_key,
                "X-Later": later_tok,
                "X-Client-Nonce": client_nonce,
            },
            resp_headers={"Content-Type": "application/json"},
            resp_content=b'{"offers":[]}',
            ts_start=1700000001.0,
        ),
        # #2 Signal response arriving AFTER #1 that contains later_tok
        make_http_flow(
            method="GET",
            pretty_host="www.airline.test",
            path="/api/refresh",
            resp_headers={"Content-Type": "application/json"},
            resp_content=json.dumps({"refreshed": later_tok}).encode(),
            ts_start=1700000002.0,
        ),
        # #3 Large (>64KB) static JS Noise flow arriving AFTER #1
        make_http_flow(
            method="GET",
            pretty_host="www.airline.test",
            path="/static/scripts/optimized-min.js",
            resp_headers={"Content-Type": "application/javascript"},
            resp_content=big_js,
            ts_start=1700000003.0,
        ),
    ]
    cap = write_capture(tmp_path / "fallback.mitm", flows)
    cache_dir = tmp_path / "cache"

    # 1. Static JS (>64KB Noise) fallback with explicit tag [from static JS #3 (after #1)]
    rc = main(["trace", str(cap), "1", "--header", "api-key", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    j_js = json.loads(capsys.readouterr().out)
    assert j_js["origin"]["status"] == "noise_fallback"
    assert j_js["origin"]["occurrence"]["flow_id"] == 3
    assert j_js["origin"]["provenance_tag"] == "[from static JS #3 (after #1)]"

    # 2. Later Signal flow fallback with explicit tag [from later flow #2 (after #1)]
    rc = main(["trace", str(cap), "1", "--header", "X-Later", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    j_late = json.loads(capsys.readouterr().out)
    assert j_late["origin"]["status"] == "later_flow_fallback"
    assert j_late["origin"]["occurrence"]["flow_id"] == 2
    assert j_late["origin"]["provenance_tag"] == "[from later flow #2 (after #1)]"

    # 3. Unproduced client-generated/pre-existing state
    rc = main(["trace", str(cap), "1", "--header", "X-Client-Nonce", "--cache-dir", str(cache_dir)])
    assert rc == 0
    txt_unp = capsys.readouterr().out
    assert "No server origin in capture (pre-existing browser state or client-generated)" in txt_unp


def test_trace_short_value_boundary_matching_and_structured_ranking_over_prose(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Short values (<= 8 chars) reject substring hits and rank structured fields ahead of earlier prose."""
    pnr = "6VAP26"
    flows = [
        # #1 Earlier HTML page with incidental substring AND bare prose occurrence of 6VAP26
        make_http_flow(
            method="GET",
            pretty_host="www.airline.test",
            path="/en/home",
            resp_headers={"Content-Type": "text/html"},
            resp_content=(
                f"<html><body>Ref code XXX{pnr}YYY and incidental prose {pnr} in banner text.</body></html>"
            ).encode(),
            ts_start=1700000001.0,
        ),
        # #2 Later Signal JSON response emitting PNR cleanly as a JSON leaf
        make_http_flow(
            method="POST",
            pretty_host="www.airline.test",
            path="/api/payment/ReservationCreate",
            resp_headers={"Content-Type": "application/json"},
            resp_content=json.dumps({"data": {"Pnr": pnr, "status": "HOLD"}}).encode(),
            ts_start=1700000002.0,
        ),
        # #3 Consumer sending PNR via JS-written cookie and JSON request body
        make_http_flow(
            method="POST",
            pretty_host="www.airline.test",
            path="/api/booking/details",
            req_headers={
                "Content-Type": "application/json",
                "Cookie": f"BOOKING_INFO_PNR={pnr}",
            },
            req_content=json.dumps({"pnr": pnr}).encode(),
            resp_content=b"{}",
            ts_start=1700000003.0,
        ),
        # #4 Unrelated request containing PNR only as a substring inside a longer word (must NOT match!)
        make_http_flow(
            method="POST",
            pretty_host="www.airline.test",
            path="/api/other",
            req_headers={"Content-Type": "text/plain"},
            req_content=f"blob=abc{pnr}def".encode(),
            resp_content=b"ok",
            ts_start=1700000004.0,
        ),
    ]
    cap = write_capture(tmp_path / "short_pnr.mitm", flows)
    cache_dir = tmp_path / "cache"

    rc = main(["trace", str(cap), "3", "--cookie", "BOOKING_INFO_PNR", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)

    # Structured JSON leaf (#2 .data.Pnr) MUST beat earlier HTML prose (#1)!
    assert data["origin"]["status"] == "signal"
    assert data["origin"]["occurrence"]["flow_id"] == 2
    assert data["origin"]["occurrence"]["channel"] == "resp.json"
    assert data["origin"]["occurrence"]["field_path"] == ".data.Pnr"

    # Substring-only #4 must NOT appear in consumers
    consumer_flow_ids = {fid for c in data["consumers"] for fid in c["flow_ids"]}
    assert 3 in consumer_flow_ids
    assert 4 not in consumer_flow_ids

    # Transform / Hop Chain notes JSON -> JS-written cookie
    assert len(data["hops"]) >= 2
    assert any(h["channel"] == "req.cookie" for h in data["hops"])


def test_trace_url_encoded_js_redirect_and_preexisting_jwt_metadata_suppression(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Bridges JS redirect query param to URL-encoded req.query name and suppresses generic JWT metadata noise."""
    import base64
    from urllib.parse import quote

    raw_rr = "Ab02b4c0!BQABAgBCmX8+FER/YpZX=="
    enc_rr = quote(raw_rr, safe="")

    jwt_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(
        json.dumps({"aud": "app.pay.test", "iss": "waf.edge.test", "nonce": "unproduced-waf-nonce-99"}).encode()
    ).decode().rstrip("=")
    waf_jwt = f"{jwt_hdr}.{jwt_pay}.{'B' * 43}"

    flows = [
        # #1 pre-existing WAF JWT sent on first request; response echoes Access-Control-Allow-Origin
        make_http_flow(
            method="GET",
            pretty_host="app.pay.test",
            path="/api/init",
            req_headers={"Cookie": f"waf_jwt={waf_jwt}"},
            resp_headers={"Access-Control-Allow-Origin": "app.pay.test"},
            resp_content=b"{}",
            ts_start=1700000001.0,
        ),
        # #2 JS redirect containing URL-encoded redirectResult
        make_http_flow(
            method="POST",
            pretty_host="adyen.pay.test",
            path="/threeDS/return",
            resp_headers={"Content-Type": "text/html"},
            resp_content=(
                f"<html><script>window.location.href = 'https://cb.pay.test/done?redirectResult={enc_rr}';</script></html>"
            ).encode(),
            ts_start=1700000002.0,
        ),
        # #3 Callback GET receiving URL-encoded redirectResult
        make_http_flow(
            method="GET",
            pretty_host="cb.pay.test",
            path=f"/done?redirectResult={enc_rr}",
            resp_content=b"ok",
            ts_start=1700000003.0,
        ),
        # #4 Telemetry Noise leaking redirectResult
        make_http_flow(
            method="POST",
            pretty_host="analytics.google-analytics.com",
            path="/submit",
            req_headers={"Content-Type": "application/json"},
            req_content=json.dumps({"url": f"https://cb.pay.test/done?redirectResult={enc_rr}"}).encode(),
            resp_content=b"{}",
            ts_start=1700000004.0,
        ),
    ]
    cap = write_capture(tmp_path / "urlenc_jwt.mitm", flows)
    cache_dir = tmp_path / "cache"

    # 1. redirectResult must resolve exact query param name `redirectResult` (not generic `url`)
    rc = main(["trace", str(cap), "3", "--query", "redirectResult", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    rr_data = json.loads(capsys.readouterr().out)
    assert rr_data["origin"]["status"] == "signal"
    assert rr_data["origin"]["occurrence"]["flow_id"] == 2
    assert rr_data["origin"]["occurrence"]["field_path"] == "window.location.href?redirectResult"
    assert len(rr_data["consumers"]) == 1
    assert rr_data["consumers"][0]["channel"] == "req.query"
    assert rr_data["consumers"][0]["field_path"] == "redirectResult"
    assert rr_data["consumers"][0]["encoding_tag"] == "[url]"
    assert rr_data["hidden_noise_consumers"] >= 1

    # 2. Pre-existing WAF JWT must report unproduced without false-positive `aud` sub-trace
    rc = main(["trace", str(cap), "1", "--cookie", "waf_jwt", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    jwt_data = json.loads(capsys.readouterr().out)
    assert jwt_data["origin"]["status"] == "unproduced"
    assert jwt_data["query"]["value_encoding_tag"] == "[jwt]"
    assert not any(st["sub_path"] in (".aud", ".iss") for st in jwt_data["sub_traces"])


def test_trace_raw_base64_scalar_and_error_handling(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Bridges raw scalar to Base64/Base64url wire form and handles missing flows/locators cleanly."""
    import base64

    secret = "csrf-secret-998877"
    b64_val = base64.b64encode(secret.encode()).decode()

    flows = [
        make_http_flow(
            method="GET",
            pretty_host="app.sec.test",
            path="/api/csrf",
            resp_headers={"Content-Type": "application/json", "X-Tag": "resp-val-112233"},
            resp_content=json.dumps({"csrf": secret}).encode(),
            ts_start=1700000001.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="app.sec.test",
            path="/api/submit",
            req_headers={"X-Csrf-B64": b64_val, "X-Tag": "req-val-445566"},
            resp_headers={"X-Tag": "resp-val-112233"},
            resp_content=b"{}",
            ts_start=1700000002.0,
        ),
    ]
    cap = write_capture(tmp_path / "b64_err.mitm", flows)
    cache_dir = tmp_path / "cache"

    # 1. Tracing raw scalar finds consumer sending its Base64-encoded form
    rc = main(["trace", str(cap), secret, "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["origin"]["occurrence"]["flow_id"] == 1
    assert data["origin"]["occurrence"]["field_path"] == ".csrf"
    assert any(
        c["channel"] == "req.header" and c["field_path"] == "X-Csrf-B64" and c["encoding_tag"] == "[b64]"
        for c in data["consumers"]
    )

    # 2. --side resp disambiguates header present on both sides
    rc = main(["trace", str(cap), "2", "--header", "X-Tag", "--side", "resp", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    s_data = json.loads(capsys.readouterr().out)
    assert s_data["query"]["value"] == "resp-val-112233"
    assert s_data["origin"]["occurrence"]["flow_id"] == 1

    # 3. Missing flow ID / missing cookie return clean non-zero errors on stderr
    rc = main(["trace", str(cap), "999", "--cookie", "nope", "--cache-dir", str(cache_dir)])
    assert rc != 0
    assert "not found" in capsys.readouterr().err.lower()

    rc = main(["trace", str(cap), "1", "--cookie", "missing_cookie", "--cache-dir", str(cache_dir)])
    assert rc != 0
    assert "missing_cookie" in capsys.readouterr().err

    rc = main(["trace", str(cap), "1", "--field", ".does.not.exist", "--cache-dir", str(cache_dir)])
    assert rc != 0
    assert ".does.not.exist" in capsys.readouterr().err



