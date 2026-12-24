"""Tests for FTS5 search_fts indexing and `mitm-inspect search`."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from conftest import make_http_flow, make_ws_flow, write_capture
from mitm_inspect.cache import ensure_index
from mitm_inspect.schema import SCHEMA_VERSION, open_db


def test_search_fts_indexes_urls_headers_bodies_ws_and_artifacts(tmp_path: Path) -> None:
    assert SCHEMA_VERSION == 10

    # Encoded Base64 JSON field inside a form request (decoded into extracted_artifacts)
    encoded_td = (
        base64.urlsafe_b64encode(
            json.dumps({"threeDSServerTransID": "tx-fts-998877"}).encode("utf-8")
        )
        .rstrip(b"=")
        .decode("ascii")
    )

    f_http = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/v2/checkout/start?campaign=winter2026",
        req_headers={
            "content-type": "application/x-www-form-urlencoded",
            "x-custom-trace": "trace-hdr-alpha",
        },
        req_content=f"threeDSMethodData={encoded_td}".encode("utf-8"),
        resp_headers={
            "content-type": "application/json; charset=utf-8",
            "x-resp-marker": "resp-hdr-omega",
        },
        resp_content=json.dumps({"bookingRef": "PNR99Z", "status": "confirmed"}).encode("utf-8"),
        ts_start=100.0,
    )

    f_bin = make_http_flow(
        method="GET",
        pretty_host="cdn.example.com",
        path="/logo.png",
        resp_headers={"content-type": "image/png"},
        resp_content=b"\x89PNG\r\n\x1a\n" + b"\x00binary-non-text-marker",
        ts_start=101.0,
    )

    # WebSocket flow: 1 non-heartbeat SignalR JSON text frame, 1 non-heartbeat binary-JSON frame,
    # 1 opaque binary frame, and 4 identical heartbeat frames (must be skipped in search_fts).
    f_ws = make_ws_flow(
        pretty_host="ws.example.com",
        path="/hub?token=ws-upgrade-secret",
        ts_start=102.0,
        messages=[
            (True, True, b'{"protocol":"json","note":"ws-handshake-hello"}\x1e', 102.1),
            (False, False, b'{"event":"ws-server-push-42"}\x1e', 102.2),
            (False, False, b"\x01\x02\x03\x04opaque-bin", 102.3),
            (False, True, b"\x02\x91\x06", 103.0),
            (False, False, b"\x02\x91\x06", 103.1),
            (False, True, b"\x02\x91\x06", 104.0),
            (False, False, b"\x02\x91\x06", 104.1),
        ],
    )

    cap = write_capture(tmp_path / "fts.mitm", [f_http, f_bin, f_ws])
    idx = ensure_index(cap, cache_dir=tmp_path / "cache")

    with open_db(idx.db_path) as conn:
        # 1. URL indexed
        url_hits = conn.execute(
            "SELECT flow_id, side, kind, locator FROM search_fts WHERE search_fts MATCH ?",
            ("winter2026",),
        ).fetchall()
        assert [(r["flow_id"], r["side"], r["kind"]) for r in url_hits] == [(1, "req", "url")]

        # 2. Request and response headers indexed
        req_hdr_hits = conn.execute(
            "SELECT flow_id, side, kind FROM search_fts WHERE search_fts MATCH ?",
            ('"trace-hdr-alpha"',),
        ).fetchall()
        assert [(r["flow_id"], r["side"], r["kind"]) for r in req_hdr_hits] == [(1, "req", "header")]

        resp_hdr_hits = conn.execute(
            "SELECT flow_id, side, kind FROM search_fts WHERE search_fts MATCH ?",
            ('"resp-hdr-omega"',),
        ).fetchall()
        assert [(r["flow_id"], r["side"], r["kind"]) for r in resp_hdr_hits] == [
            (1, "resp", "header")
        ]

        # 3. Decoded text body indexed; binary body NOT indexed
        body_hits = conn.execute(
            "SELECT flow_id, side, kind FROM search_fts WHERE search_fts MATCH ?",
            ("PNR99Z",),
        ).fetchall()
        assert [(r["flow_id"], r["side"], r["kind"]) for r in body_hits] == [(1, "resp", "body")]

        bin_hits = conn.execute(
            "SELECT flow_id FROM search_fts WHERE search_fts MATCH ?",
            ("binary",),
        ).fetchall()
        assert bin_hits == []

        # 4. Extracted artifact (decoded Base64url JSON) indexed
        art_hits = conn.execute(
            "SELECT flow_id, side, kind, locator FROM search_fts WHERE search_fts MATCH ?",
            ('"tx-fts-998877"',),
        ).fetchall()
        assert len(art_hits) == 1
        assert art_hits[0]["flow_id"] == 1
        assert art_hits[0]["side"] == "req"
        assert art_hits[0]["kind"] == "artifact"
        assert "threeDSMethodData" in art_hits[0]["locator"]

        # 5. Non-heartbeat WS text/JSON frames indexed (client->req, server->resp); heartbeats & opaque binary skipped
        ws_c_hits = conn.execute(
            "SELECT flow_id, side, kind, locator FROM search_fts WHERE search_fts MATCH ?",
            ('"ws-handshake-hello"',),
        ).fetchall()
        assert [(r["flow_id"], r["side"], r["kind"], r["locator"]) for r in ws_c_hits] == [
            (3, "req", "ws", "ws[0]")
        ]

        ws_s_hits = conn.execute(
            "SELECT flow_id, side, kind, locator FROM search_fts WHERE search_fts MATCH ?",
            ('"ws-server-push-42"',),
        ).fetchall()
        assert [(r["flow_id"], r["side"], r["kind"], r["locator"]) for r in ws_s_hits] == [
            (3, "resp", "ws", "ws[1]")
        ]

        ws_total_rows = conn.execute(
            "SELECT COUNT(*) FROM search_fts WHERE flow_id = 3 AND kind = 'ws'"
        ).fetchone()[0]
        assert ws_total_rows == 2


def test_search_cli_keyword_regex_filters_snippets_and_noise_handling(
    tmp_path: Path,
    capsys,
    monkeypatch,
) -> None:
    from mitm_inspect.cli import main

    big_padding = "A" * 20000
    f_sig1 = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/v1/FlightSearchFare?step=1",
        req_headers={
            "content-type": "application/json",
            "x-api-key": "key-alpha-999",
        },
        req_content=json.dumps({"aa-transactionId": "tx-1111-2222", "note": "PaReq"}).encode("utf-8"),
        resp_headers={"content-type": "application/json"},
        resp_content=(
            '{"prefix":"' + big_padding + '","booking":"BOOKING_INFO_PNR=XYZ789","window.$appSettings":true,"reply":"PaRes"}'
        ).encode("utf-8"),
        ts_start=100.0,
    )
    f_sig2 = make_http_flow(
        method="GET",
        pretty_host="pay.example.com",
        path="/3ds/check",
        resp_headers={"content-type": "application/json"},
        resp_content=json.dumps({"booking": "BOOKING_INFO_HUB", "reply": "PaReq"}).encode("utf-8"),
        ts_start=101.0,
    )
    # Large > 64 KB static JS bundle (Noise) containing the secret key!
    large_js = ("/* js bundle */ " + ("var x=1;\n" * 9000) + 'const API_KEY="key-alpha-999";\n').encode("utf-8")
    assert len(large_js) > 65536
    f_noise_js = make_http_flow(
        method="GET",
        pretty_host="cdn.example.com",
        path="/static/app-bundle.js",
        resp_headers={"content-type": "application/javascript"},
        resp_content=large_js,
        ts_start=102.0,
    )
    f_noise_tel = make_http_flow(
        method="POST",
        pretty_host="www.google-analytics.com",
        path="/g/collect",
        req_content=b'{"event":"key-alpha-999"}',
        resp_content=b"",
        ts_start=103.0,
    )

    cap = write_capture(tmp_path / "search.mitm", [f_sig1, f_sig2, f_noise_js, f_noise_tel])
    cache_dir = tmp_path / "cache"

    # 1. Signal-only by default hides telemetry & static JS, returns compact snippet (never dumps 20KB)
    rc = main(["search", str(cap), "key-alpha-999", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["query"]["include_noise"] is False
    assert [m["flow_id"] for m in data["matches"]] == [1]
    assert data["matches"][0]["side"] == "req"
    assert data["matches"][0]["kind"] == "header"
    assert data["matches"][0]["locator"] == "header.x-api-key"
    assert data["hidden_noise_matches"] >= 1

    # 2. --all includes both telemetry Noise AND >64KB static JS bundle Noise!
    rc = main(["search", str(cap), "key-alpha-999", "--all", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    all_data = json.loads(capsys.readouterr().out)
    matched_ids = {m["flow_id"] for m in all_data["matches"]}
    assert matched_ids == {1, 3, 4}
    js_match = [m for m in all_data["matches"] if m["flow_id"] == 3 and m["kind"] == "body"][0]
    assert len(js_match["snippet"]) <= 200
    assert "key-alpha-999" in js_match["snippet"]

    # 3. Large Signal body match returns compact snippet (never dumps 20KB padding)
    rc = main(["search", str(cap), "XYZ789", "--cache-dir", str(cache_dir)])
    assert rc == 0
    text_out = capsys.readouterr().out
    assert len(text_out) < 1500
    assert "XYZ789" in text_out
    assert "#1" in text_out

    # 4. Regex search (auto-detected) matches both PaReq and PaRes across Signal flows
    rc = main(["search", str(cap), r"PaRe[qs]", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    re_data = json.loads(capsys.readouterr().out)
    assert re_data["query"]["mode"] == "regex"
    assert {(m["flow_id"], m["side"]) for m in re_data["matches"]} == {
        (1, "req"),
        (1, "resp"),
        (2, "resp"),
    }

    # 5. --host and --side filters
    rc = main(
        [
            "search",
            str(cap),
            r"BOOKING_INFO_[A-Z]+",
            "--host",
            "pay.example.com",
            "--side",
            "resp",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    filtered = json.loads(capsys.readouterr().out)
    assert len(filtered["matches"]) == 1
    assert filtered["matches"][0]["flow_id"] == 2
    assert filtered["matches"][0]["host"] == "pay.example.com"

    # 6. --limit caps returned matches and records total_matches
    rc = main(["search", str(cap), r"PaRe[qs]", "--limit", "1", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    lim_data = json.loads(capsys.readouterr().out)
    assert len(lim_data["matches"]) == 1
    assert lim_data["pagination"]["total"] == 3
    assert lim_data["pagination"]["has_more"] is True

    # 7. Punctuation / literal & mid-word substring searches work cleanly
    rc = main(["search", str(cap), "window.$appSettings", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    lit_data = json.loads(capsys.readouterr().out)
    assert len(lit_data["matches"]) == 1
    assert lit_data["matches"][0]["flow_id"] == 1

    rc = main(["search", str(cap), "SearchFare", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    infix_data = json.loads(capsys.readouterr().out)
    assert any(m["flow_id"] == 1 and m["kind"] == "url" for m in infix_data["matches"])

    rc = main(["search", str(cap), r".*SearchFare", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    suffix_re_data = json.loads(capsys.readouterr().out)
    assert suffix_re_data["query"]["mode"] == "regex"
    assert any(m["flow_id"] == 1 and m["kind"] == "url" for m in suffix_re_data["matches"])

    # 8. Stateless file addressing via -f and MITM_FILE
    rc = main(["search", "-f", str(cap), "aa-transactionId", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    assert len(json.loads(capsys.readouterr().out)["matches"]) >= 1

    monkeypatch.setenv("MITM_FILE", str(cap))
    rc = main(["search", "aa-transactionId", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    assert len(json.loads(capsys.readouterr().out)["matches"]) >= 1

    # 9. Invalid explicit regex returns usage error (exit code 2)
    rc = main(["search", str(cap), "[unclosed", "--regex", "--cache-dir", str(cache_dir)])
    assert rc == 2
    assert "regex" in capsys.readouterr().err.lower()

