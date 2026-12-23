"""Tests for `mitm-inspect cookies` lifecycle classification and CLI."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from conftest import make_http_flow, write_capture
from mitm_inspect.cli import main


def _make_jwt(header: dict, payload: dict) -> str:
    def _b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    h = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    s = _b64u(b"dummy-signature-bytes-0123456789")
    return f"{h}.{p}.{s}"


def test_cookies_classifies_server_set_js_written_and_pre_existing_with_jwt(
    tmp_path: Path,
    capsys,
    monkeypatch,
) -> None:
    waf_jwt = _make_jwt({"alg": "RS256", "kid": "k1"}, {"waf": "pass", "exp": 1999999999})

    # Flow 1: Pre-existing WAF JWT cookie sent; server sets SID=v1 and returns JSON with txId + Pnr + trivial fields
    f1 = make_http_flow(
        method="POST",
        pretty_host="shop.example.com",
        path="/api/search",
        req_headers={"cookie": f"waf_token={waf_jwt}; ui_flag=false; adult_cnt=2"},
        resp_headers={
            "content-type": "application/json",
            "set-cookie": "SID=sid-v1; Path=/; HttpOnly; Secure; SameSite=None; Expires=Fri, 01 Jan 2027 00:00:01 GMT",
        },
        resp_content=json.dumps(
            {
                "ok": True,
                "flag": "false",
                "count": 2,
                "data": {
                    "transactionId": "a72fcf2e-174f-4a50-85b3-b839f6233bef",
                    "Pnr": "6VAP26",
                },
            }
        ).encode("utf-8"),
        ts_start=100.0,
    )

    # Flow 2: Sliding-TTL refresh of SID=sid-v1 (identical value, newer Expires) + HTML page with hidden state token
    f2 = make_http_flow(
        method="GET",
        pretty_host="shop.example.com",
        path="/checkout",
        req_headers={
            "cookie": (
                f"waf_token={waf_jwt}; SID=sid-v1; "
                "tx_cookie=a72fcf2e-174f-4a50-85b3-b839f6233bef; "
                "pnr_cookie=6VAP26; ui_flag=false; adult_cnt=2"
            )
        },
        resp_headers={
            "content-type": "text/html; charset=utf-8",
            "set-cookie": "SID=sid-v1; Path=/; HttpOnly; Secure; SameSite=None; Expires=Fri, 01 Jan 2027 00:05:01 GMT",
        },
        resp_content=(
            '<html><body><form action="/pay"><input type="hidden" name="csrfTok" value="csrf-tok-99887766"></form></body></html>'
        ).encode("utf-8"),
        ts_start=101.0,
    )

    # Flow 3: Another identical sliding-TTL refresh of SID=sid-v1 + JS cookie from HTML hidden input + server-only cookie
    f3 = make_http_flow(
        method="POST",
        pretty_host="shop.example.com",
        path="/api/pay",
        req_headers={
            "cookie": (
                f"waf_token={waf_jwt}; SID=sid-v1; "
                "tx_cookie=a72fcf2e-174f-4a50-85b3-b839f6233bef; "
                "pnr_cookie=6VAP26; html_csrf=csrf-tok-99887766"
            )
        },
        resp_headers={
            "content-type": "application/json",
            "set-cookie": "SID=sid-v1; Path=/; HttpOnly; Secure; SameSite=None; Expires=Fri, 01 Jan 2027 00:10:01 GMT",
        },
        resp_content=b'{"done":true}',
        ts_start=102.0,
    )
    # Add a second Set-Cookie on f3 for a rotated session cookie AND a never-sent server cookie
    assert f3.response is not None
    f3.response.headers.add("set-cookie", "ROT=rot-1; Path=/; Secure")
    f3.response.headers.add("set-cookie", "SERVER_ONLY=srv-only-val; Path=/; HttpOnly")

    # Flow 4: Server rotates ROT=rot-1 -> ROT=rot-2
    f4 = make_http_flow(
        method="GET",
        pretty_host="shop.example.com",
        path="/api/status",
        req_headers={"cookie": f"waf_token={waf_jwt}; SID=sid-v1; ROT=rot-1"},
        resp_headers={
            "content-type": "application/json",
            "set-cookie": "ROT=rot-2; Path=/; Secure",
        },
        resp_content=b'{"ok":true}',
        ts_start=103.0,
    )

    # Flow 5: Different host cookie to test grouping & --host filter
    f5 = make_http_flow(
        method="GET",
        pretty_host="pay.other.com",
        path="/3ds",
        resp_headers={"set-cookie": "gluepage=gp-123456; Path=/; HttpOnly"},
        resp_content=b"ok",
        ts_start=104.0,
    )

    cap = write_capture(tmp_path / "cookies.mitm", [f1, f2, f3, f4, f5])
    cache_dir = tmp_path / "cache"

    # 1. Full JSON report across both hosts
    rc = main(["cookies", str(cap), "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    hosts = {h["host"]: h for h in report["hosts"]}
    assert set(hosts.keys()) == {"shop.example.com", "pay.other.com"}

    shop = hosts["shop.example.com"]
    by_name = {c["name"]: c for c in shop["cookies"]}

    # Category 1: Server Set-Cookie with sliding-TTL deduplication & value change history
    sid = by_name["SID"]
    assert sid["category"] == "set_cookie"
    assert sid["first_set_flow_id"] == 1
    assert sid["set_count"] == 3
    assert sid["refresh_count"] == 2
    assert len(sid["value_history"]) == 1
    assert sid["value_history"][0]["flow_id"] == 1
    assert sid["value_history"][0]["value"] == "sid-v1"
    assert sid["value_history"][0]["count"] == 3
    assert sid["sent_count"] == 3
    assert sid["attrs"].get("HttpOnly") is True
    assert sid["attrs"].get("Secure") is True

    rot = by_name["ROT"]
    assert rot["category"] == "set_cookie"
    assert rot["first_set_flow_id"] == 3
    assert rot["set_count"] == 2
    assert rot["refresh_count"] == 0
    assert [v["value"] for v in rot["value_history"]] == ["rot-1", "rot-2"]
    assert [v["flow_id"] for v in rot["value_history"]] == [3, 4]

    srv_only = by_name["SERVER_ONLY"]
    assert srv_only["category"] == "set_cookie"
    assert srv_only["first_set_flow_id"] == 3
    assert srv_only["sent_count"] == 0

    # Category 2: JS-written from prior response (JSON body & HTML hidden input)
    tx = by_name["tx_cookie"]
    assert tx["category"] == "js_written"
    assert tx["origin"]["flow_id"] == 1
    assert tx["origin"]["field_path"] == ".data.transactionId"

    pnr = by_name["pnr_cookie"]
    assert pnr["category"] == "js_written"
    assert pnr["origin"]["flow_id"] == 1
    assert pnr["origin"]["field_path"] == ".data.Pnr"

    html_csrf = by_name["html_csrf"]
    assert html_csrf["category"] == "js_written"
    assert html_csrf["origin"]["flow_id"] == 2
    assert "csrfTok" in html_csrf["origin"]["field_path"]

    # Category 3: Pre-existing / client-generated (trivial values NOT misclassified as JS-written; JWT annotated)
    waf = by_name["waf_token"]
    assert waf["category"] == "pre_existing"
    assert waf["decoded_tag"] == "[jwt]"
    assert waf["origin"] is None

    assert by_name["ui_flag"]["category"] == "pre_existing"
    assert by_name["adult_cnt"]["category"] == "pre_existing"

    # 2. --host filter + human-readable text output
    rc = main(["cookies", str(cap), "--host", "shop.example.com", "--cache-dir", str(cache_dir)])
    assert rc == 0
    text_out = capsys.readouterr().out
    assert "shop.example.com" in text_out
    assert "pay.other.com" not in text_out
    assert "Server Set-Cookie" in text_out
    assert "JS-written" in text_out
    assert "Pre-existing" in text_out
    assert "SID" in text_out
    assert "#1" in text_out
    assert "tx_cookie" in text_out
    assert "pnr_cookie" in text_out
    assert "[jwt]" in text_out

    # 3. Stateless addressing via -f and MITM_FILE
    rc = main(["cookies", "-f", str(cap), "--host", "pay.other.com", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    other_rep = json.loads(capsys.readouterr().out)
    assert [h["host"] for h in other_rep["hosts"]] == ["pay.other.com"]

    monkeypatch.setenv("MITM_FILE", str(cap))
    rc = main(["cookies", "--host", "pay.other.com", "--cache-dir", str(cache_dir), "--json"])
    assert rc == 0
    assert [h["host"] for h in json.loads(capsys.readouterr().out)["hosts"]] == ["pay.other.com"]

    # 4. Unknown host returns clean empty report (exit code 0)
    rc = main(["cookies", str(cap), "--host", "missing.example.com", "--cache-dir", str(cache_dir)])
    assert rc == 0
    assert "none observed" in capsys.readouterr().out.lower()


def test_cookies_preserves_multi_set_cookie_tuples_and_duplicate_request_cookies(
    tmp_path: Path,
    capsys,
) -> None:
    f1 = make_http_flow(
        method="GET",
        pretty_host="dup.example.com",
        path="/login",
        req_headers={"cookie": "dup=a; dup=b"},
        resp_content=b"ok",
        ts_start=100.0,
    )
    assert f1.response is not None
    # Two Set-Cookie headers with the same cookie name in one response (tests multi=True)
    f1.response.headers.add("set-cookie", "multi=first; Path=/; HttpOnly")
    f1.response.headers.add("set-cookie", "multi=second; Path=/api; Secure")

    cap = write_capture(tmp_path / "dup.mitm", [f1])
    rc = main(["cookies", str(cap), "--cache-dir", str(tmp_path / "cache"), "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    by_name = {c["name"]: c for c in report["hosts"][0]["cookies"]}
    assert by_name["multi"]["category"] == "set_cookie"
    assert by_name["multi"]["set_count"] == 2
    assert [e["value"] for e in by_name["multi"]["value_history"]] == ["first", "second"]
    assert by_name["dup"]["category"] == "pre_existing"
    assert by_name["dup"]["sent_count"] == 2
    assert [e["value"] for e in by_name["dup"]["value_history"]] == ["a", "b"]

