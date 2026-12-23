"""CLI seam tests for chain-scoped `mitm-inspect cookies --flow / --host-chain`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import make_http_flow, write_capture
from mitm_inspect.cli import main


def _run_cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _build_chain_capture(tmp_path: Path) -> Path:
    js_val = "js-cookie-val-4455667799"
    flow2 = make_http_flow(
        method="GET",
        pretty_host="pay.adyen.com",
        path="/checkout",
        req_headers={"cookie": "SHARED=shared-val-998877"},
        resp_headers={
            "content-type": "application/json",
            "set-cookie": (
                "gluepageCookie=gp-123456; Path=/; HttpOnly; Secure; "
                "SameSite=None; Partitioned"
            ),
        },
        resp_content=json.dumps({"jsCookie": js_val}).encode(),
        ts_start=102.0,
    )
    assert flow2.response is not None
    flow2.response.headers.add("set-cookie", "THIRD=third-abc; SameSite=None; HttpOnly")

    flows = [
        # #1 merchant sets shared cookie scoped to .example.test and keeps a pre-existing cookie
        make_http_flow(
            method="POST",
            pretty_host="shop.example.test",
            path="/api/pay",
            req_headers={"cookie": "pre=keep-abc123"},
            resp_headers={
                "content-type": "application/json",
                "set-cookie": (
                    "SHARED=shared-val-998877; Domain=.example.test; Path=/; SameSite=Lax"
                ),
            },
            resp_content=b'{"ok":true}',
            ts_start=101.0,
        ),
        # #2 PSP hop carries SHARED across hosts, sets partitioned cookies and returns JS value
        flow2,
        # #3 PSP hop sends JS-written cookie plus carried + partitioned cookies
        make_http_flow(
            method="GET",
            pretty_host="pay.adyen.com",
            path="/3ds",
            req_headers={
                "cookie": (
                    "SHARED=shared-val-998877; js_cookie=js-cookie-val-4455667799; "
                    "gluepageCookie=gp-123456"
                )
            },
            resp_headers={"content-type": "application/json"},
            resp_content=b"{}",
            ts_start=103.0,
        ),
        # #4 unrelated host in the same ID range
        make_http_flow(
            method="GET",
            pretty_host="other.example.test",
            path="/unrelated",
            resp_headers={"set-cookie": "OTHER=other-1; Path=/"},
            resp_content=b"x",
            ts_start=104.0,
        ),
        # #5 static JS Noise in the range (hidden from hops and counted)
        make_http_flow(
            path="/static/app.js",
            pretty_host="pay.adyen.com",
            resp_headers={"content-type": "application/javascript"},
            resp_content=b"const x = 1;",
            ts_start=105.0,
        ),
    ]
    return write_capture(tmp_path / "chain.mitm", flows)


def test_cookies_flow_range_chain_json_and_text_shows_hops_constraints_and_carried_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = _build_chain_capture(tmp_path)
    cache_dir = tmp_path / "cache"

    code, out, err = _run_cli(
        ["cookies", str(cap), "--flow", "1..3", "--cache-dir", str(cache_dir), "--json"],
        capsys,
    )
    assert code == 0, err
    data = json.loads(out)
    assert data["mode"] == "chain"
    assert data["flow_range"] == [1, 3]
    assert data["host_chain"] == []
    assert [h["flow_id"] for h in data["hops"]] == [1, 2, 3]
    assert [h["host"] for h in data["hops"]] == [
        "shop.example.test",
        "pay.adyen.com",
        "pay.adyen.com",
    ]

    hop1, hop2, hop3 = data["hops"]
    assert hop1["set_cookies"][0]["name"] == "SHARED"
    assert hop1["set_cookies"][0]["attrs"]["Domain"] == ".example.test"
    assert hop1["set_cookies"][0]["attrs"]["Path"] == "/"
    assert hop1["set_cookies"][0]["attrs"]["SameSite"] == "Lax"
    assert hop1["sent_cookies"][0]["name"] == "pre"
    assert hop1["sent_cookies"][0].get("carried_from") is None

    # Cross-host carrying is detected on hop 2 and constraints are attached
    sent_shared = next(c for c in hop2["sent_cookies"] if c["name"] == "SHARED")
    assert sent_shared["carried_from"] == {"host": "shop.example.test", "flow_id": 1}
    assert sent_shared["attrs"]["Domain"] == ".example.test"
    assert any("does not match host pay.adyen.com" in n for n in sent_shared["notes"])
    assert any("SameSite=Lax" in n and "third-party" in n for n in sent_shared["notes"])

    glue = next(c for c in hop2["set_cookies"] if c["name"] == "gluepageCookie")
    assert glue["attrs"]["Partitioned"] is True
    assert glue["attrs"]["SameSite"] == "None"
    assert glue["attrs"]["Secure"] is True
    third = next(c for c in hop2["set_cookies"] if c["name"] == "THIRD")
    assert any("SameSite=None without Secure" in n for n in third["notes"])
    assert any("Partitioned" in n for n in hop2["notes"])

    # JS-written cookie on hop 3 is linked to the prior JSON response field
    assert hop3["js_written"][0]["name"] == "js_cookie"
    assert hop3["js_written"][0]["origin"]["flow_id"] == 2
    assert hop3["js_written"][0]["origin"]["field_path"] == ".jsCookie"
    assert any(c["name"] == "js_cookie" for c in hop3["sent_cookies"])

    assert len(data["carried_cookies"]) == 1
    carried = data["carried_cookies"][0]
    assert carried["name"] == "SHARED"
    assert carried["from_host"] == "shop.example.test"
    assert carried["from_flow_id"] == 1
    assert carried["to_host"] == "pay.adyen.com"
    assert carried["to_flow_id"] == 2
    assert any("Partitioned" in r for r in data["restrictions"])
    assert any("third-party" in r for r in data["restrictions"])

    # Text rendering shows chronological hops, set/sent/JS-written, cross-host highlight and restrictions
    code, text, _ = _run_cli(
        ["cookies", str(cap), "--flow", "1..3", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "Cookie hop chain (#1..#3)" in text
    assert "#1 POST 200 shop.example.test/api/pay" in text
    assert "#2 GET 200 pay.adyen.com/checkout" in text
    assert "#3 GET 200 pay.adyen.com/3ds" in text
    assert "set:" in text and "sent:" in text and "js-written:" in text
    assert "Domain=.example.test" in text
    assert "SameSite=Lax" in text
    assert "Partitioned" in text
    assert "CROSS-HOST carried from shop.example.test #1" in text
    assert "Carried across hosts (1):" in text
    assert "Restrictions (" in text
    assert "js_cookie" in text


def test_cookies_host_chain_filters_hosts_and_hides_noise_hops(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = _build_chain_capture(tmp_path)
    cache_dir = tmp_path / "cache"

    code, out, _ = _run_cli(
        [
            "cookies",
            str(cap),
            "--flow",
            "1..5",
            "--host-chain",
            "shop.example.test,pay.adyen.com",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    data = json.loads(out)
    assert data["mode"] == "chain"
    assert data["host_chain"] == ["shop.example.test", "pay.adyen.com"]
    assert data["flow_range"] == [1, 5]
    assert [h["flow_id"] for h in data["hops"]] == [1, 2, 3]
    assert data["noise_hops_skipped"] == 1

    code, text, _ = _run_cli(
        [
            "cookies",
            str(cap),
            "--host-chain",
            "shop.example.test,pay.adyen.com",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    assert "hosts: shop.example.test, pay.adyen.com" in text
    assert "other.example.test" not in text
    assert "cdn.example.test" not in text

    # Single-flow range label
    code, out_single, _ = _run_cli(
        ["cookies", str(cap), "--flow", "2", "--cache-dir", str(cache_dir), "--json"],
        capsys,
    )
    assert code == 0
    single = json.loads(out_single)
    assert single["flow_range"] == [2, 2]
    assert len(single["hops"]) == 1


def test_cookies_chain_rejects_invalid_ranges_and_conflicting_host_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = _build_chain_capture(tmp_path)
    cache_dir = tmp_path / "cache"

    for bad in ("3..1", "abc", "1..2..3"):
        code, out, err = _run_cli(
            ["cookies", str(cap), "--flow", bad, "--cache-dir", str(cache_dir)], capsys
        )
        assert code != 0
        assert out == ""
        assert err

    code, out, err = _run_cli(
        [
            "cookies",
            str(cap),
            "--host-chain",
            "shop.example.test",
            "--host",
            "pay.adyen.com",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code != 0
    assert out == ""
    assert "--host-chain" in err
