"""CLI seam tests for `mitm-inspect trace <ID> --all-fields` batch provenance."""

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


def _build_batch_capture(tmp_path: Path) -> Path:
    session = "tok-live-9f8e7d6c-5b4a-4321-8765-abcdef012345"
    static_key = "static-key-001"
    flows = [
        # #1 Signal JSON origin for session + pnr
        make_http_flow(
            method="POST",
            pretty_host="api.shop.test",
            path="/api/login",
            resp_headers={"content-type": "application/json"},
            resp_content=json.dumps(
                {"data": {"sessionToken": session, "pnr": "6VAP26"}}
            ).encode(),
            ts_start=100.0,
        ),
        # #2 static JS Noise fallback origin
        make_http_flow(
            pretty_host="cdn.shop.test",
            path="/static/app.js",
            resp_headers={"content-type": "application/javascript"},
            resp_content=f'const BUILD_KEY="{static_key}";'.encode(),
            ts_start=101.0,
        ),
        # #3 write-API request with dynamic leaves in body/query/cookie/header plus constants
        make_http_flow(
            method="POST",
            pretty_host="api.shop.test",
            path="/api/booking?lang=en&pnr=6VAP26&empty=",
            req_headers={
                "content-type": "application/json",
                "x-trace-id": session,
                "x-static-flag": "flag-value-xyz",
                "cookie": f"SESSION={session}; PREEXISTING=abc123",
                "user-agent": "Mozilla/5.0",
            },
            req_content=json.dumps(
                {
                    "sessionId": session,
                    "booking": {
                        "pnr": "6VAP26",
                        "buildKey": static_key,
                        "amount": 12,
                        "currency": "AED",
                    },
                    "flags": {"confirmed": True, "note": None, "empty": "  "},
                    "items": [{"code": "BG20", "price": 50.0}],
                }
            ).encode(),
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"ok":true}',
            ts_start=102.0,
        ),
    ]
    return write_capture(tmp_path / "batch.mitm", flows)


def test_trace_all_fields_json_traces_body_query_cookie_and_custom_header_leaves(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = _build_batch_capture(tmp_path)
    cache_dir = tmp_path / "cache"

    code, out, err = _run_cli(
        [
            "trace",
            str(cap),
            "#3",
            "--all-fields",
            "--max-bytes",
            "12000",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    data = json.loads(out)
    assert data["flow_id"] == 3
    assert data["side"] == "req"
    items = data["items"]
    by_key = {(it["kind"], it["locator"]): it for it in items}

    # JSON body leaf with Signal origin and encoding-free hop chain
    session_item = by_key[("field", ".sessionId")]
    assert session_item["value"].startswith("tok-live-")
    assert session_item["origin"]["status"] == "signal"
    assert session_item["origin"]["occurrence"]["flow_id"] == 1
    assert session_item["origin"]["occurrence"]["field_path"] == ".data.sessionToken"
    assert session_item["origin_label"].startswith("#1 resp.json .data.sessionToken")
    assert session_item["hop_chain"].startswith("#1 -> #3")

    nested_pnr = by_key[("field", ".booking.pnr")]
    assert nested_pnr["origin"]["occurrence"]["flow_id"] == 1
    assert nested_pnr["origin"]["occurrence"]["field_path"] == ".data.pnr"

    amount = by_key[("field", ".booking.amount")]
    assert amount["value"] == "12"
    assert amount["origin_label"] == "pre-existing"
    assert amount["origin"]["status"] == "unproduced"

    # Static JS fallback origin
    static_item = by_key[("field", ".booking.buildKey")]
    assert static_item["origin"]["status"] == "noise_fallback"
    assert static_item["origin_label"].startswith("static JS #2")

    # Query params, cookies, custom headers
    query_pnr = by_key[("query", "pnr")]
    assert query_pnr["origin"]["occurrence"]["flow_id"] == 1
    query_lang = by_key[("query", "lang")]
    assert query_lang["origin_label"] == "pre-existing"
    assert ("query", "empty") not in by_key

    cookie_session = by_key[("cookie", "SESSION")]
    assert cookie_session["origin"]["occurrence"]["flow_id"] == 1
    assert by_key[("cookie", "PREEXISTING")]["origin_label"] == "pre-existing"

    header_trace = by_key[("header", "x-trace-id")]
    assert header_trace["origin"]["occurrence"]["flow_id"] == 1
    assert by_key[("header", "x-static-flag")]["origin_label"] == "pre-existing"
    # Boilerplate headers and non-constant-excluded constants are absent
    assert ("header", "user-agent") not in by_key
    assert ("field", ".flags.confirmed") not in by_key
    assert ("field", ".flags.note") not in by_key
    assert ("field", ".flags.empty") not in by_key
    assert data["omitted_by_budget"] == 0

    # Human-readable table output
    code, text, _ = _run_cli(
        ["trace", str(cap), "3", "--all-fields", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "All-field Provenance: Flow #3 REQ" in text
    assert "LOCATOR | VALUE | ORIGIN | HOP CHAIN" in text
    assert "field .sessionId" in text
    assert "#1 resp.json .data.sessionToken" in text
    assert "static JS #2" in text
    assert "pre-existing" in text
    assert "query pnr" in text
    assert "cookie SESSION" in text
    assert "header x-trace-id" in text


def test_trace_all_fields_side_resp_and_budget_truncation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = _build_batch_capture(tmp_path)
    cache_dir = tmp_path / "cache"

    # Response side misses non-constant leaves on the request; use a body with many response fields
    wide = {f"field_{i}": f"value-{i:03d}-" + "x" * 20 for i in range(40)}
    wide_cap = write_capture(
        tmp_path / "wide.mitm",
        [
            make_http_flow(
                path="/api/wide",
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps({"data": wide}).encode(),
            )
        ],
    )

    code, out, _ = _run_cli(
        [
            "trace",
            str(wide_cap),
            "1",
            "--all-fields",
            "--side",
            "resp",
            "--max-bytes",
            "400",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    assert len(out.encode("utf-8")) <= 400
    assert "RESP" in out
    assert "omitted" in out or "truncated" in out
    assert "--max-bytes" in out or "--json" in out

    code, out_json, _ = _run_cli(
        [
            "trace",
            str(wide_cap),
            "1",
            "--all-fields",
            "--side",
            "resp",
            "--max-bytes",
            "400",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    data = json.loads(out_json)
    assert data["side"] == "resp"
    assert data["omitted_by_budget"] > 0
    assert data["hints"]
    assert len(data["items"]) <= 8

    # --all-fields cannot be combined with a single-value locator flag
    code, out_bad, err_bad = _run_cli(
        [
            "trace",
            str(cap),
            "3",
            "--all-fields",
            "--field",
            ".sessionId",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code != 0
    assert out_bad == ""
    assert "not allowed with argument" in err_bad


def test_trace_all_fields_json_obeys_max_bytes_with_truncation_and_hints(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    large_value = "A" * 10240
    cap = write_capture(
        tmp_path / "large_leaf.mitm",
        [
            make_http_flow(
                method="POST",
                path="/api/large",
                req_headers={"content-type": "application/json"},
                req_content=json.dumps({"large": large_value}).encode("utf-8"),
                resp_headers={"content-type": "application/json"},
                resp_content=b'{"ok":true}',
            )
        ],
    )

    code, out, err = _run_cli(
        [
            "trace",
            str(cap),
            "1",
            "--all-fields",
            "--max-bytes",
            "200",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    assert len(out.encode("utf-8")) <= 200
    data = json.loads(out)
    assert data["truncated"] is True
    assert data["omitted_by_budget"] >= 1
    assert data["hints"] and any("--max-bytes" in h for h in data["hints"])
    assert large_value not in out

    # With more room the leaf is included but its value is explicitly truncated.
    code, out2, err2 = _run_cli(
        [
            "trace",
            str(cap),
            "1",
            "--all-fields",
            "--max-bytes",
            "900",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err2
    assert len(out2.encode("utf-8")) <= 900
    data2 = json.loads(out2)
    assert data2["truncated"] is True
    assert len(data2["items"]) == 1
    item = data2["items"][0]
    assert item["value_truncated"] is True
    assert item["value"].endswith("...")
    assert len(item["value"]) < len(large_value)
    assert item["value_bytes"] == len(large_value)
    assert data2["hints"] and any("--max-bytes" in h for h in data2["hints"])


def test_trace_all_fields_response_side_excludes_request_query_params(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "resp_query.mitm",
        [
            make_http_flow(
                method="POST",
                path="/api/booking?lang=en&pnr=6VAP26",
                req_headers={"content-type": "application/json"},
                req_content=b'{"requestField":"req-value-123"}',
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps({"responseField": "resp-value-123"}).encode("utf-8"),
            )
        ],
    )

    code, out_json, err = _run_cli(
        [
            "trace",
            str(cap),
            "1",
            "--all-fields",
            "--side",
            "resp",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    data = json.loads(out_json)
    assert data["side"] == "resp"
    assert all(item["kind"] != "query" for item in data["items"])
    assert all(item["locator"] != "lang" for item in data["items"])
    by_key = {(item["kind"], item["locator"]) for item in data["items"]}
    assert ("field", ".responseField") in by_key
    assert ("field", ".requestField") not in by_key

    # Request side still reports query parameters.
    code, out_req, _ = _run_cli(
        [
            "trace",
            str(cap),
            "1",
            "--all-fields",
            "--side",
            "req",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    req_kinds = {(item["kind"], item["locator"]) for item in json.loads(out_req)["items"]}
    assert ("query", "lang") in req_kinds
    assert ("field", ".requestField") in req_kinds


def test_trace_all_fields_never_reports_later_flow_as_causal_origin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Issue #13: client-supplied values echoed by later Flows must not report later Flows as ORIGIN."""
    cache_dir = tmp_path / "cache"
    prior_token = "tok-prior-origin-999"
    secret_input = "secret-input-123"
    self_echo_input = "self-echo-input-321"
    later_js_val = "later-js-const-789"
    client_only = "never-echoed-456"

    cap = write_capture(
        tmp_path / "later_echo.mitm",
        [
            # #1 Earlier genuine Signal origin
            make_http_flow(
                method="POST",
                pretty_host="api.booking.test",
                path="/api/session",
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps({"data": {"sessionToken": prior_token}}).encode("utf-8"),
                ts_start=100.0,
            ),
            # #2 Traced request with genuine prior token + client-supplied inputs;
            # its own response echoes self_echo_input
            make_http_flow(
                method="POST",
                pretty_host="api.booking.test",
                path="/api/payment/ReservationCreate",
                req_headers={"content-type": "application/json"},
                req_content=json.dumps(
                    {
                        "sessionId": prior_token,
                        "secretInput": secret_input,
                        "selfEcho": self_echo_input,
                        "laterJsVal": later_js_val,
                        "clientOnly": client_only,
                    }
                ).encode("utf-8"),
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps({"ack": {"selfEcho": self_echo_input}}).encode("utf-8"),
                ts_start=262.0,
            ),
            # #3 Later Signal Flow echoing secret_input
            make_http_flow(
                method="POST",
                pretty_host="api.booking.test",
                path="/api/PaymentConfirmation/bookingloadDetails",
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps({"data": {"echoedSecret": secret_input}}).encode("utf-8"),
                ts_start=450.0,
            ),
            # #4 Second later Signal Flow also echoing secret_input
            make_http_flow(
                method="GET",
                pretty_host="api.booking.test",
                path="/api/receipt",
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps({"receipt": {"secret": secret_input}}).encode("utf-8"),
                ts_start=460.0,
            ),
            # #5 Later static JS Noise Flow containing later_js_val
            make_http_flow(
                method="GET",
                pretty_host="cdn.booking.test",
                path="/static/app.js",
                resp_headers={"content-type": "application/javascript"},
                resp_content=f'const CFG="{later_js_val}";'.encode("utf-8"),
                ts_start=470.0,
            ),
        ],
    )

    # 1. JSON mode separates causal origin (unproduced) from later echoes
    code, out_json, err = _run_cli(
        [
            "trace",
            str(cap),
            "#2",
            "--all-fields",
            "--max-bytes",
            "12000",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    data = json.loads(out_json)
    by_key = {(it["kind"], it["locator"]): it for it in data["items"]}

    # Genuine earlier origin still reports as causal origin
    session_item = by_key[("field", ".sessionId")]
    assert session_item["origin"]["status"] == "signal"
    assert session_item["origin"]["occurrence"]["flow_id"] == 1
    assert session_item["origin_label"] == "#1 resp.json .data.sessionToken"
    assert session_item["echoes"] == []
    assert session_item["echo_count"] == 0
    assert session_item["echo_label"] == "-"

    # Client-supplied secretInput echoed by later Flows #3 and #4 must NOT report them as origin
    secret_item = by_key[("field", ".secretInput")]
    assert secret_item["origin"]["status"] == "unproduced"
    assert secret_item["origin"]["occurrence"] is None
    assert secret_item["origin_label"] == "pre-existing"
    assert "later flow" not in secret_item["origin_label"].lower()
    assert secret_item["hop_chain"] == "-"
    assert secret_item["hops"] == []
    assert secret_item["echo_count"] == 2
    assert [e["flow_id"] for e in secret_item["echoes"]] == [3, 4]
    assert secret_item["echoes"][0]["field_path"] == ".data.echoedSecret"
    assert secret_item["echo_label"] == "#3 resp.json .data.echoedSecret (+1)"

    # Flow #2's own response echoing a request field is also not a causal origin of #2's request
    self_echo_item = by_key[("field", ".selfEcho")]
    assert self_echo_item["origin"]["status"] == "unproduced"
    assert self_echo_item["origin"]["occurrence"] is None
    assert self_echo_item["origin_label"] == "pre-existing"
    assert self_echo_item["echo_count"] == 1
    assert self_echo_item["echoes"][0]["flow_id"] == 2
    assert self_echo_item["echo_label"] == "#2 resp.json .ack.selfEcho"

    # Later static JS Noise Flow #5 must not be reported as causal origin either
    later_js_item = by_key[("field", ".laterJsVal")]
    assert later_js_item["origin"]["status"] == "unproduced"
    assert later_js_item["origin"]["occurrence"] is None
    assert later_js_item["origin_label"] == "pre-existing"
    assert later_js_item["echo_count"] == 1
    assert later_js_item["echoes"][0]["flow_id"] == 5
    assert later_js_item["echoes"][0]["is_noise"] is True
    assert later_js_item["echo_label"].startswith("static JS #5")

    # Unproduced value with no echoes has empty echoes
    client_item = by_key[("field", ".clientOnly")]
    assert client_item["origin"]["status"] == "unproduced"
    assert client_item["origin"]["occurrence"] is None
    assert client_item["origin_label"] == "pre-existing"
    assert client_item["echoes"] == []
    assert client_item["echo_count"] == 0
    assert client_item["echo_label"] == "-"

    # 2. Text table mode keeps ORIGIN causal and isolates later matches in ECHO column
    code, out_text, err_text = _run_cli(
        [
            "trace",
            str(cap),
            "#2",
            "--all-fields",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0, err_text
    assert err_text == ""
    assert "LOCATOR | VALUE | ORIGIN | HOP CHAIN | ECHO" in out_text
    assert "later flow" not in out_text.lower()
    rows = {
        line.split(" | ")[0].strip(): [col.strip() for col in line.split(" | ")]
        for line in out_text.splitlines()
        if line.startswith("field ")
    }
    assert rows["field .sessionId"][2] == "#1 resp.json .data.sessionToken"
    assert rows["field .sessionId"][4] == "-"
    assert rows["field .secretInput"][2] == "pre-existing"
    assert rows["field .secretInput"][3] == "-"
    assert rows["field .secretInput"][4] == "#3 resp.json .data.echoedSecret (+1)"
    assert rows["field .clientOnly"][2] == "pre-existing"
    assert rows["field .clientOnly"][4] == "-"

    # 3. Single-value `trace <value>` mode preserves later_flow_fallback value-identity hint
    code, out_val, err_val = _run_cli(
        ["trace", str(cap), secret_input, "--cache-dir", str(cache_dir), "--json"],
        capsys,
    )
    assert code == 0, err_val
    val_data = json.loads(out_val)
    assert val_data["origin"]["status"] == "later_flow_fallback"
    assert val_data["origin"]["occurrence"]["flow_id"] == 3
