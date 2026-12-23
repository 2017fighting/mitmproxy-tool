"""CLI seam tests for request-wire diff (`mitm-inspect diff`)."""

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


def test_diff_cross_capture_reports_sections_structural_types_encoding_and_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap_a = write_capture(
        tmp_path / "a.mitm",
        [
            make_http_flow(
                method="POST",
                pretty_host="api.shop.test",
                path="/api/pay?lang=en&page=1",
                req_headers={
                    "content-type": "application/json",
                    "x-trace-id": "trace-aaa",
                    "x-keep": "1",
                    "cookie": "SESSION=sess-old-1111; THEME=dark",
                },
                req_content=json.dumps(
                    {
                        "sessionId": "sess-111-aaaa",
                        "amount": 12,
                        "user": {"name": "A", "active": True},
                        "items": [{"sku": "BG20"}, {"sku": "X"}],
                        "threeDSMethodData": "eyJhIjoxfQ",
                    }
                ).encode(),
                status_code=200,
                resp_headers={"content-type": "application/json"},
                resp_content=b'{"ok":true}',
                ts_start=1.0,
            )
        ],
    )
    cap_b = write_capture(
        tmp_path / "b.mitm",
        [
            make_http_flow(
                method="POST",
                pretty_host="api.shop.test",
                path="/api/pay?lang=en&page=2&new=1",
                req_headers={
                    "content-type": "application/json",
                    "x-trace-id": "trace-bbb",
                    "x-added": "2",
                    "cookie": "SESSION=sess-new-2222; THEME=dark; EXTRA=1",
                },
                req_content=json.dumps(
                    {
                        "sessionId": "sess-222-bbbb",
                        "amount": "12",
                        "user": {"name": "B", "active": True, "extra": "x"},
                        "items": [{"sku": "BG20"}],
                        "threeDSMethodData": "eyJhIjoxfQ==",
                    }
                ).encode(),
                status_code=201,
                resp_headers={"content-type": "application/json"},
                resp_content=b'{"ok":true}',
                ts_start=2.0,
            )
        ],
    )

    code, out, err = _run_cli(
        [
            "diff",
            str(cap_a),
            "1",
            str(cap_b),
            "1",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    data = json.loads(out)
    assert data["same_capture"] is False
    assert data["has_differences"] is True
    assert data["left"]["flow_id"] == 1
    assert data["right"]["flow_id"] == 1
    assert data["left"]["status"] == 200
    assert data["right"]["status"] == 201

    sections = data["sections"]
    # Headers
    headers = sections["headers"]
    assert {e["name"] for e in headers["missing"]} == {"x-keep"}
    assert {e["name"] for e in headers["extra"]} == {"x-added"}
    changed_headers = {e["name"]: e for e in headers["changed"]}
    assert changed_headers["x-trace-id"]["left"] == "trace-aaa"
    assert changed_headers["x-trace-id"]["right"] == "trace-bbb"

    # Cookies
    cookies = sections["cookies"]
    assert {e["name"] for e in cookies["extra"]} == {"EXTRA"}
    changed_cookies = {e["name"]: e for e in cookies["changed"]}
    assert changed_cookies["SESSION"]["left"] == "sess-old-1111"

    # Query
    query = sections["query"]
    assert {e["name"] for e in query["extra"]} == {"new"}
    changed_query = {e["name"]: e for e in query["changed"]}
    assert changed_query["page"]["left"] == "1"
    assert changed_query["page"]["right"] == "2"

    # Body structural diffs
    body = sections["body"]
    assert body["format"] == {"left": "json", "right": "json"}
    type_changes = {e["path"]: e for e in body["type_changes"]}
    assert type_changes[".amount"]["left_type"] == "int"
    assert type_changes[".amount"]["right_type"] == "str"
    assert {e["path"] for e in body["missing"]} == {".items[1]"}
    assert {e["path"] for e in body["extra"]} == {".user.extra"}
    changed_body = {e["path"]: e for e in body["changed"]}
    assert changed_body[".user.name"]["left"] == "A"
    assert changed_body[".user.name"]["right"] == "B"
    assert ".threeDSMethodData" in changed_body
    enc = changed_body[".threeDSMethodData"]["encoding_mismatch"]
    assert enc["same_decoded_payload"] is True
    assert enc["left_encoding"] == "unpadded base64/base64url"
    assert enc["right_encoding"] == "padded base64/base64url"
    assert body["encoding_mismatches"]

    # Semantic changes include status, type change, and encoding mismatch
    assert any(c.get("field") == "status" for c in data["semantic_changes"])
    assert any(c.get("kind") == "encoding_mismatch" for c in data["semantic_changes"])

    # Text mode is a readable per-section report
    code, text, err = _run_cli(
        [
            "diff",
            str(cap_a),
            "1",
            str(cap_b),
            "1",
            "--ignore-values",
            "sessionId",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0, err
    for token in ("SEMANTIC CHANGES", "HEADERS:", "COOKIES:", "QUERY:", "BODY (json vs json):"):
        assert token in text
    assert "type .amount: int -> str" in text
    assert "encoding .threeDSMethodData" in text
    assert '~ .user.name: "A" -> "B"' in text

    # --ignore-values suppresses value changes for matching leaves but keeps structure
    code, ignored_out, err = _run_cli(
        [
            "diff",
            str(cap_a),
            "1",
            str(cap_b),
            "1",
            "--ignore-values",
            "sessionId",
            "--ignore-values",
            "x-trace-id",
            "--ignore-values",
            "SESSION",
            "--ignore-values",
            "page",
            "--ignore-values",
            "amount",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    ignored = json.loads(ignored_out)
    assert all(e["name"] != "x-trace-id" for e in ignored["sections"]["headers"]["changed"])
    assert all(e["name"] != "SESSION" for e in ignored["sections"]["cookies"]["changed"])
    assert all(e["name"] != "page" for e in ignored["sections"]["query"]["changed"])
    assert all(e["path"] != ".sessionId" for e in ignored["sections"]["body"]["changed"])
    assert ignored["sections"]["body"]["type_changes"] == []
    assert "body:.sessionId" in ignored["ignored_fields"]


def test_diff_same_capture_form_fields_normalizes_dynamic_and_highlights_semantic(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "same.mitm",
        [
            make_http_flow(
                method="POST",
                pretty_host="3ds.pay.test",
                path="/threeDS/return?step=1",
                req_headers={
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": "glue=glue-live-aaaa1111",
                },
                req_content=b"sessionId=tok-aaaa1111bbbb&status=ok&MD=MD-aaaa1111bbbbxxxx",
                status_code=200,
                resp_headers={"content-type": "text/html"},
                resp_content=b"<html>ok</html>",
                ts_start=1.0,
            ),
            make_http_flow(
                method="POST",
                pretty_host="3ds.pay.test",
                path="/threeDS/return?step=1",
                req_headers={
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": "glue=glue-live-zzzz9999",
                },
                req_content=b"sessionId=tok-zzzz9999yyyy&status=fail&MD=MD-zzzz9999yyyyxxxx",
                status_code=None,
                error_msg="connection closed",
                ts_start=2.0,
            ),
        ],
    )

    code, out, err = _run_cli(
        ["diff", str(cap), "1", "2", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err
    data = json.loads(out)
    assert data["same_capture"] is True
    body = data["sections"]["body"]
    assert body["format"] == {
        "left": "form(urlencoded)",
        "right": "form(urlencoded)",
    }
    changed = {e["path"]: e for e in body["changed"]}
    assert changed[".sessionId"]["dynamic"] is True
    assert changed[".status"]["dynamic"] is False
    assert changed[".MD"]["dynamic"] is True

    # Dynamic values (sessionId, long MD token, glue cookie) are separated from semantic changes
    dynamic_locs = {
        c.get("path", c.get("name"))
        for c in data["dynamic_changes"]
    }
    assert ".sessionId" in dynamic_locs
    assert ".MD" in dynamic_locs
    assert "glue" in dynamic_locs
    semantic_text = json.dumps(data["semantic_changes"])
    assert "connection closed" in semantic_text
    assert '"status"' in semantic_text and ".status" in semantic_text
    assert ".sessionId" not in json.dumps(data["semantic_changes"])

    # Text mode highlights error message/status/form semantic changes
    code, text, err = _run_cli(["diff", str(cap), "1", "2", "--cache-dir", str(cache_dir)], capsys)
    assert code == 0, err
    assert "same capture: dynamic values normalized" in text
    assert "DYNAMIC VALUE DIFFERENCES" in text
    assert "connection closed" in text
    assert ".status" in text

    # Bare --mask auto-masks dynamic fields and removes them from changed entries
    code, masked_out, err = _run_cli(
        [
            "diff",
            str(cap),
            "1",
            "2",
            "--mask",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    masked = json.loads(masked_out)
    masked_body_changed = [e["path"] for e in masked["sections"]["body"]["changed"]]
    assert ".sessionId" not in masked_body_changed
    assert ".MD" not in masked_body_changed
    assert ".status" in masked_body_changed
    assert any("sessionId" in f for f in masked["masked_fields"])
    assert any("cookies:glue" == f for f in masked["masked_fields"])

    # --mask FIELD suppresses/masks an explicit field
    code, explicit_out, err = _run_cli(
        [
            "diff",
            str(cap),
            "1",
            "2",
            "--mask",
            "status",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    explicit = json.loads(explicit_out)
    explicit_changed = {e["path"]: e for e in explicit["sections"]["body"]["changed"]}
    assert ".status" not in explicit_changed
    assert "body:.status" in explicit["masked_fields"]
    assert any(c.get("path") == ".sessionId" for c in explicit["dynamic_changes"])


def test_diff_identical_flow_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "one.mitm",
        [
            make_http_flow(
                method="POST",
                pretty_host="api.example.com",
                path="/x?a=1",
                req_headers={"content-type": "application/json", "cookie": "A=1"},
                req_content=b'{"b":2,"a":1}',
                status_code=200,
                resp_content=b"{}",
            )
        ],
    )

    code, out, err = _run_cli(
        ["diff", str(cap), "1", "1", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err
    data = json.loads(out)
    assert data["same_capture"] is True
    assert data["has_differences"] is False
    for section in ("headers", "cookies", "query", "body"):
        assert data["sections"][section]["identical"] is True

    code, text, err = _run_cli(
        ["diff", str(cap), "1", "1", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0, err
    assert "No differences." in text
    assert "BODY: identical" in text

    # Missing flow in one capture -> non-zero, stderr, empty stdout
    code, out_miss, err_miss = _run_cli(
        ["diff", str(cap), "1", "999", "--cache-dir", str(cache_dir)], capsys
    )
    assert code != 0
    assert out_miss == ""
    assert "999" in err_miss


def test_diff_json_key_ordering_and_nested_array_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "order.mitm",
        [
            make_http_flow(
                method="POST",
                pretty_host="api.example.com",
                path="/x",
                req_headers={"content-type": "application/json"},
                req_content=b'{"a":1,"b":2,"arr":[{"x":1}]}',
            ),
            make_http_flow(
                method="POST",
                pretty_host="api.example.com",
                path="/x",
                req_headers={"content-type": "application/json"},
                req_content=b'{"b":2,"a":1,"arr":[{"x":2}]}',
            ),
        ],
    )
    code, out, err = _run_cli(
        ["diff", str(cap), "1", "2", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err
    data = json.loads(out)
    body = data["sections"]["body"]
    assert body["ordering_changes"] == [
        {"path": ".", "left_order": ["a", "b", "arr"], "right_order": ["b", "a", "arr"]}
    ]
    assert [e["path"] for e in body["changed"]] == [".arr[0].x"]


def test_diff_same_capture_via_file_flag_and_mitm_file_env(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "flag_diff.mitm",
        [
            make_http_flow(
                method="POST",
                path="/api/pay",
                req_headers={"content-type": "application/json"},
                req_content=b'{"amount": 10}',
                ts_start=1.0,
            ),
            make_http_flow(
                method="POST",
                path="/api/pay",
                req_headers={"content-type": "application/json"},
                req_content=b'{"amount": 12}',
                ts_start=2.0,
            ),
        ],
    )

    # -f/--file supplies the capture, leaving two positional Flow IDs.
    code, out, err = _run_cli(
        ["diff", "-f", str(cap), "1", "2", "--cache-dir", str(cache_dir), "--json"],
        capsys,
    )
    assert code == 0, err
    data = json.loads(out)
    assert data["same_capture"] is True
    assert data["left"]["flow_id"] == 1
    assert data["right"]["flow_id"] == 2
    assert data["has_differences"] is True

    # MITM_FILE supplies the capture for the same 2-positional form.
    monkeypatch.setenv("MITM_FILE", str(cap))
    code, out_env, err_env = _run_cli(
        ["diff", "1", "2", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err_env
    assert json.loads(out_env)["same_capture"] is True

    code, text, err_text = _run_cli(
        ["diff", "-f", str(cap), "1", "2", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0, err_text
    assert "Diff:" in text and "#1" in text and "#2" in text

    # Two IDs without -f or MITM_FILE fail with usage exit 2 and empty stdout.
    monkeypatch.delenv("MITM_FILE", raising=False)
    code, out_bad, err_bad = _run_cli(
        ["diff", "1", "2", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 2
    assert out_bad == ""
    assert "No capture file specified" in err_bad
