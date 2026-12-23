"""CLI seam tests for `mitm-inspect show`, `body`, and `export`."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from conftest import make_http_flow, make_tcp_flow, write_capture
from mitm_inspect.cli import main


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_show_accepts_plain_and_hash_ids_filters_boilerplate_and_renders_small_body_in_full(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    small_req = json.dumps({"pnr": "6VAP26", "lastName": "FIRST"}).encode("utf-8")
    small_resp = json.dumps({"ok": True, "token": "tok-abc-123"}).encode("utf-8")
    flow = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/v1/booking?lang=en",
        req_headers={
            "content-type": "application/json",
            "api-key": "my-secret-key",
            "sec-ch-ua": '"Chromium";v="130"',
            "sec-fetch-site": "same-origin",
            "accept-language": "en-US,en;q=0.9",
            "priority": "u=1, i",
        },
        req_content=small_req,
        status_code=200,
        resp_headers={
            "content-type": "application/json; charset=utf-8",
            "set-cookie": "SID=xyz789; HttpOnly; Secure",
            "x-frame-options": "SAMEORIGIN",
            "strict-transport-security": "max-age=31536000",
        },
        resp_content=small_resp,
        ts_start=100.0,
        ts_end=100.25,
    )
    cap = write_capture(tmp_path / "small.mitm", [flow])

    # Positional <file> 1
    code, out, _err = _run_cli(["show", str(cap), "1", "--cache-dir", str(cache_dir)], capsys)
    assert code == 0
    assert "#1" in out
    assert "POST" in out
    assert "api.example.com/v1/booking" in out
    assert "api-key: my-secret-key" in out
    # Boilerplate hidden by default
    assert "sec-ch-ua" not in out
    assert "sec-fetch-site" not in out
    assert "accept-language" not in out
    assert "priority:" not in out
    assert "x-frame-options" not in out
    assert "--all-headers" in out
    # Small decoded bodies (<= 2 KB) rendered in full
    assert "tok-abc-123" in out
    assert "6VAP26" in out

    # Hash ID #1 + --all-headers reveals boilerplate headers
    code, out_all, err_all = _run_cli(
        ["show", str(cap), "#1", "--all-headers", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert err_all == ""  # warm cache hit
    assert "sec-ch-ua" in out_all
    assert "sec-fetch-site" in out_all
    assert "x-frame-options" in out_all

    # Stateless addressing via MITM_FILE
    monkeypatch.setenv("MITM_FILE", str(cap))
    code, out_env, _ = _run_cli(["show", "#1", "--cache-dir", str(cache_dir), "--json"], capsys)
    assert code == 0
    data = json.loads(out_env)
    assert data["flow"]["id"] == 1
    assert data["response_body"]["mode"] == "full"
    assert data["response_body"]["value"] == {"ok": True, "token": "tok-abc-123"}


def test_show_large_json_switches_to_skeleton_under_4kb_with_drill_hints(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    large_resp = {
        "message": {"code": 200},
        "data": {
            "items": [
                {"ancillaryType": kind, "details": [{"k": f"v{i}", "pad": "x" * 120} for i in range(40)]}
                for kind in ("BAGGAGE", "INSURANCE", "MEAL", "SEAT")
            ],
            "sessionId": "tail-session-999",
        },
    }
    raw_bytes = json.dumps(large_resp).encode("utf-8")
    assert len(raw_bytes) > 10_000

    flow = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/api/extras/AncillariesAvailable",
        req_headers={"content-type": "application/json"},
        req_content=b'{"req": 1}',
        resp_headers={"content-type": "application/json"},
        resp_content=raw_bytes,
    )
    cap = write_capture(tmp_path / "large.mitm", [flow])

    code, out, _ = _run_cli(["show", str(cap), "#1", "--cache-dir", str(cache_dir)], capsys)
    assert code == 0
    assert len(out.encode("utf-8")) <= 4096
    assert "ancillaryType ∈ [BAGGAGE, INSURANCE, MEAL, SEAT]" in out
    assert "tail-session-999" in out
    assert "mitm-inspect body" in out

    # JSON output mode
    code, out_json, _ = _run_cli(
        ["show", str(cap), "1", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    payload = json.loads(out_json)
    assert payload["response_body"]["mode"] == "skeleton"
    assert payload["response_body"]["hints"]


def test_show_binary_tcp_inflight_and_missing_flow(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    png_bytes = b"\x89PNG\r\n\x1a\n" + bytes(range(128))
    flows = [
        make_http_flow(
            path="/img/logo.png",
            resp_headers={"content-type": "image/png"},
            resp_content=png_bytes,
            ts_start=1.0,
        ),
        make_tcp_flow(sni="mtalk.google.com", ts_start=2.0),
        make_http_flow(
            path="/cb/failed",
            status_code=None,
            error_msg="Connection closed by peer",
            ts_start=3.0,
            ts_end=None,
        ),
    ]
    cap = write_capture(tmp_path / "edge.mitm", flows)

    # Binary response: hex + ASCII preview, never raw binary
    code, out_bin, _ = _run_cli(["show", str(cap), "1", "--cache-dir", str(cache_dir)], capsys)
    assert code == 0
    assert "PNG image" in out_bin
    assert "89 50 4e 47" in out_bin
    assert "mitm-inspect export" in out_bin

    # TCPFlow renders cleanly
    code, out_tcp, _ = _run_cli(["show", str(cap), "2", "--cache-dir", str(cache_dir)], capsys)
    assert code == 0
    assert "mtalk.google.com" in out_tcp

    # Errored / no-response HTTP flow renders cleanly
    code, out_err, _ = _run_cli(["show", str(cap), "3", "--cache-dir", str(cache_dir)], capsys)
    assert code == 0
    assert "Connection closed by peer" in out_err

    # Missing flow ID -> non-zero exit, empty stdout, error on stderr
    code, out_miss, err_miss = _run_cli(
        ["show", str(cap), "999", "--cache-dir", str(cache_dir)], capsys
    )
    assert code != 0
    assert out_miss == ""
    assert "999" in err_miss


def test_body_path_drilling_slices_recursive_skeleton_downgrade_keys_and_raw(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    baggage_item = {
        "ancillaryType": "BAGGAGE",
        "items": [{"code": f"BG{i}", "price": 50 + i} for i in range(5)],
    }
    seat_item = {
        "ancillaryType": "SEAT",
        "seats": [
            {"code": f"{row}A", "price": 15.0, "available": True, "deck": "MAIN", "zone": "STD"}
            for row in range(1, 200)
        ],
    }
    resp_doc = {
        "message": {"code": 200},
        "data": {
            "ancillaries": [
                baggage_item,
                {"ancillaryType": "INSURANCE", "items": []},
                {"ancillaryType": "MEAL", "items": [{"code": "M1"}]},
                seat_item,
            ],
            "sessionId": "sess-xyz",
        },
    }
    req_doc = {"dataModel": {"pnr": "6VAP26"}}
    flow = make_http_flow(
        method="POST",
        path="/api/extras/AncillariesAvailable",
        req_headers={"content-type": "application/json"},
        req_content=json.dumps(req_doc).encode("utf-8"),
        resp_headers={"content-type": "application/json"},
        resp_content=json.dumps(resp_doc).encode("utf-8"),
    )
    cap = write_capture(tmp_path / "anc.mitm", [flow])

    # 1. --side req returns request body
    code, out_req, _ = _run_cli(
        ["body", str(cap), "#1", "--side", "req", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "6VAP26" in out_req

    # 2. Small drilled subtree returns full JSON (BAGGAGE)
    code, out_bag, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--path",
            ".data.ancillaries[0]",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    bag_data = json.loads(out_bag)
    assert bag_data["mode"] == "full"
    assert bag_data["downgraded"] is False
    assert bag_data["value"] == baggage_item

    # 3. Slice drilling [0:2]
    code, out_slice, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--path",
            ".data.ancillaries[0:2]",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    slice_data = json.loads(out_slice)
    assert [x["ancillaryType"] for x in slice_data["value"]] == ["BAGGAGE", "INSURANCE"]

    # 4. Oversized drilled subtree recursively downgrades to Skeleton with actionable hints
    code, out_seat, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--path",
            ".data.ancillaries[3]",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    assert len(out_seat.encode("utf-8")) <= 4096
    assert "SEAT" in out_seat
    assert "list[199]" in out_seat
    assert "--max-bytes" in out_seat or "--raw" in out_seat
    assert ".data.ancillaries[3]" in out_seat

    # JSON output reports downgrade explicitly
    code, out_seat_json, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--path",
            ".data.ancillaries[3]",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    seat_meta = json.loads(out_seat_json)
    assert seat_meta["mode"] == "skeleton"
    assert seat_meta["downgraded"] is True
    assert seat_meta["hints"]

    # 5. --raw bypasses budget cap and outputs full JSON subtree
    code, out_raw, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--path",
            ".data.ancillaries[3]",
            "--raw",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    assert json.loads(out_raw) == seat_item

    # 6. --keys on object and on array
    code, out_keys_obj, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--path",
            ".data",
            "--keys",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    keys_obj = json.loads(out_keys_obj)
    assert keys_obj["mode"] == "keys"
    assert [k["key"] for k in keys_obj["keys"]] == ["ancillaries", "sessionId"]

    code, out_keys_arr, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--path",
            ".data.ancillaries",
            "--keys",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    assert "BAGGAGE" in out_keys_arr
    assert "SEAT" in out_keys_arr

    # 7. Missing path returns non-zero error on stderr
    code, out_bad, err_bad = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--path",
            ".data.doesNotExist",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code != 0
    assert out_bad == ""
    assert "doesNotExist" in err_bad


def test_body_binary_always_renders_safe_64b_preview(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    raw_bin = b"\x89PNG\r\n\x1a\n" + bytes(range(128))
    flow = make_http_flow(
        path="/img/test.png",
        resp_headers={"content-type": "image/png"},
        resp_content=raw_bin,
    )
    cap = write_capture(tmp_path / "bin.mitm", [flow])

    # Default and --raw both refuse to dump raw binary to stdout
    for extra in ([], ["--raw"]):
        code, out, _ = _run_cli(
            ["body", str(cap), "1", *extra, "--cache-dir", str(cache_dir)], capsys
        )
        assert code == 0
        assert "PNG image" in out
        assert "89 50 4e 47" in out
        assert "mitm-inspect export" in out


def test_export_writes_decoded_text_and_binary_to_explicit_or_temp_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    raw_json = json.dumps({"hello": "world", "items": [1, 2, 3]}).encode("utf-8")
    gz_json = gzip.compress(raw_json)
    req_bytes = b"field1=abc&field2=def"
    png_bytes = b"\x89PNG\r\n\x1a\n" + bytes(range(100))

    flows = [
        make_http_flow(
            method="POST",
            path="/api/data",
            req_headers={"content-type": "application/x-www-form-urlencoded"},
            req_content=req_bytes,
            resp_headers={"content-type": "application/json", "content-encoding": "gzip"},
            raw_resp_content=gz_json,
            ts_start=1.0,
        ),
        make_http_flow(
            method="GET",
            path="/img/logo.png",
            resp_headers={"content-type": "image/png"},
            resp_content=png_bytes,
            ts_start=2.0,
        ),
    ]
    cap = write_capture(tmp_path / "exp.mitm", flows)

    # 1. Explicit -o path (creates parent dir) on gzipped JSON response -> decoded bytes
    out_file = tmp_path / "nested" / "resp.json"
    code, out, _ = _run_cli(
        ["export", str(cap), "#1", "-o", str(out_file), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert out.strip() == str(out_file)
    assert out_file.read_bytes() == raw_json

    # 2. Auto-generated temp path on --side req -> printed to stdout
    code, out_tmp, err_tmp = _run_cli(
        ["export", str(cap), "1", "--side", "req", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert err_tmp == ""
    temp_path = Path(out_tmp.strip())
    assert temp_path.is_file()
    assert temp_path.read_bytes() == req_bytes
    temp_path.unlink(missing_ok=True)

    # 3. Binary export with --json
    bin_out = tmp_path / "logo.png"
    code, out_json, _ = _run_cli(
        [
            "export",
            str(cap),
            "2",
            "-o",
            str(bin_out),
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    meta = json.loads(out_json)
    assert meta["flow_id"] == 2
    assert meta["side"] == "resp"
    assert meta["path"] == str(bin_out)
    assert meta["size_bytes"] == len(png_bytes)
    assert meta["is_text"] is False
    assert bin_out.read_bytes() == png_bytes

    # 4. Exporting empty/missing request body on GET flow -> non-zero error on stderr
    code, out_empty, err_empty = _run_cli(
        ["export", str(cap), "2", "--side", "req", "--cache-dir", str(cache_dir)], capsys
    )
    assert code != 0
    assert out_empty == ""
    assert "no req body" in err_empty.lower()


