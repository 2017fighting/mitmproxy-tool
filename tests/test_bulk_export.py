"""CLI seam tests for bulk fixture export (`export --flows/... --out-dir`)."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from conftest import make_http_flow, write_capture
from mitm_inspect.cli import main


def _run_cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _build_capture(tmp_path: Path) -> Path:
    resp_json = json.dumps(
        {
            "ok": True,
            "payload": "booking-created" + ("x" * 400),
            "items": [{"code": "BG20"}, {"code": "SEAT"}],
        }
    ).encode("utf-8")
    gz_resp = gzip.compress(resp_json)
    req_json = json.dumps({"sessionId": "sess-1", "currency": "AED"}).encode("utf-8")
    html_resp = (
        b"<!doctype html><html><body>"
        b'<form method="POST" action="/threeDS/return">'
        b'<input type="hidden" name="MD" value="abc">'
        b'<input type="text" name="PaRes" value="yyy">'
        b"</form></body></html>"
    )
    png_resp = b"\x89PNG\r\n\x1a\n" + bytes(range(96))

    flows = [
        # #1 shared API JSON flow with gzip response
        make_http_flow(
            method="POST",
            pretty_host="api.shop.test",
            path="/api/booking",
            req_headers={"content-type": "application/json"},
            req_content=req_json,
            resp_headers={
                "content-type": "application/json; charset=utf-8",
                "content-encoding": "gzip",
            },
            raw_resp_content=gz_resp,
            status_code=201,
            ts_start=100.0,
        ),
        # #2 HTML response with form artifact, no request body
        make_http_flow(
            method="GET",
            pretty_host="pay.shop.test",
            path="/threeDS/return",
            req_headers={},
            req_content=b"",
            resp_headers={"content-type": "text/html; charset=utf-8"},
            resp_content=html_resp,
            status_code=200,
            ts_start=105.0,
        ),
        # #3 binary response
        make_http_flow(
            method="GET",
            pretty_host="cdn.shop.test",
            path="/img/logo.png",
            resp_headers={"content-type": "image/png"},
            resp_content=png_resp,
            status_code=200,
            ts_start=110.0,
        ),
        # #4 Noise static JS asset
        make_http_flow(
            method="GET",
            pretty_host="cdn.shop.test",
            path="/static/app.js",
            resp_headers={"content-type": "application/javascript"},
            resp_content=b"console.log('noise');",
            status_code=200,
            ts_start=115.0,
        ),
    ]
    return write_capture(tmp_path / "bulk.mitm", flows)


def test_bulk_export_flows_side_both_writes_files_manifest_and_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = _build_capture(tmp_path)
    cache_dir = tmp_path / "cache"
    out_dir = tmp_path / "fixtures"

    code, out, err = _run_cli(
        [
            "export",
            str(cap),
            "--flows",
            "1,2,3",
            "--side",
            "both",
            "--out-dir",
            str(out_dir),
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    manifest = json.loads(out)
    manifest_disk = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest == manifest_disk

    assert manifest["flow_count"] == 3
    assert manifest["side"] == "both"
    assert [f["flow_id"] for f in manifest["flows"]] == [1, 2, 3]

    # #1: JSON request + gzipped JSON response decoded and written with .json names
    assert (out_dir / "000001_req.json").is_file()
    assert (out_dir / "000001_resp.json").is_file()
    assert json.loads((out_dir / "000001_resp.json").read_text())["payload"].startswith(
        "booking-created"
    )

    flow1 = manifest["flows"][0]
    assert flow1["method"] == "POST"
    assert flow1["url"] == "https://api.shop.test/api/booking"
    assert flow1["status"] == 201
    assert flow1["timestamp_offset_s"] == 0.0
    req_side = flow1["sides"]["req"]
    assert req_side["file"] == "000001_req.json"
    assert req_side["content_type"] == "application/json"
    assert req_side["decoded_size"] == req_side["written_bytes"]
    resp_side = flow1["sides"]["resp"]
    assert resp_side["file"] == "000001_resp.json"
    assert resp_side["encoding_tag"] == "gzip"
    assert resp_side["decoded_size"] > resp_side["raw_size"]
    assert resp_side["written"] is True

    # #2: HTML response only; timestamp offset and extracted form artifact summary
    assert not (out_dir / "000002_req.json").exists()
    assert (out_dir / "000002_resp.html").is_file()
    flow2 = manifest["flows"][1]
    assert flow2["timestamp_offset_s"] == 5.0
    assert flow2["sides"]["req"]["present"] is False
    assert flow2["sides"]["resp"]["content_type"].startswith("text/html")
    kinds = {a["kind"] for a in flow2["artifacts"]}
    assert "html_form" in kinds
    form_summary = next(a["summary"] for a in flow2["artifacts"] if a["kind"] == "html_form")
    assert "form POST /threeDS/return" in form_summary
    assert "2 inputs" in form_summary

    # #3: binary response uses .bin
    assert (out_dir / "000003_resp.bin").is_file()
    flow3 = manifest["flows"][2]
    assert flow3["sides"]["resp"]["file"] == "000003_resp.bin"
    assert flow3["sides"]["resp"]["is_text"] is False

    # Text mode names the manifest and files compactly
    out_dir_txt = tmp_path / "fixtures-txt"
    code, out_txt, err_txt = _run_cli(
        [
            "export",
            str(cap),
            "--flows",
            "1",
            "--side",
            "req",
            "--out-dir",
            str(out_dir_txt),
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0, err_txt
    assert "Exported 1 flow(s), 1 file(s)" in out_txt
    assert "000001_req.json" in out_txt
    assert "Manifest:" in out_txt


def test_bulk_export_signal_host_url_pattern_filters_and_flow_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = _build_capture(tmp_path)
    cache_dir = tmp_path / "cache"

    # --host without --signal includes Noise flows on that host
    out_dir_cdn = tmp_path / "cdn"
    code, out_cdn, err_cdn = _run_cli(
        [
            "export",
            str(cap),
            "--host",
            "cdn.shop.test",
            "--out-dir",
            str(out_dir_cdn),
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err_cdn
    assert [f["flow_id"] for f in json.loads(out_cdn)["flows"]] == [3, 4]

    # --signal excludes Noise (#4) and --host narrows to the signal API flow (#1)
    out_dir = tmp_path / "signal"
    code, out, err = _run_cli(
        [
            "export",
            str(cap),
            "--host",
            "api.shop.test",
            "--signal",
            "--out-dir",
            str(out_dir),
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    manifest = json.loads(out)
    assert [f["flow_id"] for f in manifest["flows"]] == [1]
    assert (out_dir / "000001_req.json").is_file()
    assert not (out_dir / "000004_resp.js").exists()

    # --url-pattern selects only the booking endpoint; --side req writes one file
    out_dir2 = tmp_path / "booking"
    code, out2, err2 = _run_cli(
        [
            "export",
            str(cap),
            "--url-pattern",
            r"/api/book",
            "--side",
            "req",
            "--out-dir",
            str(out_dir2),
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err2
    manifest2 = json.loads(out2)
    assert [f["flow_id"] for f in manifest2["flows"]] == [1]
    assert (out_dir2 / "000001_req.json").is_file()
    assert not (out_dir2 / "000001_resp.json").exists()

    # Explicit --flows preserves caller order and supports a range
    out_dir3 = tmp_path / "ordered"
    code, out3, err3 = _run_cli(
        [
            "export",
            str(cap),
            "--flows",
            "3,1-2",
            "--side",
            "req",
            "--out-dir",
            str(out_dir3),
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err3
    manifest3 = json.loads(out3)
    assert [f["flow_id"] for f in manifest3["flows"]] == [3, 1, 2]


def test_bulk_export_budget_skips_oversized_body_and_does_not_write_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = _build_capture(tmp_path)
    cache_dir = tmp_path / "cache"
    out_dir = tmp_path / "budget"

    code, out, err = _run_cli(
        [
            "export",
            str(cap),
            "--flows",
            "1",
            "--side",
            "resp",
            "--out-dir",
            str(out_dir),
            "--max-bytes",
            "20",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    manifest = json.loads(out)
    resp_side = manifest["flows"][0]["sides"]["resp"]
    assert resp_side["skipped"] is True
    assert resp_side["written"] is False
    assert resp_side["file"] is None
    assert resp_side["decoded_size"] > 20
    assert "--max-bytes 20" in resp_side["skip_reason"]
    assert not list(out_dir.glob("000001_resp.*"))
    assert manifest["skipped_sides"] == 1
    assert manifest["written_files"] == []

    # Raising --max-bytes writes the same body
    out_dir2 = tmp_path / "budget-raised"
    code, out2, err2 = _run_cli(
        [
            "export",
            str(cap),
            "--flows",
            "1",
            "--side",
            "resp",
            "--out-dir",
            str(out_dir2),
            "--max-bytes",
            "100000",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err2
    manifest2 = json.loads(out2)
    assert manifest2["flows"][0]["sides"]["resp"]["written"] is True
    assert (out_dir2 / "000001_resp.json").is_file()


def test_bulk_export_usage_and_missing_flow_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap = _build_capture(tmp_path)
    cache_dir = tmp_path / "cache"
    out_dir = tmp_path / "err"

    # Unknown explicit Flow ID fails cleanly on stderr with empty stdout
    code, out, err = _run_cli(
        [
            "export",
            str(cap),
            "--flows",
            "1,999",
            "--out-dir",
            str(out_dir),
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code != 0
    assert out == ""
    assert "999" in err

    # Missing --out-dir in bulk mode
    code, out, err = _run_cli(
        ["export", str(cap), "--flows", "1", "--cache-dir", str(cache_dir)], capsys
    )
    assert code != 0
    assert out == ""
    assert "--out-dir" in err

    # --out-dir with no selector
    code, out, err = _run_cli(
        ["export", str(cap), "--out-dir", str(out_dir), "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code != 0
    assert out == ""
    assert "selector" in err

    # Invalid regex
    code, out, err = _run_cli(
        [
            "export",
            str(cap),
            "--url-pattern",
            "[",
            "--out-dir",
            str(out_dir),
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code != 0
    assert out == ""
    assert "url-pattern" in err

    # Single-flow --side both remains invalid; single-flow export still works
    code, out, err = _run_cli(
        ["export", str(cap), "1", "--side", "both", "--cache-dir", str(cache_dir)], capsys
    )
    assert code != 0
    assert out == ""
    assert "--side both" in err

    dest = tmp_path / "single.json"
    code, out, err = _run_cli(
        ["export", str(cap), "1", "--side", "req", "-o", str(dest), "--cache-dir", str(cache_dir), "--json"],
        capsys,
    )
    assert code == 0, err
    meta = json.loads(out)
    assert meta["flow_id"] == 1
    assert meta["side"] == "req"
    assert dest.is_file()


def test_bulk_export_request_raw_size_reports_gzip_wire_bytes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    req_json = json.dumps(
        {"sessionId": "sess-gzip-request", "payload": "request-body-" + "z" * 300}
    ).encode("utf-8")
    gz_req = gzip.compress(req_json)
    assert len(gz_req) < len(req_json)
    cap = write_capture(
        tmp_path / "gzip_req.mitm",
        [
            make_http_flow(
                method="POST",
                pretty_host="api.shop.test",
                path="/api/gzip-request",
                req_headers={
                    "content-type": "application/json",
                    "content-encoding": "gzip",
                },
                req_content=req_json,
                raw_req_content=gz_req,
                resp_headers={"content-type": "application/json"},
                resp_content=b'{"ok":true}',
            )
        ],
    )
    out_dir = tmp_path / "gzip-out"

    code, out, err = _run_cli(
        [
            "export",
            str(cap),
            "--flows",
            "1",
            "--side",
            "req",
            "--out-dir",
            str(out_dir),
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0, err
    manifest = json.loads(out)
    req_side = manifest["flows"][0]["sides"]["req"]
    assert req_side["raw_size"] == len(gz_req)
    assert req_side["decoded_size"] == len(req_json)
    assert req_side["raw_size"] < req_side["decoded_size"]
    assert req_side["encoding_tag"] == "gzip"
    assert req_side["written"] is True
    assert (out_dir / req_side["file"]).read_bytes() == req_json
