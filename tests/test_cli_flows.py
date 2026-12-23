"""CLI seam tests for `mitm-inspect flows`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import make_http_flow, write_capture
from mitm_inspect.cli import main


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _build_capture(tmp_path: Path) -> Path:
    flows = [
        # #1 signal GET 200 JSON
        make_http_flow(
            method="GET",
            pretty_host="api.example.com",
            path="/v1/items?page=1",
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"items":[]}',
            status_code=200,
            ts_start=10.0,
        ),
        # #2 signal POST 201
        make_http_flow(
            method="POST",
            pretty_host="api.example.com",
            path="/v1/orders",
            req_headers={"content-type": "application/json"},
            req_content=b'{"sku":"A1"}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"id":42}',
            status_code=201,
            ts_start=11.5,
        ),
        # #3 signal 404
        make_http_flow(
            method="GET",
            pretty_host="api.example.com",
            path="/v1/missing",
            status_code=404,
            resp_content=b"not found",
            ts_start=12.0,
        ),
        # #4 noise static asset (excluded by default, included with --all)
        make_http_flow(
            method="GET",
            pretty_host="cdn.example.com",
            path="/static/app.js",
            resp_headers={"content-type": "application/javascript"},
            resp_content=b"console.log(1)",
            status_code=200,
            ts_start=13.0,
        ),
        # #5 different host 200
        make_http_flow(
            method="GET",
            pretty_host="other.example.com",
            path="/api/payment/start",
            status_code=200,
            resp_content=b"ok",
            ts_start=14.0,
        ),
        # #6 signal POST connection error (no HTTP status)
        make_http_flow(
            method="POST",
            pretty_host="api.example.com",
            path="/api/payment/callback",
            req_content=b"paid=1",
            status_code=None,
            error_msg="connection closed",
            ts_start=15.0,
            ts_end=None,
        ),
    ]
    return write_capture(tmp_path / "flows.mitm", flows)


def test_flows_default_filters_noise_and_renders_columns_filtered_none(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = _build_capture(tmp_path)

    code, out, err = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "Indexed" in err
    # Noise static #4 hidden by default; all 5 signal flows listed
    assert "#1" in out and "#2" in out and "#3" in out and "#5" in out and "#6" in out
    assert "#4" not in out
    assert "5 of 6 flows" in out
    # Columns: id, relative time, method, status/ERR, host+path, sizes, feature tags
    assert "+0.0s" in out
    assert "GET" in out and "POST" in out
    assert "api.example.com/v1/orders" in out
    assert "0B→" in out
    assert "[JSON]" in out
    assert "ERR" in out

    # --all includes Noise
    code, out_all, _ = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir), "--all"], capsys
    )
    assert code == 0
    assert "#4" in out_all
    assert "6 of 6 flows" in out_all


def test_flows_filters_host_url_method_status_and_id_range_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = _build_capture(tmp_path)

    # --json is a top-level array with stable fields
    code, out, err = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    data = json.loads(out)
    assert isinstance(data, list)
    assert [e["id"] for e in data] == [1, 2, 3, 5, 6]
    first = data[0]
    for key in (
        "id",
        "ts_rel_s",
        "method",
        "status_code",
        "error_msg",
        "host",
        "path",
        "req_size_dec",
        "resp_size_dec",
        "feature_tags",
    ):
        assert key in first
    assert first["host"] == "api.example.com"
    assert first["path"] == "/v1/items"
    assert first["req_size_dec"] == 0
    assert first["resp_size_dec"] == len(b'{"items":[]}')
    assert first["feature_tags"] == ["JSON"]
    assert data[-1]["error_msg"] == "connection closed"
    assert data[-1]["status_code"] is None

    # --host + comma separated / repeated host filtering
    code, out_h, _ = _run_cli(
        [
            "flows",
            str(cap),
            "--cache-dir",
            str(cache_dir),
            "--host",
            "api.example.com,other.example.com",
            "--json",
        ],
        capsys,
    )
    assert code == 0
    assert [e["id"] for e in json.loads(out_h)] == [1, 2, 3, 5, 6]

    code, out_h2, _ = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir), "--host", "other.example.com", "--json"],
        capsys,
    )
    assert code == 0
    assert [e["id"] for e in json.loads(out_h2)] == [5]

    # --url-pattern regex
    code, out_u, _ = _run_cli(
        [
            "flows",
            str(cap),
            "--cache-dir",
            str(cache_dir),
            "--url-pattern",
            r"/api/payment/",
            "--json",
        ],
        capsys,
    )
    assert code == 0
    assert [e["id"] for e in json.loads(out_u)] == [5, 6]

    # --method (case-insensitive, repeatable)
    code, out_m, _ = _run_cli(
        [
            "flows",
            str(cap),
            "--cache-dir",
            str(cache_dir),
            "--method",
            "post",
            "--json",
        ],
        capsys,
    )
    assert code == 0
    assert [e["id"] for e in json.loads(out_m)] == [2, 6]

    # --status exact code, class, and ERR
    code, out_s, _ = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir), "--status", "404", "--json"],
        capsys,
    )
    assert code == 0
    assert [e["id"] for e in json.loads(out_s)] == [3]

    code, out_cls, _ = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir), "--status", "2xx", "--json"],
        capsys,
    )
    assert code == 0
    assert [e["id"] for e in json.loads(out_cls)] == [1, 2, 5]

    code, out_err, _ = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir), "--status", "ERR", "--json"],
        capsys,
    )
    assert code == 0
    assert [e["id"] for e in json.loads(out_err)] == [6]

    # --since / --until are inclusive Flow ID bounds; noise still filtered unless --all
    code, out_range, _ = _run_cli(
        [
            "flows",
            str(cap),
            "--cache-dir",
            str(cache_dir),
            "--since",
            "#2",
            "--until",
            "5",
            "--json",
        ],
        capsys,
    )
    assert code == 0
    assert [e["id"] for e in json.loads(out_range)] == [2, 3, 5]

    # -f/--file addressing works
    code, out_f, err_f = _run_cli(
        ["flows", "-f", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert err_f == ""
    assert isinstance(json.loads(out_f), list)


def test_flows_invalid_filters_fail_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = _build_capture(tmp_path)

    code, out, err = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir), "--url-pattern", "("], capsys
    )
    assert code == 2
    assert out == ""
    assert "Invalid --url-pattern" in err

    code, out, err = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir), "--status", "bogus"], capsys
    )
    assert code == 2
    assert out == ""
    assert "Invalid --status" in err

    code, out, err = _run_cli(
        ["flows", str(cap), "--cache-dir", str(cache_dir), "--since", "nope"], capsys
    )
    assert code == 2
    assert out == ""
    assert "Invalid Flow ID" in err
