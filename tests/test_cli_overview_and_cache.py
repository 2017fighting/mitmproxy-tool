"""CLI seam tests for `mitm-inspect overview` and `mitm-inspect cache`."""

from __future__ import annotations

import gzip
import json
import sqlite3
from pathlib import Path

import pytest
from mitmproxy.test import tflow

from conftest import make_http_flow, make_tcp_flow, write_capture
from mitm_inspect.cli import main


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_file_addressing_positional_flag_and_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "sample.mitm",
        [make_http_flow(pretty_host="api.example.com", path="/hello", ts_start=10.0)],
    )

    # 1. Positional <file>
    code, out, err = _run_cli(
        ["--cache-dir", str(cache_dir), "overview", str(cap), "--json"], capsys
    )
    assert code == 0
    assert "Indexed" in err  # cold build notice goes to stderr only
    data1 = json.loads(out)
    assert data1["meta"]["total_flows"] == 1

    # 2. -f after subcommand (warm hit -> empty stderr)
    code, out, err = _run_cli(
        ["overview", "-f", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert err == ""
    assert json.loads(out)["meta"]["total_flows"] == 1

    # 3. --file before subcommand
    code, out, err = _run_cli(
        ["--file", str(cap), "--cache-dir", str(cache_dir), "overview", "--json"], capsys
    )
    assert code == 0
    assert err == ""
    assert json.loads(out)["meta"]["total_flows"] == 1

    # 4. MITM_FILE env var
    monkeypatch.setenv("MITM_FILE", str(cap))
    monkeypatch.setenv("MITM_ANALYZER_CACHE_DIR", str(cache_dir))
    code, out, err = _run_cli(["overview", "--json"], capsys)
    assert code == 0
    assert err == ""
    assert json.loads(out)["meta"]["total_flows"] == 1

    # 5. Missing file argument & no MITM_FILE -> non-zero error on stderr, empty stdout
    monkeypatch.delenv("MITM_FILE")
    code, out, err = _run_cli(["overview"], capsys)
    assert code != 0
    assert out == ""
    assert "MITM_FILE" in err or "capture" in err.lower()


def test_overview_pagination_over_150_flows_and_complete_host_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    flows = []
    # 160 distinct flows across 4 hosts (40 each), plus a WS flow and an error flow
    hosts = ["h1.example.com", "h2.example.com", "h3.example.com", "h4.example.com"]
    for i in range(160):
        host = hosts[i % 4]
        status = 500 if (i == 159) else 200
        flows.append(
            make_http_flow(
                pretty_host=host,
                path=f"/api/step/{i}",
                resp_headers={"content-type": "application/json"},
                resp_content=f'{{"step":{i}}}'.encode("utf-8"),
                status_code=status,
                ts_start=1000.0 + i * 0.5,
                ts_end=1000.0 + i * 0.5 + 0.1,
            )
        )
    # Add a WebSocket flow on a 5th host at the very end (#161) so it's outside page 1!
    ws = tflow.twebsocketflow()
    ws.request.host = "10.0.0.9"
    ws.request.headers["host"] = "ws-late.example.com"
    ws.request.path = "/socket"
    ws.request.timestamp_start = 1100.0
    flows.append(ws)

    cap = write_capture(tmp_path / "large.mitm", flows)

    # Page 1: default cap = 80 rows
    code, out, _err = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    # Host Summary Table MUST include ws-late.example.com even though #161 is beyond row 80
    assert "ws-late.example.com" in out
    assert "h1.example.com" in out
    assert "h4.example.com" in out
    assert "WS" in out
    assert "ERR" in out
    # Pagination footer mentions cap and next offset
    assert "--offset 80" in out
    assert "161" in out

    # JSON check of default 80-row cap
    code, out_json, err_json = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert err_json == ""
    data = json.loads(out_json)
    assert len(data["hosts"]) == 5
    assert len(data["timeline"]) == 80
    assert data["timeline"][0]["id"] == 1
    assert data["timeline"][-1]["id"] == 80
    assert data["pagination"] == {
        "offset": 0,
        "limit": 80,
        "returned": 80,
        "total": 161,
        "has_more": True,
    }

    # Page 2 via --offset 80 --limit 50
    code, out_p2, _ = _run_cli(
        [
            "overview",
            str(cap),
            "--cache-dir",
            str(cache_dir),
            "--offset",
            "80",
            "--limit",
            "50",
            "--json",
        ],
        capsys,
    )
    assert code == 0
    p2 = json.loads(out_p2)
    assert len(p2["hosts"]) == 5  # Still complete host summary
    assert len(p2["timeline"]) == 50
    assert p2["timeline"][0]["id"] == 81
    assert p2["timeline"][-1]["id"] == 130
    assert p2["pagination"]["has_more"] is True


def test_overview_host_and_exclude_host_filters_and_gzip_sizes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    raw_json = (b'{"items":[' + b'"abcdef",' * 200 + b'"z"]}').strip()
    gz_json = gzip.compress(raw_json)

    flows = [
        make_http_flow(
            pretty_host="www.airarabia.com",
            path="/api/search",
            resp_headers={
                "content-type": "application/json",
                "content-encoding": "gzip",
            },
            raw_resp_content=gz_json,
            ts_start=10.0,
        ),
        make_http_flow(
            pretty_host="checkout.adyen.com",
            path="/3ds",
            resp_headers={"content-type": "text/html"},
            resp_content=b"<form></form>",
            ts_start=11.0,
        ),
        make_tcp_flow(sni="mtalk.google.com", ts_start=12.0),
    ]
    cap = write_capture(tmp_path / "multi.mitm", flows)

    # Filter --host www.airarabia.com
    code, out, _ = _run_cli(
        [
            "overview",
            str(cap),
            "--cache-dir",
            str(cache_dir),
            "--host",
            "www.airarabia.com",
            "--json",
        ],
        capsys,
    )
    assert code == 0
    data = json.loads(out)
    assert [h["host"] for h in data["hosts"]] == ["www.airarabia.com"]
    assert len(data["timeline"]) == 1
    # Decoded size matches uncompressed JSON, not compressed wire bytes
    assert data["timeline"][0]["resp_size_dec"] == len(raw_json)
    assert "JSON" in data["timeline"][0]["feature_tags"]

    # Filter --exclude-host mtalk.google.com
    code, out2, _ = _run_cli(
        [
            "overview",
            str(cap),
            "--cache-dir",
            str(cache_dir),
            "--exclude-host",
            "mtalk.google.com",
            "--json",
        ],
        capsys,
    )
    assert code == 0
    data2 = json.loads(out2)
    assert {h["host"] for h in data2["hosts"]} == {"www.airarabia.com", "checkout.adyen.com"}
    assert len(data2["timeline"]) == 2


def test_overview_empty_and_corrupted_captures(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"

    empty = tmp_path / "empty.mitm"
    empty.write_bytes(b"")
    code, out, _err = _run_cli(
        ["overview", str(empty), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    data = json.loads(out)
    assert data["meta"]["total_flows"] == 0
    assert data["hosts"] == []
    assert data["timeline"] == []

    # Text mode on empty capture also succeeds cleanly
    code, out_txt, _ = _run_cli(
        ["overview", str(empty), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "0 flows" in out_txt.lower()

    # Corrupted capture -> non-zero exit, error on stderr, empty stdout
    corrupt = tmp_path / "corrupt.mitm"
    corrupt.write_bytes(b"500:broken")
    code, out_bad, err_bad = _run_cli(
        ["overview", str(corrupt), "--cache-dir", str(cache_dir)], capsys
    )
    assert code != 0
    assert out_bad == ""
    assert "Failed to parse capture" in err_bad


def test_cache_list_rebuild_and_clear_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap1 = write_capture(tmp_path / "one.mitm", [make_http_flow(path="/1", ts_start=1.0)])
    cap2 = write_capture(
        tmp_path / "two.mitm",
        [make_http_flow(path="/2a", ts_start=1.0), make_http_flow(path="/2b", ts_start=2.0)],
    )

    # Index both via overview
    assert _run_cli(["overview", str(cap1), "--cache-dir", str(cache_dir)], capsys)[0] == 0
    assert _run_cli(["overview", str(cap2), "--cache-dir", str(cache_dir)], capsys)[0] == 0

    # cache list --json
    code, out, err = _run_cli(["cache", "list", "--cache-dir", str(cache_dir), "--json"], capsys)
    assert code == 0
    assert err == ""
    listed = json.loads(out)
    assert len(listed["entries"]) == 2
    assert {e["total_flows"] for e in listed["entries"]} == {1, 2}

    # cache list text mode
    code, out_txt, _ = _run_cli(["cache", "list", "--cache-dir", str(cache_dir)], capsys)
    assert code == 0
    assert "one.mitm" in out_txt and "two.mitm" in out_txt

    # cache rebuild <cap1> forces rebuild even though cache is already warm
    code, out_rb, _ = _run_cli(
        ["cache", "rebuild", str(cap1), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    rb_data = json.loads(out_rb)
    assert rb_data["rebuilt"] is True
    assert rb_data["total_flows"] == 1

    # cache clear <cap1> removes only cap1
    code, out_c1, _ = _run_cli(
        ["cache", "clear", str(cap1), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert json.loads(out_c1)["removed_count"] == 1

    code, out_after1, _ = _run_cli(
        ["cache", "list", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert len(json.loads(out_after1)["entries"]) == 1

    # cache clear (no file) removes remaining entries
    code, out_all, _ = _run_cli(
        ["cache", "clear", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert json.loads(out_all)["removed_count"] == 1

    code, out_empty, _ = _run_cli(
        ["cache", "list", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert json.loads(out_empty)["entries"] == []
