"""Edge-case tests for Capture indexing (corrupt data, invalid encodings, nullables)."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import zlib
from pathlib import Path

import pytest
from mitmproxy.test import tflow

from conftest import make_http_flow, write_capture
from mitm_inspect.cache import ensure_index
from mitm_inspect.errors import CaptureNotFoundError, CaptureReadError, UsageError
from mitm_inspect.schema import open_db, parse_flow_id, read_body


def test_empty_capture_indexes_zero_flows(tmp_path: Path) -> None:
    empty_cap = tmp_path / "empty.mitm"
    empty_cap.write_bytes(b"")
    cache_dir = tmp_path / "cache"

    res = ensure_index(empty_cap, cache_dir=cache_dir)
    assert res.rebuilt is True
    assert res.meta.total_flows == 0
    assert res.meta.capture_span_s == 0.0


def test_corrupted_tnetstring_raises_clear_error_and_leaves_no_tmp(tmp_path: Path) -> None:
    bad_cap = tmp_path / "corrupt.mitm"
    bad_cap.write_bytes(b"999:not_a_valid_tnetstring_payload")
    cache_dir = tmp_path / "cache"

    with pytest.raises(CaptureReadError, match="Failed to parse capture"):
        ensure_index(bad_cap, cache_dir=cache_dir)

    assert not list(cache_dir.glob("*.sqlite")) if cache_dir.exists() else True
    assert not list(cache_dir.glob("*.tmp*")) if cache_dir.exists() else True


def test_missing_capture_raises_not_found(tmp_path: Path) -> None:
    with pytest.raises(CaptureNotFoundError):
        ensure_index(tmp_path / "does-not-exist.mitm", cache_dir=tmp_path / "cache")


def test_invalid_content_encoding_and_invalid_utf8_no_surrogates(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    # Invalid gzip payload with Content-Encoding: gzip AND invalid UTF-8 bytes in text/plain body
    f_bad_ce = make_http_flow(
        path="/bad-ce",
        resp_headers={
            "content-type": "text/plain; charset=utf-8",
            "content-encoding": "gzip",
        },
        raw_resp_content=b"plain prefix \xff\xfe\x80 suffix",
        ts_start=10.0,
    )
    # Valid UTF-8 declared with bogus charset name and bad bytes
    f_bad_charset = make_http_flow(
        path="/bad-charset",
        resp_headers={"content-type": "application/json; charset=not-a-real-codec"},
        raw_resp_content=b'{"msg":"hello \xff\xfe world"}',
        ts_start=11.0,
    )
    cap = write_capture(tmp_path / "encodings.mitm", [f_bad_ce, f_bad_charset])

    res = ensure_index(cap, cache_dir=cache_dir)
    with open_db(res.db_path) as conn:
        b1 = read_body(conn, 1, "resp")
        b2 = read_body(conn, 2, "resp")
        assert b1 is not None and b1.is_text
        assert b2 is not None and b2.is_text

        t1 = b1.text()
        t2 = b2.text()
        # No unpaired UTF-16 surrogates (\ud800-\udfff) and safe for strict UTF-8 & JSON
        assert all(not (0xD800 <= ord(ch) <= 0xDFFF) for ch in t1)
        assert all(not (0xD800 <= ord(ch) <= 0xDFFF) for ch in t2)
        assert "\ufffd" in t1
        assert "\ufffd" in t2
        json.dumps({"t1": t1, "t2": t2}).encode("utf-8")


def test_nullable_response_error_and_open_websocket_timestamp_end(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"

    # 1. In-flight HTTP flow: response=None, error=None, timestamp_end=None
    f_inflight = make_http_flow(
        path="/inflight",
        status_code=None,
        error_msg=None,
        ts_start=10.0,
        ts_end=None,
    )
    # 2. Failed HTTP flow: response=None, error="connection closed"
    f_failed = make_http_flow(
        path="/callback",
        status_code=None,
        error_msg="Connection killed",
        ts_start=11.0,
        ts_end=None,
    )
    # 3. Open WebSocket flow: websocket.timestamp_end = None
    f_ws = tflow.twebsocketflow()
    f_ws.request.host = "10.0.0.5"
    f_ws.request.headers["host"] = "ws.example.com"
    f_ws.request.path = "/hub"
    f_ws.request.timestamp_start = 12.0
    assert f_ws.websocket is not None
    f_ws.websocket.timestamp_end = None

    cap = write_capture(tmp_path / "nullables.mitm", [f_inflight, f_failed, f_ws])
    res = ensure_index(cap, cache_dir=cache_dir)

    with open_db(res.db_path) as conn:
        rows = conn.execute("SELECT * FROM flows ORDER BY id ASC").fetchall()
        assert len(rows) == 3

        assert rows[0]["status_code"] is None
        assert rows[0]["error_msg"] is None
        assert rows[0]["ts_end"] is None

        assert rows[1]["status_code"] is None
        assert rows[1]["error_msg"] == "Connection killed"

        assert rows[2]["flow_type"] == "ws"
        assert rows[2]["pretty_host"] == "ws.example.com"
        assert rows[2]["ts_end"] is None


def test_warm_ensure_index_does_not_import_mitmproxy(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(tmp_path / "warm.mitm", [make_http_flow(path="/ping")])
    # Cold build
    ensure_index(cap, cache_dir=cache_dir)

    # Fresh Python process verifies warm cache hit never imports mitmproxy
    code = (
        "import sys; "
        "from pathlib import Path; "
        "from mitm_inspect.cache import ensure_index; "
        f"res = ensure_index(Path({str(cap)!r}), cache_dir=Path({str(cache_dir)!r})); "
        "assert res.rebuilt is False; "
        "loaded = [m for m in sys.modules if m == 'mitmproxy' or m.startswith('mitmproxy.')]; "
        "assert not loaded, f'Unexpected mitmproxy imports: {loaded}'"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_binary_body_stored_losslessly_and_parse_flow_id(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\x80\x00binary"
    cap = write_capture(
        tmp_path / "bin.mitm",
        [
            make_http_flow(
                path="/logo.png",
                resp_headers={"content-type": "image/png"},
                raw_resp_content=png_bytes,
            )
        ],
    )
    res = ensure_index(cap, cache_dir=cache_dir)
    with open_db(res.db_path) as conn:
        body = read_body(conn, 1, "resp")
        assert body is not None
        assert body.is_text is False
        assert body.data == png_bytes
        assert body.size_dec == len(png_bytes)

    assert parse_flow_id("154") == 154
    assert parse_flow_id("#154") == 154
    for bad in ("0", "-1", "#0", "abc", ""):
        with pytest.raises(UsageError):
            parse_flow_id(bad)
