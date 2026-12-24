"""Tests for WebSocket frame indexing, heartbeat collapsing, decoding, and `ws` CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import (
    REAL_CORPUS_PATH,
    make_http_flow,
    make_ws_flow,
    real_corpus_available,
    write_capture,
)
from mitm_inspect.cache import ensure_index
from mitm_inspect.cli import main
from mitm_inspect.schema import open_db
from mitm_inspect.ws import (
    WsOptions,
    decode_ws_payload,
    extract_ws_searchable_text,
    format_ws_text,
    query_ws,
    read_ws_frames,
    ws_to_dict,
)


def test_indexer_populates_ws_messages_with_binary_guard_and_open_socket(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    raw_binary = bytes(range(128))
    ws_flow = make_ws_flow(
        pretty_host="hub.example.com",
        path="/notifications/hub?access_token=tok123",
        ts_start=1000.0,
        ws_ts_end=None,  # open socket
        messages=[
            (True, True, b'{"protocol":"json","version":1}\x1e', 1000.1),
            (False, False, b"{}\x1e", 1000.2),
            (False, True, raw_binary, 1000.3),
            (True, False, b"bad utf8 \xff\xfe ok", 1000.4),
            (False, False, b"", 1000.5),
        ],
    )
    cap = write_capture(tmp_path / "ws_basic.mitm", [ws_flow])

    res = ensure_index(cap, cache_dir=cache_dir)
    with open_db(res.db_path) as conn:
        flow_row = conn.execute("SELECT * FROM flows WHERE id = 1").fetchone()
        assert flow_row["flow_type"] == "ws"
        assert flow_row["ts_end"] is None
        assert "WS(5f)" in json.loads(flow_row["feature_tags_json"])

        frames = read_ws_frames(conn, 1)
        assert len(frames) == 5

        assert frames[0].frame_idx == 0
        assert frames[0].is_text is True
        assert frames[0].from_client is True
        assert frames[0].payload == b'{"protocol":"json","version":1}\x1e'
        assert frames[0].size == len(b'{"protocol":"json","version":1}\x1e')
        assert frames[0].ts == pytest.approx(1000.1)

        # Binary frame stored losslessly without AttributeError on .text
        assert frames[1].is_text is False
        assert frames[1].from_client is False
        assert frames[1].payload == b"{}\x1e"

        assert frames[2].is_text is False
        assert frames[2].payload == raw_binary
        assert frames[2].size == 128

        # Invalid UTF-8 in text frame sanitized with replacement char, no surrogates
        assert frames[3].is_text is True
        decoded_text = frames[3].payload.decode("utf-8")
        assert "\ufffd" in decoded_text
        assert all(not (0xD800 <= ord(ch) <= 0xDFFF) for ch in decoded_text)

        # Empty 0-byte frame handled cleanly
        assert frames[4].size == 0
        assert frames[4].payload == b""


def test_indexer_marks_repeated_heartbeat_frames_and_preserves_business_messages(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"

    # Flow 1: SignalR MessagePack binary heartbeats (C->S & S->C alternating) + handshake
    msgs_signalr_bin = [
        (True, True, b'{"protocol":"messagepack","version":1}\x1e', 100.0),
        (False, False, b"{}\x1e", 100.1),
    ]
    for i in range(6):
        msgs_signalr_bin.append((False, i % 2 == 0, b"\x02\x91\x06", 101.0 + i * 15.0))

    # Flow 2: Text ping/pong + SignalR JSON ping + repeated substantive business JSON + rare binary
    msgs_mixed = [
        (True, True, b'{"type":6}\x1e', 200.0),
        (True, False, b'{"type":6}\x1e', 200.1),
        (True, True, b'{"type":6}\x1e', 215.0),
        (True, False, b'{"type":6}\x1e', 215.1),
        (True, True, b"ping", 220.0),
        (True, False, b"pong", 220.1),
        (True, True, b"ping", 230.0),
        (True, False, b"pong", 230.1),
        (True, True, b"ping", 240.0),
        (True, False, b"pong", 240.1),
        # Business payload repeated 3 times must NOT be misclassified as heartbeat
        (True, False, b'{"token":"secret-abc-12345"}', 250.0),
        (True, False, b'{"token":"secret-abc-12345"}', 251.0),
        (True, False, b'{"token":"secret-abc-12345"}', 252.0),
        # Two identical binary frames (< 3 occurrences) must NOT be marked heartbeat
        (False, True, b"\xde\xad\xbe\xef", 260.0),
        (False, False, b"\xde\xad\xbe\xef", 261.0),
    ]

    cap = write_capture(
        tmp_path / "heartbeats.mitm",
        [
            make_ws_flow(path="/hub1", ts_start=100.0, messages=msgs_signalr_bin),
            make_ws_flow(path="/hub2", ts_start=200.0, messages=msgs_mixed),
        ],
    )

    res = ensure_index(cap, cache_dir=cache_dir)
    with open_db(res.db_path) as conn:
        f1 = read_ws_frames(conn, 1)
        assert [f.is_heartbeat for f in f1] == [False, False, True, True, True, True, True, True]

        f2 = read_ws_frames(conn, 2)
        assert [f.is_heartbeat for f in f2[:4]] == [True, True, True, True]
        assert [f.is_heartbeat for f in f2[4:10]] == [True, True, True, True, True, True]
        assert [f.is_heartbeat for f in f2[10:13]] == [False, False, False]
        assert [f.is_heartbeat for f in f2[13:15]] == [False, False]


def test_decode_ws_payload_handles_signalr_text_binary_json_and_hex_preview() -> None:
    # 1. SignalR \x1e-delimited JSON in TEXT frame
    d1 = decode_ws_payload(b'{"protocol":"messagepack","version":1}\x1e', is_text=True)
    assert d1.format == "signalr-json"
    assert d1.is_signalr is True
    assert d1.binary_as_text is False
    assert d1.records == ({"protocol": "messagepack", "version": 1},)
    assert (
        extract_ws_searchable_text(b'{"protocol":"messagepack","version":1}\x1e', is_text=True)
        is not None
    )

    # 2. SignalR \x1e-delimited JSON in BINARY frame (including multi-record frame)
    multi_bin = b'{"type":1,"target":"Sync","arguments":["abc"]}\x1e{"type":6}\x1e'
    d2 = decode_ws_payload(multi_bin, is_text=False)
    assert d2.format == "signalr-json"
    assert d2.is_signalr is True
    assert d2.binary_as_text is True
    assert len(d2.records) == 2
    assert d2.records[0]["target"] == "Sync"
    assert d2.records[1] == {"type": 6}
    searchable = extract_ws_searchable_text(multi_bin, is_text=False)
    assert searchable is not None and "Sync" in searchable

    # 3. Single empty JSON SignalR frame in BINARY (like Vaultwarden msg[1])
    d3 = decode_ws_payload(b"{}\x1e", is_text=False)
    assert d3.format == "signalr-json"
    assert d3.binary_as_text is True
    assert d3.records == ({},)

    # 4. Opaque binary frame (> 64 bytes) -> 64B hex + ASCII preview
    payload_100 = b"HELLO_BINARY_" + bytes(range(87))
    d4 = decode_ws_payload(payload_100, is_text=False)
    assert d4.format == "binary"
    assert d4.hex_preview is not None
    assert "48 45 4c 4c 4f" in d4.hex_preview
    assert "HELLO_BINARY_" in d4.hex_preview
    assert "+36B" in d4.hex_preview
    assert extract_ws_searchable_text(payload_100, is_text=False) is None


def test_query_ws_collapses_heartbeats_and_expands_with_all_frames(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    msgs = [
        (True, True, b'{"protocol":"messagepack","version":1}\x1e', 1000.0),
        (False, False, b"{}\x1e", 1000.1),
    ]
    for i in range(10):
        msgs.append((False, i % 2 == 0, b"\x02\x91\x06", 1001.0 + i * 15.0))
    msgs.append((True, False, b'{"event":"notify","id":42}', 1200.0))

    cap = write_capture(
        tmp_path / "collapse.mitm",
        [make_ws_flow(pretty_host="hub.example.com", path="/ws", ts_start=1000.0, messages=msgs)],
    )
    res = ensure_index(cap, cache_dir=cache_dir)

    with open_db(res.db_path) as conn:
        # Default collapsed view: [0], [1], [2..11] (×10), [12] -> 4 entries
        report = query_ws(conn, 1, WsOptions())
        assert report.total_frames == 13
        assert report.heartbeat_frames == 10
        assert report.total_entries == 4
        assert len(report.entries) == 4

        assert report.entries[0].kind == "frame"
        assert report.entries[0].decoded is not None
        assert report.entries[0].decoded.format == "signalr-json"

        assert report.entries[1].kind == "frame"
        assert report.entries[1].decoded is not None
        assert report.entries[1].decoded.binary_as_text is True

        hb = report.entries[2]
        assert hb.kind == "heartbeat_group"
        assert hb.frame_idx_start == 2
        assert hb.frame_idx_end == 11
        assert hb.count == 10
        assert hb.client_count == 5
        assert hb.server_count == 5

        assert report.entries[3].kind == "frame"
        assert report.entries[3].frame_idx_start == 12

        text = format_ws_text(report, display_file=str(cap))
        assert "×10" in text
        assert "[2..11]" in text
        assert "--all-frames" in text
        assert "status: open" in text

        # --all-frames expands all 13 individual frames
        expanded = query_ws(conn, 1, WsOptions(all_frames=True))
        assert expanded.total_entries == 13
        assert len(expanded.entries) == 13
        assert all(e.kind == "frame" for e in expanded.entries)

        # JSON serialization is clean UTF-8
        as_dict = ws_to_dict(report)
        encoded = json.dumps(as_dict, ensure_ascii=False)
        assert '"heartbeat_group"' in encoded


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_cli_ws_addressing_flags_pagination_and_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    msgs = [
        (True, True, b'{"protocol":"json","version":1}\x1e', 10.0),
        (False, False, b"{}\x1e", 10.1),
    ]
    for i in range(6):
        msgs.append((True, i % 2 == 0, b"ping" if i % 2 == 0 else b"pong", 11.0 + i * 5.0))
    msgs.append((False, False, bytes(range(80)), 50.0))

    cap = write_capture(
        tmp_path / "cli_ws.mitm",
        [
            make_http_flow(pretty_host="api.example.com", path="/auth", ts_start=1.0),
            make_ws_flow(
                pretty_host="ws.example.com",
                path="/stream",
                ts_start=10.0,
                ws_ts_end=60.0,
                messages=msgs,
            ),
            make_ws_flow(
                pretty_host="ws-empty.example.com",
                path="/empty",
                ts_start=70.0,
                ws_ts_end=None,
                messages=[],
            ),
        ],
    )

    # 1. overview tags both WS(9f) and WS(0f)
    code, out_ov, _ = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "WS(9f)" in out_ov
    assert "WS(0f)" in out_ov

    # 2. Positional <file> <id> and #<id> (warm hit -> empty stderr)
    code, out_txt, err_txt = _run_cli(
        ["ws", str(cap), "#2", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert err_txt == ""
    assert "WebSocket #2" in out_txt
    assert "duration 50.0s" in out_txt
    assert "×6" in out_txt
    assert '"ping"' in out_txt and '"pong"' in out_txt
    assert "+16B" in out_txt  # 80B binary -> 64B preview + 16B more

    # 3. -f <file> and MITM_FILE env var
    code, out_flag, err_flag = _run_cli(
        ["ws", "-f", str(cap), "2", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert err_flag == ""
    d_flag = json.loads(out_flag)
    assert d_flag["flow"]["id"] == 2
    assert d_flag["flow"]["is_open"] is False
    assert d_flag["summary"] == {"total_frames": 9, "heartbeat_frames": 6, "all_frames": False}
    assert len(d_flag["entries"]) == 4  # [0], [1], [2..7] hb, [8] binary

    monkeypatch.setenv("MITM_FILE", str(cap))
    code, out_env, err_env = _run_cli(
        ["ws", "#2", "--cache-dir", str(cache_dir), "--all-frames", "--limit", "3", "--offset", "2", "--json"],
        capsys,
    )
    assert code == 0
    assert err_env == ""
    d_env = json.loads(out_env)
    assert d_env["summary"]["all_frames"] is True
    assert d_env["pagination"] == {
        "offset": 2,
        "limit": 3,
        "returned": 3,
        "total": 9,
        "has_more": True,
    }
    assert [e["frame_idx_start"] for e in d_env["entries"]] == [2, 3, 4]

    # 4. Empty WebSocket flow (0 frames)
    code, out_empty, _ = _run_cli(
        ["ws", str(cap), "#3", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "0 frames" in out_empty
    assert "status: open" in out_empty

    # 5. Non-WS flow gives clear error with WS flow ID hint
    code, out_nonws, err_nonws = _run_cli(
        ["ws", str(cap), "#1", "--cache-dir", str(cache_dir)], capsys
    )
    assert code != 0
    assert out_nonws == ""
    assert "not a WebSocket flow" in err_nonws
    assert "#2" in err_nonws

    # 6. Missing flow ID gives clear error
    code, out_missing, err_missing = _run_cli(
        ["ws", str(cap), "#99", "--cache-dir", str(cache_dir)], capsys
    )
    assert code != 0
    assert out_missing == ""
    assert "not found" in err_missing

    # 7. Negative --limit / --offset rejected with exit code 2
    code, out_neg, err_neg = _run_cli(
        ["ws", str(cap), "#2", "--limit", "-1", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 2
    assert out_neg == ""
    assert "--limit" in err_neg


def test_cli_ws_enforces_default_output_budget_with_next_page_hint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    msgs = [
        (True, False, json.dumps({"seq": i, "payload": "x" * 400}).encode("utf-8"), 100.0 + i)
        for i in range(30)
    ]
    cap = write_capture(
        tmp_path / "budget_ws.mitm",
        [make_ws_flow(pretty_host="chat.example.com", path="/live", ts_start=100.0, messages=msgs)],
    )

    code, out, _ = _run_cli(["ws", str(cap), "#1", "--cache-dir", str(cache_dir)], capsys)
    assert code == 0
    assert len(out.encode("utf-8")) <= 4300
    assert "Output budget" in out
    assert "--offset" in out


@pytest.mark.skipif(
    not real_corpus_available(),
    reason="Real Air Arabia reference capture not available in this environment",
)
def test_real_corpus_vaultwarden_websocket_and_warm_no_mitmproxy_import(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"

    # 1. overview shows WS(30f) on Vaultwarden WS upgrade flow (1-based #176, file_seq 175)
    code, ov_out, _ = _run_cli(
        [
            "overview",
            str(REAL_CORPUS_PATH),
            "--host",
            "vaultwarden.raenzo.com",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    ov_data = json.loads(ov_out)
    ws_entries = [e for e in ov_data["timeline"] if e["flow_type"] == "ws"]
    assert len(ws_entries) == 1
    ws_id = ws_entries[0]["id"]
    assert ws_id == 176
    assert "WS(30f)" in ws_entries[0]["feature_tags"]

    # 2. Default `ws` collapses 28 identical 3-byte heartbeats and decodes 2 SignalR JSON frames
    code, ws_json_out, ws_json_err = _run_cli(
        ["ws", str(REAL_CORPUS_PATH), f"#{ws_id}", "--cache-dir", str(cache_dir), "--json"],
        capsys,
    )
    assert code == 0
    assert ws_json_err == ""
    data = json.loads(ws_json_out)
    assert data["flow"]["host"] == "vaultwarden.raenzo.com"
    assert data["flow"]["path"] == "/notifications/hub"
    assert data["flow"]["is_open"] is True
    assert data["flow"]["ts_end"] is None
    assert data["summary"] == {
        "total_frames": 30,
        "heartbeat_frames": 28,
        "all_frames": False,
    }
    assert len(data["entries"]) == 3

    e0, e1, e2 = data["entries"]
    assert e0["kind"] == "frame"
    assert e0["opcode"] == "TEXT"
    assert e0["decoded"]["format"] == "signalr-json"
    assert e0["decoded"]["records"] == [{"protocol": "messagepack", "version": 1}]

    assert e1["kind"] == "frame"
    assert e1["opcode"] == "BIN"
    assert e1["decoded"]["format"] == "signalr-json"
    assert e1["decoded"]["binary_as_text"] is True
    assert e1["decoded"]["records"] == [{}]

    assert e2["kind"] == "heartbeat_group"
    assert e2["frame_idx_start"] == 2
    assert e2["frame_idx_end"] == 29
    assert e2["count"] == 28
    assert e2["client_count"] == 14
    assert e2["server_count"] == 14
    assert e2["size"] == 3
    assert "02 91 06" in e2["decoded"]["hex_preview"]

    # 3. Text output shows ×28, [2..29], SignalR frames, and --all-frames hint
    code, ws_txt, _ = _run_cli(
        ["ws", str(REAL_CORPUS_PATH), f"#{ws_id}", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code == 0
    assert "×28" in ws_txt
    assert "[2..29]" in ws_txt
    assert '"messagepack"' in ws_txt
    assert "[bin→signalr-json] {}" in ws_txt
    assert "--all-frames" in ws_txt

    # 4. --all-frames expands all 30 frames with pagination
    code, ws_all_out, _ = _run_cli(
        [
            "ws",
            str(REAL_CORPUS_PATH),
            f"#{ws_id}",
            "--all-frames",
            "--offset",
            "5",
            "--limit",
            "10",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    all_data = json.loads(ws_all_out)
    assert all_data["pagination"] == {
        "offset": 5,
        "limit": 10,
        "returned": 10,
        "total": 30,
        "has_more": True,
    }
    assert all_data["entries"][0]["frame_idx_start"] == 5

    # 5. Warm `ws` in fresh subprocess: zero mitmproxy imports and < 50 ms execution
    warm_check_code = "\n".join(
        [
            "import contextlib, io, sys, time",
            "t0 = time.perf_counter()",
            "from mitm_inspect.cli import main",
            "buf_out, buf_err = io.StringIO(), io.StringIO()",
            "with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):",
            f"    rc = main(['ws', {str(REAL_CORPUS_PATH)!r}, '#{ws_id}', '--cache-dir', {str(cache_dir)!r}])",
            "elapsed_ms = (time.perf_counter() - t0) * 1000.0",
            "assert rc == 0, buf_err.getvalue()",
            "assert buf_err.getvalue() == '', f'Unexpected stderr on warm hit: {buf_err.getvalue()!r}'",
            "loaded = [m for m in sys.modules if m == 'mitmproxy' or m.startswith('mitmproxy.')]",
            "assert not loaded, f'mitmproxy imported on warm ws: {loaded}'",
            "assert '×28' in buf_out.getvalue()",
            "print(f'{elapsed_ms:.2f}')",
        ]
    )
    subprocess.run([sys.executable, "-c", warm_check_code], capture_output=True, text=True, check=True)
    warm_proc = subprocess.run(
        [sys.executable, "-c", warm_check_code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert warm_proc.returncode == 0, warm_proc.stderr
    in_proc_ms = float(warm_proc.stdout.strip())
    assert in_proc_ms < 50.0, f"Warm ws took {in_proc_ms:.2f} ms (>= 50 ms)"
