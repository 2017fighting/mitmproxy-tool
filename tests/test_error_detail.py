"""CLI seam tests for ERR Flow detail on `show` and error categories in `overview`."""

from __future__ import annotations

import datetime
import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from mitmproxy import certs

from conftest import make_http_flow, write_capture
from mitm_inspect.cli import main


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _make_cert() -> certs.Cert:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Org"),
            x509.NameAttribute(NameOID.COMMON_NAME, "api.example.com"),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return certs.Cert.from_pem(cert.public_bytes(serialization.Encoding.PEM))


def _errored_flow_with_metadata() -> object:
    flow = make_http_flow(
        method="POST",
        pretty_host="3ds.sunrate.com",
        path="/3ds-method-start",
        req_content=b"req-payload",
        status_code=None,
        error_msg=(
            "stream reset by client (CANCEL): the full recorded error string "
            "must be shown without truncation"
        ),
        ts_start=10.0,
        ts_end=10.08,
    )
    flow.request.timestamp_end = 10.001  # 1 ms elapsed
    flow.client_conn.peername = ("10.0.0.9", 54321)
    flow.server_conn.address = ("3ds.sunrate.com", 443)
    flow.server_conn.peername = ("203.0.113.7", 443)
    flow.server_conn.tls_version = "TLSv1.3"
    flow.server_conn.cipher = "TLS_AES_128_GCM_SHA256"
    flow.server_conn.alpn = b"h2"
    flow.server_conn.sni = "3ds.sunrate.com"
    flow.server_conn.certificate_list = [_make_cert()]
    return flow


def test_show_err_flow_prints_full_error_elapsed_bytes_and_connection_tls_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(tmp_path / "err_full.mitm", [_errored_flow_with_metadata()])

    code, out, err = _run_cli(
        ["show", str(cap), "#1", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "Indexed" in err
    assert "ERROR DETAIL:" in out
    assert (
        "stream reset by client (CANCEL): the full recorded error string "
        "must be shown without truncation" in out
    )
    assert "Category: tcp_reset" in out
    assert "Elapsed: 1.0ms" in out
    assert "Request bytes: 11 B" in out
    assert "Response bytes: 0 B" in out
    assert "Client address: 10.0.0.9:54321" in out
    assert "Server address: 3ds.sunrate.com:443 (peer 203.0.113.7:443)" in out
    assert "TLS version: TLSv1.3" in out
    assert "TLS cipher: TLS_AES_128_GCM_SHA256" in out
    assert "TLS subject:" in out
    assert "CN=api.example.com" in out
    assert "O=Example Org" in out
    assert "ALPN: h2" in out

    code, out_json, _ = _run_cli(
        ["show", str(cap), "#1", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    data = json.loads(out_json)
    assert data["flow"]["error_category"] == "tcp_reset"
    assert data["flow"]["connection"]["client"]["address"] == "10.0.0.9:54321"
    assert data["flow"]["connection"]["server"]["address"] == "3ds.sunrate.com:443"
    detail = data["error_detail"]
    assert detail["category"] == "tcp_reset"
    assert detail["elapsed_ms"] == 1.0
    assert detail["request_bytes"] == 11
    assert detail["response_bytes"] == 0
    assert detail["message"].startswith("stream reset by client")


def test_show_err_flow_says_explicitly_when_capture_lacks_connection_detail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    flow = make_http_flow(
        method="GET",
        pretty_host="cb.example.com",
        path="/callback",
        status_code=None,
        error_msg="connection closed",
        ts_start=20.0,
        ts_end=20.0,
        raw_resp_content=None,
        resp_content=b"",
    )
    flow.request.timestamp_end = None
    flow.client_conn.tls_version = None
    flow.client_conn.cipher = None
    flow.client_conn.alpn = None
    flow.client_conn.sni = None
    flow.client_conn.certificate_list = []
    flow.server_conn.address = None
    flow.server_conn.peername = None
    flow.server_conn.tls_version = None
    flow.server_conn.cipher = None
    flow.server_conn.alpn = None
    flow.server_conn.sni = None
    flow.server_conn.certificate_list = []
    cap = write_capture(tmp_path / "err_missing.mitm", [flow])

    code, out, _ = _run_cli(
        ["show", str(cap), "#1", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "Error: connection closed" in out
    assert "Category: unknown" in out
    assert "Elapsed: not recorded in Capture" in out
    assert "Client address: 127.0.0.1:22" in out
    assert "Server address: not recorded in Capture" in out
    assert "TLS version: not recorded in Capture" in out
    assert "TLS cipher: not recorded in Capture" in out
    assert "TLS subject: not recorded in Capture" in out
    assert "ALPN: not recorded in Capture" in out

    code, out_json, _ = _run_cli(
        ["show", str(cap), "#1", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    data = json.loads(out_json)
    assert data["error_detail"]["category"] == "unknown"
    assert data["error_detail"]["elapsed_ms"] is None
    assert data["flow"]["connection"]["client"]["address"] == "127.0.0.1:22"
    assert data["flow"]["connection"]["server"]["address"] is None


def test_overview_json_exposes_derivable_error_category_per_timeline_entry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cases = [
        ("reset.example.test", "/reset", "stream reset by client (CANCEL)"),
        ("timeout.example.test", "/timeout", "upstream timed out after 30s"),
        ("tls.example.test", "/tls", "TLS handshake failed: certificate verify failed"),
        ("dns.example.test", "/dns", "getaddrinfo failed: name or service not known"),
        ("unknown.example.test", "/closed", "connection closed"),
    ]
    flows = []
    for idx, (host, path, msg) in enumerate(cases):
        flows.append(
            make_http_flow(
                method="GET",
                pretty_host=host,
                path=path,
                status_code=None,
                error_msg=msg,
                ts_start=100.0 + idx,
                ts_end=None,
            )
        )
    flows.append(
        make_http_flow(
            method="GET",
            pretty_host="ok.example.test",
            path="/ok",
            status_code=200,
            resp_content=b"{}",
            ts_start=200.0,
            ts_end=200.1,
        )
    )
    cap = write_capture(tmp_path / "categories.mitm", flows)

    code, out, err = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert "Indexed" in err
    data = json.loads(out)
    by_id = {e["id"]: e for e in data["timeline"]}
    assert by_id[1]["error_category"] == "tcp_reset"
    assert by_id[2]["error_category"] == "timeout"
    assert by_id[3]["error_category"] == "tls"
    assert by_id[4]["error_category"] == "dns"
    assert by_id[5]["error_category"] == "unknown"
    assert by_id[6]["error_category"] is None


def test_http_error_status_flows_do_not_emit_transport_error_detail_or_category(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "http_errors.mitm",
        [
            make_http_flow(
                method="GET",
                pretty_host="api.example.test",
                path="/missing",
                status_code=404,
                resp_headers={"content-type": "application/json"},
                resp_content=b'{"error":"not found"}',
                ts_start=10.0,
            ),
            make_http_flow(
                method="GET",
                pretty_host="api.example.test",
                path="/broken",
                status_code=503,
                resp_headers={"content-type": "application/json"},
                resp_content=b'{"error":"unavailable"}',
                ts_start=11.0,
            ),
        ],
    )

    for flow_id, status in ((1, 404), (2, 503)):
        code, text, err = _run_cli(
            ["show", str(cap), str(flow_id), "--cache-dir", str(cache_dir)], capsys
        )
        assert code == 0, err
        assert "ERROR DETAIL" not in text
        assert "Category:" not in text

        code, out_json, _ = _run_cli(
            ["show", str(cap), str(flow_id), "--cache-dir", str(cache_dir), "--json"], capsys
        )
        assert code == 0
        data = json.loads(out_json)
        assert data["flow"]["status_code"] == status
        assert data["flow"]["error_msg"] is None
        assert data["flow"]["error_category"] is None
        assert data["error_detail"] is None

    code, out_overview, err_overview = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err_overview
    timeline = json.loads(out_overview)["timeline"]
    assert {e["id"]: e["error_category"] for e in timeline} == {1: None, 2: None}


def _tls_handshake_failed_flow(
    *,
    host: str = "3ds.sunrate.com",
    path: str = "/3ds-method-start",
    ts_start: float = 100.0,
    client_id: str = "cli-shared-1",
    server_id: str = "srv-shared-1",
    is_replay: str | None = None,
):
    flow = make_http_flow(
        method="POST",
        pretty_host=host,
        path=path,
        status_code=None,
        error_msg="connection closed",
        ts_start=ts_start,
        ts_end=ts_start,
    )
    flow.request.timestamp_end = ts_start + 0.001
    flow.client_conn.id = client_id
    flow.client_conn.peername = ("10.0.0.9", 54321)
    flow.client_conn.timestamp_start = 100.0
    flow.client_conn.timestamp_tls_setup = 105.0
    flow.client_conn.timestamp_end = None
    flow.server_conn.id = server_id
    flow.server_conn.address = ("203.0.113.9", 443)
    flow.server_conn.peername = ("203.0.113.9", 443)
    flow.server_conn.sni = host
    flow.server_conn.tls_version = None
    flow.server_conn.cipher = None
    flow.server_conn.alpn = None
    flow.server_conn.certificate_list = []
    flow.server_conn.timestamp_start = 100.0
    flow.server_conn.timestamp_tcp_setup = 100.001
    flow.server_conn.timestamp_tls_setup = None
    flow.server_conn.timestamp_end = 105.0
    flow.server_conn.error = "connection closed"
    if is_replay is not None:
        flow.is_replay = is_replay
    return flow


def test_err_flow_derives_tls_handshake_failure_stage_replay_state_and_connection_reuse(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    first = _tls_handshake_failed_flow(ts_start=100.0)
    # Browser retry that reuses the same client/server connection ids (started at 100.0,
    # already closed at 105.0) for a request at 110.0.
    second = _tls_handshake_failed_flow(ts_start=110.0)
    replayed = _tls_handshake_failed_flow(
        ts_start=120.0,
        client_id="cli-fresh-2",
        server_id="srv-fresh-2",
        is_replay="request",
    )
    cap = write_capture(tmp_path / "tls_err.mitm", [first, second, replayed])

    # #1 is the initial connection attempt
    code, out1, _ = _run_cli(
        ["show", str(cap), "#1", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "Error: connection closed" in out1
    assert "Category: tls" in out1
    assert "Failure stage: TLS handshake (TCP connected, TLS not established)" in out1
    assert "Replay state: initial (not replayed)" in out1
    assert "Client connection source: established in this Flow (conn cli-shar)" in out1
    assert "Server connection source: established in this Flow (conn srv-shar)" in out1
    assert (
        "Server connection timeline: TCP +1.0ms -> TLS never established -> closed +5.000s"
        in out1
    )

    # #2 reuses both connection objects from #1
    code, out2, _ = _run_cli(
        ["show", str(cap), "#2", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "Category: tls" in out2
    assert "Server connection source: reused from Flow #1 (conn srv-shar)" in out2
    assert "Client connection source: reused from Flow #1 (conn cli-shar)" in out2

    code, out2_json, _ = _run_cli(
        ["show", str(cap), "#2", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    data = json.loads(out2_json)
    detail = data["error_detail"]
    assert detail["category"] == "tls"
    assert detail["failure_stage"] == "tls_handshake"
    assert detail["replay_state"] == "initial"
    server_conn = data["flow"]["connection"]["server"]
    client_conn = data["flow"]["connection"]["client"]
    assert server_conn["first_flow_id"] == 1
    assert client_conn["first_flow_id"] == 1
    assert server_conn["tls_established"] is False
    assert server_conn["timestamp_tcp_setup"] == 100.001
    assert server_conn["timestamp_tls_setup"] is None

    # #3 is a mitmproxy-replayed request on fresh connections
    code, out3, _ = _run_cli(
        ["show", str(cap), "#3", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "Replay state: replayed (request replay)" in out3
    assert "Server connection source: established in this Flow (conn srv-fres)" in out3

    # overview --json now derives `tls` for connection-closed TLS handshake aborts
    code, out_overview, _ = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    timeline = json.loads(out_overview)["timeline"]
    assert {e["id"]: e["error_category"] for e in timeline} == {
        1: "tls",
        2: "tls",
        3: "tls",
    }


def test_err_flow_distinguishes_tcp_connect_and_client_abort_stages(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"

    tcp_fail = _tls_handshake_failed_flow(ts_start=10.0, client_id="c1", server_id="s1")
    tcp_fail.server_conn.timestamp_tcp_setup = None
    tcp_fail.server_conn.error = "connection closed"
    tcp_fail.error.msg = "connection closed"

    aborted = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/api/payment/BalancePayment",
        status_code=None,
        error_msg="stream reset by client (CANCEL)",
        ts_start=20.0,
        ts_end=20.0,
    )
    aborted.client_conn.id = "c2"
    aborted.server_conn.id = "s2"
    aborted.server_conn.address = ("198.51.100.7", 443)
    aborted.server_conn.peername = ("198.51.100.7", 443)
    aborted.server_conn.sni = "api.example.com"
    aborted.server_conn.timestamp_tls_setup = 20.0
    aborted.server_conn.tls_version = "TLSv1.3"
    aborted.server_conn.cipher = "TLS_AES_256_GCM_SHA384"

    cap = write_capture(tmp_path / "stages.mitm", [tcp_fail, aborted])

    code, out1, _ = _run_cli(
        ["show", str(cap), "#1", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "Failure stage: TCP connect (no upstream TCP connection established)" in out1
    assert "Category: unknown" in out1

    code, out2, _ = _run_cli(
        ["show", str(cap), "#2", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "Failure stage: client aborted/reset the request" in out2
    assert "Category: tcp_reset" in out2

    code, out2_json, _ = _run_cli(
        ["show", str(cap), "#2", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert json.loads(out2_json)["error_detail"]["failure_stage"] == "client_abort"
