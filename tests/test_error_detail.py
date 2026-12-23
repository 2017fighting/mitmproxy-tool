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
