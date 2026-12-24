"""Shared test helpers for building real mitmproxy .mitm captures."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from mitmproxy.flow import Flow
from mitmproxy.http import HTTPFlow, Headers, Request, Response
from mitmproxy.io import FlowWriter
from mitmproxy.test import tflow
from mitmproxy.websocket import WebSocketData, WebSocketMessage
from wsproto.frame_protocol import Opcode


REAL_CORPUS_PATH = Path(
    "/root/work/anyget-crawler-g9/docs/抓包/"
    "20261223-官网出票-往返-3成人2儿童1婴儿-加购行李-支付失败.mitm"
)


def real_corpus_available() -> bool:
    """Whether the optional external reference capture is readable."""
    try:
        return REAL_CORPUS_PATH.is_file()
    except OSError:
        return False


def write_capture(path: Path, flows: Iterable[Flow]) -> Path:
    """Serialize real mitmproxy Flow objects to a .mitm file via FlowWriter."""
    with path.open("wb") as fh:
        writer = FlowWriter(fh)
        for flow in flows:
            writer.add(flow)
    return path


def make_http_flow(
    *,
    method: str = "GET",
    host_ip: str = "10.0.0.1",
    pretty_host: str = "api.example.com",
    scheme: str = "https",
    port: int = 443,
    path: str = "/v1/items",
    req_headers: dict[str, str] | None = None,
    req_content: bytes = b"",
    raw_req_content: bytes | None = None,
    status_code: int | None = 200,
    resp_headers: dict[str, str] | None = None,
    resp_content: bytes = b"{}",
    ts_start: float = 1700000000.0,
    ts_end: float | None = 1700000000.2,
    error_msg: str | None = None,
    raw_resp_content: bytes | None = None,
) -> HTTPFlow:
    """Create a realistic HTTPFlow (including TUN-mode IP in request.host)."""
    flow = tflow.tflow(resp=status_code is not None, err=error_msg is not None)
    req_hdrs = Headers([(b"host", pretty_host.encode("ascii"))])
    if req_headers:
        for k, v in req_headers.items():
            req_hdrs.add(k, v)
    flow.request = Request(
        host=host_ip,
        port=port,
        method=method.encode("ascii"),
        scheme=scheme.encode("ascii"),
        authority=b"",
        path=path.encode("utf-8"),
        http_version=b"HTTP/1.1",
        headers=req_hdrs,
        content=req_content,
        trailers=None,
        timestamp_start=ts_start,
        timestamp_end=ts_start + 0.05 if ts_end is not None else None,
    )
    if raw_req_content is not None:
        flow.request.raw_content = raw_req_content
    if status_code is not None:
        resp_hdrs = Headers([])
        if resp_headers:
            for k, v in resp_headers.items():
                resp_hdrs.add(k, v)
        resp = Response(
            http_version=b"HTTP/1.1",
            status_code=status_code,
            reason=b"OK",
            headers=resp_hdrs,
            content=None,
            trailers=None,
            timestamp_start=ts_start + 0.1,
            timestamp_end=ts_end,
        )
        if raw_resp_content is not None:
            resp.raw_content = raw_resp_content
        else:
            resp.content = resp_content
        flow.response = resp
    else:
        flow.response = None

    if error_msg is not None:
        assert flow.error is not None
        flow.error.msg = error_msg
    else:
        flow.error = None

    return flow


def make_tcp_flow(
    *,
    sni: str | None = "mtalk.google.com",
    server_host: str = "142.250.1.188",
    server_port: int = 5228,
    ts_start: float = 1700000000.0,
    ts_end: float | None = 1700000010.0,
) -> Flow:
    """Create a realistic TCPFlow with optional SNI."""
    flow = tflow.ttcpflow()
    flow.client_conn.sni = sni
    flow.client_conn.timestamp_start = ts_start
    flow.client_conn.timestamp_end = ts_end
    flow.server_conn.address = (server_host, server_port)
    return flow


def make_ws_flow(
    *,
    host_ip: str = "10.0.0.5",
    pretty_host: str = "ws.example.com",
    path: str = "/hub",
    ts_start: float = 1700000000.0,
    ws_ts_end: float | None = None,
    messages: Iterable[tuple[bool, bool, bytes, float | None]] = (),
) -> HTTPFlow:
    """Create a realistic WebSocket HTTPFlow with custom TEXT/BINARY frames.

    Each item in `messages` is `(is_text, from_client, content, timestamp)`.
    """
    flow = tflow.twebsocketflow()
    flow.request.host = host_ip
    flow.request.headers["host"] = pretty_host
    flow.request.path = path
    flow.request.timestamp_start = ts_start
    flow.request.timestamp_end = ts_start + 0.01
    if flow.response is not None:
        flow.response.timestamp_start = ts_start + 0.02
        flow.response.timestamp_end = ts_start + 0.03

    ws = WebSocketData()
    ws.timestamp_end = ws_ts_end
    for is_text, from_client, content, ts in messages:
        opcode = Opcode.TEXT if is_text else Opcode.BINARY
        ws.messages.append(WebSocketMessage(opcode, from_client, content, ts))
    flow.websocket = ws
    return flow
