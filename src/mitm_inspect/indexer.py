"""Streaming .mitm Capture indexer (lazy mitmproxy import only during build)."""

from __future__ import annotations

import json
import sqlite3
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mitm_inspect.classifier import FlowClassificationInput, classify_flows
from mitm_inspect.errors import CaptureNotFoundError, CaptureReadError
from mitm_inspect.schema import (
    SCHEMA_VERSION,
    init_schema,
    normalize_charset,
    sanitize_str,
)
from mitm_inspect.ws import detect_ws_heartbeats

_TEXT_MIME_SUBSTRINGS = (
    "json",
    "xml",
    "html",
    "javascript",
    "ecmascript",
    "x-www-form-urlencoded",
    "graphql",
    "csv",
    "yaml",
)

_BINARY_MIME_PREFIXES = (
    "image/",
    "audio/",
    "video/",
    "font/",
)

_BINARY_MIME_EXACT = {
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/wasm",
    "application/grpc",
    "application/protobuf",
    "application/x-protobuf",
}


@dataclass(frozen=True)
class IndexBuildStats:
    """Summary of a completed Index build."""

    total_flows: int
    capture_span_s: float
    elapsed_ms: float


@dataclass
class _ExtractedBody:
    side: str
    encoding_hint: str | None
    is_text: bool
    size_dec: int
    blob_zlib: bytes


@dataclass
class _ExtractedWsMessage:
    frame_idx: int
    ts: float | None
    from_client: bool
    is_text: bool
    is_heartbeat: bool
    size: int
    payload_zlib: bytes | None


@dataclass
class _ExtractedFlow:
    file_seq: int
    mitm_uuid: str
    flow_type: str
    ts_start: float
    ts_end: float | None
    method: str
    scheme: str
    pretty_host: str
    path: str
    query: str
    pretty_url: str
    status_code: int | None
    error_msg: str | None
    req_content_type: str | None
    resp_content_type: str | None
    req_size_dec: int
    resp_size_raw: int
    resp_size_dec: int
    feature_tags: list[str]
    headers: list[tuple[str, str, str]]  # (side, name, value)
    bodies: list[_ExtractedBody]
    cookies: list[tuple[str, str, str, str, str]]  # (host, name, value, event_type, attrs_json)
    ws_messages: list[_ExtractedWsMessage]
    req_body_bytes: bytes | None = None
    resp_body_bytes: bytes | None = None


def _parse_content_type(content_type: str | None) -> tuple[str, str | None]:
    """Return `(mime_type_lower, charset_or_none)` from a Content-Type header."""
    if not content_type:
        return "", None
    parts = [p.strip() for p in content_type.split(";")]
    mime = parts[0].lower() if parts else ""
    charset: str | None = None
    for part in parts[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip().lower() == "charset":
                charset = v.strip().strip('"').strip("'")
                break
    return mime, charset


def _is_text_payload(content_type: str | None, data: bytes) -> tuple[bool, str]:
    """Determine whether a decoded payload should be stored as sanitized UTF-8 text."""
    mime, charset = _parse_content_type(content_type)
    resolved_charset = normalize_charset(charset)
    if mime:
        if mime.startswith("text/"):
            return True, resolved_charset
        if any(sub in mime for sub in _TEXT_MIME_SUBSTRINGS):
            return True, resolved_charset
        if mime.startswith(_BINARY_MIME_PREFIXES) or mime in _BINARY_MIME_EXACT:
            return False, resolved_charset
    # Fallback heuristic when Content-Type is absent or unrecognized
    sample = data[:1024]
    if b"\x00" in sample:
        return False, resolved_charset
    try:
        sample.decode("utf-8")
        return True, "utf-8"
    except UnicodeDecodeError:
        return False, resolved_charset


def _extract_body(
    side: str,
    raw_content: bytes | None,
    decoded_content: bytes | None,
    content_type: str | None,
    content_encoding: str | None,
) -> tuple[int, int, _ExtractedBody | None]:
    """Safely prepare a body for zlib-compressed storage in `bodies`."""
    raw_size = len(raw_content) if raw_content else 0
    if not decoded_content:
        return raw_size, 0, None

    is_text, charset = _is_text_payload(content_type, decoded_content)
    if is_text:
        # Sanitize with errors="replace" so unpaired UTF-16 surrogates never reach SQLite/JSON.
        clean_text = decoded_content.decode(charset, errors="replace")
        stored_bytes = clean_text.encode("utf-8")
    else:
        stored_bytes = decoded_content

    dec_size = len(stored_bytes)
    compressed = zlib.compress(stored_bytes, level=1)
    encoding_hint = sanitize_str(content_encoding) if content_encoding else None
    return (
        raw_size,
        dec_size,
        _ExtractedBody(
            side=side,
            encoding_hint=encoding_hint,
            is_text=is_text,
            size_dec=dec_size,
            blob_zlib=compressed,
        ),
    )


def _split_path_query(raw_path: str) -> tuple[str, str]:
    if "?" in raw_path:
        path, query = raw_path.split("?", 1)
        return sanitize_str(path), sanitize_str(query)
    return sanitize_str(raw_path), ""


def _short_error(msg: str) -> str:
    clean = " ".join(msg.split())
    if len(clean) <= 32:
        return clean
    return clean[:29] + "..."


def _extract_ws_messages(ws: Any) -> list[_ExtractedWsMessage]:
    """Extract WebSocket frames safely without accessing `.text` on binary frames."""
    raw_messages = getattr(ws, "messages", None) or []
    if not raw_messages:
        return []

    staged: list[tuple[int, float | None, bool, bool, bytes]] = []
    for frame_idx, msg in enumerate(raw_messages):
        is_text = bool(getattr(msg, "is_text", False))
        from_client = bool(getattr(msg, "from_client", False))
        ts_raw = getattr(msg, "timestamp", None)
        ts = float(ts_raw) if ts_raw is not None else None
        raw_content = getattr(msg, "content", None)
        raw_bytes = bytes(raw_content) if raw_content else b""

        if is_text:
            # Guard msg.text with msg.is_text so binary frames never raise AttributeError.
            try:
                clean_text = sanitize_str(msg.text)
            except UnicodeDecodeError:
                clean_text = raw_bytes.decode("utf-8", errors="replace")
            stored_bytes = clean_text.encode("utf-8")
        else:
            stored_bytes = raw_bytes

        staged.append((frame_idx, ts, from_client, is_text, stored_bytes))

    heartbeat_flags = detect_ws_heartbeats([(is_text, data) for _, _, _, is_text, data in staged])

    extracted: list[_ExtractedWsMessage] = []
    for (frame_idx, ts, from_client, is_text, stored_bytes), is_hb in zip(
        staged, heartbeat_flags, strict=True
    ):
        payload_zlib = zlib.compress(stored_bytes, level=1) if stored_bytes else None
        extracted.append(
            _ExtractedWsMessage(
                frame_idx=frame_idx,
                ts=ts,
                from_client=from_client,
                is_text=is_text,
                is_heartbeat=is_hb,
                size=len(stored_bytes),
                payload_zlib=payload_zlib,
            )
        )
    return extracted


def _extract_http_flow(flow: Any, file_seq: int) -> _ExtractedFlow:
    req = flow.request
    resp = flow.response
    ws = getattr(flow, "websocket", None)
    err = flow.error

    is_ws = ws is not None
    flow_type = "ws" if is_ws else "http"

    ts_start = float(flow.timestamp_start) if flow.timestamp_start is not None else 0.0
    ts_end: float | None = None
    if is_ws:
        ws_end = getattr(ws, "timestamp_end", None)
        ts_end = float(ws_end) if ws_end is not None else None
    elif resp is not None and resp.timestamp_end is not None:
        ts_end = float(resp.timestamp_end)
    elif req.timestamp_end is not None:
        ts_end = float(req.timestamp_end)

    method = sanitize_str(req.method)
    scheme = sanitize_str(req.scheme)
    pretty_host = sanitize_str(req.pretty_host)
    pretty_url = sanitize_str(req.pretty_url)
    path, query = _split_path_query(req.path)

    status_code = int(resp.status_code) if resp is not None else None
    error_msg = sanitize_str(err.msg) if err is not None and err.msg is not None else None

    headers: list[tuple[str, str, str]] = []
    req_ct: str | None = None
    req_ce: str | None = None
    for k, v in req.headers.items(multi=True):
        sk = sanitize_str(k)
        sv = sanitize_str(v)
        headers.append(("req", sk, sv))
        lk = sk.lower()
        if lk == "content-type" and req_ct is None:
            req_ct = sv
        elif lk == "content-encoding" and req_ce is None:
            req_ce = sv

    resp_ct: str | None = None
    resp_ce: str | None = None
    if resp is not None:
        for k, v in resp.headers.items(multi=True):
            sk = sanitize_str(k)
            sv = sanitize_str(v)
            headers.append(("resp", sk, sv))
            lk = sk.lower()
            if lk == "content-type" and resp_ct is None:
                resp_ct = sv
            elif lk == "content-encoding" and resp_ce is None:
                resp_ce = sv

    bodies: list[_ExtractedBody] = []
    req_dec_bytes = req.get_content(strict=False)
    _, req_size_dec, req_body = _extract_body(
        "req", req.raw_content, req_dec_bytes, req_ct, req_ce
    )
    if req_body is not None:
        bodies.append(req_body)

    resp_size_raw = 0
    resp_size_dec = 0
    resp_dec_bytes: bytes | None = None
    if resp is not None:
        resp_dec_bytes = resp.get_content(strict=False)
        resp_size_raw, resp_size_dec, resp_body = _extract_body(
            "resp", resp.raw_content, resp_dec_bytes, resp_ct, resp_ce
        )
        if resp_body is not None:
            bodies.append(resp_body)

    cookies: list[tuple[str, str, str, str, str]] = []
    for cname, cval in req.cookies.items(multi=True):
        cookies.append((pretty_host, sanitize_str(cname), sanitize_str(cval), "sent", "{}"))

    set_cookie_count = 0
    if resp is not None:
        for cname, (cval, cattrs) in resp.cookies.items(multi=True):
            set_cookie_count += 1
            attrs_dict: dict[str, Any] = {}
            for ak, av in cattrs.items(multi=True):
                attrs_dict[sanitize_str(ak)] = True if av is None else sanitize_str(av)
            cookies.append(
                (
                    pretty_host,
                    sanitize_str(cname),
                    sanitize_str(cval),
                    "set_cookie",
                    json.dumps(attrs_dict, ensure_ascii=False),
                )
            )

    tags: list[str] = []
    resp_mime, _ = _parse_content_type(resp_ct)
    req_mime, _ = _parse_content_type(req_ct)
    if "json" in resp_mime or (not resp_mime and "json" in req_mime):
        tags.append("JSON")
    elif "html" in resp_mime:
        tags.append("HTML")
    if "x-www-form-urlencoded" in req_mime or "multipart/form-data" in req_mime:
        tags.append("FORM")
    ws_messages: list[_ExtractedWsMessage] = []
    if is_ws:
        ws_messages = _extract_ws_messages(ws)
        tags.append(f"WS({len(ws_messages)}f)")
    if set_cookie_count == 1:
        tags.append("Set-Cookie")
    elif set_cookie_count > 1:
        tags.append(f"Set-Cookie×{set_cookie_count}")
    if error_msg:
        tags.append(f"ERR:{_short_error(error_msg)}")
    elif status_code is not None and status_code >= 400:
        tags.append(f"ERR:{status_code}")

    return _ExtractedFlow(
        file_seq=file_seq,
        mitm_uuid=sanitize_str(getattr(flow, "id", "")),
        flow_type=flow_type,
        ts_start=ts_start,
        ts_end=ts_end,
        method=method,
        scheme=scheme,
        pretty_host=pretty_host,
        path=path,
        query=query,
        pretty_url=pretty_url,
        status_code=status_code,
        error_msg=error_msg,
        req_content_type=req_ct,
        resp_content_type=resp_ct,
        req_size_dec=req_size_dec,
        resp_size_raw=resp_size_raw,
        resp_size_dec=resp_size_dec,
        feature_tags=tags,
        headers=headers,
        bodies=bodies,
        cookies=cookies,
        ws_messages=ws_messages,
        req_body_bytes=req_dec_bytes or None,
        resp_body_bytes=resp_dec_bytes or None,
    )


def _extract_tcp_or_other_flow(flow: Any, file_seq: int, *, is_tcp: bool) -> _ExtractedFlow:
    ts_start_raw = getattr(flow, "timestamp_start", None)
    if ts_start_raw is None:
        ts_start_raw = getattr(flow, "timestamp_created", None)
    ts_start = float(ts_start_raw) if ts_start_raw is not None else 0.0

    client_conn = getattr(flow, "client_conn", None)
    server_conn = getattr(flow, "server_conn", None)
    ts_end_raw = getattr(client_conn, "timestamp_end", None) if client_conn is not None else None
    ts_end = float(ts_end_raw) if ts_end_raw is not None else None

    sni = getattr(client_conn, "sni", None) if client_conn is not None else None
    server_addr = getattr(server_conn, "address", None) if server_conn is not None else None

    port_suffix = ""
    if server_addr and len(server_addr) >= 2 and server_addr[1] is not None:
        port_suffix = f":{server_addr[1]}"

    if sni:
        pretty_host = sanitize_str(sni)
    elif server_addr and len(server_addr) >= 1 and server_addr[0]:
        pretty_host = sanitize_str(str(server_addr[0]))
    else:
        pretty_host = "unknown"

    flow_type = "tcp" if is_tcp else "other"
    method = "TCP" if is_tcp else sanitize_str(type(flow).__name__.upper())
    scheme = "tcp" if is_tcp else flow_type
    pretty_url = f"{scheme}://{pretty_host}{port_suffix}"

    err = getattr(flow, "error", None)
    error_msg = sanitize_str(err.msg) if err is not None and err.msg is not None else None
    tags: list[str] = ["TCP"] if is_tcp else [flow_type.upper()]
    if error_msg:
        tags.append(f"ERR:{_short_error(error_msg)}")

    return _ExtractedFlow(
        file_seq=file_seq,
        mitm_uuid=sanitize_str(getattr(flow, "id", "")),
        flow_type=flow_type,
        ts_start=ts_start,
        ts_end=ts_end,
        method=method,
        scheme=scheme,
        pretty_host=pretty_host,
        path=port_suffix,
        query="",
        pretty_url=pretty_url,
        status_code=None,
        error_msg=error_msg,
        req_content_type=None,
        resp_content_type=None,
        req_size_dec=0,
        resp_size_raw=0,
        resp_size_dec=0,
        feature_tags=tags,
        headers=[],
        bodies=[],
        cookies=[],
        ws_messages=[],
    )


def build_index_db(
    capture_path: Path,
    db_path: Path,
    *,
    source_size: int,
    source_mtime_ns: int,
    source_hash: str,
) -> IndexBuildStats:
    """Stream a `.mitm` Capture via mitmproxy FlowReader and populate a SQLite Index."""
    if not capture_path.is_file():
        raise CaptureNotFoundError(f"Capture file not found: {capture_path}")

    t0 = time.perf_counter()

    # Lazy import: mitmproxy is ONLY imported during cold Index builds, never on warm queries.
    from mitmproxy.exceptions import FlowReadException
    from mitmproxy.http import HTTPFlow
    from mitmproxy.io import FlowReader
    from mitmproxy.tcp import TCPFlow

    extracted: list[_ExtractedFlow] = []
    try:
        with capture_path.open("rb") as fh:
            reader = FlowReader(fh)
            for file_seq, flow in enumerate(reader.stream()):
                if isinstance(flow, HTTPFlow):
                    extracted.append(_extract_http_flow(flow, file_seq))
                elif isinstance(flow, TCPFlow):
                    extracted.append(_extract_tcp_or_other_flow(flow, file_seq, is_tcp=True))
                else:
                    extracted.append(_extract_tcp_or_other_flow(flow, file_seq, is_tcp=False))
    except FlowReadException as exc:
        raise CaptureReadError(f"Failed to parse capture '{capture_path}': {exc}") from exc
    except OSError as exc:
        raise CaptureReadError(f"Failed to read capture '{capture_path}': {exc}") from exc

    # Stable chronological 1-based Flow IDs sorted by (timestamp_start, file_seq).
    extracted.sort(key=lambda item: (item.ts_start, item.file_seq))

    classification_inputs = [
        FlowClassificationInput(
            flow_id=flow_id,
            flow_type=item.flow_type,
            ts_start=item.ts_start,
            method=item.method,
            scheme=item.scheme,
            pretty_host=item.pretty_host,
            path=item.path,
            query=item.query,
            pretty_url=item.pretty_url,
            status_code=item.status_code,
            error_msg=item.error_msg,
            req_content_type=item.req_content_type,
            resp_content_type=item.resp_content_type,
            req_size_dec=item.req_size_dec,
            resp_size_dec=item.resp_size_dec,
            req_body_bytes=item.req_body_bytes,
            resp_body_bytes=item.resp_body_bytes,
            resp_headers=tuple((hname, hval) for side, hname, hval in item.headers if side == "resp"),
        )
        for flow_id, item in enumerate(extracted, start=1)
    ]
    classifications = classify_flows(classification_inputs)

    if extracted:
        capture_span_s = max(0.0, extracted[-1].ts_start - extracted[0].ts_start)
    else:
        capture_span_s = 0.0

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("PRAGMA journal_mode = MEMORY")
        conn.execute("PRAGMA temp_store = MEMORY")
        init_schema(conn)

        flow_rows: list[tuple[Any, ...]] = []
        header_rows: list[tuple[Any, ...]] = []
        body_rows: list[tuple[Any, ...]] = []
        cookie_rows: list[tuple[Any, ...]] = []
        ws_rows: list[tuple[Any, ...]] = []

        for flow_id, (item, cls) in enumerate(zip(extracted, classifications), start=1):
            tags = list(item.feature_tags)
            if cls.html_form_count > 0:
                tags = [
                    f"HTML(form×{cls.html_form_count})" if t == "HTML" else t
                    for t in tags
                ]
            if cls.noise_reason == "polling" and "polling" not in tags:
                tags.append("polling")
            flow_rows.append(
                (
                    flow_id,
                    item.file_seq,
                    item.mitm_uuid,
                    item.flow_type,
                    item.ts_start,
                    item.ts_end,
                    item.method,
                    item.scheme,
                    item.pretty_host,
                    item.path,
                    item.query,
                    item.pretty_url,
                    item.status_code,
                    item.error_msg,
                    item.req_content_type,
                    item.resp_content_type,
                    item.req_size_dec,
                    item.resp_size_raw,
                    item.resp_size_dec,
                    1 if cls.is_noise else 0,
                    cls.noise_reason,
                    cls.fingerprint,
                    cls.redirect_parent_id,
                    json.dumps(tags, ensure_ascii=False),
                )
            )
            for side, hname, hval in item.headers:
                header_rows.append((flow_id, side, hname, hval))
            for body in item.bodies:
                body_rows.append(
                    (
                        flow_id,
                        body.side,
                        body.encoding_hint,
                        1 if body.is_text else 0,
                        body.size_dec,
                        body.blob_zlib,
                    )
                )
            for host, cname, cval, event_type, attrs_json in item.cookies:
                cookie_rows.append((flow_id, host, cname, cval, event_type, attrs_json))
            for wm in item.ws_messages:
                ws_rows.append(
                    (
                        flow_id,
                        wm.frame_idx,
                        wm.ts,
                        1 if wm.from_client else 0,
                        1 if wm.is_text else 0,
                        1 if wm.is_heartbeat else 0,
                        wm.size,
                        wm.payload_zlib,
                    )
                )

        with conn:
            conn.execute(
                "INSERT INTO meta ("
                "schema_version, source_path, source_size, source_mtime_ns, "
                "source_hash, capture_span_s, total_flows, created_at"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    SCHEMA_VERSION,
                    str(capture_path.resolve()),
                    source_size,
                    source_mtime_ns,
                    source_hash,
                    capture_span_s,
                    len(extracted),
                    time.time(),
                ),
            )
            if flow_rows:
                conn.executemany(
                    "INSERT INTO flows ("
                    "id, file_seq, mitm_uuid, flow_type, ts_start, ts_end, "
                    "method, scheme, pretty_host, path, query, pretty_url, "
                    "status_code, error_msg, req_content_type, resp_content_type, "
                    "req_size_dec, resp_size_raw, resp_size_dec, is_noise, "
                    "noise_reason, fingerprint, redirect_parent_id, feature_tags_json"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    flow_rows,
                )
            if header_rows:
                conn.executemany(
                    "INSERT INTO headers (flow_id, side, name, value) VALUES (?, ?, ?, ?)",
                    header_rows,
                )
            if body_rows:
                conn.executemany(
                    "INSERT INTO bodies (flow_id, side, encoding_hint, is_text, size_dec, blob_zlib) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    body_rows,
                )
            if cookie_rows:
                conn.executemany(
                    "INSERT INTO cookies (flow_id, host, name, value, event_type, attrs_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    cookie_rows,
                )
            if ws_rows:
                conn.executemany(
                    "INSERT INTO ws_messages ("
                    "flow_id, frame_idx, ts, from_client, is_text, is_heartbeat, size, payload_zlib"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    ws_rows,
                )
    finally:
        conn.close()

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return IndexBuildStats(
        total_flows=len(extracted),
        capture_span_s=capture_span_s,
        elapsed_ms=elapsed_ms,
    )
