"""Streaming .mitm Capture indexer (lazy mitmproxy import only during build)."""

from __future__ import annotations

import base64
import json
import re
import sqlite3
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mitm_inspect.auto_decode import (
    DecodedBlob,
    decode_form_urlencoded,
    decode_header_value,
    decode_multipart_bytes,
    decode_multipart_items,
    decode_url_components,
    decode_value,
)
from mitm_inspect.classifier import FlowClassificationInput, classify_flows
from mitm_inspect.error_info import derive_error_category, extract_connection_metadata
from mitm_inspect.errors import CaptureNotFoundError, CaptureReadError
from mitm_inspect.html_extract import extract_html
from mitm_inspect.schema import (
    FTS_NOISE_BODY_MAX_BYTES,
    SCHEMA_VERSION,
    init_schema,
    normalize_charset,
    sanitize_str,
)
from mitm_inspect.ws import detect_ws_heartbeats, extract_ws_searchable_text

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
    clean_text: str | None = None


@dataclass
class _ExtractedWsMessage:
    frame_idx: int
    ts: float | None
    from_client: bool
    is_text: bool
    is_heartbeat: bool
    size: int
    payload_zlib: bytes | None
    searchable_text: str | None = None


@dataclass
class _ExtractedArtifactRow:
    side: str
    kind: str
    locator: str
    decoded_text: str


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
    req_size_raw: int
    req_size_dec: int
    resp_size_raw: int
    resp_size_dec: int
    feature_tags: list[str]
    headers: list[tuple[str, str, str]]  # (side, name, value)
    bodies: list[_ExtractedBody]
    cookies: list[tuple[str, str, str, str, str]]  # (host, name, value, event_type, attrs_json)
    ws_messages: list[_ExtractedWsMessage]
    artifacts: list[_ExtractedArtifactRow]
    req_body_bytes: bytes | None = None
    resp_body_bytes: bytes | None = None
    pending_html_resp_text: str | None = None
    error_category: str | None = None
    conn_json: str | None = None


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
) -> tuple[int, int, _ExtractedBody | None, str | None]:
    """Safely prepare a body for zlib-compressed storage in `bodies`."""
    raw_size = len(raw_content) if raw_content else 0
    if not decoded_content:
        return raw_size, 0, None, None

    is_text, charset = _is_text_payload(content_type, decoded_content)
    clean_text: str | None = None
    if is_text:
        if charset == "utf-8":
            try:
                clean_text = decoded_content.decode("utf-8")
                stored_bytes = decoded_content
            except UnicodeDecodeError:
                # Sanitize with errors="replace" so unpaired UTF-16 surrogates never reach SQLite/JSON.
                clean_text = decoded_content.decode("utf-8", errors="replace")
                stored_bytes = clean_text.encode("utf-8")
        else:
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
            clean_text=clean_text,
        ),
        clean_text,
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
        searchable = (
            extract_ws_searchable_text(stored_bytes, is_text=is_text)
            if (not is_hb and stored_bytes)
            else None
        )
        extracted.append(
            _ExtractedWsMessage(
                frame_idx=frame_idx,
                ts=ts,
                from_client=from_client,
                is_text=is_text,
                is_heartbeat=is_hb,
                size=len(stored_bytes),
                payload_zlib=payload_zlib,
                searchable_text=searchable,
            )
        )
    return extracted


_LARGE_JSON_ARTIFACT_THRESHOLD = 8192
_HTML_TAG_SCAN_RE = re.compile(
    r"<(?:!doctype\b|html\b|head\b|body\b|form\b|input\b|script\b|div\b|table\b|iframe\b)",
    re.IGNORECASE,
)
_LARGE_JSON_B64_HTML_PREFIXES = tuple(
    base64.urlsafe_b64encode(tag).decode("ascii")[:6]
    for tag in (
        b"<form",
        b"<html",
        b"<head",
        b"<body",
        b"<input",
        b"<script",
        b"<div",
        b"<table",
        b"<iframe",
        b"<!DOCTYPE",
        b"<!doctype",
        b"<FORM",
        b"<HTML",
        b"<HEAD",
        b"<BODY",
        b"<INPUT",
        b"<SCRIPT",
        b"<DIV",
        b"<TABLE",
        b"<IFRAME",
    )
)
_LARGE_JSON_B64_ARRAY_PREFIXES = ("W3", "W2", "Wy", "Wz", "Ww", "W1")
_LARGE_JSON_B64_SCAN_RE = re.compile(
    "|".join(
        re.escape(prefix)
        for prefix in (*_LARGE_JSON_B64_HTML_PREFIXES, *_LARGE_JSON_B64_ARRAY_PREFIXES)
    )
)


def _json_text_may_contain_artifacts(text: str) -> bool:
    """Fast pre-check before parsing large JSON bodies for embedded HTML or encoded blobs."""
    if (
        "eyJ" in text  # Base64 JSON object (`{"`)
        or "H4sI" in text  # Base64url(gzip)
        or "%7B" in text
        or "%7b" in text
        or "%5B" in text
        or "%5b" in text
        or "%3C" in text
        or "%3c" in text
    ):
        return True
    if _LARGE_JSON_B64_SCAN_RE.search(text) is not None:
        return True
    return _HTML_TAG_SCAN_RE.search(text) is not None


def _collect_json_body_artifacts(
    side: str,
    text: str,
    artifacts: list[_ExtractedArtifactRow],
    decode_memo: dict[str, DecodedBlob | None],
) -> None:
    stripped = text.lstrip()
    if not stripped or stripped[0] not in "{[":
        return
    if len(text) > _LARGE_JSON_ARTIFACT_THRESHOLD and not _json_text_may_contain_artifacts(text):
        return
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return

    found_blobs = 0
    found_html = 0

    def _inspect_str(val: str, child_path: str) -> None:
        nonlocal found_blobs, found_html
        if len(val) < 16:
            return
        if "<" in val and ">" in val and found_html < 16:
            if _HTML_TAG_SCAN_RE.search(val):
                ext = extract_html(
                    val,
                    source_path=child_path,
                    provenance_tag="[html-in-json]",
                )
                if ext.has_artifacts:
                    found_html += 1
                    for idx, form in enumerate(ext.forms):
                        artifacts.append(
                            _ExtractedArtifactRow(
                                side=side,
                                kind="html_form",
                                locator=f"json:{child_path}#form[{idx}]",
                                decoded_text=json.dumps(
                                    form.to_dict(), ensure_ascii=False, separators=(",", ":")
                                ),
                            )
                        )
                    for idx, inp in enumerate(ext.standalone_inputs):
                        if not (inp.is_hidden or inp.decoded is not None):
                            continue
                        loc = f"input.{inp.name}" if inp.name else f"input[{idx}]"
                        artifacts.append(
                            _ExtractedArtifactRow(
                                side=side,
                                kind="html_input",
                                locator=f"json:{child_path}#{loc}",
                                decoded_text=json.dumps(
                                    inp.to_dict(), ensure_ascii=False, separators=(",", ":")
                                ),
                            )
                        )
                    for state in ext.js_states:
                        artifacts.append(
                            _ExtractedArtifactRow(
                                side=side,
                                kind="js_state",
                                locator=f"json:{child_path}#{state.name}",
                                decoded_text=json.dumps(
                                    state.to_dict(), ensure_ascii=False, separators=(",", ":")
                                ),
                            )
                        )
                    for redir in ext.js_redirects:
                        artifacts.append(
                            _ExtractedArtifactRow(
                                side=side,
                                kind="js_redirect",
                                locator=f"json:{child_path}#{redir.expression}",
                                decoded_text=json.dumps(
                                    redir.to_dict(), ensure_ascii=False, separators=(",", ":")
                                ),
                            )
                        )
                    return

        if found_blobs >= 32:
            return
        blob = decode_memo.get(val)
        if blob is None and val not in decode_memo:
            blob = decode_value(val, in_json=False)
            decode_memo[val] = blob
        if blob is not None:
            found_blobs += 1
            artifacts.append(
                _ExtractedArtifactRow(
                    side=side,
                    kind="decoded_blob",
                    locator=f"json:{child_path}",
                    decoded_text=json.dumps(blob.to_dict(), ensure_ascii=False, separators=(",", ":")),
                )
            )

    def _walk(obj: Any, path: str, depth: int) -> None:
        if depth > 8 or (found_blobs >= 32 and found_html >= 16):
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, str):
                    if len(v) < 16:
                        continue
                    ks = str(k)
                    seg = f'["{ks}"]' if ("." in ks or "[" in ks or " " in ks) else f".{ks}"
                    _inspect_str(v, f"{path}{seg}")
                elif isinstance(v, (dict, list)):
                    ks = str(k)
                    seg = f'["{ks}"]' if ("." in ks or "[" in ks or " " in ks) else f".{ks}"
                    _walk(v, f"{path}{seg}", depth + 1)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj[:50]):
                if isinstance(item, str):
                    if len(item) < 16:
                        continue
                    _inspect_str(item, f"{path}[{idx}]")
                elif isinstance(item, (dict, list)):
                    _walk(item, f"{path}[{idx}]", depth + 1)

    _walk(parsed, "", 0)


def _collect_html_body_artifacts(
    side: str,
    text: str,
    artifacts: list[_ExtractedArtifactRow],
    html_memo: dict[str, list[tuple[str, str, str]]],
    script_memo: dict[str, Any],
) -> None:
    cached = html_memo.get(text)
    if cached is not None:
        for kind, locator, decoded_text in cached:
            artifacts.append(
                _ExtractedArtifactRow(
                    side=side,
                    kind=kind,
                    locator=locator,
                    decoded_text=decoded_text,
                )
            )
        return

    ext = extract_html(text, script_memo=script_memo)
    rows: list[tuple[str, str, str]] = []
    meta_obj = {
        "title": ext.title,
        "raw_bytes": ext.raw_bytes,
        "skipped_templates": {
            "count": ext.skipped_templates_count,
            "bytes": ext.skipped_templates_bytes,
            "ratio": round(ext.skipped_templates_ratio, 4),
        },
        "scripts": {
            "total": ext.scripts_total,
            "inline": ext.scripts_inline,
            "external": ext.scripts_external,
        },
    }
    rows.append(
        (
            "html_meta",
            "document",
            json.dumps(meta_obj, ensure_ascii=False, separators=(",", ":")),
        )
    )
    for idx, form in enumerate(ext.forms):
        rows.append(
            (
                "html_form",
                f"form[{idx}]",
                json.dumps(form.to_dict(), ensure_ascii=False, separators=(",", ":")),
            )
        )
    for idx, inp in enumerate(ext.standalone_inputs):
        if inp.is_hidden or inp.decoded is not None:
            loc = f"input.{inp.name}" if inp.name else f"input[{idx}]"
            rows.append(
                (
                    "html_input",
                    loc,
                    json.dumps(inp.to_dict(), ensure_ascii=False, separators=(",", ":")),
                )
            )
    for state in ext.js_states:
        rows.append(
            (
                "js_state",
                state.name,
                json.dumps(state.to_dict(), ensure_ascii=False, separators=(",", ":")),
            )
        )
    for redir in ext.js_redirects:
        rows.append(
            (
                "js_redirect",
                redir.expression,
                json.dumps(redir.to_dict(), ensure_ascii=False, separators=(",", ":")),
            )
        )

    html_memo[text] = rows
    for kind, locator, decoded_text in rows:
        artifacts.append(
            _ExtractedArtifactRow(
                side=side,
                kind=kind,
                locator=locator,
                decoded_text=decoded_text,
            )
        )


def _extract_http_flow(
    flow: Any,
    file_seq: int,
    decode_memo: dict[str, DecodedBlob | None],
    cookie_hdr_memo: dict[tuple[str, ...], list[tuple[str, str]]],
) -> _ExtractedFlow:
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
    req_size_raw, req_size_dec, req_body, req_text = _extract_body(
        "req", req.raw_content, req_dec_bytes, req_ct, req_ce
    )
    if req_body is not None:
        bodies.append(req_body)

    resp_size_raw = 0
    resp_size_dec = 0
    resp_text: str | None = None
    resp_dec_bytes: bytes | None = None
    if resp is not None:
        resp_dec_bytes = resp.get_content(strict=False)
        resp_size_raw, resp_size_dec, resp_body, resp_text = _extract_body(
            "resp", resp.raw_content, resp_dec_bytes, resp_ct, resp_ce
        )
        if resp_body is not None:
            bodies.append(resp_body)

    cookies: list[tuple[str, str, str, str, str]] = []
    raw_cookie_hdrs = tuple(req.headers.get_all("cookie"))
    if raw_cookie_hdrs:
        parsed_req_cookies = cookie_hdr_memo.get(raw_cookie_hdrs)
        if parsed_req_cookies is None:
            parsed_req_cookies = [
                (sanitize_str(cname), sanitize_str(cval))
                for cname, cval in req.cookies.items(multi=True)
            ]
            cookie_hdr_memo[raw_cookie_hdrs] = parsed_req_cookies
        for cname, cval in parsed_req_cookies:
            cookies.append((pretty_host, cname, cval, "sent", "{}"))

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

    artifacts: list[_ExtractedArtifactRow] = []

    # 1. URL path segments & query parameters auto-decoding
    for loc, blob in decode_url_components(path, query):
        artifacts.append(
            _ExtractedArtifactRow(
                side="req",
                kind="decoded_blob",
                locator=loc,
                decoded_text=json.dumps(blob.to_dict(), ensure_ascii=False, separators=(",", ":")),
            )
        )

    # 2. Headers auto-decoding (skip Cookie / Set-Cookie handled per-cookie below)
    for side, hname, hval in headers:
        hl = hname.lower()
        if hl in ("cookie", "set-cookie") or len(hval) < 16:
            continue
        cache_key = f"{hl}:{hval}"
        blob = decode_memo.get(cache_key)
        if blob is None and cache_key not in decode_memo:
            blob = decode_header_value(hname, hval)
            decode_memo[cache_key] = blob
        if blob is not None:
            artifacts.append(
                _ExtractedArtifactRow(
                    side=side,
                    kind="decoded_blob",
                    locator=f"header.{hl}",
                    decoded_text=json.dumps(blob.to_dict(), ensure_ascii=False, separators=(",", ":")),
                )
            )

    # 3. Cookies auto-decoding (e.g. JWT cookies like afd_azwaf_jsclearance)
    for _, cname, cval, event_type, _ in cookies:
        if len(cval) < 16:
            continue
        blob = decode_memo.get(cval)
        if blob is None and cval not in decode_memo:
            blob = decode_value(cval)
            decode_memo[cval] = blob
        if blob is not None:
            c_side = "resp" if event_type == "set_cookie" else "req"
            artifacts.append(
                _ExtractedArtifactRow(
                    side=c_side,
                    kind="decoded_blob",
                    locator=f"cookie.{cname}",
                    decoded_text=json.dumps(blob.to_dict(), ensure_ascii=False, separators=(",", ":")),
                )
            )

    # 4. Request body artifacts (form-urlencoded, multipart/form-data, JSON)
    if "x-www-form-urlencoded" in req_mime and req_text:
        for field in decode_form_urlencoded(req_text):
            if field.decoded is not None:
                artifacts.append(
                    _ExtractedArtifactRow(
                        side="req",
                        kind="decoded_blob",
                        locator=f"form.{field.name}",
                        decoded_text=json.dumps(
                            field.decoded.to_dict(), ensure_ascii=False, separators=(",", ":")
                        ),
                    )
                )
    elif "multipart/form-data" in req_mime and req_dec_bytes:
        mp_fields = []
        try:
            mitm_mp = list(req.multipart_form.items(multi=True))
            if mitm_mp:
                mp_fields = decode_multipart_items(mitm_mp)
        except Exception:
            mp_fields = []
        if not mp_fields:
            mp_fields = decode_multipart_bytes(req_dec_bytes, req_ct)
        for field in mp_fields:
            if field.decoded is not None:
                artifacts.append(
                    _ExtractedArtifactRow(
                        side="req",
                        kind="decoded_blob",
                        locator=f"multipart.{field.name}",
                        decoded_text=json.dumps(
                            field.decoded.to_dict(), ensure_ascii=False, separators=(",", ":")
                        ),
                    )
                )
    elif req_text and ("json" in req_mime or req_text.lstrip().startswith(("{", "["))):
        _collect_json_body_artifacts("req", req_text, artifacts, decode_memo)

    # 5. Response body artifacts (JSON / HTML-in-JSON now; full HTML deferred until after noise classification)
    pending_html_resp_text: str | None = None
    if resp_text:
        resp_head = resp_text.lstrip()[:64].lower()
        if "html" in resp_mime or resp_head.startswith(("<!doctype html", "<html", "<form")):
            pending_html_resp_text = resp_text
        elif "json" in resp_mime or resp_head.startswith(("{", "[")):
            _collect_json_body_artifacts("resp", resp_text, artifacts, decode_memo)

    conn_meta = extract_connection_metadata(
        getattr(flow, "client_conn", None),
        getattr(flow, "server_conn", None),
        is_replay=getattr(flow, "is_replay", None),
    )
    error_category = derive_error_category(error_msg, conn_meta, scheme=scheme)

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
        req_size_raw=req_size_raw,
        req_size_dec=req_size_dec,
        resp_size_raw=resp_size_raw,
        resp_size_dec=resp_size_dec,
        feature_tags=tags,
        headers=headers,
        bodies=bodies,
        cookies=cookies,
        ws_messages=ws_messages,
        artifacts=artifacts,
        req_body_bytes=req_dec_bytes or None,
        resp_body_bytes=resp_dec_bytes or None,
        pending_html_resp_text=pending_html_resp_text,
        error_category=error_category,
        conn_json=json.dumps(conn_meta, ensure_ascii=False, separators=(",", ":")),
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

    conn_meta = extract_connection_metadata(
        client_conn,
        server_conn,
        is_replay=getattr(flow, "is_replay", None),
    )
    error_category = derive_error_category(error_msg, conn_meta, scheme=scheme)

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
        req_size_raw=0,
        req_size_dec=0,
        resp_size_raw=0,
        resp_size_dec=0,
        feature_tags=tags,
        headers=[],
        bodies=[],
        cookies=[],
        ws_messages=[],
        artifacts=[],
        error_category=error_category,
        conn_json=json.dumps(conn_meta, ensure_ascii=False, separators=(",", ":")),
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
    decode_memo: dict[str, DecodedBlob | None] = {}
    html_memo: dict[str, list[tuple[str, str, str]]] = {}
    script_memo: dict[str, Any] = {}
    cookie_hdr_memo: dict[tuple[str, ...], list[tuple[str, str]]] = {}
    try:
        with capture_path.open("rb") as fh:
            reader = FlowReader(fh)
            for file_seq, flow in enumerate(reader.stream()):
                if isinstance(flow, HTTPFlow):
                    extracted.append(
                        _extract_http_flow(flow, file_seq, decode_memo, cookie_hdr_memo)
                    )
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
        seen_client_conns: dict[str, int] = {}
        seen_server_conns: dict[str, int] = {}
        header_rows: list[tuple[Any, ...]] = []
        body_rows: list[tuple[Any, ...]] = []
        cookie_rows: list[tuple[Any, ...]] = []
        ws_rows: list[tuple[Any, ...]] = []
        artifact_rows: list[tuple[Any, ...]] = []
        fts_rows: list[tuple[Any, ...]] = []

        for flow_id, (item, cls) in enumerate(zip(extracted, classifications), start=1):
            if item.pending_html_resp_text and cls.noise_reason != "soft-404":
                _collect_html_body_artifacts(
                    "resp",
                    item.pending_html_resp_text,
                    item.artifacts,
                    html_memo,
                    script_memo,
                )
            tags = list(item.feature_tags)
            html_form_count = sum(
                1
                for art in item.artifacts
                if art.kind == "html_form"
                and art.side == "resp"
                and not art.locator.startswith("json:")
            )
            if html_form_count > 0:
                tags = [
                    f"HTML(form×{html_form_count})" if t == "HTML" else t
                    for t in tags
                ]
            if cls.noise_reason == "polling" and "polling" not in tags:
                tags.append("polling")
            conn_json_out = item.conn_json
            if item.conn_json:
                try:
                    conn_meta_out = json.loads(item.conn_json)
                except (TypeError, ValueError):
                    conn_meta_out = None
                if isinstance(conn_meta_out, dict):
                    for side_name, registry in (
                        ("client", seen_client_conns),
                        ("server", seen_server_conns),
                    ):
                        side_meta = conn_meta_out.get(side_name)
                        if not isinstance(side_meta, dict):
                            continue
                        conn_id = side_meta.get("id")
                        if not conn_id:
                            continue
                        first_flow_id = registry.setdefault(str(conn_id), flow_id)
                        side_meta["first_flow_id"] = first_flow_id
                    conn_json_out = json.dumps(
                        conn_meta_out, ensure_ascii=False, separators=(",", ":")
                    )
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
                    item.req_size_raw,
                    item.req_size_dec,
                    item.resp_size_raw,
                    item.resp_size_dec,
                    1 if cls.is_noise else 0,
                    cls.noise_reason,
                    cls.fingerprint,
                    cls.request_fingerprint,
                    cls.redirect_parent_id,
                    json.dumps(tags, ensure_ascii=False),
                    item.error_category,
                    conn_json_out,
                )
            )
            if item.pretty_url:
                fts_rows.append((flow_id, "req", "url", "url", item.pretty_url))

            req_hdr_lines: list[str] = []
            resp_hdr_lines: list[str] = []
            for side, hname, hval in item.headers:
                header_rows.append((flow_id, side, hname, hval))
                if side == "req":
                    req_hdr_lines.append(f"{hname}: {hval}")
                else:
                    resp_hdr_lines.append(f"{hname}: {hval}")
            if req_hdr_lines:
                fts_rows.append((flow_id, "req", "header", "headers", "\n".join(req_hdr_lines)))
            if resp_hdr_lines:
                fts_rows.append((flow_id, "resp", "header", "headers", "\n".join(resp_hdr_lines)))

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
                if body.is_text and body.clean_text:
                    if not cls.is_noise or body.size_dec <= FTS_NOISE_BODY_MAX_BYTES:
                        fts_rows.append((flow_id, body.side, "body", "body", body.clean_text))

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
                if not wm.is_heartbeat and wm.searchable_text:
                    ws_side = "req" if wm.from_client else "resp"
                    fts_rows.append(
                        (flow_id, ws_side, "ws", f"ws[{wm.frame_idx}]", wm.searchable_text)
                    )

            for art in item.artifacts:
                artifact_rows.append((flow_id, art.side, art.kind, art.locator, art.decoded_text))
                if art.kind != "html_meta" and art.decoded_text:
                    fts_rows.append(
                        (flow_id, art.side, "artifact", f"{art.kind}:{art.locator}", art.decoded_text)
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
                    "req_size_raw, req_size_dec, resp_size_raw, resp_size_dec, is_noise, "
                    "noise_reason, fingerprint, request_fingerprint, redirect_parent_id, feature_tags_json, "
                    "error_category, conn_json"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
            if artifact_rows:
                conn.executemany(
                    "INSERT INTO extracted_artifacts ("
                    "flow_id, side, kind, locator, decoded_text"
                    ") VALUES (?, ?, ?, ?, ?)",
                    artifact_rows,
                )
            if fts_rows:
                conn.executemany(
                    "INSERT INTO search_fts ("
                    "flow_id, side, kind, locator, content"
                    ") VALUES (?, ?, ?, ?, ?)",
                    fts_rows,
                )
    finally:
        conn.close()

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return IndexBuildStats(
        total_flows=len(extracted),
        capture_span_s=capture_span_s,
        elapsed_ms=elapsed_ms,
    )
