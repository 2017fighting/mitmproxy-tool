"""Single-Flow inspection (`show`), surgical body drilling (`body`), and raw export."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

from mitm_inspect.auto_decode import decode_form_urlencoded, decode_multipart_bytes
from mitm_inspect.error_info import derive_error_category, derive_failure_stage
from mitm_inspect.errors import (
    FlowNotFoundError,
    MitmInspectError,
    PathResolutionError,
    UsageError,
)
from mitm_inspect.html_extract import extract_html
from mitm_inspect.overview import format_bytes
from mitm_inspect.path_drill import format_path_prefix, resolve_path
from mitm_inspect.schema import BodyRecord, ExtractedArtifact, read_artifacts, read_body
from mitm_inspect.skeleton import (
    BinaryPreview,
    DEFAULT_BUDGET_BYTES,
    DEFAULT_INLINE_BODY_LIMIT,
    DISCRIMINATOR_KEYS,
    SkeletonResult,
    build_binary_preview,
    build_form_skeleton,
    build_html_skeleton,
    build_json_skeleton,
    cap_string_value,
    fit_lines_preserving_ends,
)

_REQ_BOILERPLATE_EXACT = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-length",
        "dnt",
        "host",
        "keep-alive",
        "pragma",
        "priority",
        "te",
        "upgrade-insecure-requests",
        "user-agent",
    }
)
_REQ_BOILERPLATE_PREFIXES = ("sec-ch-ua", "sec-fetch-")

_RESP_BOILERPLATE_EXACT = frozenset(
    {
        "accept-ranges",
        "access-control-max-age",
        "age",
        "alt-svc",
        "cache-control",
        "cf-cache-status",
        "cf-ray",
        "connection",
        "content-length",
        "content-security-policy",
        "date",
        "etag",
        "expires",
        "keep-alive",
        "last-modified",
        "nel",
        "pragma",
        "referrer-policy",
        "report-to",
        "server",
        "server-timing",
        "strict-transport-security",
        "vary",
        "via",
        "x-azure-ref",
        "x-blueprint-origin",
        "x-cache",
        "x-content-type-options",
        "x-frame-options",
        "x-powered-by",
        "x-request-id",
        "x-xss-protection",
    }
)
_RESP_BOILERPLATE_PREFIXES = ("access-control-allow-", "access-control-expose-")


@dataclass(frozen=True)
class FlowInfo:
    """Loaded metadata for a single Flow from the SQLite Index."""

    id: int
    mitm_uuid: str
    flow_type: str
    ts_start: float
    ts_end: float | None
    ts_rel_s: float
    duration_ms: float | None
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
    feature_tags: tuple[str, ...]
    error_category: str | None = None
    connection: dict[str, Any] | None = None


@dataclass(frozen=True)
class HeaderSummary:
    """Filtered or raw headers for one side of a Flow."""

    shown: tuple[tuple[str, str], ...]
    hidden_count: int
    total_count: int


@dataclass(frozen=True)
class BodyView:
    """Rendered body view (full, skeleton, binary, truncated, keys, html, or empty)."""

    side: str
    mode: str  # "empty" | "full" | "skeleton" | "binary" | "truncated" | "keys" | "html"
    content_type: str | None
    encoding_hint: str | None
    is_text: bool
    size_dec: int
    text: str
    value: Any = None
    skeleton: SkeletonResult | None = None
    binary_preview: BinaryPreview | None = None
    html_extraction: dict[str, Any] | None = None
    schema_tree: dict[str, Any] | None = None
    hints: tuple[str, ...] = ()
    downgraded: bool = False


@dataclass(frozen=True)
class ShowReport:
    """Structured result of `mitm-inspect show`."""

    flow: FlowInfo
    req_headers: HeaderSummary
    resp_headers: HeaderSummary
    req_body: BodyView
    resp_body: BodyView
    all_headers: bool
    max_bytes: int
    extracted_artifacts: tuple[dict[str, Any], ...] = ()
    extracted_summary_lines: tuple[str, ...] = ()
    extra_hints: tuple[str, ...] = ()


@dataclass(frozen=True)
class BodyReport:
    """Structured result of `mitm-inspect body`."""

    flow: FlowInfo
    side: str
    path: str | None
    view: BodyView
    keys_entries: tuple[dict[str, Any], ...] | None = None
    raw_mode: bool = False
    max_bytes: int = DEFAULT_BUDGET_BYTES
    target_bytes: int = 0


def load_flow_info(conn: sqlite3.Connection, flow_id: int) -> FlowInfo:
    """Load one Flow's metadata row or raise `FlowNotFoundError`."""
    row = conn.execute(
        """
        SELECT
            id, mitm_uuid, flow_type, ts_start, ts_end, method, scheme,
            pretty_host, path, query, pretty_url, status_code, error_msg,
            req_content_type, resp_content_type, req_size_raw, req_size_dec,
            resp_size_raw, resp_size_dec, feature_tags_json, error_category, conn_json
        FROM flows
        WHERE id = ?
        """,
        (flow_id,),
    ).fetchone()
    if row is None:
        total = int(conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0])
        raise FlowNotFoundError(
            f"Flow #{flow_id} not found (capture has {total} flows; valid range 1..{total})"
            if total > 0
            else f"Flow #{flow_id} not found (capture has 0 flows)"
        )

    base_row = conn.execute("SELECT MIN(ts_start) AS min_ts FROM flows").fetchone()
    base_ts = float(base_row["min_ts"]) if base_row and base_row["min_ts"] is not None else 0.0
    ts_start = float(row["ts_start"])
    ts_end = float(row["ts_end"]) if row["ts_end"] is not None else None
    duration_ms = round((ts_end - ts_start) * 1000.0, 1) if ts_end is not None else None
    tags = tuple(json.loads(row["feature_tags_json"] or "[]"))
    connection: dict[str, Any] | None = None
    raw_conn = row["conn_json"]
    if raw_conn:
        try:
            parsed_conn = json.loads(raw_conn)
            if isinstance(parsed_conn, dict) and parsed_conn:
                connection = parsed_conn
        except (json.JSONDecodeError, ValueError):
            connection = None

    return FlowInfo(
        id=int(row["id"]),
        mitm_uuid=str(row["mitm_uuid"]),
        flow_type=str(row["flow_type"]),
        ts_start=ts_start,
        ts_end=ts_end,
        ts_rel_s=round(max(0.0, ts_start - base_ts), 3),
        duration_ms=duration_ms,
        method=str(row["method"]),
        scheme=str(row["scheme"]),
        pretty_host=str(row["pretty_host"]),
        path=str(row["path"]),
        query=str(row["query"]),
        pretty_url=str(row["pretty_url"]),
        status_code=int(row["status_code"]) if row["status_code"] is not None else None,
        error_msg=str(row["error_msg"]) if row["error_msg"] is not None else None,
        req_content_type=row["req_content_type"],
        resp_content_type=row["resp_content_type"],
        req_size_raw=int(row["req_size_raw"]),
        req_size_dec=int(row["req_size_dec"]),
        resp_size_raw=int(row["resp_size_raw"]),
        resp_size_dec=int(row["resp_size_dec"]),
        feature_tags=tags,
        error_category=(
            str(row["error_category"]) if row["error_category"] is not None else None
        ),
        connection=connection,
    )


def _is_boilerplate_header(side: str, name: str) -> bool:
    nl = name.lower()
    if side == "req":
        return nl in _REQ_BOILERPLATE_EXACT or nl.startswith(_REQ_BOILERPLATE_PREFIXES)
    return nl in _RESP_BOILERPLATE_EXACT or nl.startswith(_RESP_BOILERPLATE_PREFIXES)


def _load_headers(
    conn: sqlite3.Connection,
    flow_id: int,
    side: str,
    *,
    all_headers: bool,
) -> HeaderSummary:
    rows = conn.execute(
        "SELECT name, value FROM headers WHERE flow_id = ? AND side = ?",
        (flow_id, side),
    ).fetchall()
    total_count = len(rows)
    if all_headers:
        return HeaderSummary(
            shown=tuple((str(r["name"]), str(r["value"])) for r in rows),
            hidden_count=0,
            total_count=total_count,
        )

    shown: list[tuple[str, str]] = []
    hidden_count = 0
    cookie_values: list[str] = []

    for r in rows:
        name = str(r["name"])
        value = str(r["value"])
        if _is_boilerplate_header(side, name):
            hidden_count += 1
            continue
        if side == "req" and name.lower() == "cookie":
            cookie_values.append(value)
            continue
        if len(value) > 140:
            shown.append((name, f"{value[:110]}... ({len(value.encode('utf-8'))}B; --all-headers)"))
        else:
            shown.append((name, value))

    if cookie_values:
        total_cookie_bytes = sum(len(v.encode("utf-8")) for v in cookie_values)
        if len(cookie_values) <= 3 and total_cookie_bytes <= 140:
            for cv in cookie_values:
                shown.append(("cookie", cv))
        else:
            cookie_names: list[str] = []
            for cv in cookie_values:
                for piece in cv.split(";"):
                    piece_s = piece.strip()
                    if not piece_s:
                        continue
                    cname = piece_s.split("=", 1)[0].strip()
                    if cname and cname not in cookie_names:
                        cookie_names.append(cname)
            preview = ", ".join(cookie_names[:5])
            more = f", ... (+{len(cookie_names) - 5} more)" if len(cookie_names) > 5 else ""
            shown.append(
                (
                    "cookie",
                    f"<{len(cookie_names)} cookies, {total_cookie_bytes}B: {preview}{more}; --all-headers>",
                )
            )

    return HeaderSummary(
        shown=tuple(shown),
        hidden_count=hidden_count,
        total_count=total_count,
    )


def _try_parse_json(text: str, content_type: str | None) -> tuple[bool, Any]:
    ct = (content_type or "").lower()
    stripped = text.lstrip()
    looks_json = ("json" in ct) or (stripped.startswith(("{", "[")))
    if not looks_json:
        return False, None
    try:
        return True, json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return False, None


def _is_form_content(content_type: str | None) -> bool:
    ct = (content_type or "").lower()
    return "x-www-form-urlencoded" in ct or "multipart/form-data" in ct


def _is_html_content(content_type: str | None, text: str) -> bool:
    ct = (content_type or "").lower()
    if "html" in ct:
        return True
    head = text.lstrip()[:64].lower()
    return head.startswith(("<!doctype html", "<html", "<form"))


def _suggest_json_drill_hints(
    parsed: Any,
    *,
    display_file: str,
    flow_id: int,
    side: str,
) -> tuple[str, ...]:
    side_flag = f" --side {side}" if side != "resp" else ""
    hints: list[str] = []

    # Find a salient list or large nested key to suggest a concrete runnable drill path
    sample_path: str | None = None
    if isinstance(parsed, dict):
        # Prefer drilling inside `.data.<list_key>[0]` when present
        data_val = parsed.get("data")
        if isinstance(data_val, dict):
            for k, v in data_val.items():
                if isinstance(v, list) and len(v) > 0:
                    sample_path = f".data.{k}[0]"
                    break
            if sample_path is None:
                for k, v in data_val.items():
                    if isinstance(v, dict) and len(v) > 0:
                        sample_path = f".data.{k}"
                        break
        if sample_path is None:
            for k, v in parsed.items():
                if isinstance(v, list) and len(v) > 0:
                    sample_path = f".{k}[0]"
                    break
                if isinstance(v, dict) and len(v) > 0:
                    sample_path = f".{k}"
                    break
    elif isinstance(parsed, list) and len(parsed) > 0:
        sample_path = "[0]"

    if sample_path:
        hints.append(f"mitm-inspect body {display_file} #{flow_id}{side_flag} --path '{sample_path}'")
    hints.append(f"mitm-inspect body {display_file} #{flow_id}{side_flag} --keys")
    hints.append(f"mitm-inspect export {display_file} #{flow_id} --side {side}")
    return tuple(hints)


def render_body_view(
    body: BodyRecord | None,
    *,
    side: str,
    content_type: str | None,
    flow_id: int,
    display_file: str,
    inline_limit: int = DEFAULT_INLINE_BODY_LIMIT,
    max_bytes: int = DEFAULT_BUDGET_BYTES,
) -> BodyView:
    """Render one Flow body according to size budget, JSON/Form/HTML Skeleton, or Binary preview."""
    if body is None or body.size_dec == 0:
        return BodyView(
            side=side,
            mode="empty",
            content_type=content_type,
            encoding_hint=body.encoding_hint if body else None,
            is_text=True,
            size_dec=0,
            text="(empty)",
        )

    if not body.is_text:
        preview = build_binary_preview(body.data, content_type=content_type)
        hint = f"mitm-inspect export {display_file} #{flow_id} --side {side}"
        return BodyView(
            side=side,
            mode="binary",
            content_type=content_type,
            encoding_hint=body.encoding_hint,
            is_text=False,
            size_dec=body.size_dec,
            text=preview.to_text(),
            binary_preview=preview,
            hints=(hint,),
        )

    text = body.text()
    is_json, parsed = _try_parse_json(text, content_type)
    if is_json:
        if body.size_dec <= inline_limit:
            pretty = json.dumps(parsed, indent=2, ensure_ascii=False)
            if len(pretty.encode("utf-8")) <= max_bytes:
                return BodyView(
                    side=side,
                    mode="full",
                    content_type=content_type,
                    encoding_hint=body.encoding_hint,
                    is_text=True,
                    size_dec=body.size_dec,
                    text=pretty,
                    value=parsed,
                )
            compact = json.dumps(parsed, separators=(",", ":"), ensure_ascii=False)
            if len(compact.encode("utf-8")) <= max_bytes:
                return BodyView(
                    side=side,
                    mode="full",
                    content_type=content_type,
                    encoding_hint=body.encoding_hint,
                    is_text=True,
                    size_dec=body.size_dec,
                    text=compact,
                    value=parsed,
                )

        skel = build_json_skeleton(parsed, max_bytes=max(200, max_bytes))
        hints = _suggest_json_drill_hints(
            parsed, display_file=display_file, flow_id=flow_id, side=side
        )
        return BodyView(
            side=side,
            mode="skeleton",
            content_type=content_type,
            encoding_hint=body.encoding_hint,
            is_text=True,
            size_dec=body.size_dec,
            text=skel.text,
            skeleton=skel,
            hints=hints,
            downgraded=True,
        )

    side_flag = f" --side {side}" if side != "resp" else ""
    if _is_form_content(content_type):
        ct_lower = (content_type or "").lower()
        parsed_fields = (
            decode_multipart_bytes(body.data, content_type)
            if "multipart/form-data" in ct_lower
            else decode_form_urlencoded(text)
        )
        has_decoded_fields = any(f.decoded is not None for f in parsed_fields)
        if body.size_dec <= inline_limit and body.size_dec <= max_bytes and not has_decoded_fields:
            return BodyView(
                side=side,
                mode="full",
                content_type=content_type,
                encoding_hint=body.encoding_hint,
                is_text=True,
                size_dec=body.size_dec,
                text=text,
                value=text,
            )
        skel = build_form_skeleton(text, content_type, max_bytes=max(200, max_bytes))
        hints = (
            f"mitm-inspect body {display_file} #{flow_id}{side_flag} --raw",
            f"mitm-inspect export {display_file} #{flow_id} --side {side}",
        )
        return BodyView(
            side=side,
            mode="skeleton",
            content_type=content_type,
            encoding_hint=body.encoding_hint,
            is_text=True,
            size_dec=body.size_dec,
            text=skel.text,
            skeleton=skel,
            hints=hints,
            downgraded=(body.size_dec > inline_limit or body.size_dec > max_bytes),
        )

    if _is_html_content(content_type, text):
        if body.size_dec <= inline_limit and body.size_dec <= max_bytes:
            return BodyView(
                side=side,
                mode="full",
                content_type=content_type,
                encoding_hint=body.encoding_hint,
                is_text=True,
                size_dec=body.size_dec,
                text=text,
                value=text,
            )
        skel = build_html_skeleton(text, max_bytes=max(200, max_bytes))
        hints = (
            f"mitm-inspect body {display_file} #{flow_id}{side_flag} --raw",
            f"mitm-inspect export {display_file} #{flow_id} --side {side}",
        )
        return BodyView(
            side=side,
            mode="skeleton",
            content_type=content_type,
            encoding_hint=body.encoding_hint,
            is_text=True,
            size_dec=body.size_dec,
            text=skel.text,
            skeleton=skel,
            hints=hints,
            downgraded=True,
        )

    # Generic text payload
    if body.size_dec <= inline_limit and body.size_dec <= max_bytes:
        return BodyView(
            side=side,
            mode="full",
            content_type=content_type,
            encoding_hint=body.encoding_hint,
            is_text=True,
            size_dec=body.size_dec,
            text=text,
            value=text,
        )

    cap_target = max(120, max_bytes - 40)
    snippet = text.encode("utf-8")[:cap_target].decode("utf-8", errors="ignore")
    hints = (
        f"mitm-inspect body {display_file} #{flow_id}{side_flag} --max-bytes {min(body.size_dec, max_bytes * 4)}",
        f"mitm-inspect export {display_file} #{flow_id} --side {side}",
    )
    return BodyView(
        side=side,
        mode="truncated",
        content_type=content_type,
        encoding_hint=body.encoding_hint,
        is_text=True,
        size_dec=body.size_dec,
        text=f"{snippet}\n... (truncated: showing {len(snippet.encode('utf-8')):,} of {body.size_dec:,} B)",
        hints=hints,
        downgraded=True,
    )


_MISSING_DETAIL = "not recorded in Capture"


def _is_err_flow(flow: FlowInfo) -> bool:
    """True only for transport/connection ERR Flows, not HTTP 4xx/5xx responses."""
    return flow.error_msg is not None


def _flow_error_category(flow: FlowInfo) -> str | None:
    if flow.error_msg is None:
        return None
    if flow.error_category:
        return flow.error_category
    derived = derive_error_category(flow.error_msg, flow.connection, scheme=flow.scheme)
    if derived is not None:
        return derived
    return "unknown"


_FAILURE_STAGE_LABELS = {
    "client_abort": "client aborted/reset the request",
    "tls_handshake": "TLS handshake (TCP connected, TLS not established)",
    "tcp_connect": "TCP connect (no upstream TCP connection established)",
    "after_tls": "after TLS established",
}


def _flow_failure_stage(flow: FlowInfo) -> str | None:
    if flow.error_msg is None:
        return None
    return derive_failure_stage(flow.error_msg, flow.connection)


def _format_replay_state(conn: dict[str, Any]) -> str:
    state = conn.get("replay_state")
    if not isinstance(state, str) or not state:
        return _MISSING_DETAIL
    if state == "initial":
        return "initial (not replayed)"
    if state.startswith("replayed:"):
        mode = state.split(":", 1)[1]
        if mode and mode != "unknown":
            return f"replayed ({mode} replay)"
        return "replayed"
    return state


def _short_conn_id(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return value[:8]


def _format_conn_source(side_meta: dict[str, Any], flow_id: int) -> str:
    if not side_meta:
        return _MISSING_DETAIL
    first = side_meta.get("first_flow_id")
    short_id = _short_conn_id(side_meta.get("id"))
    id_suffix = f" (conn {short_id})" if short_id else ""
    if not isinstance(first, int):
        return f"not recorded in Capture{id_suffix}" if id_suffix else _MISSING_DETAIL
    if first == flow_id:
        return f"established in this Flow{id_suffix}"
    if first < flow_id:
        return f"reused from Flow #{first}{id_suffix}"
    return f"first seen in Flow #{first}{id_suffix}"


def _format_offset(seconds: float) -> str:
    if abs(seconds) < 1.0:
        return f"+{seconds * 1000.0:.1f}ms"
    return f"+{seconds:.3f}s"


def _format_conn_timeline(server: dict[str, Any]) -> str | None:
    timestamps = [
        server.get("timestamp_start"),
        server.get("timestamp_tcp_setup"),
        server.get("timestamp_tls_setup"),
        server.get("timestamp_end"),
    ]
    numeric = [t for t in timestamps if isinstance(t, (int, float))]
    if not numeric:
        return None
    start = server.get("timestamp_start")
    base = start if isinstance(start, (int, float)) else min(numeric)
    parts: list[str] = []
    tcp = server.get("timestamp_tcp_setup")
    if isinstance(tcp, (int, float)):
        parts.append(f"TCP {_format_offset(tcp - base)}")
    tls_established = server.get("tls_established")
    if tls_established is False:
        parts.append("TLS never established")
    elif tls_established is True:
        tls_setup = server.get("timestamp_tls_setup")
        if isinstance(tls_setup, (int, float)):
            parts.append(f"TLS {_format_offset(tls_setup - base)}")
        else:
            parts.append("TLS established")
    end = server.get("timestamp_end")
    if isinstance(end, (int, float)):
        parts.append(f"closed {_format_offset(end - base)}")
    if not parts:
        return None
    return " -> ".join(parts)


def _format_error_detail_lines(flow: FlowInfo) -> list[str]:
    if not _is_err_flow(flow):
        return []
    conn = flow.connection or {}
    client = conn.get("client") or {}
    server = conn.get("server") or {}

    def _pick(field: str) -> str | None:
        value = server.get(field)
        if value:
            return str(value)
        value = client.get(field)
        if value:
            return str(value)
        return None

    lines = ["ERROR DETAIL:"]
    if flow.error_msg is not None:
        lines.append(f"  Error: {flow.error_msg}")
    else:
        lines.append(
            f"  Error: {_MISSING_DETAIL} (HTTP status {flow.status_code})"
        )
    category = _flow_error_category(flow) or "unknown"
    lines.append(f"  Category: {category}")
    stage = _flow_failure_stage(flow)
    stage_display = _FAILURE_STAGE_LABELS.get(stage, _MISSING_DETAIL) if stage else _MISSING_DETAIL
    lines.append(f"  Failure stage: {stage_display}")
    lines.append(f"  Replay state: {_format_replay_state(conn)}")

    elapsed = (
        f"{flow.duration_ms:.1f}ms" if flow.duration_ms is not None else _MISSING_DETAIL
    )
    lines.append(f"  Elapsed: {elapsed}")

    lines.append(f"  Request bytes: {flow.req_size_dec} B")
    resp_line = f"  Response bytes: {flow.resp_size_dec} B"
    if flow.resp_size_raw and flow.resp_size_raw != flow.resp_size_dec:
        resp_line += f" (wire {flow.resp_size_raw} B)"
    lines.append(resp_line)

    client_addr = client.get("address") or client.get("peername")
    server_addr = server.get("address") or server.get("peername")
    server_peer = server.get("peername")
    if server_addr and server_peer and server_peer != server_addr:
        server_display = f"{server_addr} (peer {server_peer})"
    else:
        server_display = server_addr or _MISSING_DETAIL
    lines.append(f"  Client address: {client_addr or _MISSING_DETAIL}")
    lines.append(f"  Server address: {server_display}")

    lines.append(f"  TLS version: {_pick('tls_version') or _MISSING_DETAIL}")
    lines.append(f"  TLS cipher: {_pick('cipher') or _MISSING_DETAIL}")
    lines.append(f"  TLS subject: {_pick('subject') or _MISSING_DETAIL}")
    lines.append(f"  ALPN: {_pick('alpn') or _MISSING_DETAIL}")
    sni = _pick("sni")
    if sni:
        lines.append(f"  SNI: {sni}")
    client_err = client.get("error")
    server_err = server.get("error")
    if client_err:
        lines.append(f"  Client connection error: {client_err}")
    if server_err:
        lines.append(f"  Server connection error: {server_err}")
    lines.append(f"  Client connection source: {_format_conn_source(client, flow.id)}")
    lines.append(f"  Server connection source: {_format_conn_source(server, flow.id)}")
    timeline = _format_conn_timeline(server)
    if timeline:
        lines.append(f"  Server connection timeline: {timeline}")
    return lines


def _format_show_preamble(
    flow: FlowInfo,
    req_headers: HeaderSummary,
    resp_headers: HeaderSummary,
    *,
    all_headers: bool,
) -> list[str]:
    lines: list[str] = []
    if flow.flow_type == "tcp":
        status_str = "TCP"
    elif flow.error_msg and flow.status_code is None:
        status_str = f"ERR ({flow.error_msg})"
    elif flow.status_code is not None:
        status_str = str(flow.status_code)
    else:
        status_str = "IN-FLIGHT"

    dur_str = f"{flow.duration_ms:.0f}ms" if flow.duration_ms is not None else "-"
    tags_str = f"  [{' '.join(flow.feature_tags)}]" if flow.feature_tags else ""
    url_display = flow.pretty_url
    if len(url_display) > 160 and not all_headers:
        url_display = url_display[:157] + "..."
    lines.append(
        f"Flow #{flow.id} | +{flow.ts_rel_s:.1f}s | {flow.method} {url_display} -> {status_str} ({dur_str}){tags_str}"
    )
    lines.extend(_format_error_detail_lines(flow))

    size_line = f"Sizes: req {format_bytes(flow.req_size_dec)} -> resp {format_bytes(flow.resp_size_dec)}"
    if flow.resp_size_raw and flow.resp_size_raw != flow.resp_size_dec:
        size_line += f" (wire {format_bytes(flow.resp_size_raw)})"
    lines.append(size_line)

    if flow.query:
        q_pairs = parse_qsl(flow.query, keep_blank_values=True)
        if q_pairs:
            q_parts = [f"{k}={cap_string_value(v, max_len=48)}" for k, v in q_pairs[:8]]
            if len(q_pairs) > 8:
                q_parts.append(f"... (+{len(q_pairs) - 8} more)")
            lines.append("Query: " + ", ".join(q_parts))

    if req_headers.total_count > 0:
        hidden_note = (
            f" ({req_headers.hidden_count} boilerplate hidden; --all-headers)"
            if req_headers.hidden_count > 0
            else ""
        )
        lines.append(f"REQ HEADERS{hidden_note}:")
        for k, v in req_headers.shown:
            lines.append(f"  {k}: {v}")

    if resp_headers.total_count > 0:
        hidden_note = (
            f" ({resp_headers.hidden_count} boilerplate hidden; --all-headers)"
            if resp_headers.hidden_count > 0
            else ""
        )
        lines.append(f"RESP HEADERS{hidden_note}:")
        for k, v in resp_headers.shown:
            lines.append(f"  {k}: {v}")

    return lines


def _format_body_section(title: str, view: BodyView) -> list[str]:
    if view.mode == "empty":
        return []
    enc = f", {view.encoding_hint}" if view.encoding_hint else ""
    ct = view.content_type or ("text" if view.is_text else "binary")
    mode_tag = f" [{view.mode}]" if view.mode != "full" else ""
    header = f"{title} ({format_bytes(view.size_dec)}, {ct}{enc}){mode_tag}:"
    return [header, view.text]


def _format_blob_tag_and_len(blob_data: dict[str, Any]) -> str:
    tag_inner = str(blob_data.get("tag", "[decoded]")).strip("[]")
    raw_b = int(blob_data.get("raw_bytes", 0))
    return f"[{tag_inner} {raw_b}B]"


def _format_compact_mapping(mapping: dict[str, Any], *, max_val_len: int = 56, max_total: int = 320) -> str:
    """Format a small decoded JSON/query dict capping individual long values so tail keys stay visible."""
    parts: list[str] = []
    for k, v in list(mapping.items())[:12]:
        if isinstance(v, str):
            val_s = cap_string_value(v, max_len=max_val_len)
        else:
            val_s = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
            if len(val_s) > max_val_len:
                val_s = val_s[: max_val_len - 3] + "..."
        parts.append(f"{k}={val_s}")
    if len(mapping) > 12:
        parts.append(f"... (+{len(mapping) - 12} more)")
    joined = ", ".join(parts)
    if len(joined) > max_total:
        return joined[: max_total - 3] + "..."
    return "{" + joined + "}"


def _format_blob_preview(blob_data: dict[str, Any], *, max_len: int = 240) -> str:
    kind = blob_data.get("kind")
    decoded = blob_data.get("decoded")
    if kind == "jwt" and isinstance(decoded, dict):
        hdr = decoded.get("header", {})
        pay = decoded.get("payload", {})
        sig_b = decoded.get("signature_bytes", blob_data.get("signature_bytes", 0))
        alg = hdr.get("alg", "?") if isinstance(hdr, dict) else "?"
        pay_str = (
            _format_compact_mapping(pay, max_val_len=48, max_total=max_len)
            if isinstance(pay, dict)
            else json.dumps(pay, ensure_ascii=False, separators=(",", ":"))[:max_len]
        )
        return f"alg={alg} payload={pay_str} (sig {sig_b}B)"
    if kind in ("json", "query") and isinstance(decoded, dict):
        return _format_compact_mapping(decoded, max_val_len=56, max_total=max_len)
    text = str(blob_data.get("decoded_text", ""))
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


def _summarize_artifacts_for_show(
    artifacts: list[ExtractedArtifact],
    *,
    flow_id: int,
    display_file: str,
) -> tuple[tuple[dict[str, Any], ...], tuple[str, ...], tuple[str, ...]]:
    """Build concise `EXTRACTED:` lines, JSON metadata, and `--html` NEXT hints for `show`."""
    if not artifacts:
        return (), (), ()

    parsed_rows: list[dict[str, Any]] = []
    blob_lines: list[str] = []
    html_sides: dict[str, dict[str, Any]] = {}

    for art in artifacts:
        try:
            payload = json.loads(art.decoded_text)
        except (json.JSONDecodeError, ValueError):
            payload = art.decoded_text

        parsed_rows.append(
            {
                "side": art.side,
                "kind": art.kind,
                "locator": art.locator,
                "data": payload,
            }
        )

        if art.kind == "decoded_blob" and isinstance(payload, dict):
            tag_s = _format_blob_tag_and_len(payload)
            preview = _format_blob_preview(payload, max_len=110)
            blob_lines.append(f"  {art.side} {art.locator} {tag_s}: {preview}")
        elif art.kind in ("html_meta", "html_form", "html_input", "js_state", "js_redirect"):
            bucket = html_sides.setdefault(
                art.side,
                {
                    "forms": [],
                    "html_in_json": False,
                    "inputs": 0,
                    "hidden_inputs": 0,
                    "js_states": [],
                    "js_redirects": [],
                    "skipped_templates": None,
                },
            )
            if art.kind == "html_meta" and isinstance(payload, dict):
                st = payload.get("skipped_templates")
                if isinstance(st, dict) and st.get("count", 0) > 0:
                    bucket["skipped_templates"] = st
            elif art.kind == "html_form" and isinstance(payload, dict):
                bucket["forms"].append(payload)
                if payload.get("provenance_tag") == "[html-in-json]":
                    bucket["html_in_json"] = True
                inps = payload.get("inputs") or []
                bucket["inputs"] += len(inps)
                bucket["hidden_inputs"] += sum(1 for i in inps if i.get("is_hidden"))
            elif art.kind == "html_input" and isinstance(payload, dict):
                bucket["inputs"] += 1
                if payload.get("is_hidden"):
                    bucket["hidden_inputs"] += 1
            elif art.kind == "js_state" and isinstance(payload, dict):
                bucket["js_states"].append(payload)
            elif art.kind == "js_redirect" and isinstance(payload, dict):
                bucket["js_redirects"].append(payload)

    summary_lines: list[str] = []
    extra_hints: list[str] = []

    for side, info in html_sides.items():
        parts: list[str] = []
        if info["forms"]:
            parts.append(
                f"{len(info['forms'])} form(s) ({info['hidden_inputs']} hidden inputs)"
            )
        if info["js_states"]:
            names = ", ".join(str(s.get("name", "?")) for s in info["js_states"][:4])
            if len(info["js_states"]) > 4:
                names += f", +{len(info['js_states']) - 4} more"
            parts.append(f"{len(info['js_states'])} JS state ({names})")
        if info["js_redirects"]:
            exprs = ", ".join(str(r.get("expression", "location")) for r in info["js_redirects"][:2])
            parts.append(f"{len(info['js_redirects'])} JS redirect ({exprs})")
        st = info["skipped_templates"]
        if st:
            pct = float(st.get("ratio", 0.0)) * 100.0
            parts.append(f"skipped {st['count']} text/x-template ({pct:.1f}%)")
        if parts:
            label = "[html-in-json]" if info["html_in_json"] else "HTML"
            summary_lines.append(f"  {side} {label}: " + " | ".join(parts))
        if info["forms"] or info["js_states"] or info["js_redirects"]:
            side_flag = f" --side {side}" if side != "resp" else ""
            extra_hints.append(
                f"mitm-inspect body {display_file} #{flow_id}{side_flag} --html"
            )

    # Cap decoded blob lines in `show` so budget stays compact
    max_blob_lines = 6
    summary_lines.extend(blob_lines[:max_blob_lines])
    if len(blob_lines) > max_blob_lines:
        summary_lines.append(f"  ... (+{len(blob_lines) - max_blob_lines} more decoded blobs; pass --json)")

    return tuple(parsed_rows), tuple(summary_lines), tuple(extra_hints)


def _assemble_show_text(
    flow: FlowInfo,
    req_headers: HeaderSummary,
    resp_headers: HeaderSummary,
    req_body: BodyView,
    resp_body: BodyView,
    *,
    all_headers: bool,
    extracted_summary_lines: tuple[str, ...] = (),
    extra_hints: tuple[str, ...] = (),
) -> str:
    lines = _format_show_preamble(flow, req_headers, resp_headers, all_headers=all_headers)

    req_sec = _format_body_section("REQ BODY", req_body)
    if req_sec:
        lines.append("")
        lines.extend(req_sec)

    resp_sec = _format_body_section("RESP BODY", resp_body)
    if resp_sec:
        lines.append("")
        lines.extend(resp_sec)

    if extracted_summary_lines:
        lines.append("")
        lines.append("EXTRACTED:")
        lines.extend(extracted_summary_lines)

    hints: list[str] = []
    for h in (*extra_hints, *resp_body.hints, *req_body.hints):
        if h not in hints:
            hints.append(h)
    if hints:
        lines.append("")
        lines.append("NEXT:")
        for h in hints[:4]:
            lines.append(f"  {h}")

    return "\n".join(lines)


def query_show(
    conn: sqlite3.Connection,
    flow_id: int,
    *,
    display_file: str,
    all_headers: bool = False,
    max_bytes: int = DEFAULT_BUDGET_BYTES,
) -> ShowReport:
    """Query a single Flow and render budget-enforced headers & bodies."""
    flow = load_flow_info(conn, flow_id)
    req_headers = _load_headers(conn, flow_id, "req", all_headers=all_headers)
    resp_headers = _load_headers(conn, flow_id, "resp", all_headers=all_headers)

    req_rec = read_body(conn, flow_id, "req")
    resp_rec = read_body(conn, flow_id, "resp")
    artifacts = read_artifacts(conn, flow_id)
    extracted_rows, extracted_lines, extra_hints = _summarize_artifacts_for_show(
        artifacts, flow_id=flow.id, display_file=display_file
    )

    preamble_lines = _format_show_preamble(flow, req_headers, resp_headers, all_headers=all_headers)
    preamble_bytes = len("\n".join(preamble_lines).encode("utf-8"))
    extracted_bytes = (
        len(("\nEXTRACTED:\n" + "\n".join(extracted_lines)).encode("utf-8"))
        if extracted_lines
        else 0
    )

    # Reserve space for section titles + EXTRACTED + NEXT hints footer
    overhead_reserve = preamble_bytes + extracted_bytes + 360
    body_budget = max(320, max_bytes - overhead_reserve)

    has_req = req_rec is not None and req_rec.size_dec > 0
    has_resp = resp_rec is not None and resp_rec.size_dec > 0

    if has_req and has_resp:
        if req_rec is not None and req_rec.size_dec <= DEFAULT_INLINE_BODY_LIMIT:
            req_budget = min(req_rec.size_dec + 256, max(256, body_budget // 2))
        else:
            req_budget = max(256, int(body_budget * 0.35))
        req_body = render_body_view(
            req_rec,
            side="req",
            content_type=flow.req_content_type,
            flow_id=flow.id,
            display_file=display_file,
            max_bytes=req_budget,
        )
        req_used = len(req_body.text.encode("utf-8"))
        resp_budget = max(256, body_budget - req_used)
        resp_body = render_body_view(
            resp_rec,
            side="resp",
            content_type=flow.resp_content_type,
            flow_id=flow.id,
            display_file=display_file,
            max_bytes=resp_budget,
        )
    else:
        req_body = render_body_view(
            req_rec,
            side="req",
            content_type=flow.req_content_type,
            flow_id=flow.id,
            display_file=display_file,
            max_bytes=body_budget,
        )
        resp_body = render_body_view(
            resp_rec,
            side="resp",
            content_type=flow.resp_content_type,
            flow_id=flow.id,
            display_file=display_file,
            max_bytes=body_budget,
        )

    # Tighten response (or request) skeleton once if assembled output slightly exceeded max_bytes
    if not all_headers:
        assembled = _assemble_show_text(
            flow,
            req_headers,
            resp_headers,
            req_body,
            resp_body,
            all_headers=all_headers,
            extracted_summary_lines=extracted_lines,
            extra_hints=extra_hints,
        )
        excess = len(assembled.encode("utf-8")) - max_bytes
        if excess > 0 and resp_body.mode in ("skeleton", "truncated") and resp_rec is not None:
            tighter = max(180, len(resp_body.text.encode("utf-8")) - excess - 32)
            resp_body = render_body_view(
                resp_rec,
                side="resp",
                content_type=flow.resp_content_type,
                flow_id=flow.id,
                display_file=display_file,
                max_bytes=tighter,
            )
            assembled = _assemble_show_text(
                flow,
                req_headers,
                resp_headers,
                req_body,
                resp_body,
                all_headers=all_headers,
                extracted_summary_lines=extracted_lines,
                extra_hints=extra_hints,
            )
            excess = len(assembled.encode("utf-8")) - max_bytes
        if excess > 0 and req_body.mode in ("skeleton", "truncated") and req_rec is not None:
            tighter = max(180, len(req_body.text.encode("utf-8")) - excess - 32)
            req_body = render_body_view(
                req_rec,
                side="req",
                content_type=flow.req_content_type,
                flow_id=flow.id,
                display_file=display_file,
                max_bytes=tighter,
            )
            assembled = _assemble_show_text(
                flow,
                req_headers,
                resp_headers,
                req_body,
                resp_body,
                all_headers=all_headers,
                extracted_summary_lines=extracted_lines,
                extra_hints=extra_hints,
            )
            excess = len(assembled.encode("utf-8")) - max_bytes
        if excess > 0 and len(extracted_lines) > 2:
            trimmed = list(extracted_lines)
            while len(trimmed) > 1 and excess > 0:
                removed = trimmed.pop()
                excess -= len(removed.encode("utf-8")) + 1
            trimmed.append("  ... (more extracted artifacts; pass --json or --max-bytes)")
            extracted_lines = tuple(trimmed)

    return ShowReport(
        flow=flow,
        req_headers=req_headers,
        resp_headers=resp_headers,
        req_body=req_body,
        resp_body=resp_body,
        all_headers=all_headers,
        max_bytes=max_bytes,
        extracted_artifacts=extracted_rows,
        extracted_summary_lines=extracted_lines,
        extra_hints=extra_hints,
    )


def format_show_text(report: ShowReport) -> str:
    """Format `ShowReport` as compact LLM-friendly plain text."""
    return _assemble_show_text(
        report.flow,
        report.req_headers,
        report.resp_headers,
        report.req_body,
        report.resp_body,
        all_headers=report.all_headers,
        extracted_summary_lines=report.extracted_summary_lines,
        extra_hints=report.extra_hints,
    )


def _body_view_to_dict(view: BodyView) -> dict[str, Any]:
    out: dict[str, Any] = {
        "side": view.side,
        "mode": view.mode,
        "content_type": view.content_type,
        "encoding_hint": view.encoding_hint,
        "is_text": view.is_text,
        "size_dec": view.size_dec,
        "downgraded": view.downgraded,
        "hints": list(view.hints),
    }
    if view.mode == "full":
        out["value"] = view.value
    elif view.mode == "skeleton" and view.skeleton is not None:
        out["skeleton_text"] = view.skeleton.text
        out["skeleton"] = view.skeleton.structure
    elif view.mode == "schema":
        out["schema_text"] = view.text
        out["schema"] = view.schema_tree
    elif view.mode == "binary" and view.binary_preview is not None:
        out["binary_preview"] = view.binary_preview.to_dict()
    elif view.mode == "html" and view.html_extraction is not None:
        out["html_extraction"] = view.html_extraction
    elif view.mode == "truncated":
        out["text"] = view.text
    return out


def show_to_dict(report: ShowReport) -> dict[str, Any]:
    """Serialize `ShowReport` into a JSON-ready dictionary."""
    f = report.flow
    return {
        "flow": {
            "id": f.id,
            "mitm_uuid": f.mitm_uuid,
            "flow_type": f.flow_type,
            "ts_rel_s": f.ts_rel_s,
            "duration_ms": f.duration_ms,
            "method": f.method,
            "scheme": f.scheme,
            "host": f.pretty_host,
            "path": f.path,
            "query": f.query,
            "url": f.pretty_url,
            "status_code": f.status_code,
            "error_msg": f.error_msg,
            "error_category": _flow_error_category(f),
            "req_size_dec": f.req_size_dec,
            "resp_size_raw": f.resp_size_raw,
            "resp_size_dec": f.resp_size_dec,
            "feature_tags": list(f.feature_tags),
            "connection": f.connection,
        },
        "error_detail": (
            {
                "message": f.error_msg,
                "category": _flow_error_category(f),
                "failure_stage": _flow_failure_stage(f),
                "replay_state": (f.connection or {}).get("replay_state"),
                "elapsed_ms": f.duration_ms,
                "request_bytes": f.req_size_dec,
                "response_bytes": f.resp_size_dec,
                "response_wire_bytes": f.resp_size_raw,
                "connection": f.connection,
            }
            if _is_err_flow(f)
            else None
        ),
        "request_headers": {
            "headers": [[k, v] for k, v in report.req_headers.shown],
            "hidden_count": report.req_headers.hidden_count,
            "total_count": report.req_headers.total_count,
        },
        "response_headers": {
            "headers": [[k, v] for k, v in report.resp_headers.shown],
            "hidden_count": report.resp_headers.hidden_count,
            "total_count": report.resp_headers.total_count,
        },
        "request_body": _body_view_to_dict(report.req_body),
        "response_body": _body_view_to_dict(report.resp_body),
        "extracted_artifacts": list(report.extracted_artifacts),
    }


# --- `mitm-inspect body` ---


def _find_item_discriminator(item: Any) -> tuple[str, str] | None:
    if not isinstance(item, dict):
        return None
    lower_map = {str(k).lower(): str(k) for k in item.keys()}
    for dkey in DISCRIMINATOR_KEYS:
        orig = lower_map.get(dkey.lower())
        if orig is not None:
            val = item.get(orig)
            if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                sv = str(val).strip()
                if sv and len(sv) <= 48:
                    return orig, sv
    return None


def _summarize_json_type(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "float"
    if isinstance(val, str):
        return f"str ({len(val.encode('utf-8'))}B)"
    if isinstance(val, list):
        return f"list[{len(val)}]"
    if isinstance(val, dict):
        return f"dict({len(val)} keys)"
    return type(val).__name__


def _suggest_subtree_hints(
    target: Any,
    *,
    display_file: str,
    flow_id: int,
    side: str,
    path: str | None,
    target_bytes: int,
    max_bytes: int,
) -> tuple[str, ...]:
    side_flag = f" --side {side}" if side != "resp" else ""
    prefix = format_path_prefix(path)
    hints: list[str] = []

    if isinstance(target, list) and len(target) > 0:
        end = min(3, len(target))
        hints.append(
            f"mitm-inspect body {display_file} #{flow_id}{side_flag} --path '{prefix}[0:{end}]'"
        )
        hints.append(
            f"mitm-inspect body {display_file} #{flow_id}{side_flag}"
            + (f" --path '{prefix}'" if prefix else "")
            + " --keys"
        )
    elif isinstance(target, dict) and target:
        # Suggest drilling into the largest list or dict child
        best_key: str | None = None
        best_child: Any = None
        best_score = -1
        for k, v in target.items():
            if isinstance(v, list) and len(v) > 0:
                score = len(json.dumps(v, ensure_ascii=False, separators=(",", ":")))
                if score > best_score:
                    best_score = score
                    best_key = str(k)
                    best_child = v
            elif isinstance(v, dict) and v:
                score = len(json.dumps(v, ensure_ascii=False, separators=(",", ":")))
                if score > best_score:
                    best_score = score
                    best_key = str(k)
                    best_child = v
        if best_key is not None:
            key_seg = (
                f'["{best_key}"]'
                if any(c in best_key for c in (".", "[", " "))
                else f".{best_key}"
            )
            if isinstance(best_child, list):
                end = min(3, len(best_child))
                hints.append(
                    f"mitm-inspect body {display_file} #{flow_id}{side_flag} --path '{prefix}{key_seg}[0:{end}]'"
                )
            else:
                hints.append(
                    f"mitm-inspect body {display_file} #{flow_id}{side_flag} --path '{prefix}{key_seg}'"
                )
        hints.append(
            f"mitm-inspect body {display_file} #{flow_id}{side_flag}"
            + (f" --path '{prefix}'" if prefix else "")
            + " --keys"
        )

    bigger = min(max(max_bytes * 4, target_bytes + 512), 65536)
    path_flag = f" --path '{prefix}'" if prefix else ""
    hints.append(
        f"mitm-inspect body {display_file} #{flow_id}{side_flag}{path_flag} --max-bytes {bigger}"
    )
    hints.append(f"mitm-inspect body {display_file} #{flow_id}{side_flag}{path_flag} --raw")
    return tuple(hints)


def _suggest_schema_hints(
    target: Any,
    *,
    display_file: str,
    flow_id: int,
    side: str,
    path: str | None,
    target_bytes: int,
    max_bytes: int,
) -> tuple[str, ...]:
    side_flag = f" --side {side}" if side != "resp" else ""
    prefix = format_path_prefix(path)
    base = f"mitm-inspect body {display_file} #{flow_id}{side_flag}"
    path_flag = f" --path '{prefix}'" if prefix else ""
    hints: list[str] = []

    if isinstance(target, dict) and target:
        best_key: str | None = None
        best_score = -1
        for k, v in target.items():
            if isinstance(v, (dict, list)) and v:
                score = len(json.dumps(v, ensure_ascii=False, separators=(",", ":")))
                if score > best_score:
                    best_score = score
                    best_key = str(k)
        if best_key is not None:
            key_seg = (
                f'["{best_key}"]'
                if any(c in best_key for c in (".", "[", " "))
                else f".{best_key}"
            )
            drill_path = f"{prefix}{key_seg}"
            hints.append(f"{base} --path '{drill_path}' --schema")
    elif isinstance(target, list) and target and isinstance(target[0], (dict, list)):
        hints.append(f"{base} --path '{prefix}[0]' --schema")

    if target_bytes > max_bytes:
        bigger = min(max(max_bytes * 4, target_bytes + 512), 65536)
        hints.append(f"{base}{path_flag} --schema --max-bytes {bigger}")
    hints.append(f"{base}{path_flag} --keys")
    hints.append(f"{base}{path_flag} --raw")
    return tuple(hints)


def _build_keys_view(
    target: Any,
    *,
    side: str,
    content_type: str | None,
    encoding_hint: str | None,
    size_dec: int,
    max_bytes: int,
) -> tuple[BodyView, tuple[dict[str, Any], ...]]:
    entries: list[dict[str, Any]] = []
    lines: list[str] = []

    if isinstance(target, dict):
        lines.append(f"Object ({len(target)} keys):")
        for k, v in target.items():
            v_bytes = len(json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            t_str = _summarize_json_type(v)
            entry: dict[str, Any] = {"key": str(k), "type": t_str, "size_bytes": v_bytes}
            entries.append(entry)
            lines.append(f"  {k}: {t_str} ({format_bytes(v_bytes)})")
    elif isinstance(target, list):
        lines.append(f"Array ({len(target)} items):")
        for idx, item in enumerate(target):
            v_bytes = len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            t_str = _summarize_json_type(item)
            disc = _find_item_discriminator(item)
            entry = {"index": idx, "type": t_str, "size_bytes": v_bytes}
            disc_str = ""
            if disc is not None:
                entry["discriminator"] = {disc[0]: disc[1]}
                disc_str = f" {disc[0]}={disc[1]}"
            entries.append(entry)
            lines.append(f"  [{idx}]: {t_str}{disc_str} ({format_bytes(v_bytes)})")
    else:
        t_str = _summarize_json_type(target)
        val_s = cap_string_value(str(target), max_len=80) if isinstance(target, str) else json.dumps(target)
        entries.append({"type": t_str, "value": target})
        lines.append(f"Scalar ({t_str}): {val_s}")

    rendered = fit_lines_preserving_ends(
        lines,
        max_bytes=max_bytes,
        marker="  ... (omitted to fit --max-bytes)",
    )

    view = BodyView(
        side=side,
        mode="keys",
        content_type=content_type,
        encoding_hint=encoding_hint,
        is_text=True,
        size_dec=size_dec,
        text=rendered,
    )
    return view, tuple(entries)


def _build_html_extract_view(
    conn: sqlite3.Connection,
    flow: FlowInfo,
    body: BodyRecord | None,
    *,
    side: str,
    content_type: str | None,
    display_file: str,
    max_bytes: int,
) -> BodyView:
    """Build structured HTML / HTML-in-JSON view directly from persisted `extracted_artifacts`."""
    artifacts = read_artifacts(
        conn,
        flow.id,
        side=side,
        kinds=("html_meta", "html_form", "html_input", "js_state", "js_redirect"),
    )

    meta: dict[str, Any] | None = None
    forms: list[dict[str, Any]] = []
    standalone_inputs: list[dict[str, Any]] = []
    js_states: list[dict[str, Any]] = []
    js_redirects: list[dict[str, Any]] = []

    for art in artifacts:
        try:
            payload = json.loads(art.decoded_text)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(payload, dict):
            continue
        if art.kind == "html_meta":
            meta = payload
        elif art.kind == "html_form":
            forms.append(payload)
        elif art.kind == "html_input":
            standalone_inputs.append(payload)
        elif art.kind == "js_state":
            js_states.append(payload)
        elif art.kind == "js_redirect":
            js_redirects.append(payload)

    # On-demand fallback for HTML bodies not persisted during index build (e.g. request-side HTML
    # or Soft-404 pages skipped during indexing).
    if not artifacts and body is not None and body.is_text:
        text = body.text()
        lower_text = text.lower()
        if (
            "html" in (content_type or "").lower()
            or "<form" in lower_text
            or "<input" in lower_text
            or "<script" in lower_text
            or lower_text.lstrip().startswith(("<!doctype", "<html"))
        ):
            ext = extract_html(text)
            meta = {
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
            forms = [form.to_dict() for form in ext.forms]
            standalone_inputs = [inp.to_dict() for inp in ext.standalone_inputs]
            js_states = [state.to_dict() for state in ext.js_states]
            js_redirects = [redir.to_dict() for redir in ext.js_redirects]

    size_dec = body.size_dec if body is not None else 0
    extraction_dict: dict[str, Any] = {
        "meta": meta,
        "forms": forms,
        "standalone_inputs": standalone_inputs,
        "js_states": js_states,
        "js_redirects": js_redirects,
    }

    total_hidden = sum(
        sum(1 for i in (f.get("inputs") or []) if i.get("is_hidden")) for f in forms
    ) + sum(1 for i in standalone_inputs if i.get("is_hidden"))

    lines: list[str] = [
        f"[HTML extract | {format_bytes(size_dec)} | forms: {len(forms)} "
        f"(hidden inputs: {total_hidden}) | js_state: {len(js_states)} | redirects: {len(js_redirects)}]"
    ]

    if meta:
        if meta.get("title"):
            lines.append(f"Title: {meta['title']}")
        st = meta.get("skipped_templates")
        if isinstance(st, dict) and st.get("count", 0) > 0:
            pct = float(st.get("ratio", 0.0)) * 100.0
            lines.append(
                f"Skipped {st['count']} <script type=\"text/x-template\"> block(s) "
                f"({st['bytes']:,} B / {pct:.1f}%)"
            )

    if not (forms or standalone_inputs or js_states or js_redirects):
        lines.append(f"(no HTML forms, JS state, or JS redirects extracted on {side} side)")
    else:
        if forms:
            lines.append("")
            lines.append("FORMS:")
            for idx, form in enumerate(forms):
                method = form.get("method", "GET")
                action = form.get("action", "")
                action_disp = "(self-POST)" if form.get("is_self_post") or action == "" else action
                if len(action_disp) > 120:
                    action_disp = action_disp[:117] + "..."
                ident_parts = []
                if form.get("id"):
                    ident_parts.append(f"id={form['id']!r}")
                if form.get("name"):
                    ident_parts.append(f"name={form['name']!r}")
                ident = f" ({', '.join(ident_parts)})" if ident_parts else ""
                flags = []
                if form.get("auto_submit"):
                    flags.append("[auto-submit]")
                if form.get("provenance_tag"):
                    flags.append(str(form["provenance_tag"]))
                flag_str = (" " + " ".join(flags)) if flags else ""
                src_note = f" from {form['source_path']}" if form.get("source_path") else ""
                lines.append(f"  form[{idx}]: {method} {action_disp}{ident}{flag_str}{src_note}")
                for inp in form.get("inputs") or []:
                    itype = inp.get("type", "text")
                    iname = inp.get("name") or "<unnamed>"
                    raw_b = int(inp.get("raw_bytes", 0))
                    dec = inp.get("decoded")
                    if isinstance(dec, dict):
                        tag_s = _format_blob_tag_and_len(dec)
                        prev = _format_blob_preview(dec, max_len=140)
                        lines.append(f"    <input type={itype!r}> {iname} {tag_s}: {prev}")
                    else:
                        val_prev = cap_string_value(str(inp.get("value", "")), max_len=72)
                        size_suffix = "" if val_prev.endswith("B>") else f" ({raw_b}B)"
                        lines.append(f"    <input type={itype!r}> {iname}: {val_prev}{size_suffix}")

        if standalone_inputs:
            lines.append("")
            lines.append("STANDALONE INPUTS:")
            for inp in standalone_inputs[:16]:
                itype = inp.get("type", "text")
                iname = inp.get("name") or "<unnamed>"
                raw_b = int(inp.get("raw_bytes", 0))
                dec = inp.get("decoded")
                if isinstance(dec, dict):
                    tag_s = _format_blob_tag_and_len(dec)
                    prev = _format_blob_preview(dec, max_len=140)
                    lines.append(f"  <input type={itype!r}> {iname} {tag_s}: {prev}")
                else:
                    val_prev = cap_string_value(str(inp.get("value", "")), max_len=72)
                    size_suffix = "" if val_prev.endswith("B>") else f" ({raw_b}B)"
                    lines.append(f"  <input type={itype!r}> {iname}: {val_prev}{size_suffix}")

        if js_redirects:
            lines.append("")
            lines.append("JS REDIRECTS:")
            for redir in js_redirects:
                expr = redir.get("expression", "location")
                url = str(redir.get("url", ""))
                url_disp = url if len(url) <= 140 else url[:137] + "..."
                lines.append(f"  {expr} -> {url_disp}")
                qparams = redir.get("query_params") or {}
                dparams = redir.get("decoded_params") or {}
                for qk, qv in list(qparams.items())[:8]:
                    if qk in dparams and isinstance(dparams[qk], dict):
                        tag_s = _format_blob_tag_and_len(dparams[qk])
                        prev = _format_blob_preview(dparams[qk], max_len=120)
                        lines.append(f"    query.{qk} {tag_s}: {prev}")
                    else:
                        qv_s = str(qv)
                        qv_b = len(qv_s.encode("utf-8"))
                        val_prev = cap_string_value(qv_s, max_len=72)
                        size_suffix = "" if val_prev.endswith("B>") else f" ({qv_b}B)"
                        lines.append(f"    query.{qk}: {val_prev}{size_suffix}")
                for dk, dv in dparams.items():
                    if dk not in qparams and isinstance(dv, dict):
                        tag_s = _format_blob_tag_and_len(dv)
                        prev = _format_blob_preview(dv, max_len=120)
                        lines.append(f"    {dk} {tag_s}: {prev}")

        if js_states:
            lines.append("")
            lines.append("JS STATE:")
            for st in js_states:
                name = st.get("name", "<state>")
                pattern = st.get("pattern", "global_state")
                raw_b = int(st.get("raw_bytes", 0))
                oversized = bool(st.get("oversized"))
                skel_txt = st.get("skeleton_text")
                decoded_fields = st.get("decoded_fields") or {}

                if oversized and skel_txt:
                    lines.append(f"  {name} [{pattern} | {raw_b:,}B | skeleton]:")
                    for sl in str(skel_txt).splitlines()[:18]:
                        lines.append(f"    {sl}")
                else:
                    val = st.get("value")
                    val_s = json.dumps(val, ensure_ascii=False, separators=(",", ":"))
                    if len(val_s) > 220:
                        val_s = val_s[:217] + "..."
                    lines.append(f"  {name} [{pattern} | {raw_b:,}B]: {val_s}")

                for fk, fblob in decoded_fields.items():
                    if isinstance(fblob, dict):
                        tag_s = _format_blob_tag_and_len(fblob)
                        prev = _format_blob_preview(fblob, max_len=360)
                        lines.append(f"    decoded {fk} {tag_s}: {prev}")

    side_flag = f" --side {side}" if side != "resp" else ""
    hints: list[str] = []
    full_text = "\n".join(lines)
    budget_for_body = max(200, max_bytes - 200)
    downgraded = False
    if len(full_text.encode("utf-8")) > budget_for_body:
        downgraded = True
        kept: list[str] = []
        used = 0
        for ln in lines:
            ln_b = len(ln.encode("utf-8")) + 1
            if used + ln_b > budget_for_body - 64 and kept:
                kept.append("... (omitted to fit --max-bytes)")
                break
            kept.append(ln)
            used += ln_b
        full_text = "\n".join(kept)
        hints.append(
            f"mitm-inspect body {display_file} #{flow.id}{side_flag} --html --max-bytes {max_bytes * 4}"
        )
    hints.append(f"mitm-inspect export {display_file} #{flow.id} --side {side}")

    return BodyView(
        side=side,
        mode="html",
        content_type=content_type,
        encoding_hint=body.encoding_hint if body else None,
        is_text=True,
        size_dec=size_dec,
        text=full_text,
        html_extraction=extraction_dict,
        hints=tuple(hints),
        downgraded=downgraded,
    )


def query_body(
    conn: sqlite3.Connection,
    flow_id: int,
    *,
    display_file: str,
    side: str = "resp",
    path: str | None = None,
    keys_only: bool = False,
    html_extract: bool = False,
    raw: bool = False,
    schema: bool = False,
    max_bytes: int = DEFAULT_BUDGET_BYTES,
) -> BodyReport:
    """Query, drill, or summarize a Flow's request or response body."""
    if html_extract and (path or keys_only or raw):
        raise UsageError("--html cannot be combined with --path, --keys, or --raw")
    if schema and (keys_only or html_extract or raw):
        raise UsageError("--schema cannot be combined with --keys, --html, or --raw")

    flow = load_flow_info(conn, flow_id)
    body = read_body(conn, flow_id, side)
    content_type = flow.req_content_type if side == "req" else flow.resp_content_type

    if html_extract:
        html_view = _build_html_extract_view(
            conn,
            flow,
            body,
            side=side,
            content_type=content_type,
            display_file=display_file,
            max_bytes=max_bytes,
        )
        return BodyReport(
            flow=flow,
            side=side,
            path=None,
            view=html_view,
            raw_mode=False,
            max_bytes=max_bytes,
            target_bytes=body.size_dec if body else 0,
        )

    if body is None or body.size_dec == 0:
        if path:
            raise PathResolutionError(f"Flow #{flow_id} has no {side} body to drill with --path {path!r}")
        if keys_only:
            raise PathResolutionError(f"Flow #{flow_id} has no {side} body for --keys")
        if schema:
            raise PathResolutionError(f"Flow #{flow_id} has no {side} body for --schema")
        empty_view = BodyView(
            side=side,
            mode="empty",
            content_type=content_type,
            encoding_hint=None,
            is_text=True,
            size_dec=0,
            text="(empty)",
        )
        return BodyReport(
            flow=flow,
            side=side,
            path=path,
            view=empty_view,
            raw_mode=raw,
            max_bytes=max_bytes,
            target_bytes=0,
        )

    # Binary body: NEVER emit raw binary to stdout (always 64B hex + ASCII preview + export hint)
    if not body.is_text:
        if path:
            raise PathResolutionError(
                f"Cannot apply --path {path!r} to binary {side} body ({content_type or 'binary'}); "
                f"use `mitm-inspect export {display_file} #{flow_id} --side {side}`"
            )
        if keys_only:
            raise PathResolutionError(
                f"Cannot apply --keys to binary {side} body ({content_type or 'binary'})"
            )
        if schema:
            raise PathResolutionError(
                f"Cannot apply --schema to binary {side} body ({content_type or 'binary'})"
            )
        preview = build_binary_preview(body.data, content_type=content_type)
        hint = f"mitm-inspect export {display_file} #{flow_id} --side {side}"
        bin_view = BodyView(
            side=side,
            mode="binary",
            content_type=content_type,
            encoding_hint=body.encoding_hint,
            is_text=False,
            size_dec=body.size_dec,
            text=preview.to_text(),
            binary_preview=preview,
            hints=(hint,),
        )
        return BodyReport(
            flow=flow,
            side=side,
            path=None,
            view=bin_view,
            raw_mode=False,
            max_bytes=max_bytes,
            target_bytes=body.size_dec,
        )

    text = body.text()
    is_json, parsed = _try_parse_json(text, content_type)

    if (path or keys_only or schema) and not is_json:
        flag = f"--path {path!r}" if path else ("--schema" if schema else "--keys")
        raise PathResolutionError(
            f"Cannot apply {flag} to non-JSON {side} body ({content_type or 'text'}); "
            f"use `mitm-inspect body {display_file} #{flow_id} --side {side} --raw` or `export`"
        )

    if is_json:
        target = resolve_path(parsed, path) if path else parsed
        target_compact = json.dumps(target, ensure_ascii=False, separators=(",", ":"))
        target_bytes = len(target_compact.encode("utf-8"))

        if schema:
            from mitm_inspect.body_schema import build_body_schema

            schema_hints_list = list(
                _suggest_schema_hints(
                    target,
                    display_file=display_file,
                    flow_id=flow_id,
                    side=side,
                    path=path,
                    target_bytes=target_bytes,
                    max_bytes=max_bytes,
                )
            )
            side_label = side.upper()
            path_label = f" {path}" if path else ""
            size_label = format_bytes(target_bytes or body.size_dec)
            header_line = f"Flow #{flow_id} {side_label}{path_label} ({size_label})[schema]"
            downgrade_line = (
                f"Downgraded to compact schema "
                f"({format_bytes(target_bytes)} > budget {format_bytes(max_bytes)})."
            )
            while True:
                hint_lines = "\n".join(f"  {h}" for h in schema_hints_list)
                chrome_reserve = len(
                    (
                        f"{header_line}\n\n\n{downgrade_line}\n\nNEXT:\n{hint_lines}"
                    ).encode("utf-8")
                )
                if chrome_reserve + 64 <= max_bytes or not schema_hints_list:
                    break
                schema_hints_list.pop(0)
            schema_hints = tuple(schema_hints_list)
            schema_budget = max(64, max_bytes - chrome_reserve - 1)
            schema_result = build_body_schema(target, max_bytes=schema_budget)
            schema_view = BodyView(
                side=side,
                mode="schema",
                content_type=content_type,
                encoding_hint=body.encoding_hint,
                is_text=True,
                size_dec=body.size_dec,
                text=schema_result.text,
                schema_tree=schema_result.structure,
                hints=schema_hints,
                downgraded=schema_result.downgraded,
            )
            return BodyReport(
                flow=flow,
                side=side,
                path=path,
                view=schema_view,
                raw_mode=False,
                max_bytes=max_bytes,
                target_bytes=target_bytes,
            )

        if keys_only:
            kview, kentries = _build_keys_view(
                target,
                side=side,
                content_type=content_type,
                encoding_hint=body.encoding_hint,
                size_dec=body.size_dec,
                max_bytes=max_bytes,
            )
            return BodyReport(
                flow=flow,
                side=side,
                path=path,
                view=kview,
                keys_entries=kentries,
                raw_mode=False,
                max_bytes=max_bytes,
                target_bytes=target_bytes,
            )

        if raw:
            raw_text = json.dumps(target, indent=2, ensure_ascii=False) if path else text
            raw_view = BodyView(
                side=side,
                mode="full",
                content_type=content_type,
                encoding_hint=body.encoding_hint,
                is_text=True,
                size_dec=body.size_dec,
                text=raw_text,
                value=target,
            )
            return BodyReport(
                flow=flow,
                side=side,
                path=path,
                view=raw_view,
                raw_mode=True,
                max_bytes=max_bytes,
                target_bytes=target_bytes,
            )

        # Budget-safe JSON rendering: pretty if fits, compact if fits, else recursive Skeleton downgrade!
        pretty = json.dumps(target, indent=2, ensure_ascii=False)
        if len(pretty.encode("utf-8")) <= max_bytes:
            full_view = BodyView(
                side=side,
                mode="full",
                content_type=content_type,
                encoding_hint=body.encoding_hint,
                is_text=True,
                size_dec=body.size_dec,
                text=pretty,
                value=target,
            )
            return BodyReport(
                flow=flow,
                side=side,
                path=path,
                view=full_view,
                raw_mode=False,
                max_bytes=max_bytes,
                target_bytes=target_bytes,
            )

        if target_bytes <= max_bytes:
            compact_view = BodyView(
                side=side,
                mode="full",
                content_type=content_type,
                encoding_hint=body.encoding_hint,
                is_text=True,
                size_dec=body.size_dec,
                text=target_compact,
                value=target,
            )
            return BodyReport(
                flow=flow,
                side=side,
                path=path,
                view=compact_view,
                raw_mode=False,
                max_bytes=max_bytes,
                target_bytes=target_bytes,
            )

        # Recursive Skeleton downgrade when subtree exceeds max_bytes
        hints = _suggest_subtree_hints(
            target,
            display_file=display_file,
            flow_id=flow_id,
            side=side,
            path=path,
            target_bytes=target_bytes,
            max_bytes=max_bytes,
        )
        chrome_reserve = 140 + sum(len(h.encode("utf-8")) + 3 for h in hints)
        skel_budget = max(200, max_bytes - chrome_reserve)
        skel = build_json_skeleton(target, max_bytes=skel_budget)
        downgraded_view = BodyView(
            side=side,
            mode="skeleton",
            content_type=content_type,
            encoding_hint=body.encoding_hint,
            is_text=True,
            size_dec=body.size_dec,
            text=skel.text,
            skeleton=skel,
            hints=hints,
            downgraded=True,
        )
        return BodyReport(
            flow=flow,
            side=side,
            path=path,
            view=downgraded_view,
            raw_mode=False,
            max_bytes=max_bytes,
            target_bytes=target_bytes,
        )

    # Non-JSON text body
    if raw:
        raw_view = BodyView(
            side=side,
            mode="full",
            content_type=content_type,
            encoding_hint=body.encoding_hint,
            is_text=True,
            size_dec=body.size_dec,
            text=text,
            value=text,
        )
        return BodyReport(
            flow=flow,
            side=side,
            path=None,
            view=raw_view,
            raw_mode=True,
            max_bytes=max_bytes,
            target_bytes=body.size_dec,
        )

    non_json_view = render_body_view(
        body,
        side=side,
        content_type=content_type,
        flow_id=flow_id,
        display_file=display_file,
        inline_limit=max_bytes,
        max_bytes=max(200, max_bytes - 220),
    )
    return BodyReport(
        flow=flow,
        side=side,
        path=None,
        view=non_json_view,
        raw_mode=False,
        max_bytes=max_bytes,
        target_bytes=body.size_dec,
    )


def format_body_text(report: BodyReport) -> str:
    """Render `BodyReport` as plain text (or pure raw content when `--raw` is active)."""
    if report.raw_mode:
        return report.view.text

    side_label = report.side.upper()
    path_label = f" {report.path}" if report.path else ""
    mode_label = f" [{report.view.mode}]" if report.view.mode != "full" else ""
    size_label = format_bytes(report.target_bytes or report.view.size_dec)
    header = f"Flow #{report.flow.id} {side_label}{path_label} ({size_label}){mode_label}"

    parts = [header, report.view.text]
    if report.view.downgraded:
        downgrade_target = "compact schema" if report.view.mode == "schema" else "Skeleton"
        parts.append(
            f"\nDowngraded to {downgrade_target} "
            f"({format_bytes(report.target_bytes)} > budget {format_bytes(report.max_bytes)})."
        )
    if report.view.hints:
        hint_lines = ["NEXT:"] + [f"  {h}" for h in report.view.hints]
        parts.append("\n".join(hint_lines))
    return "\n".join(parts)


def body_to_dict(report: BodyReport) -> dict[str, Any]:
    """Serialize `BodyReport` into a JSON-ready dictionary."""
    out = _body_view_to_dict(report.view)
    out["flow_id"] = report.flow.id
    out["path"] = report.path
    out["target_bytes"] = report.target_bytes
    if report.keys_entries is not None:
        out["keys"] = list(report.keys_entries)
    return out


# --- `mitm-inspect export` ---


@dataclass(frozen=True)
class ExportResult:
    """Result of exporting a Flow's decoded raw body to disk."""

    flow_id: int
    side: str
    path: Path
    size_bytes: int
    content_type: str | None
    is_text: bool


def _infer_export_suffix(content_type: str | None, is_text: bool) -> str:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    mapping = {
        "application/json": ".json",
        "text/json": ".json",
        "text/html": ".html",
        "application/xhtml+xml": ".html",
        "application/javascript": ".js",
        "text/javascript": ".js",
        "text/css": ".css",
        "application/xml": ".xml",
        "text/xml": ".xml",
        "application/x-www-form-urlencoded": ".txt",
        "text/plain": ".txt",
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/webp": ".webp",
        "image/avif": ".avif",
        "image/gif": ".gif",
        "image/svg+xml": ".svg",
        "application/pdf": ".pdf",
    }
    if ct in mapping:
        return mapping[ct]
    if "json" in ct:
        return ".json"
    if "html" in ct:
        return ".html"
    return ".txt" if is_text else ".bin"


def export_body(
    conn: sqlite3.Connection,
    flow_id: int,
    *,
    side: str = "resp",
    output_path: Path | str | None = None,
) -> ExportResult:
    """Write a Flow's decoded raw body to `output_path` or a generated temp file."""
    flow = load_flow_info(conn, flow_id)
    body = read_body(conn, flow_id, side)
    if body is None or body.size_dec == 0:
        raise MitmInspectError(f"Flow #{flow_id} has no {side} body to export.")

    content_type = flow.req_content_type if side == "req" else flow.resp_content_type
    if output_path is not None:
        dest = Path(output_path).expanduser()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body.data)
    else:
        suffix = _infer_export_suffix(content_type, body.is_text)
        with tempfile.NamedTemporaryFile(
            prefix=f"mitm-inspect-flow{flow_id}-{side}-",
            suffix=suffix,
            delete=False,
        ) as fh:
            fh.write(body.data)
            dest = Path(fh.name)

    return ExportResult(
        flow_id=flow_id,
        side=side,
        path=dest,
        size_bytes=len(body.data),
        content_type=content_type,
        is_text=body.is_text,
    )
