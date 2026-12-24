"""Dynamic parameter Provenance tracing for `mitm-inspect trace`.

Pure Python stdlib (zero mitmproxy import) for millisecond warm queries against
the local SQLite Index.
"""

from __future__ import annotations

import base64
import json
import re
import shlex
import sqlite3
import zlib
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Sequence
from urllib.parse import parse_qsl, quote, unquote, unquote_plus, urlsplit

from mitm_inspect.auto_decode import (
    DecodedBlob,
    decode_form_urlencoded,
    decode_multipart_bytes,
    decode_value,
)
from mitm_inspect.errors import FlowNotFoundError, PathResolutionError, UsageError
from mitm_inspect.path_drill import KeyToken, IndexToken, SliceToken, parse_path
from mitm_inspect.schema import FTS_NOISE_BODY_MAX_BYTES, read_artifacts, read_body
from mitm_inspect.search import extract_fts_tokens, find_value_in_json

SHORT_VALUE_MAX_LEN = 8
_MAX_FTS_PHRASE_TOKENS = 10
_MAX_RENDERED_CONSUMER_GROUPS = 24
_MAX_SUBFIELD_TRACES = 6

# Structured match ranks (lower = stronger origin signal)
_RANK_SET_COOKIE = 0
_RANK_JSON = 1
_RANK_HEADER = 2
_RANK_ARTIFACT = 3
_RANK_WS = 4
_RANK_TEXT_KV = 5
_RANK_TEXT_PROSE = 6

_AUTH_PREFIXES = ("bearer ", "token ")
_JWT_METADATA_KEYS = frozenset({"iss", "aud", "alg", "typ", "kid", "exp", "nbf", "iat", "ver"})


@dataclass(frozen=True)
class TraceLocator:
    """Flow-anchored target locator (`<id> --field | --cookie | --header | --query`)."""

    flow_id: int
    kind: str  # "field" | "cookie" | "header" | "query"
    name: str
    side: str | None = None  # "req" | "resp" | None


@dataclass(frozen=True)
class TraceOptions:
    """Query options for `mitm-inspect trace`."""

    include_noise_consumers: bool = False


@dataclass(frozen=True)
class TraceOccurrence:
    """One exact structural match of a traced value in a Flow."""

    flow_id: int
    flow_type: str
    method: str
    status_code: int | None
    error_msg: str | None
    host: str
    path: str
    is_noise: bool
    noise_reason: str | None
    side: str  # "req" | "resp"
    channel: str  # e.g. "resp.json", "resp.set_cookie", "req.cookie", "ws.upgrade.query"
    field_path: str
    encoding_tag: str | None
    is_structured: bool
    match_rank: int
    resp_content_type: str | None = None
    snippet: str | None = None


@dataclass(frozen=True)
class OriginInfo:
    """Resolved Provenance origin for the traced value."""

    status: str  # "signal" | "noise_fallback" | "later_flow_fallback" | "unproduced"
    occurrence: TraceOccurrence | None
    provenance_tag: str | None = None
    duplicate_set_cookie_count: int = 0
    set_cookie_last_flow_id: int | None = None


@dataclass(frozen=True)
class HopStep:
    """One step in the Transform / Hop Chain."""

    flow_id: int
    role: str  # "origin" | "hop" | "consumer"
    channel: str
    field_path: str
    encoding_tag: str | None
    host: str
    path: str
    method: str
    note: str | None = None


@dataclass(frozen=True)
class ConsumerGroup:
    """Deduplicated summary of downstream consumers grouped by `(channel, host, path)`."""

    channel: str
    field_path: str
    host: str
    path: str
    method: str
    encoding_tag: str | None
    is_noise: bool
    noise_reason: str | None
    count: int
    flow_ids: tuple[int, ...]


@dataclass(frozen=True)
class SubFieldTrace:
    """Recursive provenance trace for an inner scalar field unpacked from a structured blob."""

    sub_path: str
    value: str
    report: TraceReport


@dataclass(frozen=True)
class TraceReport:
    """Structured 3-part result of a `mitm-inspect trace` query."""

    query_mode: str  # "value" | "locator"
    value: str
    value_bytes: int
    value_encoding_tag: str | None
    target_flow_id: int | None
    target_side: str | None
    target_locator: str | None
    origin: OriginInfo
    hops: tuple[HopStep, ...]
    consumers: tuple[ConsumerGroup, ...]
    hidden_noise_consumers: int
    include_noise_consumers: bool
    sub_traces: tuple[SubFieldTrace, ...] = ()
    target_locator_kind: str | None = None
    target_locator_name: str | None = None
    later_echoes: tuple[TraceOccurrence, ...] = ()


DEFAULT_ALL_FIELDS_MAX_BYTES = 4096
ALL_FIELDS_MAX_DEPTH = 5
_MAX_ARRAY_ELEMENT_LEAVES = 64
_MAX_BATCH_ECHOES = 3
_TRIVIAL_TRACE_VALUES = frozenset(
    {"true", "false", "null", "none", "undefined", "yes", "no", "ok"}
)


@dataclass(frozen=True)
class AllFieldsOptions:
    """Options for batch `trace --all-fields` provenance."""

    side: str = "req"
    max_bytes: int = DEFAULT_ALL_FIELDS_MAX_BYTES
    max_depth: int = ALL_FIELDS_MAX_DEPTH


@dataclass(frozen=True)
class BatchTraceItem:
    """One traced non-constant leaf from a Flow."""

    kind: str  # "field" | "query" | "cookie" | "header"
    locator: str
    value: str
    value_bytes: int
    value_encoding_tag: str | None
    report: TraceReport


@dataclass(frozen=True)
class TraceAllFieldsReport:
    """Structured result of `mitm-inspect trace <ID> --all-fields`."""

    flow_id: int
    side: str
    max_bytes: int
    max_depth: int
    items: tuple[BatchTraceItem, ...]
    omitted_by_budget: int
    omitted_by_depth: int
    omitted_elements: int
    hints: tuple[str, ...]


@dataclass(frozen=True)
class _FieldCandidate:
    kind: str
    locator: str
    value: str
    source: str


@dataclass(frozen=True)
class _FlowMeta:
    id: int
    flow_type: str
    method: str
    status_code: int | None
    error_msg: str | None
    host: str
    path: str
    query: str
    pretty_url: str
    req_content_type: str | None
    resp_content_type: str | None
    is_noise: bool
    noise_reason: str | None


@dataclass(frozen=True)
class _Variant:
    text: str
    tag: str | None  # None for raw, "[url]" for url-encoded/decoded, "[b64]" / "[b64url]"


def _build_variants(value: str) -> list[_Variant]:
    """Build deduplicated cross-encoding search variants for `value`."""
    variants: list[_Variant] = [_Variant(text=value, tag=None)]
    seen: set[str] = {value}

    if "%" in value:
        dec = unquote(value)
        if dec and dec not in seen:
            seen.add(dec)
            variants.append(_Variant(text=dec, tag="[url]"))
        dec_plus = unquote_plus(value)
        if dec_plus and dec_plus not in seen:
            seen.add(dec_plus)
            variants.append(_Variant(text=dec_plus, tag="[url]"))

    enc = quote(value, safe="")
    if enc != value and enc not in seen:
        seen.add(enc)
        variants.append(_Variant(text=enc, tag="[url]"))

    # Raw Base64 / unpadded Base64url encodings for scalar tokens (when not already huge)
    if 6 <= len(value) <= 256:
        raw_bytes = value.encode("utf-8")
        b64_std = base64.b64encode(raw_bytes).decode("ascii")
        if b64_std not in seen:
            seen.add(b64_std)
            variants.append(_Variant(text=b64_std, tag="[b64]"))
        b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
        if b64_url not in seen:
            seen.add(b64_url)
            variants.append(_Variant(text=b64_url, tag="[b64url]"))

    return variants


def _build_safe_fts_query(text: str) -> str | None:
    """Build a bounded FTS5 MATCH phrase query suitable even for multi-KB tokens."""
    tokens = extract_fts_tokens(text)
    if not tokens:
        return None
    if len(tokens) <= _MAX_FTS_PHRASE_TOKENS:
        escaped = [t.replace('"', '""') for t in tokens]
        if len(escaped) == 1:
            return f'"{escaped[0]}"'
        return '"' + " ".join(escaped) + '"'

    # For very long tokens (e.g. 5KB PaReq or 1.4KB redirectResult), pick a contiguous
    # window of distinctive tokens from the start (prefix-safe).
    window = tokens[:_MAX_FTS_PHRASE_TOKENS]
    escaped = [t.replace('"', '""') for t in window]
    return '"' + " ".join(escaped) + '"'


def _load_flow_meta(conn: sqlite3.Connection, flow_id: int) -> _FlowMeta:
    row = conn.execute(
        "SELECT id, flow_type, method, status_code, error_msg, pretty_host, path, query, "
        "pretty_url, req_content_type, resp_content_type, is_noise, noise_reason "
        "FROM flows WHERE id = ?",
        (flow_id,),
    ).fetchone()
    if row is None:
        raise FlowNotFoundError(f"Flow #{flow_id} not found in Capture.")
    return _row_to_flow_meta(row)


def _row_to_flow_meta(row: sqlite3.Row) -> _FlowMeta:
    return _FlowMeta(
        id=int(row["id"]),
        flow_type=str(row["flow_type"]),
        method=str(row["method"]),
        status_code=int(row["status_code"]) if row["status_code"] is not None else None,
        error_msg=str(row["error_msg"]) if row["error_msg"] is not None else None,
        host=str(row["pretty_host"]),
        path=str(row["path"]),
        query=str(row["query"]),
        pretty_url=str(row["pretty_url"]),
        req_content_type=str(row["req_content_type"]) if row["req_content_type"] is not None else None,
        resp_content_type=str(row["resp_content_type"]) if row["resp_content_type"] is not None else None,
        is_noise=bool(row["is_noise"]),
        noise_reason=str(row["noise_reason"]) if row["noise_reason"] is not None else None,
    )


def _short_value_boundary_match(content: str, needle: str) -> tuple[int, bool] | None:
    """Check token & key-value boundaries for short values (`<= 8` chars) in unstructured text.

    Returns `(match_index, is_kv_context)` or `None`.
    """
    pat = re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(needle)}(?![A-Za-z0-9_-])")
    best_prose: int | None = None
    for m in pat.finditer(content):
        start, end = m.start(), m.end()
        left = content[max(0, start - 3) : start]
        right = content[end : min(len(content), end + 3)]
        # Key-value / quoted assignment context (e.g. "6VAP26", '6VAP26', =6VAP26&)
        is_quoted = (
            (start > 0 and content[start - 1] in ('"', "'") and end < len(content) and content[end] == content[start - 1])
            or ("=" in left and (not right or right[0] in ("&", ";", '"', "'", " ", "\r", "\n")))
        )
        if is_quoted:
            return start, True
        # Require clean non-word delimiter context (not inside random Base64/URL/HTML gibberish)
        left_ok = start == 0 or content[start - 1] in (" ", "\t", "\n", "\r", ":", "=", "(", "[", "{", ",", ";")
        right_ok = end == len(content) or content[end] in (" ", "\t", "\n", "\r", ",", ";", ")", "]", "}", "&")
        if left_ok and right_ok and best_prose is None:
            best_prose = start
    if best_prose is not None:
        return best_prose, False
    return None


def _text_body_match(content: str, needle: str, *, is_short: bool) -> tuple[int, bool] | None:
    """Match `needle` in unstructured text/JS/HTML body, returning `(pos, is_kv)` or None."""
    if is_short:
        return _short_value_boundary_match(content, needle)
    pos = content.find(needle)
    if pos == -1:
        return None
    # Check if surrounded by quotes/key-value syntax (like `"api-key":"<uuid>"`)
    left = content[max(0, pos - 2) : pos]
    right = content[pos + len(needle) : pos + len(needle) + 2]
    is_kv = any(ch in left for ch in ('"', "'", "=", ":")) and any(
        ch in right for ch in ('"', "'", "&", ";", ",", "}", "]")
    )
    return pos, is_kv


def _extract_js_context_snippet(content: str, pos: int, needle_len: int) -> str:
    start = max(0, pos - 36)
    end = min(len(content), pos + needle_len + 24)
    snip = " ".join(content[start:end].split())
    if start > 0:
        snip = "…" + snip
    if end < len(content):
        snip = snip + "…"
    return snip


def _extract_js_key_hint(content: str, pos: int) -> str | None:
    """Try to extract an enclosing JS property name immediately before `pos` (e.g. `api-key`)."""
    prefix = content[max(0, pos - 64) : pos]
    m = re.search(r"""["']?([A-Za-z_][A-Za-z0-9_.-]{1,40})["']?\s*[:=]\s*["']?$""", prefix)
    if m:
        return m.group(1)
    return None


def _match_in_url_string(url_str: str, needle: str, *, is_short: bool) -> tuple[str, str | None] | None:
    """Locate `needle` structurally inside a URL string (query param or path segment)."""
    try:
        parts = urlsplit(url_str)
    except ValueError:
        return None

    needle_unquoted = unquote(needle) if "%" in needle else needle
    needle_was_encoded = needle_unquoted != needle

    if parts.query:
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if v == needle:
                return f"?{k}", None
            if needle_was_encoded and v == needle_unquoted:
                return f"?{k}", "[url]"
            if "%" in v and unquote(v) == needle:
                return f"?{k}", "[url]"

    if parts.path:
        segs = [s for s in parts.path.split("/") if s]
        for idx, seg in enumerate(segs):
            if seg == needle:
                return f"path[{idx}]", None
            if needle_was_encoded and unquote(seg) == needle_unquoted:
                return f"path[{idx}]", "[url]"
            if "%" in seg and unquote(seg) == needle:
                return f"path[{idx}]", "[url]"

    if not is_short and url_str == needle:
        return "", None
    return None


def _match_in_artifact(
    art_kind: str,
    art_loc: str,
    decoded_text: str,
    variant: _Variant,
    *,
    side: str,
    flow_type: str,
    is_short: bool,
) -> tuple[str, str, str | None] | None:
    """Locate `variant.text` structurally inside an `extracted_artifacts` JSON payload.

    Returns `(channel, field_path, encoding_tag)` or `None`.
    """
    target = variant.text
    if target not in decoded_text:
        return None
    try:
        obj = json.loads(decoded_text)
    except (json.JSONDecodeError, ValueError):
        return None

    if art_kind == "html_form" and isinstance(obj, dict):
        prov = obj.get("provenance_tag")
        for inp in obj.get("inputs") or ():
            if not isinstance(inp, dict):
                continue
            iname = inp.get("name") or "?"
            if inp.get("value") == target:
                return (
                    f"{side}.html.form",
                    f'{art_loc}.input[name="{iname}"]',
                    prov or variant.tag,
                )
            dec = inp.get("decoded")
            if isinstance(dec, dict):
                sub_paths = find_value_in_json(dec.get("decoded"), target, max_hits=1)
                if sub_paths:
                    tag = dec.get("tag")
                    return (
                        f"{side}.html.form",
                        f'{art_loc}.input[name="{iname}"]{tag or ""}{sub_paths[0]}',
                        tag,
                    )
        action = obj.get("action")
        if isinstance(action, str) and target in action:
            u_hit = _match_in_url_string(action, target, is_short=is_short)
            if u_hit is not None:
                u_path, u_tag = u_hit
                return f"{side}.html.form", f"{art_loc}.action{u_path}", u_tag or prov
        return None

    if art_kind == "html_input" and isinstance(obj, dict):
        if obj.get("value") == target:
            return f"{side}.html.form", art_loc, variant.tag
        dec = obj.get("decoded")
        if isinstance(dec, dict):
            sub_paths = find_value_in_json(dec.get("decoded"), target, max_hits=1)
            if sub_paths:
                tag = dec.get("tag")
                return f"{side}.html.form", f'{art_loc}{tag or ""}{sub_paths[0]}', tag
        return None

    if art_kind == "js_state" and isinstance(obj, dict):
        if "value" in obj:
            paths = find_value_in_json(obj.get("value"), target, max_hits=1)
            if paths:
                return f"{side}.html.js", f"{art_loc}{paths[0]}", variant.tag
        dec_fields = obj.get("decoded_fields")
        if isinstance(dec_fields, dict):
            for fname, fdec in dec_fields.items():
                if not isinstance(fdec, dict):
                    continue
                sub_paths = find_value_in_json(fdec.get("decoded"), target, max_hits=1)
                if sub_paths:
                    tag = fdec.get("tag")
                    return (
                        f"{side}.html.js",
                        f"{art_loc}.{fname}{tag or ''}{sub_paths[0]}",
                        tag,
                    )
                # Also check URL-like values inside decoded_fields (e.g. originKey in threeDSMethodNotificationURL)
                dec_obj = fdec.get("decoded")
                if isinstance(dec_obj, dict):
                    for k, v in dec_obj.items():
                        if isinstance(v, str) and v.startswith(("http://", "https://")) and target in v:
                            u_hit = _match_in_url_string(v, target, is_short=is_short)
                            if u_hit is not None:
                                u_path, _ = u_hit
                                tag = fdec.get("tag")
                                return (
                                    f"{side}.html.js",
                                    f"{art_loc}.{fname}{tag or ''}.{k}{u_path}",
                                    tag,
                                )
        return None

    if art_kind == "js_redirect" and isinstance(obj, dict):
        qparams = obj.get("query_params")
        if isinstance(qparams, dict):
            for k, v in qparams.items():
                if v == target:
                    return f"{side}.html.js", f"{art_loc}?{k}", variant.tag
        url_val = obj.get("url") or obj.get("target_url")
        if isinstance(url_val, str) and target in url_val:
            u_hit = _match_in_url_string(url_val, target, is_short=is_short)
            if u_hit is not None:
                u_path, u_tag = u_hit
                return f"{side}.html.js", f"{art_loc}{u_path}", u_tag or variant.tag
        return None

    if art_kind == "decoded_blob" and isinstance(obj, dict):
        tag = obj.get("tag")
        sub_paths = find_value_in_json(obj.get("decoded"), target, max_hits=1)
        if not sub_paths:
            return None
        sub = sub_paths[0]
        # Map locator prefix to semantic channel
        if art_loc.startswith("form."):
            fname = art_loc[5:]
            return f"{side}.form", f"{fname}{tag or ''}{sub}", tag
        if art_loc.startswith("multipart."):
            fname = art_loc[10:]
            return f"{side}.multipart", f"{fname}{tag or ''}{sub}", tag
        if art_loc.startswith("url.query."):
            qname = art_loc[10:]
            ch = "ws.upgrade.query" if (side == "req" and flow_type == "ws") else f"{side}.query"
            return ch, f"{qname}{tag or ''}{sub}", tag
        if art_loc.startswith("url.path"):
            return f"{side}.path", f"{art_loc}{tag or ''}{sub}", tag
        if art_loc.startswith("cookie."):
            cname = art_loc[7:]
            ch = (
                "resp.set_cookie"
                if side == "resp"
                else ("ws.upgrade.cookie" if flow_type == "ws" else "req.cookie")
            )
            return ch, f"{cname}{tag or ''}{sub}", tag
        if art_loc.startswith("header."):
            hname = art_loc[7:]
            ch = "ws.upgrade.header" if (side == "req" and flow_type == "ws") else f"{side}.header"
            return ch, f"{hname}{tag or ''}{sub}", tag
        if art_loc.startswith("json:"):
            jloc = art_loc[5:]
            return f"{side}.json", f"{jloc}{tag or ''}{sub}", tag
        return f"{side}.artifact", f"{art_loc}{tag or ''}{sub}", tag

    return None


def _match_in_form_body(
    content: str,
    variant: _Variant,
    *,
    is_short: bool,
) -> list[tuple[str, str | None]]:
    """Return `(field_name, encoding_tag)` matches inside a form-urlencoded body."""
    hits: list[tuple[str, str | None]] = []
    target = variant.text
    for k, v in parse_qsl(content, keep_blank_values=True):
        if v == target:
            hits.append((k, variant.tag))
        elif "%" in v and unquote(v) == target:
            hits.append((k, "[url]"))
    return hits


def _match_in_multipart_body(
    raw_bytes: bytes,
    content_type: str | None,
    variant: _Variant,
) -> list[tuple[str, str | None]]:
    """Return `(field_path, encoding_tag)` matches inside a multipart/form-data body."""
    hits: list[tuple[str, str | None]] = []
    target = variant.text
    for field in decode_multipart_bytes(raw_bytes, content_type):
        if field.value == target:
            hits.append((field.name, variant.tag))
        elif field.decoded is not None:
            sub_paths = find_value_in_json(field.decoded.decoded, target, max_hits=1)
            if sub_paths:
                hits.append((f"{field.name}{field.decoded.tag}{sub_paths[0]}", field.decoded.tag))
    return hits


def _scan_structured_matches(
    conn: sqlite3.Connection,
    variants: list[_Variant],
    *,
    side: str,
    is_short: bool,
    include_noise: bool,
    min_flow_id: int | None = None,
    max_flow_id: int | None = None,
    scan_large_noise_bodies: bool = False,
) -> list[TraceOccurrence]:
    """Find all occurrences of `variants` on `side` (`'req'` or `'resp'`)."""
    occurrences: list[TraceOccurrence] = []
    seen_keys: set[tuple[int, str, str]] = set()

    def _add(occ: TraceOccurrence) -> None:
        key = (occ.flow_id, occ.channel, occ.field_path)
        if key in seen_keys:
            return
        seen_keys.add(key)
        occurrences.append(occ)

    variant_texts = [v.text for v in variants]
    variant_by_text = {v.text: v for v in variants}

    # 1. Exact cookie matches from the indexed `cookies` table
    event_type = "set_cookie" if side == "resp" else "sent"
    cookie_placeholders = ",".join("?" for _ in variant_texts)
    c_clauses = [f"c.event_type = ?", f"c.value IN ({cookie_placeholders})"]
    c_params: list[Any] = [event_type, *variant_texts]
    if not include_noise:
        c_clauses.append("f.is_noise = 0")
    if min_flow_id is not None:
        c_clauses.append("c.flow_id >= ?")
        c_params.append(min_flow_id)
    if max_flow_id is not None:
        c_clauses.append("c.flow_id <= ?")
        c_params.append(max_flow_id)

    c_rows = conn.execute(
        "SELECT c.flow_id, c.name, c.value, "
        "f.flow_type, f.method, f.status_code, f.error_msg, f.pretty_host, f.path, "
        "f.is_noise, f.noise_reason, f.resp_content_type "
        "FROM cookies c JOIN flows f ON f.id = c.flow_id "
        "WHERE " + " AND ".join(c_clauses) + " ORDER BY c.flow_id ASC",
        c_params,
    ).fetchall()
    for r in c_rows:
        ft = str(r["flow_type"])
        ch = (
            "resp.set_cookie"
            if side == "resp"
            else ("ws.upgrade.cookie" if ft == "ws" else "req.cookie")
        )
        v_obj = variant_by_text.get(str(r["value"]))
        _add(
            TraceOccurrence(
                flow_id=int(r["flow_id"]),
                flow_type=ft,
                method=str(r["method"]),
                status_code=int(r["status_code"]) if r["status_code"] is not None else None,
                error_msg=str(r["error_msg"]) if r["error_msg"] is not None else None,
                host=str(r["pretty_host"]),
                path=str(r["path"]),
                is_noise=bool(r["is_noise"]),
                noise_reason=str(r["noise_reason"]) if r["noise_reason"] is not None else None,
                side=side,
                channel=ch,
                field_path=str(r["name"]),
                encoding_tag=v_obj.tag if v_obj else None,
                is_structured=True,
                match_rank=_RANK_SET_COOKIE,
                resp_content_type=str(r["resp_content_type"]) if r["resp_content_type"] is not None else None,
            )
        )

    # 2. FTS5-backed scan across url, header, artifact, ws, body
    fts_rows_by_key: dict[tuple[int, str, str, str], tuple[sqlite3.Row, list[_Variant]]] = {}
    for var in variants:
        fts_q = _build_safe_fts_query(var.text)
        if fts_q is None:
            continue
        clauses = ["search_fts MATCH ?", "s.side = ?"]
        params: list[Any] = [fts_q, side]
        if not include_noise:
            clauses.append("f.is_noise = 0")
        if min_flow_id is not None:
            clauses.append("s.flow_id >= ?")
            params.append(min_flow_id)
        if max_flow_id is not None:
            clauses.append("s.flow_id <= ?")
            params.append(max_flow_id)

        rows = conn.execute(
            "SELECT s.flow_id, s.side, s.kind, s.locator, s.content, "
            "f.flow_type, f.method, f.status_code, f.error_msg, f.pretty_host, f.path, f.query, "
            "f.req_content_type, f.resp_content_type, f.is_noise, f.noise_reason "
            "FROM search_fts s JOIN flows f ON f.id = s.flow_id "
            "WHERE " + " AND ".join(clauses) + " ORDER BY s.flow_id ASC",
            params,
        ).fetchall()
        for r in rows:
            content = str(r["content"])
            if var.text not in content:
                continue
            rkey = (int(r["flow_id"]), str(r["side"]), str(r["kind"]), str(r["locator"]))
            if rkey not in fts_rows_by_key:
                fts_rows_by_key[rkey] = (r, [var])
            else:
                fts_rows_by_key[rkey][1].append(var)

    # Track flows that already had a structured body/artifact match on this side
    flows_with_structured_body: set[int] = set()
    # Process artifacts, url, headers, ws first, then bodies (so structured artifacts beat prose body hits)
    kind_prio = {"artifact": 0, "url": 1, "header": 2, "ws": 3, "body": 4}
    ordered_fts = sorted(
        fts_rows_by_key.values(),
        key=lambda pair: (int(pair[0]["flow_id"]), kind_prio.get(str(pair[0]["kind"]), 9)),
    )

    # Collect header flow_ids to fetch exact header rows in a single batch query
    header_flow_ids = {
        int(r["flow_id"]) for r, _ in ordered_fts if str(r["kind"]) == "header"
    }
    headers_by_flow: dict[int, list[tuple[str, str]]] = defaultdict(list)
    if header_flow_ids:
        ph = ",".join("?" for _ in header_flow_ids)
        for hr in conn.execute(
            f"SELECT flow_id, name, value FROM headers WHERE side = ? AND flow_id IN ({ph})",
            [side, *header_flow_ids],
        ).fetchall():
            headers_by_flow[int(hr["flow_id"])].append((str(hr["name"]), str(hr["value"])))

    for r, matched_vars in ordered_fts:
        flow_id = int(r["flow_id"])
        flow_type = str(r["flow_type"])
        method = str(r["method"])
        status_code = int(r["status_code"]) if r["status_code"] is not None else None
        error_msg = str(r["error_msg"]) if r["error_msg"] is not None else None
        host = str(r["pretty_host"])
        path = str(r["path"])
        is_noise = bool(r["is_noise"])
        noise_reason = str(r["noise_reason"]) if r["noise_reason"] is not None else None
        resp_ct = str(r["resp_content_type"]) if r["resp_content_type"] is not None else None
        req_ct = str(r["req_content_type"]) if r["req_content_type"] is not None else None
        kind = str(r["kind"])
        locator = str(r["locator"])
        content = str(r["content"])

        def _make(
            channel: str,
            field_path: str,
            encoding_tag: str | None,
            is_structured: bool,
            match_rank: int,
            snippet: str | None = None,
        ) -> TraceOccurrence:
            return TraceOccurrence(
                flow_id=flow_id,
                flow_type=flow_type,
                method=method,
                status_code=status_code,
                error_msg=error_msg,
                host=host,
                path=path,
                is_noise=is_noise,
                noise_reason=noise_reason,
                side=side,
                channel=channel,
                field_path=field_path,
                encoding_tag=encoding_tag,
                is_structured=is_structured,
                match_rank=match_rank,
                resp_content_type=resp_ct,
                snippet=snippet,
            )

        if kind == "artifact":
            art_kind, _, art_loc = locator.partition(":")
            for var in matched_vars:
                hit = _match_in_artifact(
                    art_kind,
                    art_loc,
                    content,
                    var,
                    side=side,
                    flow_type=flow_type,
                    is_short=is_short,
                )
                if hit is not None:
                    ch, fp, enc_tag = hit
                    _add(_make(ch, fp, enc_tag, True, _RANK_ARTIFACT))
                    flows_with_structured_body.add(flow_id)
                    break

        elif kind == "url":
            # Match query params or path segments structurally
            matched_url = False
            for var in matched_vars:
                u_hit = _match_in_url_string(content, var.text, is_short=is_short)
                if u_hit is not None:
                    u_path, u_tag = u_hit
                    if u_path.startswith("?"):
                        qname = u_path[1:]
                        ch = "ws.upgrade.query" if flow_type == "ws" else "req.query"
                        _add(_make(ch, qname, u_tag or var.tag, True, _RANK_HEADER))
                        matched_url = True
                        break
                    if u_path.startswith("path["):
                        ch = "ws.upgrade.path" if flow_type == "ws" else "req.path"
                        _add(_make(ch, u_path, u_tag or var.tag, True, _RANK_HEADER))
                        matched_url = True
                        break
            if not matched_url and not is_short:
                # Fallback if long token appears verbatim inside URL query/path
                for var in matched_vars:
                    if var.text in content:
                        ch = "ws.upgrade.query" if flow_type == "ws" else "req.query"
                        _add(_make(ch, "url", var.tag, True, _RANK_HEADER))
                        break

        elif kind == "header":
            for hname, hval in headers_by_flow.get(flow_id, ()):
                hl = hname.lower()
                if hl in ("cookie", "set-cookie"):
                    continue  # Handled via `cookies` table with exact cookie names
                for var in matched_vars:
                    if var.text not in hval:
                        continue
                    ch = "ws.upgrade.header" if (side == "req" and flow_type == "ws") else f"{side}.header"
                    # Exact header value match
                    if hval.strip() == var.text:
                        _add(_make(ch, hname, var.tag, True, _RANK_HEADER))
                        break
                    # Authorization: Bearer <token>
                    hval_s = hval.strip()
                    matched_auth = False
                    for pref in _AUTH_PREFIXES:
                        if hval_s.lower().startswith(pref) and hval_s[len(pref) :].strip() == var.text:
                            scheme_lbl = hval_s[: len(pref) - 1]
                            _add(_make(ch, f"{hname} ({scheme_lbl})", var.tag, True, _RANK_HEADER))
                            matched_auth = True
                            break
                    if matched_auth:
                        break
                    # URL-valued header (Location, Referer, Origin)
                    if hl in ("location", "referer", "content-location") or hval_s.startswith(
                        ("http://", "https://", "/")
                    ):
                        u_hit = _match_in_url_string(hval_s, var.text, is_short=is_short)
                        if u_hit is not None:
                            u_path, u_tag = u_hit
                            _add(_make(ch, f"{hname}{u_path}", u_tag or var.tag, True, _RANK_HEADER))
                            break
                    # Long token inside non-URL header
                    if not is_short:
                        _add(_make(ch, hname, var.tag, True, _RANK_HEADER))
                        break

        elif kind == "ws":
            ws_ch = "req.ws" if side == "req" else "resp.ws"
            matched_ws = False
            for var in matched_vars:
                for line in content.splitlines():
                    stripped = line.strip()
                    if not stripped or var.text not in stripped:
                        continue
                    if stripped[0] in "{[":
                        try:
                            parsed = json.loads(stripped)
                        except (json.JSONDecodeError, ValueError):
                            parsed = None
                        if parsed is not None:
                            paths = find_value_in_json(parsed, var.text, max_hits=1)
                            if paths:
                                _add(_make(ws_ch, f"{locator}{paths[0]}", var.tag, True, _RANK_WS))
                                matched_ws = True
                                break
                    if not is_short and stripped == var.text:
                        _add(_make(ws_ch, locator, var.tag, True, _RANK_WS))
                        matched_ws = True
                        break
                if matched_ws:
                    break

        elif kind == "body":
            ct = ((resp_ct if side == "resp" else req_ct) or "").lower()
            stripped = content.lstrip()
            matched_structured = False

            # a. JSON body
            if "json" in ct or stripped.startswith(("{", "[")):
                try:
                    parsed = json.loads(content)
                except (json.JSONDecodeError, ValueError):
                    parsed = None
                if parsed is not None:
                    for var in matched_vars:
                        paths = find_value_in_json(parsed, var.text, max_hits=3)
                        if paths:
                            for p in paths[:1]:
                                _add(_make(f"{side}.json", p, var.tag, True, _RANK_JSON))
                            flows_with_structured_body.add(flow_id)
                            matched_structured = True
                            break
                    if matched_structured:
                        continue
                    # If JSON parsed and already matched via html-in-json / decoded_blob artifact, skip raw text
                    if flow_id in flows_with_structured_body:
                        continue

            # b. Form-urlencoded body
            if "x-www-form-urlencoded" in ct:
                for var in matched_vars:
                    fhits = _match_in_form_body(content, var, is_short=is_short)
                    if fhits:
                        for fname, ftag in fhits[:1]:
                            _add(_make(f"{side}.form", fname, ftag, True, _RANK_JSON))
                        flows_with_structured_body.add(flow_id)
                        matched_structured = True
                        break
                if matched_structured or flow_id in flows_with_structured_body:
                    continue

            # c. Multipart form body
            if "multipart/form-data" in ct:
                for var in matched_vars:
                    mhits = _match_in_multipart_body(content.encode("utf-8"), ct, var)
                    if mhits:
                        for mpath, mtag in mhits[:1]:
                            _add(_make(f"{side}.multipart", mpath, mtag, True, _RANK_JSON))
                        flows_with_structured_body.add(flow_id)
                        matched_structured = True
                        break
                if matched_structured or flow_id in flows_with_structured_body:
                    continue

            # d. If flow already has a structured HTML/JS artifact match, don't duplicate as unstructured prose
            if flow_id in flows_with_structured_body:
                continue

            # e. Oversized JS hydration/state inside HTML response body (e.g. `window.hydrateClient({ paReq: ... })`)
            if side == "resp" and ("html" in ct or stripped[:64].lower().startswith(("<!doctype", "<html"))):
                for var in matched_vars:
                    if var.text not in content:
                        continue
                    t_hit = _text_body_match(content, var.text, is_short=is_short)
                    if t_hit is not None:
                        pos, is_kv = t_hit
                        js_key = _extract_js_key_hint(content, pos)
                        # Check if inside a hydration call like window.hydrateClient({...})
                        if js_key and not is_short and is_kv:
                            prefix_win = content[max(0, pos - 6000) : pos]
                            m_hyd = re.findall(r"(window\.[A-Za-z_$][A-Za-z0-9_$.]*)\s*(?:\(\s*\{|=\s*\{)", prefix_win)
                            if m_hyd:
                                _add(
                                    _make(
                                        "resp.html.js",
                                        f"{m_hyd[-1]}.{js_key}",
                                        var.tag,
                                        True,
                                        _RANK_ARTIFACT,
                                    )
                                )
                                matched_structured = True
                                break
                        rank = _RANK_TEXT_KV if is_kv else _RANK_TEXT_PROSE
                        snip = _extract_js_context_snippet(content, pos, len(var.text))
                        fp = f"body ({js_key})" if (is_kv and js_key) else "body"
                        _add(_make(f"{side}.text", fp, var.tag, False, rank, snippet=snip))
                        break
                continue

            # f. Generic text / JS body fallback
            for var in matched_vars:
                t_hit = _text_body_match(content, var.text, is_short=is_short)
                if t_hit is not None:
                    pos, is_kv = t_hit
                    js_key = _extract_js_key_hint(content, pos)
                    rank = _RANK_TEXT_KV if is_kv else _RANK_TEXT_PROSE
                    snip = _extract_js_context_snippet(content, pos, len(var.text))
                    fp = f"js:{js_key}" if (is_kv and js_key and "javascript" in ct) else ("body" if not js_key else f"body ({js_key})")
                    _add(_make(f"{side}.text", fp, var.tag, False, rank, snippet=snip))
                    break

    # 3. Optional scan of large Noise text bodies (> FTS_NOISE_BODY_MAX_BYTES) skipped from FTS5
    if scan_large_noise_bodies and include_noise:
        clauses = ["f.is_noise = 1", "b.side = ?", "b.is_text = 1", "b.size_dec > ?"]
        params = [side, FTS_NOISE_BODY_MAX_BYTES]
        if min_flow_id is not None:
            clauses.append("b.flow_id >= ?")
            params.append(min_flow_id)
        if max_flow_id is not None:
            clauses.append("b.flow_id <= ?")
            params.append(max_flow_id)

        b_rows = conn.execute(
            "SELECT b.flow_id, b.blob_zlib, "
            "f.flow_type, f.method, f.status_code, f.error_msg, f.pretty_host, f.path, "
            "f.resp_content_type, f.is_noise, f.noise_reason "
            "FROM bodies b JOIN flows f ON f.id = b.flow_id "
            "WHERE " + " AND ".join(clauses) + " "
            "ORDER BY CASE WHEN f.noise_reason = 'static' THEN 0 ELSE 1 END ASC, b.flow_id ASC",
            params,
        ).fetchall()

        variant_bytes = [(v, v.text.encode("utf-8")) for v in variants]
        # Cache negative decompression checks by blob bytes to skip duplicate Soft-404s
        negative_blobs: set[bytes] = set()
        found_static_hit = False
        for r in b_rows:
            if found_static_hit and str(r["noise_reason"] or "") != "static":
                break
            blob = r["blob_zlib"]
            if not blob or blob in negative_blobs:
                continue
            raw_bytes = zlib.decompress(blob)
            matched_pair: tuple[_Variant, bytes] | None = None
            for v, vb in variant_bytes:
                if vb in raw_bytes:
                    matched_pair = (v, vb)
                    break
            if matched_pair is None:
                negative_blobs.add(blob)
                continue

            var, _ = matched_pair
            text = raw_bytes.decode("utf-8", errors="replace")
            t_hit = _text_body_match(text, var.text, is_short=is_short)
            if t_hit is None:
                continue
            if str(r["noise_reason"] or "") == "static":
                found_static_hit = True
            pos, is_kv = t_hit
            js_key = _extract_js_key_hint(text, pos)
            resp_ct = str(r["resp_content_type"]) if r["resp_content_type"] is not None else None
            ct_low = (resp_ct or "").lower()
            is_js = "javascript" in ct_low or str(r["path"]).lower().endswith(".js")
            if is_kv and js_key and is_js:
                fp = f'js["{js_key}"]'
            elif is_kv and js_key:
                fp = f"body ({js_key})"
            else:
                fp = "body"
            snip = _extract_js_context_snippet(text, pos, len(var.text))
            _add(
                TraceOccurrence(
                    flow_id=int(r["flow_id"]),
                    flow_type=str(r["flow_type"]),
                    method=str(r["method"]),
                    status_code=int(r["status_code"]) if r["status_code"] is not None else None,
                    error_msg=str(r["error_msg"]) if r["error_msg"] is not None else None,
                    host=str(r["pretty_host"]),
                    path=str(r["path"]),
                    is_noise=bool(r["is_noise"]),
                    noise_reason=str(r["noise_reason"]) if r["noise_reason"] is not None else None,
                    side=side,
                    channel=f"{side}.text",
                    field_path=fp,
                    encoding_tag=var.tag,
                    is_structured=False,
                    match_rank=_RANK_TEXT_KV if is_kv else _RANK_TEXT_PROSE,
                    resp_content_type=resp_ct,
                    snippet=snip,
                )
            )

    occurrences.sort(key=lambda o: (o.flow_id, o.match_rank, o.channel, o.field_path))
    return occurrences


def _pick_best_origin(candidates: list[TraceOccurrence], *, is_short: bool) -> TraceOccurrence | None:
    """Select the strongest origin candidate.

    Always ranks structured fields (`is_structured=True`: JSON leaf, Set-Cookie,
    header, HTML form/JS state, WS JSON) ahead of unstructured text/prose hits.
    Within structured fields, picks the earliest Flow (`flow_id ASC`), then lowest `match_rank`.
    """
    if not candidates:
        return None
    structured = [c for c in candidates if c.is_structured]
    if structured:
        structured.sort(key=lambda c: (c.flow_id, c.match_rank, c.channel))
        return structured[0]
    # Unstructured fallback: prefer key-value matches over bare prose, then earliest flow
    ordered = sorted(candidates, key=lambda c: (c.match_rank, c.flow_id, c.channel))
    return ordered[0]


def _format_fallback_tag(
    occ: TraceOccurrence,
    *,
    after_flow_id: int | None,
) -> str:
    after_part = (
        f" (after #{after_flow_id})"
        if (after_flow_id is not None and occ.flow_id >= after_flow_id)
        else ""
    )
    if occ.is_noise:
        ct = (occ.resp_content_type or "").lower()
        is_js = "javascript" in ct or occ.path.lower().endswith(".js")
        if occ.noise_reason == "static" and is_js:
            return f"[from static JS #{occ.flow_id}{after_part}]"
        if occ.noise_reason == "static":
            return f"[from static asset #{occ.flow_id}{after_part}]"
        reason = occ.noise_reason or "noise"
        return f"[from noise:{reason} #{occ.flow_id}{after_part}]"
    return f"[from later flow #{occ.flow_id}{after_part}]"


def _count_duplicate_set_cookies(
    conn: sqlite3.Connection,
    cookie_name: str,
    variants: list[_Variant],
) -> tuple[int, int | None]:
    texts = [v.text for v in variants]
    ph = ",".join("?" for _ in texts)
    row = conn.execute(
        f"SELECT COUNT(DISTINCT flow_id), MAX(flow_id) FROM cookies "
        f"WHERE event_type = 'set_cookie' AND name = ? AND value IN ({ph})",
        [cookie_name, *texts],
    ).fetchone()
    if row is None or not row[0]:
        return 0, None
    return int(row[0]), int(row[1]) if row[1] is not None else None


def _build_hops(
    origin: OriginInfo,
    all_resp_hits: list[TraceOccurrence],
    signal_consumers: list[TraceOccurrence],
) -> tuple[HopStep, ...]:
    """Build concise Transform / Hop Chain when format/channel changes across hops."""
    if origin.occurrence is None:
        return ()

    orig = origin.occurrence
    steps: list[HopStep] = []
    seen_step_keys: set[tuple[int, str, str]] = set()

    def _add_step(
        occ: TraceOccurrence,
        role: str,
        note: str | None = None,
    ) -> None:
        key = (occ.flow_id, occ.channel, occ.field_path)
        if key in seen_step_keys:
            return
        seen_step_keys.add(key)
        steps.append(
            HopStep(
                flow_id=occ.flow_id,
                role=role,
                channel=occ.channel,
                field_path=occ.field_path,
                encoding_tag=occ.encoding_tag,
                host=occ.host,
                path=occ.path,
                method=occ.method,
                note=note,
            )
        )

    # 1. Intermediate Signal response re-emitters whose channel/format differs from origin
    #    (e.g. PaReq: #155 html-in-json -> #156 html form -> #157 js hydrateClient -> #180 req.json)
    intermediate_resps: list[TraceOccurrence] = []
    seen_resp_channels: set[tuple[str, str | None]] = {(orig.channel, orig.encoding_tag)}
    req_by_flow: dict[int, list[TraceOccurrence]] = defaultdict(list)
    for c in signal_consumers:
        req_by_flow[c.flow_id].append(c)

    for r in all_resp_hits:
        if r.flow_id <= orig.flow_id or r.is_noise:
            continue
        # Only include intermediate response hops that change channel/encoding OR relay a form/HTML/JS flow
        if r.flow_id in req_by_flow and (
            (r.channel, r.encoding_tag) not in seen_resp_channels
            or r.channel in ("resp.html.form", "resp.html.js")
        ):
            seen_resp_channels.add((r.channel, r.encoding_tag))
            intermediate_resps.append(r)

    # 2. Check distinct consumer channels/encodings compared to origin
    distinct_consumer_transforms: list[tuple[TraceOccurrence, str | None]] = []
    seen_cons_sig: set[tuple[str, str | None]] = set()
    for c in signal_consumers:
        sig = (c.channel, c.encoding_tag)
        if sig in seen_cons_sig:
            continue
        seen_cons_sig.add(sig)
        note: str | None = None
        if orig.channel == "resp.json" and c.channel == "req.cookie":
            note = "JS-written cookie"
        elif orig.channel == "resp.json" and c.channel == "ws.upgrade.query":
            note = "WS upgrade query"
        elif orig.channel == "resp.json" and c.channel == "req.header":
            note = "header"
        elif orig.encoding_tag and c.encoding_tag and orig.encoding_tag != c.encoding_tag:
            note = f"{orig.encoding_tag} → {c.encoding_tag}"
        elif orig.encoding_tag and not c.encoding_tag:
            note = f"decoded from {orig.encoding_tag}"
        elif not orig.encoding_tag and c.encoding_tag:
            note = f"encoded as {c.encoding_tag}"
        elif orig.channel != "resp.set_cookie" or c.channel != "req.cookie":
            if orig.channel.split(".", 1)[-1] != c.channel.split(".", 1)[-1]:
                note = f"{orig.channel} → {c.channel}"
        distinct_consumer_transforms.append((c, note))

    has_transform = bool(intermediate_resps) or any(
        note is not None for _, note in distinct_consumer_transforms
    )
    if not has_transform:
        return ()

    _add_step(orig, "origin")

    if intermediate_resps:
        for r in intermediate_resps[:6]:
            for rc in req_by_flow.get(r.flow_id, ())[:1]:
                _add_step(rc, "hop")
            _add_step(r, "hop")
        # Include terminal consumer(s) after the last intermediate hop
        last_hop_id = intermediate_resps[-1].flow_id
        for c in signal_consumers:
            if c.flow_id > last_hop_id:
                _add_step(c, "consumer")
                break
    else:
        for c, note in distinct_consumer_transforms[:5]:
            _add_step(c, "consumer", note=note)

    return tuple(steps)


def _group_consumers(
    consumers: list[TraceOccurrence],
    *,
    include_noise: bool,
) -> tuple[tuple[ConsumerGroup, ...], int]:
    """Group consumers by `(channel, host, path, is_noise, noise_reason)` and count hidden Noise."""
    hidden_noise = 0
    buckets: dict[tuple[str, str, str, bool, str | None], list[TraceOccurrence]] = {}

    for occ in consumers:
        if occ.is_noise and not include_noise:
            hidden_noise += 1
            continue
        key = (occ.channel, occ.host, occ.path, occ.is_noise, occ.noise_reason)
        buckets.setdefault(key, []).append(occ)

    groups: list[ConsumerGroup] = []
    for (channel, host, path, is_noise, noise_reason), items in buckets.items():
        flow_ids = tuple(sorted({it.flow_id for it in items}))
        first = items[0]
        # Collect distinct field paths cleanly
        fpaths = list(dict.fromkeys(it.field_path for it in items))
        fp_str = fpaths[0] if len(fpaths) == 1 else f"{fpaths[0]} (+{len(fpaths) - 1})"
        groups.append(
            ConsumerGroup(
                channel=channel,
                field_path=fp_str,
                host=host,
                path=path,
                method=first.method,
                encoding_tag=first.encoding_tag,
                is_noise=is_noise,
                noise_reason=noise_reason,
                count=len(flow_ids),
                flow_ids=flow_ids,
            )
        )

    groups.sort(key=lambda g: (g.is_noise, g.flow_ids[0], g.channel, g.host, g.path))
    return tuple(groups), hidden_noise


# ---------------------------------------------------------------------------
# Flow + locator target extraction (`<id> --field | --cookie | --header | --query`)
# ---------------------------------------------------------------------------


def _resolve_tokens_with_autodecode(
    data: Any,
    tokens: Sequence[Any],
    *,
    expr: str,
) -> Any:
    """Resolve pre-parsed `tokens` against `data`, auto-decoding intermediate strings."""
    current = data
    for tok in tokens:
        if isinstance(current, str):
            blob = decode_value(current)
            if blob is not None:
                current = blob.decoded
                # Convenience for JWT: allow `.sub` directly without `.payload.sub`
                if (
                    blob.kind == "jwt"
                    and isinstance(tok, KeyToken)
                    and isinstance(current, dict)
                    and tok.key not in current
                    and isinstance(current.get("payload"), dict)
                    and tok.key in current["payload"]
                ):
                    current = current["payload"]
        if isinstance(tok, KeyToken):
            if not isinstance(current, dict) or tok.key not in current:
                raise PathResolutionError(f"Key {tok.key!r} not found while resolving {expr!r}")
            current = current[tok.key]
        elif isinstance(tok, IndexToken):
            if not isinstance(current, list) or tok.index < -len(current) or tok.index >= len(current):
                raise PathResolutionError(f"Index [{tok.index}] out of range while resolving {expr!r}")
            current = current[tok.index]
        elif isinstance(tok, SliceToken):
            if not isinstance(current, list):
                raise PathResolutionError(f"Cannot slice non-list while resolving {expr!r}")
            current = current[slice(tok.start, tok.stop, tok.step)]
    return current


def _format_tokens_path(tokens: Sequence[Any]) -> str:
    """Render parsed path tokens back into a compact path expression."""
    parts: list[str] = []
    for tok in tokens:
        if isinstance(tok, KeyToken):
            if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", tok.key):
                parts.append(f".{tok.key}")
            else:
                parts.append(f"[{tok.key!r}]")
        elif isinstance(tok, IndexToken):
            parts.append(f"[{tok.index}]")
        elif isinstance(tok, SliceToken):
            start_s = "" if tok.start is None else str(tok.start)
            stop_s = "" if tok.stop is None else str(tok.stop)
            if tok.step is None:
                parts.append(f"[{start_s}:{stop_s}]")
            else:
                parts.append(f"[{start_s}:{stop_s}:{tok.step}]")
    return "".join(parts)


def _resolve_with_autodecode(data: Any, expr: str) -> Any:
    """Resolve `expr` against `data`, auto-decoding intermediate Base64/JWT/URL strings."""
    return _resolve_tokens_with_autodecode(data, parse_path(expr), expr=expr)


def _extract_field_from_side(
    conn: sqlite3.Connection,
    meta: _FlowMeta,
    side: str,
    field_expr: str,
) -> tuple[str, str, DecodedBlob | None] | None:
    """Try extracting `field_expr` from `side` (`'req'` or `'resp'`) of `meta`.

    Returns `(raw_value_str, locator_label, optional_decoded_blob)` or `None`.
    """
    ct = ((meta.req_content_type if side == "req" else meta.resp_content_type) or "").lower()
    body = read_body(conn, meta.id, side)
    tokens = parse_path(field_expr)

    # 1. JSON body
    if body is not None and body.is_text:
        text = body.text()
        stripped = text.lstrip()
        if "json" in ct or stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(text)
            except (json.JSONDecodeError, ValueError):
                parsed = None
            if parsed is not None:
                try:
                    val = _resolve_with_autodecode(parsed, field_expr)
                    if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                        sval = str(val)
                        norm_path = field_expr if field_expr.startswith((".", "[")) else f".{field_expr}"
                        return sval, f"#{meta.id} {side}.json {norm_path}", decode_value(sval)
                except PathResolutionError:
                    pass

        # 2. Form-urlencoded body
        if "x-www-form-urlencoded" in ct or (side == "req" and "=" in text and not stripped.startswith(("{", "[", "<"))):
            fields = decode_form_urlencoded(text)
            by_name = {f.name: f for f in fields}
            if tokens and isinstance(tokens[0], KeyToken) and tokens[0].key in by_name:
                ff = by_name[tokens[0].key]
                if len(tokens) == 1:
                    return ff.value, f"#{meta.id} {side}.form {ff.name}", ff.decoded
                if ff.decoded is not None:
                    sub_expr = _format_tokens_path(tokens[1:])
                    try:
                        sub_val = _resolve_tokens_with_autodecode(
                            ff.decoded.decoded, tokens[1:], expr=field_expr
                        )
                        if isinstance(sub_val, (str, int, float)) and not isinstance(sub_val, bool):
                            return (
                                str(sub_val),
                                f"#{meta.id} {side}.form {ff.name}{ff.decoded.tag}{sub_expr}",
                                decode_value(str(sub_val)),
                            )
                    except PathResolutionError:
                        pass

        # 3. Multipart body
        if "multipart/form-data" in ct:
            mfields = decode_multipart_bytes(body.data, ct)
            by_name = {f.name: f for f in mfields}
            if tokens and isinstance(tokens[0], KeyToken) and tokens[0].key in by_name:
                mf = by_name[tokens[0].key]
                if len(tokens) == 1:
                    return mf.value, f"#{meta.id} {side}.multipart {mf.name}", mf.decoded
                if mf.decoded is not None:
                    sub_expr = _format_tokens_path(tokens[1:])
                    try:
                        sub_val = _resolve_tokens_with_autodecode(
                            mf.decoded.decoded, tokens[1:], expr=field_expr
                        )
                        if isinstance(sub_val, (str, int, float)) and not isinstance(sub_val, bool):
                            return (
                                str(sub_val),
                                f"#{meta.id} {side}.multipart {mf.name}{mf.decoded.tag}{sub_expr}",
                                decode_value(str(sub_val)),
                            )
                    except PathResolutionError:
                        pass

    # 4. Extracted artifacts (html_form, html_input, js_state, js_redirect, decoded_blob)
    arts = read_artifacts(conn, meta.id, side=side)
    clean_expr = field_expr.lstrip(".")
    for art in arts:
        if art.kind == "html_meta":
            continue
        try:
            obj = json.loads(art.decoded_text)
        except (json.JSONDecodeError, ValueError):
            continue

        if art.kind == "html_form" and isinstance(obj, dict):
            for inp in obj.get("inputs") or ():
                if not isinstance(inp, dict):
                    continue
                iname = str(inp.get("name") or "")
                if not iname:
                    continue
                if clean_expr == iname:
                    val = str(inp.get("value") or "")
                    return val, f'#{meta.id} {side}.html.form {art.locator}.input[name="{iname}"]', decode_value(val)
                if clean_expr.startswith(f"{iname}.") and isinstance(inp.get("decoded"), dict):
                    sub = clean_expr[len(iname) :]
                    try:
                        sub_val = _resolve_with_autodecode(inp["decoded"].get("decoded"), sub)
                        if isinstance(sub_val, (str, int, float)) and not isinstance(sub_val, bool):
                            tag = inp["decoded"].get("tag", "")
                            return (
                                str(sub_val),
                                f'#{meta.id} {side}.html.form {art.locator}.input[name="{iname}"]{tag}{sub}',
                                decode_value(str(sub_val)),
                            )
                    except PathResolutionError:
                        pass

        if art.kind == "js_state" and isinstance(obj, dict):
            # Support `window.hydrateClient.fingerprintToken`, `fingerprintToken`, `fingerprintToken.threeDSServerTransID`
            prefix = f"{art.locator}."
            rel = clean_expr[len(prefix) :] if clean_expr.startswith(prefix) else clean_expr
            if "value" in obj and isinstance(obj["value"], (dict, list)):
                try:
                    sub_val = _resolve_with_autodecode(obj["value"], rel)
                    if isinstance(sub_val, (str, int, float)) and not isinstance(sub_val, bool):
                        return (
                            str(sub_val),
                            f"#{meta.id} {side}.html.js {art.locator}.{rel.lstrip('.')}",
                            decode_value(str(sub_val)),
                        )
                except PathResolutionError:
                    pass
            dec_fields = obj.get("decoded_fields")
            if isinstance(dec_fields, dict):
                for fname, fdec in dec_fields.items():
                    if not isinstance(fdec, dict):
                        continue
                    if rel == fname:
                        # Return raw encoded string from HTML if available, else canonical decoded text
                        raw_str = None
                        if body is not None and body.is_text:
                            m = re.search(
                                rf"""["']?{re.escape(fname)}["']?\s*:\s*["']([^"']+)["']""",
                                body.text(),
                            )
                            if m:
                                raw_str = m.group(1)
                        val = raw_str or str(fdec.get("decoded_text") or "")
                        blob = DecodedBlob(
                            tag=str(fdec.get("tag") or "[b64→json]"),
                            kind=str(fdec.get("kind") or "json"),
                            raw_bytes=int(fdec.get("raw_bytes") or len(val)),
                            decoded=fdec.get("decoded"),
                            decoded_text=str(fdec.get("decoded_text") or ""),
                        )
                        return val, f"#{meta.id} {side}.html.js {art.locator}.{fname}", blob
                    if rel.startswith(f"{fname}."):
                        sub = rel[len(fname) :]
                        try:
                            sub_val = _resolve_with_autodecode(fdec.get("decoded"), sub)
                            if isinstance(sub_val, (str, int, float)) and not isinstance(sub_val, bool):
                                tag = fdec.get("tag", "")
                                return (
                                    str(sub_val),
                                    f"#{meta.id} {side}.html.js {art.locator}.{fname}{tag}{sub}",
                                    decode_value(str(sub_val)),
                                )
                        except PathResolutionError:
                            pass

        if art.kind == "js_redirect" and isinstance(obj, dict):
            qparams = obj.get("query_params")
            if isinstance(qparams, dict) and clean_expr in qparams:
                val = str(qparams[clean_expr])
                return val, f"#{meta.id} {side}.html.js {art.locator}?{clean_expr}", decode_value(val)

    # 5. WebSocket JSON frames
    if meta.flow_type == "ws":
        from_client = 1 if side == "req" else 0
        ws_rows = conn.execute(
            "SELECT frame_idx, is_text, payload_zlib FROM ws_messages "
            "WHERE flow_id = ? AND from_client = ? AND is_heartbeat = 0 ORDER BY frame_idx ASC",
            (meta.id, from_client),
        ).fetchall()
        for wr in ws_rows:
            if not wr["payload_zlib"]:
                continue
            raw = zlib.decompress(wr["payload_zlib"])
            text = raw.decode("utf-8", errors="replace")
            for seg in text.split("\x1e"):
                seg = seg.strip()
                if not seg or seg[0] not in "{[":
                    continue
                try:
                    parsed = json.loads(seg)
                except (json.JSONDecodeError, ValueError):
                    continue
                try:
                    val = _resolve_with_autodecode(parsed, field_expr)
                    if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                        norm_path = field_expr if field_expr.startswith((".", "[")) else f".{field_expr}"
                        return (
                            str(val),
                            f"#{meta.id} {side}.ws ws[{wr['frame_idx']}]{norm_path}",
                            decode_value(str(val)),
                        )
                except PathResolutionError:
                    pass

    return None


def _normalize_field_expr(expr: str) -> str:
    cleaned = expr.strip()
    if not cleaned:
        return cleaned
    return cleaned if cleaned.startswith((".", "[")) else f".{cleaned}"


def _format_child_path(base: str, key: str) -> str:
    if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", key):
        return f"{base}.{key}"
    return f"{base}[{key!r}]"


def _diagnose_field_on_side(
    conn: sqlite3.Connection,
    meta: _FlowMeta,
    side: str,
    field_expr: str,
) -> dict[str, Any] | None:
    """Explain why `field_expr` did not extract a scalar from `side`.

    Returns a container diagnostic when the path resolves to a dict/list, or a
    `missing` diagnostic carrying available top-level keys/indices otherwise.
    """
    ct = ((meta.req_content_type if side == "req" else meta.resp_content_type) or "").lower()
    body = read_body(conn, meta.id, side)
    if body is None or not body.is_text:
        return None

    text = body.text()
    stripped = text.lstrip()
    top_level: list[str] = []
    top_kind: str | None = None
    if "json" in ct or stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            parsed = None
        if parsed is not None:
            if isinstance(parsed, dict):
                top_kind = "object"
                top_level = [str(k) for k in parsed.keys()]
            elif isinstance(parsed, list):
                top_kind = "array"
                top_level = [f"[{i}]" for i in range(min(len(parsed), 20))]
            try:
                val = _resolve_with_autodecode(parsed, field_expr)
            except PathResolutionError:
                val = None
            if isinstance(val, (dict, list)):
                base = _normalize_field_expr(field_expr)
                if isinstance(val, dict):
                    keys = [str(k) for k in val.keys()]
                    children = [_format_child_path(base, k) for k in keys]
                    return {
                        "kind": "container",
                        "side": side,
                        "container_kind": "object",
                        "path": base,
                        "children": children,
                        "total": len(keys),
                    }
                children = [f"{base}[{i}]" for i in range(len(val))]
                return {
                    "kind": "container",
                    "side": side,
                    "container_kind": "array",
                    "path": base,
                    "children": children,
                    "total": len(val),
                }
            if top_level:
                return {
                    "kind": "missing",
                    "side": side,
                    "top_kind": top_kind,
                    "top_level": top_level,
                }

    if "x-www-form-urlencoded" in ct or (
        side == "req" and "=" in text and not stripped.startswith(("{", "[", "<"))
    ):
        names = [f.name for f in decode_form_urlencoded(text)]
        if names:
            return {
                "kind": "missing",
                "side": side,
                "top_kind": "form fields",
                "top_level": names,
            }

    if "multipart/form-data" in ct:
        mf = decode_multipart_bytes(body.data, ct)
        names = [f.name for f in mf]
        if names:
            return {
                "kind": "missing",
                "side": side,
                "top_kind": "multipart fields",
                "top_level": names,
            }

    return None


def _extract_locator_target(
    conn: sqlite3.Connection,
    locator: TraceLocator,
) -> tuple[str, str, str, DecodedBlob | None]:
    """Extract `(value, resolved_side, target_locator_label, decoded_blob)` for a `TraceLocator`."""
    meta = _load_flow_meta(conn, locator.flow_id)

    if locator.kind == "query":
        pairs = parse_qsl(meta.query, keep_blank_values=True)
        for k, v in pairs:
            if k == locator.name:
                ch = "ws.upgrade.query" if meta.flow_type == "ws" else "req.query"
                return v, "req", f"#{meta.id} {ch} {k}", decode_value(v)
        for k, v in pairs:
            if k.lower() == locator.name.lower():
                ch = "ws.upgrade.query" if meta.flow_type == "ws" else "req.query"
                return v, "req", f"#{meta.id} {ch} {k}", decode_value(v)
        avail = sorted({k for k, _ in pairs})
        raise UsageError(
            f"Query parameter {locator.name!r} not found on Flow #{meta.id}. "
            f"Available query params: {avail}"
        )

    if locator.kind == "cookie":
        sides_to_try = [locator.side] if locator.side else ["req", "resp"]
        for s in sides_to_try:
            ev = "sent" if s == "req" else "set_cookie"
            row = conn.execute(
                "SELECT name, value FROM cookies WHERE flow_id = ? AND event_type = ? AND name = ? LIMIT 1",
                (meta.id, ev, locator.name),
            ).fetchone()
            if row is None:
                row = conn.execute(
                    "SELECT name, value FROM cookies WHERE flow_id = ? AND event_type = ? AND LOWER(name) = LOWER(?) LIMIT 1",
                    (meta.id, ev, locator.name),
                ).fetchone()
            if row is not None:
                cname = str(row["name"])
                cval = str(row["value"])
                ch = (
                    "resp.set_cookie"
                    if s == "resp"
                    else ("ws.upgrade.cookie" if meta.flow_type == "ws" else "req.cookie")
                )
                return cval, s, f"#{meta.id} {ch} {cname}", decode_value(cval)
        avail_rows = conn.execute(
            "SELECT DISTINCT name FROM cookies WHERE flow_id = ? ORDER BY name ASC",
            (meta.id,),
        ).fetchall()
        avail = [str(r[0]) for r in avail_rows]
        raise UsageError(
            f"Cookie {locator.name!r} not found on Flow #{meta.id}. Available cookies: {avail}"
        )

    if locator.kind == "header":
        sides_to_try = [locator.side] if locator.side else ["req", "resp"]
        for s in sides_to_try:
            row = conn.execute(
                "SELECT name, value FROM headers WHERE flow_id = ? AND side = ? AND LOWER(name) = LOWER(?) LIMIT 1",
                (meta.id, s, locator.name),
            ).fetchone()
            if row is not None:
                hname = str(row["name"])
                hval = str(row["value"]).strip()
                ch = "ws.upgrade.header" if (s == "req" and meta.flow_type == "ws") else f"{s}.header"
                label = f"#{meta.id} {ch} {hname}"
                # Unwrap Bearer/Token auth prefix so JWT/token matches origin directly
                for pref in _AUTH_PREFIXES:
                    if hval.lower().startswith(pref):
                        scheme = hval[: len(pref) - 1]
                        hval = hval[len(pref) :].strip()
                        label = f"#{meta.id} {ch} {hname} ({scheme})"
                        break
                return hval, s, label, decode_value(hval)
        avail_rows = conn.execute(
            "SELECT DISTINCT name FROM headers WHERE flow_id = ? ORDER BY name ASC",
            (meta.id,),
        ).fetchall()
        avail = [str(r[0]) for r in avail_rows]
        raise UsageError(
            f"Header {locator.name!r} not found on Flow #{meta.id}. Available headers: {avail[:20]}"
        )

    if locator.kind == "field":
        sides_to_try = [locator.side] if locator.side else ["req", "resp"]
        container_diag: dict[str, Any] | None = None
        missing_diags: list[dict[str, Any]] = []
        for s in sides_to_try:
            extracted = _extract_field_from_side(conn, meta, s, locator.name)
            if extracted is not None:
                val, label, blob = extracted
                return val, s, label, blob
            diag = _diagnose_field_on_side(conn, meta, s, locator.name)
            if diag is None:
                continue
            if diag["kind"] == "container" and container_diag is None:
                container_diag = diag
            elif diag["kind"] == "missing":
                missing_diags.append(diag)
        if container_diag is not None:
            path = container_diag["path"]
            kind_label = container_diag["container_kind"]
            total = int(container_diag["total"])
            children = list(container_diag["children"])
            shown = children[:12]
            suffix = f" (+{total - len(shown)} more)" if total > len(shown) else ""
            side = container_diag["side"]
            child_text = ", ".join(shown) if shown else "(no children)"
            raise UsageError(
                f"Field {locator.name!r} on Flow #{meta.id} resolves to a container "
                f"({kind_label} with {total} {'key' if kind_label == 'object' else 'item'}"
                f"{'' if total == 1 else 's'}), not a scalar value. Child paths: "
                f"{child_text}{suffix}. Use 'mitm-inspect body <CAPTURE> #{meta.id} "
                f"--side {side} --keys --path {path}' to list all children, or pass one "
                f"of the child paths to trace --field."
            )
        hint_parts: list[str] = []
        for diag in missing_diags:
            kind = diag.get("top_kind") or "keys"
            vals = list(diag.get("top_level") or [])
            shown = vals[:20]
            more = f", ... (+{len(vals) - len(shown)} more)" if len(vals) > len(shown) else ""
            hint_parts.append(
                f"Available top-level {kind} on {diag['side']}: "
                f"[{', '.join(repr(v) for v in shown)}{more}]"
            )
        hint = (" " + " ".join(hint_parts)) if hint_parts else ""
        raise UsageError(
            f"Field {locator.name!r} not found on Flow #{meta.id} "
            f"({meta.method} {meta.host}{meta.path}).{hint} "
            f"Use 'mitm-inspect body <CAPTURE> #{meta.id} --keys' to inspect the body shape."
        )

    raise UsageError(f"Unsupported trace locator kind: {locator.kind!r}")


def _extract_distinctive_subfields(blob: DecodedBlob) -> list[tuple[str, str]]:
    """Extract distinctive scalar leaf sub-fields from a decoded JSON/JWT/query blob."""
    root = blob.decoded
    is_jwt = blob.kind == "jwt"
    if is_jwt and isinstance(root, dict) and isinstance(root.get("payload"), dict):
        root = root["payload"]

    results: list[tuple[str, str]] = []

    def _walk(node: Any, path: str, depth: int) -> None:
        if depth > 4 or len(results) >= _MAX_SUBFIELD_TRACES:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                if is_jwt and depth == 0 and ks.lower() in _JWT_METADATA_KEYS:
                    continue
                seg = f".{ks}" if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", ks) else f"[{ks!r}]"
                _walk(v, f"{path}{seg}", depth + 1)
                if len(results) >= _MAX_SUBFIELD_TRACES:
                    return
        elif isinstance(node, list):
            for idx, item in enumerate(node[:10]):
                _walk(item, f"{path}[{idx}]", depth + 1)
                if len(results) >= _MAX_SUBFIELD_TRACES:
                    return
        elif isinstance(node, str):
            s = node.strip()
            if len(s) >= 6 and s.lower() not in ("true", "false", "null", "none"):
                results.append((path or ".", s))

    _walk(root, "", 0)
    return results


def _trace_single_value(
    conn: sqlite3.Connection,
    value: str,
    *,
    query_mode: str,
    target_flow_id: int | None,
    target_side: str | None,
    target_locator: str | None,
    decoded_blob: DecodedBlob | None,
    options: TraceOptions,
    allow_unpack: bool = True,
    allow_noise_fallback: bool = True,
    allow_later_flow_fallback: bool = True,
    target_locator_kind: str | None = None,
    target_locator_name: str | None = None,
) -> TraceReport:
    is_short = len(value) <= SHORT_VALUE_MAX_LEN
    variants = _build_variants(value)

    # 1. Collect all request-side consumers (including Noise so we can report hidden_noise_consumers)
    all_consumers = _scan_structured_matches(
        conn,
        variants,
        side="req",
        is_short=is_short,
        include_noise=True,
    )

    first_consumer_id: int | None = None
    signal_consumers = [c for c in all_consumers if not c.is_noise]
    if signal_consumers:
        first_consumer_id = signal_consumers[0].flow_id
    elif all_consumers:
        first_consumer_id = all_consumers[0].flow_id

    # Determine Layer 1 upper bound (prior Signal responses)
    ref_flow_id = target_flow_id if target_flow_id is not None else first_consumer_id
    if target_flow_id is not None:
        layer1_max_id = target_flow_id if target_side == "resp" else (target_flow_id - 1)
    elif first_consumer_id is not None:
        layer1_max_id = first_consumer_id - 1
    else:
        layer1_max_id = None

    # 2. Layer 1: Primary scope — prior Signal responses
    all_signal_resps: list[TraceOccurrence] = _scan_structured_matches(
        conn,
        variants,
        side="resp",
        is_short=is_short,
        include_noise=False,
    )
    prior_signal_resps = (
        [r for r in all_signal_resps if r.flow_id <= layer1_max_id]
        if layer1_max_id is not None
        else list(all_signal_resps)
    )

    best_primary = _pick_best_origin(prior_signal_resps, is_short=is_short)
    origin: OriginInfo
    later_echoes: tuple[TraceOccurrence, ...] = ()

    if best_primary is not None:
        dup_cnt = 0
        last_sc_id = None
        if best_primary.channel == "resp.set_cookie":
            dup_cnt, last_sc_id = _count_duplicate_set_cookies(conn, best_primary.field_path, variants)
        origin = OriginInfo(
            status="signal",
            occurrence=best_primary,
            provenance_tag=None,
            duplicate_set_cookie_count=dup_cnt,
            set_cookie_last_flow_id=last_sc_id,
        )
    else:
        # 3. Layer 2: Automatic fallback — Noise responses (incl. large >64KB bodies) & later Signal responses
        later_signal_resps = (
            [r for r in all_signal_resps if r.flow_id > layer1_max_id]
            if layer1_max_id is not None
            else []
        )
        noise_only_resps: list[TraceOccurrence] = []
        if allow_noise_fallback:
            noise_resps_all = _scan_structured_matches(
                conn,
                variants,
                side="resp",
                is_short=is_short,
                include_noise=True,
                scan_large_noise_bodies=True,
            )
            noise_only_resps = [r for r in noise_resps_all if r.is_noise]

        if allow_later_flow_fallback:
            fallback_candidates = noise_only_resps + later_signal_resps
            later_noise_resps: list[TraceOccurrence] = []
        else:
            fallback_candidates = [
                r for r in noise_only_resps if layer1_max_id is None or r.flow_id <= layer1_max_id
            ]
            later_noise_resps = [
                r for r in noise_only_resps if layer1_max_id is not None and r.flow_id > layer1_max_id
            ]

        if fallback_candidates:
            # Prefer earlier prior Noise responses before ref_flow_id; otherwise static JS / structured / earliest
            def _fb_key(c: TraceOccurrence) -> tuple[int, int, int, int]:
                is_after = 1 if (ref_flow_id is not None and c.flow_id >= ref_flow_id) else 0
                is_static_js = (
                    0
                    if (c.is_noise and c.noise_reason == "static" and (c.path.lower().endswith(".js") or "javascript" in (c.resp_content_type or "").lower()))
                    else 1
                )
                return (is_after, 0 if c.is_structured else 1, is_static_js, c.flow_id)

            fallback_candidates.sort(key=_fb_key)
            best_fb = fallback_candidates[0]
            fb_status = "noise_fallback" if best_fb.is_noise else "later_flow_fallback"
            fb_tag = _format_fallback_tag(best_fb, after_flow_id=ref_flow_id)
            dup_cnt = 0
            last_sc_id = None
            if best_fb.channel == "resp.set_cookie":
                dup_cnt, last_sc_id = _count_duplicate_set_cookies(conn, best_fb.field_path, variants)
            origin = OriginInfo(
                status=fb_status,
                occurrence=best_fb,
                provenance_tag=fb_tag,
                duplicate_set_cookie_count=dup_cnt,
                set_cookie_last_flow_id=last_sc_id,
            )
        else:
            origin = OriginInfo(
                status="unproduced",
                occurrence=None,
                provenance_tag="[pre-existing / client-generated]",
            )
            if not allow_later_flow_fallback:
                echo_candidates = sorted(
                    later_signal_resps + later_noise_resps,
                    key=lambda r: (
                        1 if r.is_noise else 0,
                        r.flow_id,
                        0 if r.is_structured else 1,
                        r.match_rank,
                        r.channel,
                        r.field_path,
                    ),
                )
                seen_echo_keys: set[tuple[int, str, str]] = set()
                deduped_echoes: list[TraceOccurrence] = []
                for occ in echo_candidates:
                    ekey = (occ.flow_id, occ.channel, occ.field_path)
                    if ekey in seen_echo_keys:
                        continue
                    seen_echo_keys.add(ekey)
                    deduped_echoes.append(occ)
                later_echoes = tuple(deduped_echoes)

    # 4. Build Transform / Hop Chain & grouped Consumers
    hops = _build_hops(origin, all_signal_resps, signal_consumers)
    consumer_groups, hidden_noise = _group_consumers(
        all_consumers,
        include_noise=options.include_noise_consumers,
    )

    # 5. If tracing an unproduced structured Base64/JWT/query blob, unpack inner sub-fields automatically
    sub_traces: list[SubFieldTrace] = []
    if (
        allow_unpack
        and origin.status == "unproduced"
        and decoded_blob is not None
        and decoded_blob.kind in ("json", "query", "jwt")
    ):
        for sub_path, sub_val in _extract_distinctive_subfields(decoded_blob):
            sub_report = _trace_single_value(
                conn,
                sub_val,
                query_mode="value",
                target_flow_id=target_flow_id,
                target_side=target_side,
                target_locator=(
                    f"{target_locator}{decoded_blob.tag}{sub_path}" if target_locator else None
                ),
                decoded_blob=None,
                options=options,
                allow_unpack=False,
                allow_noise_fallback=False,
            )
            if sub_report.origin.status != "unproduced":
                sub_traces.append(SubFieldTrace(sub_path=sub_path, value=sub_val, report=sub_report))

    return TraceReport(
        query_mode=query_mode,
        value=value,
        value_bytes=len(value.encode("utf-8")),
        value_encoding_tag=decoded_blob.tag if decoded_blob is not None else None,
        target_flow_id=target_flow_id,
        target_side=target_side,
        target_locator=target_locator,
        origin=origin,
        hops=hops,
        consumers=consumer_groups,
        hidden_noise_consumers=hidden_noise,
        include_noise_consumers=options.include_noise_consumers,
        sub_traces=tuple(sub_traces),
        target_locator_kind=target_locator_kind,
        target_locator_name=target_locator_name,
        later_echoes=later_echoes,
    )


def query_trace(
    conn: sqlite3.Connection,
    *,
    value: str | None = None,
    locator: TraceLocator | None = None,
    options: TraceOptions | None = None,
) -> TraceReport:
    """Run a Provenance trace by raw value OR by Flow + field/cookie/header/query locator."""
    opts = options or TraceOptions()
    if locator is not None:
        extracted_val, resolved_side, loc_label, blob = _extract_locator_target(conn, locator)
        if not extracted_val:
            raise UsageError(f"Extracted value for {loc_label} is empty; nothing to trace.")
        return _trace_single_value(
            conn,
            extracted_val,
            query_mode="locator",
            target_flow_id=locator.flow_id,
            target_side=resolved_side,
            target_locator=loc_label,
            decoded_blob=blob,
            options=opts,
            allow_unpack=True,
            target_locator_kind=locator.kind,
            target_locator_name=locator.name,
        )

    if value is None or not value:
        raise UsageError("Provide a value to trace or a Flow ID with --field/--cookie/--header/--query.")

    blob = decode_value(value)
    return _trace_single_value(
        conn,
        value,
        query_mode="value",
        target_flow_id=None,
        target_side=None,
        target_locator=None,
        decoded_blob=blob,
        options=opts,
        allow_unpack=True,
    )


# ---------------------------------------------------------------------------
# Formatting (compact 3-part text + stable JSON)
# ---------------------------------------------------------------------------


def _short_val_display(val: str, *, max_len: int = 48) -> str:
    clean = " ".join(val.split())
    if len(clean) <= max_len:
        return repr(clean)
    return f"{clean[:max_len]!r}... ({len(val.encode('utf-8'))}B)"


def _format_id_range(flow_ids: tuple[int, ...]) -> str:
    if not flow_ids:
        return ""
    if len(flow_ids) == 1:
        return f"#{flow_ids[0]}"
    return f"#{flow_ids[0]}..#{flow_ids[-1]}"


def _format_report_body(report: TraceReport, *, indent: str = "") -> list[str]:
    lines: list[str] = []

    # Part 1: Origin
    orig = report.origin
    if orig.occurrence is None:
        lines.append(
            f"{indent}Origin: No server origin in capture (pre-existing browser state or client-generated)"
        )
    else:
        occ = orig.occurrence
        tag_bits: list[str] = []
        if occ.encoding_tag:
            tag_bits.append(occ.encoding_tag)
        if orig.provenance_tag:
            tag_bits.append(orig.provenance_tag)
        tags_str = (" " + " ".join(tag_bits)) if tag_bits else ""
        refresh_str = ""
        if orig.duplicate_set_cookie_count > 1:
            refreshes = orig.duplicate_set_cookie_count - 1
            refresh_str = f" (×{orig.duplicate_set_cookie_count}, {refreshes} identical refreshes deduplicated)"
        path_short = occ.path if len(occ.path) <= 56 else occ.path[:53] + "..."
        lines.append(
            f"{indent}Origin: #{occ.flow_id} {occ.channel} {occ.field_path}{tags_str}{refresh_str}"
        )
        lines.append(f"{indent}        {occ.method} {occ.host}{path_short}")
        if occ.snippet:
            lines.append(f"{indent}        context: {occ.snippet}")

    # Part 2: Transform / Hop Chain (when applicable)
    if report.hops:
        lines.append(f"{indent}Transform / Hop Chain:")
        for idx, h in enumerate(report.hops):
            prefix = "  " if idx == 0 else "  -> "
            tag_s = f" {h.encoding_tag}" if h.encoding_tag else ""
            note_s = f" ({h.note})" if h.note else ""
            lines.append(
                f"{indent}{prefix}#{h.flow_id} {h.channel} {h.field_path}{tag_s}{note_s}"
            )

    # Part 3: Deduplicated Consumers
    total_calls = sum(c.count for c in report.consumers)
    lines.append(
        f"{indent}Consumers ({len(report.consumers)} group(s), {total_calls} flow(s)):"
    )
    if not report.consumers:
        lines.append(f"{indent}  (none)")
    else:
        shown = report.consumers[:_MAX_RENDERED_CONSUMER_GROUPS]
        for cg in shown:
            id_range = _format_id_range(cg.flow_ids)
            cnt_s = f"×{cg.count}" if cg.count > 1 else "×1"
            enc_s = f" {cg.encoding_tag}" if cg.encoding_tag else ""
            noise_s = f" [noise:{cg.noise_reason}]" if cg.is_noise else ""
            path_short = cg.path if len(cg.path) <= 44 else cg.path[:41] + "..."
            lines.append(
                f"{indent}  - {cg.channel} {cg.field_path}{enc_s}  "
                f"{cg.host}{path_short}  ({cnt_s}, {id_range}){noise_s}"
            )
        if len(report.consumers) > len(shown):
            rem_groups = len(report.consumers) - len(shown)
            rem_calls = sum(c.count for c in report.consumers[len(shown) :])
            lines.append(
                f"{indent}  ... (+{rem_groups} more group(s), {rem_calls} flow(s); use --json for full list)"
            )

    return lines


def format_trace_text(report: TraceReport, *, display_file: str) -> str:
    """Render `TraceReport` as a compact, LLM-friendly 3-part Provenance report."""
    val_disp = _short_val_display(report.value)
    enc_s = f" {report.value_encoding_tag}" if report.value_encoding_tag else ""
    if report.target_locator:
        header = f"Trace {report.target_locator} = {val_disp}{enc_s}"
    else:
        header = f"Trace {val_disp}{enc_s}"

    lines: list[str] = [header]
    lines.extend(_format_report_body(report))

    if report.sub_traces:
        lines.append("")
        lines.append(f"Unpacked Sub-fields ({len(report.sub_traces)}):")
        for st in report.sub_traces:
            lines.append(f"  [{st.sub_path}] = {_short_val_display(st.value)}")
            lines.extend(_format_report_body(st.report, indent="    "))

    if not report.include_noise_consumers and report.hidden_noise_consumers > 0:
        cmd_parts = ["mitm-inspect", "trace", shlex.quote(display_file)]
        if report.target_flow_id is not None and report.target_locator_kind:
            cmd_parts.append(f"#{report.target_flow_id}")
            cmd_parts.extend(
                [
                    f"--{report.target_locator_kind}",
                    shlex.quote(report.target_locator_name or ""),
                ]
            )
            if report.target_locator_kind != "query" and report.target_side:
                cmd_parts.extend(["--side", report.target_side])
        else:
            cmd_parts.append(shlex.quote(report.value))
        cmd_parts.append("--all")
        lines.append("")
        lines.append(
            f"Hidden: {report.hidden_noise_consumers} Noise consumer occurrence(s). "
            f"Include with: {' '.join(cmd_parts)}"
        )

    return "\n".join(lines)


def _occ_to_dict(occ: TraceOccurrence | None) -> dict[str, Any] | None:
    if occ is None:
        return None
    out: dict[str, Any] = {
        "flow_id": occ.flow_id,
        "flow_type": occ.flow_type,
        "method": occ.method,
        "status_code": occ.status_code,
        "error_msg": occ.error_msg,
        "host": occ.host,
        "path": occ.path,
        "is_noise": occ.is_noise,
        "noise_reason": occ.noise_reason,
        "side": occ.side,
        "channel": occ.channel,
        "field_path": occ.field_path,
        "encoding_tag": occ.encoding_tag,
        "is_structured": occ.is_structured,
    }
    if occ.snippet is not None:
        out["snippet"] = occ.snippet
    return out


def trace_to_dict(report: TraceReport) -> dict[str, Any]:
    """Serialize `TraceReport` into a stable JSON-ready dictionary."""
    return {
        "query": {
            "mode": report.query_mode,
            "value": report.value,
            "value_bytes": report.value_bytes,
            "value_encoding_tag": report.value_encoding_tag,
            "target_flow_id": report.target_flow_id,
            "target_side": report.target_side,
            "target_locator": report.target_locator,
            "include_noise_consumers": report.include_noise_consumers,
        },
        "origin": {
            "status": report.origin.status,
            "provenance_tag": report.origin.provenance_tag,
            "duplicate_set_cookie_count": report.origin.duplicate_set_cookie_count,
            "set_cookie_last_flow_id": report.origin.set_cookie_last_flow_id,
            "occurrence": _occ_to_dict(report.origin.occurrence),
        },
        "hops": [
            {
                "flow_id": h.flow_id,
                "role": h.role,
                "channel": h.channel,
                "field_path": h.field_path,
                "encoding_tag": h.encoding_tag,
                "host": h.host,
                "path": h.path,
                "method": h.method,
                "note": h.note,
            }
            for h in report.hops
        ],
        "consumers": [
            {
                "channel": c.channel,
                "field_path": c.field_path,
                "host": c.host,
                "path": c.path,
                "method": c.method,
                "encoding_tag": c.encoding_tag,
                "is_noise": c.is_noise,
                "noise_reason": c.noise_reason,
                "count": c.count,
                "flow_ids": list(c.flow_ids),
            }
            for c in report.consumers
        ],
        "hidden_noise_consumers": report.hidden_noise_consumers,
        "sub_traces": [
            {
                "sub_path": st.sub_path,
                "value": st.value,
                "trace": trace_to_dict(st.report),
            }
            for st in report.sub_traces
        ],
    }


# ---------------------------------------------------------------------------
# Batch provenance (`trace <ID> --all-fields`)
# ---------------------------------------------------------------------------


def _is_non_constant_value(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return False
        if stripped.lower() in _TRIVIAL_TRACE_VALUES:
            return False
        return True
    return isinstance(value, (int, float))


def _collect_json_field_candidates(
    value: Any,
    *,
    path: str,
    depth: int,
    max_depth: int,
    side: str,
    flow_id: int,
    max_fields: int,
    out: list[_FieldCandidate],
    counters: dict[str, int],
) -> None:
    if isinstance(value, dict):
        if depth >= max_depth and value:
            counters["depth"] += 1
            return
        for k, v in value.items():
            child_path = _format_child_path(path, str(k))
            _collect_json_field_candidates(
                v,
                path=child_path,
                depth=depth + 1,
                max_depth=max_depth,
                side=side,
                flow_id=flow_id,
                max_fields=max_fields,
                out=out,
                counters=counters,
            )
        return
    if isinstance(value, list):
        if depth >= max_depth and value:
            counters["depth"] += 1
            return
        shown = value[:_MAX_ARRAY_ELEMENT_LEAVES]
        if len(value) > len(shown):
            counters["elements"] += len(value) - len(shown)
        for idx, item in enumerate(shown):
            _collect_json_field_candidates(
                item,
                path=f"{path}[{idx}]",
                depth=depth + 1,
                max_depth=max_depth,
                side=side,
                flow_id=flow_id,
                max_fields=max_fields,
                out=out,
                counters=counters,
            )
        return
    if not _is_non_constant_value(value):
        return
    if len(out) >= max_fields:
        counters["budget"] += 1
        return
    val_str = str(value)
    out.append(
        _FieldCandidate(
            kind="field",
            locator=path,
            value=val_str,
            source=f"#{flow_id} {side}.json {path}",
        )
    )


def _collect_all_field_candidates(
    conn: sqlite3.Connection,
    meta: _FlowMeta,
    *,
    side: str,
    flow_id: int,
    max_fields: int,
    max_depth: int,
) -> tuple[list[_FieldCandidate], dict[str, int]]:
    from mitm_inspect.inspect_flow import _is_boilerplate_header

    out: list[_FieldCandidate] = []
    counters = {"budget": 0, "depth": 0, "elements": 0}

    # 1. JSON body leaves (request or response).
    body = read_body(conn, flow_id, side)
    if body is not None and body.is_text:
        ct = ((meta.req_content_type if side == "req" else meta.resp_content_type) or "").lower()
        text = body.text()
        stripped = text.lstrip()
        if "json" in ct or stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(text)
            except (json.JSONDecodeError, ValueError):
                parsed = None
            if parsed is not None:
                _collect_json_field_candidates(
                    parsed,
                    path="",
                    depth=0,
                    max_depth=max_depth,
                    side=side,
                    flow_id=flow_id,
                    max_fields=max_fields,
                    out=out,
                    counters=counters,
                )

    def _append(kind: str, locator: str, value: str, source: str) -> None:
        if not _is_non_constant_value(value):
            return
        if len(out) >= max_fields:
            counters["budget"] += 1
            return
        out.append(_FieldCandidate(kind=kind, locator=locator, value=value, source=source))

    # 2. Query parameters (request-side wire only).
    if side == "req":
        for qname, qval in parse_qsl(meta.query, keep_blank_values=False):
            qchannel = "ws.upgrade.query" if meta.flow_type == "ws" else "req.query"
            _append("query", qname, qval, f"#{flow_id} {qchannel} {qname}")

    # 3. Named cookies on the requested side.
    cookie_event = "set_cookie" if side == "resp" else "sent"
    c_rows = conn.execute(
        "SELECT name, value FROM cookies WHERE flow_id = ? AND event_type = ? ORDER BY rowid",
        (flow_id, cookie_event),
    ).fetchall()
    for r in c_rows:
        cname = str(r["name"])
        cval = str(r["value"])
        if side == "resp":
            cchannel = "resp.set_cookie"
        else:
            cchannel = "ws.upgrade.cookie" if meta.flow_type == "ws" else "req.cookie"
        _append("cookie", cname, cval, f"#{flow_id} {cchannel} {cname}")

    # 4. Custom headers (skip boilerplate, structural, and cookie headers).
    h_rows = conn.execute(
        "SELECT name, value FROM headers WHERE flow_id = ? AND side = ? ORDER BY rowid",
        (flow_id, side),
    ).fetchall()
    for r in h_rows:
        hname = str(r["name"])
        hl = hname.lower()
        if hl in ("cookie", "set-cookie", "content-type") or _is_boilerplate_header(side, hname):
            continue
        hval = str(r["value"]).strip()
        label = f"#{flow_id} {side}.header {hname}"
        for pref in _AUTH_PREFIXES:
            if hval.lower().startswith(pref):
                scheme = hval[: len(pref) - 1]
                hval = hval[len(pref) :].strip()
                label = f"{label} ({scheme})"
                break
        _append("header", hname, hval, label)

    return out, counters


def _noise_prefix(occ: TraceOccurrence) -> str:
    ct = (occ.resp_content_type or "").lower()
    is_js = "javascript" in ct or occ.path.lower().endswith(".js")
    if occ.noise_reason == "static" and is_js:
        return "static JS"
    if occ.noise_reason == "static":
        return "static asset"
    return f"noise:{occ.noise_reason or 'noise'}"


def _batch_origin_label(report: TraceReport) -> str:
    origin = report.origin
    occ = origin.occurrence
    if occ is None or origin.status in ("later_flow_fallback", "unproduced"):
        return "unproduced"
    tag = f" {occ.encoding_tag}" if occ.encoding_tag else ""
    if origin.status == "signal":
        return f"#{occ.flow_id} {occ.channel} {occ.field_path}{tag}"
    if occ.is_noise:
        prefix = _noise_prefix(occ)
        return f"{prefix} #{occ.flow_id} {occ.channel} {occ.field_path}{tag}"
    return "unproduced"


def _batch_echo_label(report: TraceReport) -> str:
    if not report.later_echoes:
        return "-"
    occ = report.later_echoes[0]
    tag = f" {occ.encoding_tag}" if occ.encoding_tag else ""
    prefix = f"{_noise_prefix(occ)} " if occ.is_noise else ""
    extra = f" (+{len(report.later_echoes) - 1})" if len(report.later_echoes) > 1 else ""
    return f"{prefix}#{occ.flow_id} {occ.channel} {occ.field_path}{tag}{extra}"


def _batch_hop_chain(report: TraceReport) -> str:
    if report.hops:
        entries: list[list[Any]] = []
        for h in report.hops:
            if entries and entries[-1][0] == h.flow_id:
                if h.encoding_tag and not entries[-1][1]:
                    entries[-1][1] = h.encoding_tag
                continue
            entries.append([h.flow_id, h.encoding_tag])
        return " -> ".join(
            f"#{fid}[{tag}]" if tag else f"#{fid}" for fid, tag in entries
        )
    occ = report.origin.occurrence
    if occ is not None and occ.encoding_tag:
        return f"#{occ.flow_id}[{occ.encoding_tag}]"
    return "-"


def query_trace_all_fields(
    conn: sqlite3.Connection,
    flow_id: int,
    *,
    options: AllFieldsOptions | None = None,
    display_file: str | None = None,
) -> TraceAllFieldsReport:
    """Trace provenance for every non-constant leaf of one Flow."""
    opts = options or AllFieldsOptions()
    if opts.side not in ("req", "resp"):
        raise UsageError("--side must be req or resp")
    if opts.max_bytes < 128:
        raise UsageError("--max-bytes must be >= 128")
    meta = _load_flow_meta(conn, flow_id)
    # Derive a deterministic field cap from the byte budget; text rendering further
    # stops when rows would exceed the budget.
    max_fields = max(8, opts.max_bytes // 72)
    candidates, counters = _collect_all_field_candidates(
        conn,
        meta,
        side=opts.side,
        flow_id=flow_id,
        max_fields=max_fields,
        max_depth=opts.max_depth,
    )

    report_cache: dict[str, TraceReport] = {}
    items: list[BatchTraceItem] = []
    trace_opts = TraceOptions(include_noise_consumers=False)
    for cand in candidates:
        report = report_cache.get(cand.value)
        if report is None:
            blob = decode_value(cand.value)
            report = _trace_single_value(
                conn,
                cand.value,
                query_mode="batch",
                target_flow_id=flow_id,
                target_side=opts.side,
                target_locator=cand.source,
                decoded_blob=blob,
                options=trace_opts,
                allow_unpack=False,
                allow_later_flow_fallback=False,
            )
            report_cache[cand.value] = report
        items.append(
            BatchTraceItem(
                kind=cand.kind,
                locator=cand.locator,
                value=cand.value,
                value_bytes=len(cand.value.encode("utf-8")),
                value_encoding_tag=report.value_encoding_tag,
                report=report,
            )
        )

    hints: list[str] = []
    if display_file is not None:
        base = f"mitm-inspect trace {shlex.quote(display_file)} #{flow_id} --all-fields"
        side_flag = f" --side {opts.side}" if opts.side != "req" else ""
        if counters["budget"] > 0 or counters["depth"] > 0 or counters["elements"] > 0:
            bigger = min(max(opts.max_bytes * 4, opts.max_bytes + 512), 65536)
            hints.append(f"{base}{side_flag} --max-bytes {bigger}")
            hints.append(f"{base}{side_flag} --json")
        hints.append(f"mitm-inspect trace {shlex.quote(display_file)} #{flow_id} --all-fields{side_flag} --json")

    return TraceAllFieldsReport(
        flow_id=flow_id,
        side=opts.side,
        max_bytes=opts.max_bytes,
        max_depth=opts.max_depth,
        items=tuple(items),
        omitted_by_budget=counters["budget"],
        omitted_by_depth=counters["depth"],
        omitted_elements=counters["elements"],
        hints=tuple(dict.fromkeys(hints)),
    )


def _truncate_cell(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


def _format_batch_row(item: BatchTraceItem, *, include_echo: bool = False) -> str:
    loc = f"{item.kind} {item.locator}"
    value_disp = _short_val_display(item.value, max_len=32)
    enc = item.value_encoding_tag or ""
    value_cell = f"{value_disp} {enc}".strip() if enc else value_disp
    row = (
        f"{_truncate_cell(loc, 44)} | "
        f"{_truncate_cell(value_cell, 36)} | "
        f"{_truncate_cell(_batch_origin_label(item.report), 56)} | "
        f"{_truncate_cell(_batch_hop_chain(item.report), 48)}"
    )
    if include_echo:
        row = f"{row} | {_truncate_cell(_batch_echo_label(item.report), 48)}"
    return row


def format_trace_all_fields_text(report: TraceAllFieldsReport, *, display_file: str) -> str:
    """Render batch provenance as a compact budget-safe table."""
    title = (
        f"All-field Provenance: Flow #{report.flow_id} {report.side.upper()} "
        f"({len(report.items)} non-constant leaf(s))"
    )
    lines = [title]
    if not report.items:
        lines.append("(no non-constant leaves found)")
        if report.omitted_by_depth:
            lines.append(f"Depth limit ({report.max_depth}) omitted {report.omitted_by_depth} nested container(s).")
        return "\n".join(lines)

    has_echoes = any(item.report.later_echoes for item in report.items)
    column_header = (
        "LOCATOR | VALUE | ORIGIN | HOP CHAIN | ECHO"
        if has_echoes
        else "LOCATOR | VALUE | ORIGIN | HOP CHAIN"
    )
    separator = "-" * min(len(column_header), 120)
    body_lines = [column_header, separator]

    notes: list[str] = []
    if report.omitted_by_budget:
        notes.append(
            f"... (+{report.omitted_by_budget} leaf(s) omitted by field budget; raise --max-bytes or use --json)"
        )
    if report.omitted_by_depth:
        notes.append(
            f"... ({report.omitted_by_depth} nested container(s) omitted beyond depth {report.max_depth}; "
            "trace a child path directly with --field)"
        )
    if report.omitted_elements:
        notes.append(
            f"... ({report.omitted_elements} large-array element(s) omitted after first {_MAX_ARRAY_ELEMENT_LEAVES})"
        )

    all_rows = [_format_batch_row(item, include_echo=has_echoes) for item in report.items]
    # Leave one byte for the CLI's trailing newline so stdout stays within --max-bytes.
    budget = max(0, report.max_bytes - 1)
    # Reserve room for header, column header, notes, truncation marker and hints.
    hint_lines = [f"NEXT: {h}" for h in report.hints]
    truncated_rows = 0
    chosen_rows: list[str] = []

    def _render_parts(rows: list[str], extra_note: str | None) -> list[str]:
        parts = [title, *body_lines, *rows]
        if extra_note:
            parts.append(extra_note)
        parts.extend(notes)
        if hint_lines and (extra_note or notes or report.hints):
            # Only show hints when budget pressure exists or a field cap fired.
            if extra_note or notes or report.omitted_by_budget or report.omitted_by_depth:
                parts.extend(hint_lines)
        return parts

    for row in all_rows:
        candidate_rows = chosen_rows + [row]
        remaining = len(all_rows) - len(candidate_rows)
        extra = (
            f"... (+{remaining} more leaf(s) truncated to fit --max-bytes; use --json or raise --max-bytes)"
            if remaining > 0
            else None
        )
        rendered = "\n".join(_render_parts(candidate_rows, extra))
        if len(rendered.encode("utf-8")) <= budget or not chosen_rows:
            chosen_rows = candidate_rows
            if len(rendered.encode("utf-8")) > budget:
                # Even the first row exceeds a very small budget: clip it to fit.
                prefix = "\n".join(_render_parts([], extra))
                room = max(0, budget - len(prefix.encode("utf-8")) - 1)
                if room > 0:
                    chosen_rows = [row.encode("utf-8")[:room].decode("utf-8", errors="ignore")]
                break
        else:
            truncated_rows = remaining + 1
            break

    if truncated_rows == 0:
        truncated_rows = len(all_rows) - len(chosen_rows)
    extra_note: str | None = None
    if truncated_rows > 0:
        extra_note = (
            f"... (+{truncated_rows} more leaf(s) truncated to fit --max-bytes; "
            "use --json or raise --max-bytes)"
        )
    lines = _render_parts(chosen_rows, extra_note)
    text = "\n".join(lines)
    if len(text.encode("utf-8")) > budget:
        encoded = text.encode("utf-8")[: max(0, budget - 3)]
        text = encoded.decode("utf-8", errors="ignore") + "..."
    return text


def _batch_origin_to_dict(origin: OriginInfo) -> dict[str, Any]:
    return {
        "status": origin.status,
        "provenance_tag": origin.provenance_tag,
        "duplicate_set_cookie_count": origin.duplicate_set_cookie_count,
        "set_cookie_last_flow_id": origin.set_cookie_last_flow_id,
        "occurrence": _occ_to_dict(origin.occurrence),
    }


def trace_all_fields_to_dict(report: TraceAllFieldsReport) -> dict[str, Any]:
    """Serialize batch provenance into a stable JSON-ready dictionary."""
    items_out: list[dict[str, Any]] = []
    for item in report.items:
        rep = item.report
        items_out.append(
            {
                "kind": item.kind,
                "locator": item.locator,
                "value": item.value,
                "value_bytes": item.value_bytes,
                "value_encoding_tag": item.value_encoding_tag,
                "origin": _batch_origin_to_dict(rep.origin),
                "origin_label": _batch_origin_label(rep),
                "echoes": [_occ_to_dict(e) for e in rep.later_echoes[:_MAX_BATCH_ECHOES]],
                "echo_count": len(rep.later_echoes),
                "echo_label": _batch_echo_label(rep),
                "hop_chain": _batch_hop_chain(rep),
                "hops": [
                    {
                        "flow_id": h.flow_id,
                        "role": h.role,
                        "channel": h.channel,
                        "field_path": h.field_path,
                        "encoding_tag": h.encoding_tag,
                        "host": h.host,
                        "path": h.path,
                        "method": h.method,
                        "note": h.note,
                    }
                    for h in rep.hops
                ],
            }
        )
    return {
        "flow_id": report.flow_id,
        "side": report.side,
        "max_bytes": report.max_bytes,
        "max_depth": report.max_depth,
        "items": items_out,
        "omitted_by_budget": report.omitted_by_budget,
        "omitted_by_depth": report.omitted_by_depth,
        "omitted_elements": report.omitted_elements,
        "hints": list(report.hints),
    }

def _json_utf8_bytes(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _bounded_value_bytes(value: str, limit_bytes: int) -> str:
    raw = value.encode("utf-8")
    if len(raw) <= limit_bytes:
        return value
    if limit_bytes <= 0:
        return ""
    if limit_bytes <= 3:
        return raw[:limit_bytes].decode("utf-8", errors="ignore")
    return raw[: limit_bytes - 3].decode("utf-8", errors="ignore") + "..."


def _truncated_json_payload(
    report: TraceAllFieldsReport,
    items: list[dict[str, Any]],
    omitted_extra: int,
    drop_keys: tuple[str, ...],
    hints: list[str],
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "flow_id": report.flow_id,
        "side": report.side,
        "max_bytes": report.max_bytes,
        "max_depth": report.max_depth,
        "items": items,
        "omitted_by_budget": report.omitted_by_budget + omitted_extra,
        "omitted_by_depth": report.omitted_by_depth,
        "omitted_elements": report.omitted_elements,
        "hints": hints,
        "truncated": True,
    }
    for key in drop_keys:
        payload.pop(key, None)
    return payload


def format_trace_all_fields_json(report: TraceAllFieldsReport) -> str:
    """Serialize batch provenance as compact JSON within the --max-bytes budget.

    When the full payload exceeds the budget, leaf values are truncated first,
    then oversized items are omitted and counted in `omitted_by_budget`; the
    result carries `truncated: true` and an actionable budget hint.
    """
    # Leave one byte for the CLI's trailing newline so stdout stays within --max-bytes.
    budget = max(0, report.max_bytes - 1)
    full = trace_all_fields_to_dict(report)
    full_text = json.dumps(full, ensure_ascii=False, separators=(",", ":"))
    if len(full_text.encode("utf-8")) <= budget:
        return full_text

    drop_order = ("omitted_elements", "omitted_by_depth", "max_depth", "max_bytes")
    hints = ["raise --max-bytes"]
    chosen_drop: tuple[str, ...] | None = None
    for count in range(len(drop_order) + 1):
        candidate_drop = tuple(drop_order[:count])
        probe = _truncated_json_payload(report, [], 0, candidate_drop, hints)
        if _json_utf8_bytes(probe) <= budget:
            chosen_drop = candidate_drop
            break
    if chosen_drop is None:
        hints = ["--max-bytes"]
        chosen_drop = tuple(drop_order)

    included: list[dict[str, Any]] = []
    dropped = 0

    def _payload(items: list[dict[str, Any]]) -> dict[str, Any]:
        return _truncated_json_payload(report, items, dropped, chosen_drop, hints)

    for raw_item in full.get("items", []):
        if not isinstance(raw_item, dict):
            dropped += 1
            continue
        item = dict(raw_item)
        if _json_utf8_bytes(_payload(included + [item])) <= budget:
            included.append(item)
            continue

        value_text = str(item.get("value", ""))
        item_trunc = dict(item)
        item_trunc["value"] = ""
        item_trunc["value_truncated"] = True
        if _json_utf8_bytes(_payload(included + [item_trunc])) > budget:
            dropped += 1
            continue

        raw_len = len(value_text.encode("utf-8"))
        lo, hi = 0, raw_len
        best = 0
        while lo <= hi:
            mid = (lo + hi) // 2
            item_trunc["value"] = _bounded_value_bytes(value_text, mid)
            if _json_utf8_bytes(_payload(included + [item_trunc])) <= budget:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        item_trunc["value"] = _bounded_value_bytes(value_text, best)
        included.append(dict(item_trunc))

    final_payload = _payload(included)
    while _json_utf8_bytes(final_payload) > budget and included:
        included.pop()
        dropped += 1
        final_payload = _payload(included)

    if _json_utf8_bytes(final_payload) > budget:
        final_payload = {
            "flow_id": report.flow_id,
            "side": report.side,
            "items": [],
            "omitted_by_budget": report.omitted_by_budget + dropped,
            "hints": ["--max-bytes"],
            "truncated": True,
        }
    return json.dumps(final_payload, ensure_ascii=False, separators=(",", ":"))
