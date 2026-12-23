"""Flow listing and filtering for `mitm-inspect flows`."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mitm_inspect.errors import UsageError
from mitm_inspect.overview import format_bytes
from mitm_inspect.schema import IndexMeta, read_meta

_MAX_PATH_DISPLAY = 64
_STATUS_CLASS_RE = re.compile(r"^([1-5])xx$", re.IGNORECASE)


@dataclass(frozen=True)
class FlowsOptions:
    """Filter options for `mitm-inspect flows`."""

    hosts: tuple[str, ...] = ()
    url_pattern: str | None = None
    methods: tuple[str, ...] = ()
    statuses: tuple[str, ...] = ()
    since: int | None = None
    until: int | None = None
    include_noise: bool = False


@dataclass(frozen=True)
class FlowListEntry:
    """One Flow row in the `flows` listing."""

    id: int
    flow_type: str
    ts_rel_s: float
    method: str
    status_code: int | None
    error_msg: str | None
    host: str
    path: str
    query: str
    url: str
    req_size_dec: int
    resp_size_dec: int
    feature_tags: tuple[str, ...]
    is_noise: bool
    noise_reason: str | None


@dataclass(frozen=True)
class FlowsReport:
    """Structured result of a `flows` query."""

    meta: IndexMeta
    flows: tuple[FlowListEntry, ...]
    total_flows: int
    options: FlowsOptions


def _parse_tags(raw: str | None) -> tuple[str, ...]:
    try:
        parsed = json.loads(raw or "[]")
        return tuple(str(t) for t in parsed) if isinstance(parsed, list) else ()
    except json.JSONDecodeError:
        return ()


def _parse_status_filter(token: str) -> tuple[str, Any]:
    """Validate a `--status` filter into `(kind, value)`."""
    cleaned = token.strip()
    if not cleaned:
        raise UsageError("Empty --status filter")
    upper = cleaned.upper()
    if upper == "ERR":
        return ("err", None)
    match = _STATUS_CLASS_RE.fullmatch(cleaned)
    if match:
        return ("class", int(match.group(1)))
    if cleaned.isdigit():
        return ("exact", int(cleaned))
    raise UsageError(
        f"Invalid --status value {token!r}. Expected an HTTP code (200), a class (2xx/4xx), or ERR."
    )


def _status_matches(status_code: int | None, error_msg: str | None, parsed: list[tuple[str, Any]]) -> bool:
    if not parsed:
        return True
    for kind, value in parsed:
        if kind == "err":
            if error_msg is not None:
                return True
        elif kind == "exact":
            if status_code == value:
                return True
        elif kind == "class":
            if status_code is not None and status_code // 100 == value:
                return True
    return False


def query_flows(conn: sqlite3.Connection, options: FlowsOptions) -> FlowsReport:
    """Query the Index for Flows matching all supplied filters."""
    meta = read_meta(conn)
    if meta is None:
        raise RuntimeError("Index is missing `meta` row")

    status_filters = [_parse_status_filter(s) for s in options.statuses]
    url_regex: re.Pattern[str] | None = None
    if options.url_pattern is not None:
        try:
            url_regex = re.compile(options.url_pattern)
        except re.error as exc:
            raise UsageError(f"Invalid --url-pattern regex: {exc}") from exc

    base_row = conn.execute("SELECT MIN(ts_start) AS min_ts FROM flows").fetchone()
    base_ts = float(base_row["min_ts"]) if base_row and base_row["min_ts"] is not None else 0.0

    clauses: list[str] = []
    params: list[Any] = []
    if options.hosts:
        placeholders = ",".join("?" for _ in options.hosts)
        clauses.append(f"LOWER(pretty_host) IN ({placeholders})")
        params.extend(h.lower() for h in options.hosts)
    if options.methods:
        placeholders = ",".join("?" for _ in options.methods)
        clauses.append(f"UPPER(method) IN ({placeholders})")
        params.extend(m.upper() for m in options.methods)
    if not options.include_noise:
        clauses.append("is_noise = 0")
    if options.since is not None:
        clauses.append("id >= ?")
        params.append(options.since)
    if options.until is not None:
        clauses.append("id <= ?")
        params.append(options.until)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    rows = conn.execute(
        f"""
        SELECT id, flow_type, ts_start, method, status_code, error_msg,
               pretty_host, path, query, pretty_url, req_size_dec, resp_size_dec,
               is_noise, noise_reason, feature_tags_json
        FROM flows
        {where_sql}
        ORDER BY id ASC
        """,
        params,
    ).fetchall()

    entries: list[FlowListEntry] = []
    for r in rows:
        status_code = int(r["status_code"]) if r["status_code"] is not None else None
        error_msg = str(r["error_msg"]) if r["error_msg"] is not None else None
        pretty_url = str(r["pretty_url"])
        if url_regex is not None and url_regex.search(pretty_url) is None:
            continue
        if not _status_matches(status_code, error_msg, status_filters):
            continue
        entries.append(
            FlowListEntry(
                id=int(r["id"]),
                flow_type=str(r["flow_type"]),
                ts_rel_s=round(max(0.0, float(r["ts_start"]) - base_ts), 3),
                method=str(r["method"]),
                status_code=status_code,
                error_msg=error_msg,
                host=str(r["pretty_host"]),
                path=str(r["path"]),
                query=str(r["query"]),
                url=pretty_url,
                req_size_dec=int(r["req_size_dec"]),
                resp_size_dec=int(r["resp_size_dec"]),
                feature_tags=_parse_tags(r["feature_tags_json"]),
                is_noise=bool(r["is_noise"]),
                noise_reason=str(r["noise_reason"]) if r["noise_reason"] is not None else None,
            )
        )

    return FlowsReport(
        meta=meta,
        flows=tuple(entries),
        total_flows=meta.total_flows,
        options=options,
    )


def _truncate_path(path: str, max_len: int = _MAX_PATH_DISPLAY) -> str:
    if len(path) <= max_len:
        return path
    return path[: max_len - 3] + "..."


def _format_status(entry: FlowListEntry) -> str:
    if entry.status_code is not None:
        return str(entry.status_code)
    if entry.error_msg is not None:
        return "ERR"
    if entry.flow_type == "tcp":
        return "TCP"
    return "..."


def format_flows_text(report: FlowsReport, *, display_file: str) -> str:
    """Render a `FlowsReport` as compact plain text."""
    name = Path(display_file).name or display_file
    lines = [
        f"Capture: {name} | {len(report.flows)} of {report.total_flows} flows"
        + (" (including noise)" if report.options.include_noise else "")
    ]
    if not report.flows:
        lines.append("(no matching flows)")
        return "\n".join(lines)

    for entry in report.flows:
        endpoint = f"{entry.host}{_truncate_path(entry.path)}"
        sizes = f"{format_bytes(entry.req_size_dec)}→{format_bytes(entry.resp_size_dec)}"
        status_str = _format_status(entry)
        tags_str = f"  [{' '.join(entry.feature_tags)}]" if entry.feature_tags else ""
        lines.append(
            f"  #{entry.id:<5} +{entry.ts_rel_s:.1f}s  "
            f"{entry.method:<4} {status_str:<4}  {endpoint}  {sizes}{tags_str}"
        )
    return "\n".join(lines)


def flow_entry_to_dict(entry: FlowListEntry) -> dict[str, Any]:
    """Serialize one Flow row to the stable `flows --json` shape."""
    return {
        "id": entry.id,
        "flow_type": entry.flow_type,
        "ts_rel_s": entry.ts_rel_s,
        "method": entry.method,
        "status_code": entry.status_code,
        "error_msg": entry.error_msg,
        "host": entry.host,
        "path": entry.path,
        "query": entry.query,
        "url": entry.url,
        "req_size_dec": entry.req_size_dec,
        "resp_size_dec": entry.resp_size_dec,
        "feature_tags": list(entry.feature_tags),
        "is_noise": entry.is_noise,
        "noise_reason": entry.noise_reason,
    }


def flows_to_list(report: FlowsReport) -> list[dict[str, Any]]:
    """Serialize `FlowsReport` as the JSON array emitted by `flows --json`."""
    return [flow_entry_to_dict(e) for e in report.flows]
