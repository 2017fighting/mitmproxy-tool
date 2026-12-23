"""Basic `overview` query and formatting (Host Summary Table + 80-row timeline)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mitm_inspect.schema import IndexMeta, read_meta

DEFAULT_TIMELINE_LIMIT = 80
_MAX_PATH_DISPLAY = 64


@dataclass(frozen=True)
class OverviewOptions:
    """Query parameters for `mitm-inspect overview`."""

    hosts: tuple[str, ...] = ()
    exclude_hosts: tuple[str, ...] = ()
    limit: int = DEFAULT_TIMELINE_LIMIT
    offset: int = 0


@dataclass(frozen=True)
class HostSummary:
    """Per-host summary row (always complete regardless of timeline pagination)."""

    host: str
    signal_count: int
    noise_count: int
    total_count: int
    flags: tuple[str, ...]


@dataclass(frozen=True)
class TimelineEntry:
    """Single chronological timeline row."""

    id: int
    flow_type: str
    ts_rel_s: float
    method: str
    status_code: int | None
    error_msg: str | None
    host: str
    path: str
    req_size_dec: int
    resp_size_dec: int
    feature_tags: tuple[str, ...]


@dataclass(frozen=True)
class OverviewReport:
    """Structured result of an `overview` query."""

    meta: IndexMeta
    hosts: tuple[HostSummary, ...]
    timeline: tuple[TimelineEntry, ...]
    offset: int
    limit: int
    total_timeline: int
    noise_filtered_total: int
    noise_by_reason: dict[str, int]


def _build_host_where(
    hosts: tuple[str, ...], exclude_hosts: tuple[str, ...]
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if hosts:
        placeholders = ",".join("?" for _ in hosts)
        clauses.append(f"LOWER(pretty_host) IN ({placeholders})")
        params.extend(h.lower() for h in hosts)
    if exclude_hosts:
        placeholders = ",".join("?" for _ in exclude_hosts)
        clauses.append(f"LOWER(pretty_host) NOT IN ({placeholders})")
        params.extend(h.lower() for h in exclude_hosts)
    return (" AND ".join(clauses), params)


def query_overview(conn: sqlite3.Connection, options: OverviewOptions) -> OverviewReport:
    """Query the SQLite Index for Host Summary Table and paginated chronological timeline."""
    meta = read_meta(conn)
    if meta is None:
        raise RuntimeError("Index database is missing `meta` row")

    base_row = conn.execute("SELECT MIN(ts_start) AS min_ts FROM flows").fetchone()
    base_ts = float(base_row["min_ts"]) if base_row and base_row["min_ts"] is not None else 0.0

    host_where, host_params = _build_host_where(options.hosts, options.exclude_hosts)
    where_sql = f"WHERE {host_where}" if host_where else ""

    # 1. Full Host Summary Table (never paginated)
    host_rows = conn.execute(
        f"""
        SELECT
            pretty_host,
            SUM(CASE WHEN is_noise = 0 THEN 1 ELSE 0 END) AS signal_count,
            SUM(CASE WHEN is_noise != 0 THEN 1 ELSE 0 END) AS noise_count,
            COUNT(*) AS total_count,
            MAX(CASE WHEN flow_type = 'ws' THEN 1 ELSE 0 END) AS has_ws,
            MAX(CASE WHEN error_msg IS NOT NULL OR status_code >= 400 THEN 1 ELSE 0 END) AS has_err,
            MAX(CASE WHEN noise_reason = 'polling' THEN 1 ELSE 0 END) AS has_polling
        FROM flows
        {where_sql}
        GROUP BY pretty_host
        ORDER BY signal_count DESC, total_count DESC, pretty_host ASC
        """,
        host_params,
    ).fetchall()

    hosts: list[HostSummary] = []
    for r in host_rows:
        flags: list[str] = []
        if r["has_ws"]:
            flags.append("WS")
        if r["has_err"]:
            flags.append("ERR")
        if r["has_polling"]:
            flags.append("polling")
        hosts.append(
            HostSummary(
                host=str(r["pretty_host"]),
                signal_count=int(r["signal_count"]),
                noise_count=int(r["noise_count"]),
                total_count=int(r["total_count"]),
                flags=tuple(flags),
            )
        )

    # 2. Noise breakdown (ready for Ticket 02 noise classification)
    noise_where = f"WHERE is_noise != 0 AND {host_where}" if host_where else "WHERE is_noise != 0"
    noise_rows = conn.execute(
        f"""
        SELECT COALESCE(noise_reason, 'noise') AS reason, COUNT(*) AS cnt
        FROM flows
        {noise_where}
        GROUP BY COALESCE(noise_reason, 'noise')
        ORDER BY cnt DESC, reason ASC
        """,
        host_params,
    ).fetchall()
    noise_by_reason = {str(r["reason"]): int(r["cnt"]) for r in noise_rows}
    noise_filtered_total = sum(noise_by_reason.values())

    # 3. Paginated Signal timeline
    sig_where = f"WHERE is_noise = 0 AND {host_where}" if host_where else "WHERE is_noise = 0"
    total_timeline = int(
        conn.execute(f"SELECT COUNT(*) FROM flows {sig_where}", host_params).fetchone()[0]
    )

    tl_rows = conn.execute(
        f"""
        SELECT
            id, flow_type, ts_start, method, status_code, error_msg,
            pretty_host, path, req_size_dec, resp_size_dec, feature_tags_json
        FROM flows
        {sig_where}
        ORDER BY id ASC
        LIMIT ? OFFSET ?
        """,
        [*host_params, options.limit, options.offset],
    ).fetchall()

    timeline: list[TimelineEntry] = []
    for r in tl_rows:
        try:
            tags_raw = json.loads(r["feature_tags_json"] or "[]")
            tags = tuple(str(t) for t in tags_raw) if isinstance(tags_raw, list) else ()
        except json.JSONDecodeError:
            tags = ()
        timeline.append(
            TimelineEntry(
                id=int(r["id"]),
                flow_type=str(r["flow_type"]),
                ts_rel_s=round(max(0.0, float(r["ts_start"]) - base_ts), 3),
                method=str(r["method"]),
                status_code=int(r["status_code"]) if r["status_code"] is not None else None,
                error_msg=str(r["error_msg"]) if r["error_msg"] is not None else None,
                host=str(r["pretty_host"]),
                path=str(r["path"]),
                req_size_dec=int(r["req_size_dec"]),
                resp_size_dec=int(r["resp_size_dec"]),
                feature_tags=tags,
            )
        )

    return OverviewReport(
        meta=meta,
        hosts=tuple(hosts),
        timeline=tuple(timeline),
        offset=options.offset,
        limit=options.limit,
        total_timeline=total_timeline,
        noise_filtered_total=noise_filtered_total,
        noise_by_reason=noise_by_reason,
    )


def format_bytes(size: int) -> str:
    """Format byte counts compactly (`0B`, `512B`, `1.2K`, `2.5M`)."""
    if size < 1024:
        return f"{size}B"
    if size < 1024 * 1024:
        val = size / 1024.0
        return f"{val:.0f}K" if val >= 100 else f"{val:.1f}K"
    val = size / (1024.0 * 1024.0)
    return f"{val:.1f}M"


def _truncate_path(path: str, max_len: int = _MAX_PATH_DISPLAY) -> str:
    if len(path) <= max_len:
        return path
    return path[: max_len - 3] + "..."


def _format_status(entry: TimelineEntry) -> str:
    if entry.status_code is not None:
        return str(entry.status_code)
    if entry.error_msg is not None:
        return "ERR"
    if entry.flow_type == "tcp":
        return "TCP"
    return "..."


def format_overview_text(report: OverviewReport, *, display_file: str) -> str:
    """Render `OverviewReport` as compact LLM-friendly plain text."""
    lines: list[str] = []
    name = Path(display_file).name or display_file
    lines.append(
        f"Capture: {name} | {report.meta.total_flows} flows | "
        f"span {report.meta.capture_span_s:.1f}s | {len(report.hosts)} hosts"
    )

    if report.meta.total_flows == 0:
        lines.append("No flows recorded in capture (0 flows).")
        return "\n".join(lines)

    # 1. Host Summary Table (always complete)
    lines.append("")
    lines.append("HOSTS")
    if not report.hosts:
        lines.append("  (no matching hosts)")
    else:
        host_col = max(len("HOST"), *(len(h.host) for h in report.hosts))
        lines.append(f"  {'HOST':<{host_col}}  {'SIGNAL':>6}  {'NOISE':>5}  FLAGS")
        for h in report.hosts:
            flag_str = ",".join(h.flags) if h.flags else "-"
            lines.append(
                f"  {h.host:<{host_col}}  {h.signal_count:>6}  {h.noise_count:>5}  {flag_str}"
            )

    # 2. Compact Chronological Timeline
    lines.append("")
    if report.timeline:
        start_idx = report.offset + 1
        end_idx = report.offset + len(report.timeline)
        lines.append(f"TIMELINE ({start_idx}-{end_idx} of {report.total_timeline})")
        for entry in report.timeline:
            status_str = _format_status(entry)
            endpoint = f"{entry.host}{_truncate_path(entry.path)}"
            size_str = f"{format_bytes(entry.req_size_dec)}→{format_bytes(entry.resp_size_dec)}"
            tags_str = f"  [{' '.join(entry.feature_tags)}]" if entry.feature_tags else ""
            rel_ts = f"+{entry.ts_rel_s:.1f}s"
            lines.append(
                f"  #{entry.id:<4} {rel_ts:>7}  "
                f"{entry.method:<6} {status_str:<4}  {endpoint}  {size_str}{tags_str}"
            )
    else:
        lines.append(f"TIMELINE (0 of {report.total_timeline})")
        lines.append("  (no matching flows in this page)")

    # 3. Footer: noise suppression breakdown + pagination hints
    footer_lines: list[str] = []
    if report.noise_filtered_total > 0:
        breakdown = ", ".join(f"{cnt} {reason}" for reason, cnt in report.noise_by_reason.items())
        footer_lines.append(f"Filtered {report.noise_filtered_total} noise: {breakdown}")

    shown_end = report.offset + len(report.timeline)
    has_more = shown_end < report.total_timeline
    if has_more or report.offset > 0:
        if has_more:
            next_offset = report.offset + report.limit
            footer_lines.append(
                f"Showing {report.offset + 1}-{shown_end} of {report.total_timeline} flows "
                f"(cap {report.limit}). Next page: "
                f"mitm-inspect overview {display_file} --offset {next_offset} --limit {report.limit}"
                "  (or narrow with --host <host>)"
            )
        else:
            footer_lines.append(
                f"Showing {report.offset + 1}-{shown_end} of {report.total_timeline} flows."
            )

    if footer_lines:
        lines.append("")
        lines.extend(footer_lines)

    return "\n".join(lines)


def overview_to_dict(report: OverviewReport) -> dict[str, Any]:
    """Serialize `OverviewReport` into a stable JSON-ready dictionary."""
    has_more = (report.offset + len(report.timeline)) < report.total_timeline
    return {
        "meta": {
            "source_path": report.meta.source_path,
            "total_flows": report.meta.total_flows,
            "capture_span_s": round(report.meta.capture_span_s, 3),
            "schema_version": report.meta.schema_version,
        },
        "hosts": [
            {
                "host": h.host,
                "signal_count": h.signal_count,
                "noise_count": h.noise_count,
                "total_count": h.total_count,
                "flags": list(h.flags),
            }
            for h in report.hosts
        ],
        "timeline": [
            {
                "id": e.id,
                "flow_type": e.flow_type,
                "ts_rel_s": e.ts_rel_s,
                "method": e.method,
                "status_code": e.status_code,
                "error_msg": e.error_msg,
                "host": e.host,
                "path": e.path,
                "req_size_dec": e.req_size_dec,
                "resp_size_dec": e.resp_size_dec,
                "feature_tags": list(e.feature_tags),
            }
            for e in report.timeline
        ],
        "pagination": {
            "offset": report.offset,
            "limit": report.limit,
            "returned": len(report.timeline),
            "total": report.total_timeline,
            "has_more": has_more,
        },
        "noise_summary": {
            "filtered_total": report.noise_filtered_total,
            "by_reason": dict(report.noise_by_reason),
        },
    }
