"""Overview query, grouping/collapsing, and compact formatting for `mitm-inspect overview`."""

from __future__ import annotations

import json
import shlex
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

from mitm_inspect.schema import IndexMeta, read_meta

DEFAULT_TIMELINE_LIMIT = 80
_MAX_PATH_DISPLAY = 64
_TRIVIAL_QUERY_PARAMS = frozenset(
    {"_", "t", "ts", "timestamp", "cb", "rnd", "rand", "nocache", "fbclid", "gclid"}
)


@dataclass(frozen=True)
class OverviewOptions:
    """Query parameters for `mitm-inspect overview`."""

    hosts: tuple[str, ...] = ()
    exclude_hosts: tuple[str, ...] = ()
    show_all: bool = False
    include_static: bool = False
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
    """Single chronological timeline row (individual Flow, collapsed group, or Redirect Chain)."""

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
    count: int = 1
    flow_ids: tuple[int, ...] = ()
    collapsed_kind: str | None = None
    status_chain: tuple[int | None, ...] = ()
    resp_size_min: int | None = None
    duplicate_of: int | None = None
    error_category: str | None = None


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
    options: OverviewOptions


@dataclass(frozen=True)
class _FlowRow:
    id: int
    flow_type: str
    ts_start: float
    method: str
    status_code: int | None
    error_msg: str | None
    host: str
    path: str
    query: str
    req_size_dec: int
    resp_size_dec: int
    is_noise: bool
    noise_reason: str | None
    fingerprint: str | None
    request_fingerprint: str | None
    error_category: str | None
    redirect_parent_id: int | None
    feature_tags: tuple[str, ...]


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


def _parse_tags(raw: str | None) -> tuple[str, ...]:
    try:
        parsed = json.loads(raw or "[]")
        return tuple(str(t) for t in parsed) if isinstance(parsed, list) else ()
    except json.JSONDecodeError:
        return ()


def _is_failure(row: _FlowRow) -> bool:
    if row.error_msg is not None:
        return True
    if row.status_code is not None and row.status_code >= 400:
        return True
    return False


def _single_entry(
    row: _FlowRow,
    base_ts: float,
    *,
    extra_tags: tuple[str, ...] = (),
    duplicate_of: int | None = None,
) -> TimelineEntry:
    tags = row.feature_tags
    if extra_tags:
        tag_list = list(tags)
        for t in extra_tags:
            if t not in tag_list:
                tag_list.append(t)
        tags = tuple(tag_list)
    return TimelineEntry(
        id=row.id,
        flow_type=row.flow_type,
        ts_rel_s=round(max(0.0, row.ts_start - base_ts), 3),
        method=row.method,
        status_code=row.status_code,
        error_msg=row.error_msg,
        host=row.host,
        path=row.path,
        req_size_dec=row.req_size_dec,
        resp_size_dec=row.resp_size_dec,
        feature_tags=tags,
        count=1,
        flow_ids=(row.id,),
        collapsed_kind=None,
        duplicate_of=duplicate_of,
        error_category=(
            row.error_category
            if row.error_category is not None
            else ("unknown" if _is_failure(row) else None)
        ),
    )


def _collapse_group(
    rows: list[_FlowRow],
    base_ts: float,
    *,
    collapsed_kind: str,
) -> TimelineEntry:
    first = rows[0]
    ids = tuple(r.id for r in rows)
    completed_statuses = [r.status_code for r in rows if r.status_code is not None]
    status_code = Counter(completed_statuses).most_common(1)[0][0] if completed_statuses else first.status_code

    completed_sizes = [r.resp_size_dec for r in rows if r.status_code is not None]
    if completed_sizes:
        min_sz = min(completed_sizes)
        max_sz = max(completed_sizes)
    else:
        min_sz = first.resp_size_dec
        max_sz = first.resp_size_dec

    error_category = next(
        (
            (r.error_category if r.error_category is not None else "unknown")
            for r in rows
            if _is_failure(r)
        ),
        None,
    )
    tags = list(first.feature_tags)
    if collapsed_kind == "polling" and "polling" not in tags:
        tags.append("polling")
    if collapsed_kind == "duplicate" and "repeat" not in tags:
        tags.append("repeat")

    return TimelineEntry(
        id=first.id,
        flow_type=first.flow_type,
        ts_rel_s=round(max(0.0, first.ts_start - base_ts), 3),
        method=first.method,
        status_code=status_code,
        error_msg=None,
        host=first.host,
        path=first.path,
        req_size_dec=first.req_size_dec,
        resp_size_dec=max_sz,
        feature_tags=tuple(tags),
        count=len(rows),
        flow_ids=ids,
        collapsed_kind=collapsed_kind,
        resp_size_min=min_sz if min_sz != max_sz else None,
        duplicate_of=first.id if collapsed_kind == "duplicate" else None,
        error_category=error_category,
    )


def _parse_set_cookie_count(tags: tuple[str, ...]) -> int:
    total = 0
    for tag in tags:
        if tag == "Set-Cookie":
            total += 1
        elif tag.startswith("Set-Cookie×"):
            try:
                total += int(tag.split("×", 1)[1])
            except ValueError:
                total += 1
    return total


def _notable_query_keys(query: str) -> list[str]:
    if not query:
        return []
    keys: list[str] = []
    seen: set[str] = set()
    for k, _v in parse_qsl(query, keep_blank_values=True):
        kl = k.lower()
        if not k or kl in _TRIVIAL_QUERY_PARAMS or kl.startswith("utm_"):
            continue
        if k not in seen:
            seen.add(k)
            keys.append(k)
    return keys


def _collapse_redirect_chain(hops: list[_FlowRow], base_ts: float) -> TimelineEntry:
    first = hops[0]
    terminal = hops[-1]

    total_set_cookies = sum(_parse_set_cookie_count(h.feature_tags) for h in hops)

    # Collect notable query params from intermediate hops (and any newly added on terminal)
    first_keys = set(_notable_query_keys(first.query))
    lifted_query_keys: list[str] = []
    seen_q: set[str] = set()
    for h in hops[:-1]:
        for k in _notable_query_keys(h.query):
            if k not in seen_q:
                seen_q.add(k)
                lifted_query_keys.append(k)
    for k in _notable_query_keys(terminal.query):
        if k not in first_keys and k not in seen_q:
            seen_q.add(k)
            lifted_query_keys.append(k)

    # Assemble lifted feature tags: terminal content tags + initial FORM + aggregated Set-Cookie + lifted query keys
    tags: list[str] = []
    for t in terminal.feature_tags:
        if t == "Set-Cookie" or t.startswith("Set-Cookie×"):
            continue
        if t not in tags:
            tags.append(t)
    for h in hops[:-1]:
        if "FORM" in h.feature_tags and "FORM" not in tags:
            tags.append("FORM")
    if total_set_cookies == 1:
        tags.append("Set-Cookie")
    elif total_set_cookies > 1:
        tags.append(f"Set-Cookie×{total_set_cookies}")
    if lifted_query_keys:
        shown = lifted_query_keys[:3]
        suffix = f"+{len(lifted_query_keys) - 3}" if len(lifted_query_keys) > 3 else ""
        tags.append(f"query:{','.join(shown)}{suffix}")

    return TimelineEntry(
        id=first.id,
        flow_type=terminal.flow_type,
        ts_rel_s=round(max(0.0, first.ts_start - base_ts), 3),
        method=first.method,
        status_code=terminal.status_code,
        error_msg=terminal.error_msg,
        host=terminal.host,
        path=terminal.path,
        req_size_dec=first.req_size_dec,
        resp_size_dec=terminal.resp_size_dec,
        feature_tags=tuple(tags),
        count=len(hops),
        flow_ids=tuple(h.id for h in hops),
        collapsed_kind="redirect",
        status_chain=tuple(h.status_code for h in hops),
        error_category=(
            terminal.error_category
            if terminal.error_category is not None
            else ("unknown" if _is_failure(terminal) else None)
        ),
    )


def _assemble_timeline(
    rows: list[_FlowRow],
    base_ts: float,
    *,
    show_all: bool,
    include_static: bool,
) -> tuple[list[TimelineEntry], dict[str, int]]:
    if show_all:
        entries: list[TimelineEntry] = []
        first_by_key: dict[str, int] = {}
        for row in rows:
            key = row.request_fingerprint or row.fingerprint
            if key and row.flow_type == "http" and row.status_code is not None:
                if key in first_by_key:
                    original_id = first_by_key[key]
                    entries.append(
                        _single_entry(
                            row,
                            base_ts,
                            extra_tags=(f"repeat of #{original_id}",),
                            duplicate_of=original_id,
                        )
                    )
                    continue
                first_by_key[key] = row.id
            entries.append(_single_entry(row, base_ts))
        return entries, {}

    noise_counts: dict[str, int] = defaultdict(int)
    active_rows: list[_FlowRow] = []
    polling_rows: list[_FlowRow] = []

    for row in rows:
        if row.is_noise:
            reason = row.noise_reason or "noise"
            if reason == "static" and include_static:
                active_rows.append(row)
            elif reason == "polling":
                noise_counts["polling"] += 1
                polling_rows.append(row)
            else:
                noise_counts[reason] += 1
        else:
            active_rows.append(row)

    entries: list[TimelineEntry] = []

    # 1. Collapse polling groups into single summary entries (×N [#first..#last])
    poll_groups: dict[tuple[str, str, str], list[_FlowRow]] = defaultdict(list)
    for row in polling_rows:
        poll_groups[(row.method.upper(), row.host.lower(), row.path)].append(row)
    for group in poll_groups.values():
        if len(group) >= 2:
            entries.append(_collapse_group(group, base_ts, collapsed_kind="polling"))
        else:
            entries.append(_single_entry(group[0], base_ts))

    # 2. Identify failures and retries following failures (never silently collapsed)
    failed_endpoints: set[tuple[str, str, str]] = set()
    retry_ids: set[int] = set()
    for row in active_rows:
        endpoint_key = (row.method.upper(), row.host.lower(), row.path)
        if _is_failure(row):
            failed_endpoints.add(endpoint_key)
        elif endpoint_key in failed_endpoints:
            retry_ids.add(row.id)

    # 3. Build Redirect Chains among non-failed active rows
    active_by_id = {r.id: r for r in active_rows}
    child_by_parent: dict[int, int] = {}
    has_active_parent: set[int] = set()
    for row in active_rows:
        pid = row.redirect_parent_id
        if pid is not None and pid in active_by_id:
            parent = active_by_id[pid]
            if (
                not _is_failure(parent)
                and not _is_failure(row)
                and row.id not in retry_ids
                and pid not in child_by_parent
            ):
                child_by_parent[pid] = row.id
                has_active_parent.add(row.id)

    consumed_by_chain: set[int] = set()
    for row in active_rows:
        if row.id in has_active_parent or row.id not in child_by_parent:
            continue
        hops: list[_FlowRow] = [row]
        cur_id = row.id
        while cur_id in child_by_parent:
            nxt_id = child_by_parent[cur_id]
            if nxt_id in consumed_by_chain or nxt_id == row.id:
                break
            hops.append(active_by_id[nxt_id])
            cur_id = nxt_id
        if len(hops) >= 2:
            for h in hops:
                consumed_by_chain.add(h.id)
            entries.append(_collapse_redirect_chain(hops, base_ts))

    remaining_active = [r for r in active_rows if r.id not in consumed_by_chain]

    # 4. Collapse identical/near-identical non-adjacent duplicates among collapsible active rows
    dup_groups: dict[str, list[_FlowRow]] = defaultdict(list)
    passthrough: list[_FlowRow] = []
    for row in remaining_active:
        dup_key = row.request_fingerprint or row.fingerprint
        if (
            _is_failure(row)
            or row.id in retry_ids
            or row.flow_type != "http"
            or row.status_code is None
            or not dup_key
        ):
            passthrough.append(row)
        else:
            dup_groups[dup_key].append(row)

    for row in passthrough:
        extra = ("retry",) if row.id in retry_ids else ()
        entries.append(_single_entry(row, base_ts, extra_tags=extra))

    for group in dup_groups.values():
        if len(group) >= 2:
            entries.append(_collapse_group(group, base_ts, collapsed_kind="duplicate"))
        else:
            entries.append(_single_entry(group[0], base_ts))

    entries.sort(key=lambda e: e.id)

    sorted_noise = dict(sorted(noise_counts.items(), key=lambda kv: (-kv[1], kv[0])))
    return entries, sorted_noise


def query_overview(conn: sqlite3.Connection, options: OverviewOptions) -> OverviewReport:
    """Query the SQLite Index for Host Summary Table and paginated chronological timeline."""
    meta = read_meta(conn)
    if meta is None:
        raise RuntimeError("Index is missing `meta` row")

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
            MAX(CASE WHEN is_noise = 0 AND (error_msg IS NOT NULL OR status_code >= 400) THEN 1 ELSE 0 END) AS has_err,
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

    # 2. Load flows in host scope and assemble grouped/collapsed timeline
    raw_rows = conn.execute(
        f"""
        SELECT
            id, flow_type, ts_start, method, status_code, error_msg,
            pretty_host, path, query, req_size_dec, resp_size_dec,
            is_noise, noise_reason, fingerprint, request_fingerprint, error_category,
            redirect_parent_id, feature_tags_json
        FROM flows
        {where_sql}
        ORDER BY id ASC
        """,
        host_params,
    ).fetchall()

    flow_rows = [
        _FlowRow(
            id=int(r["id"]),
            flow_type=str(r["flow_type"]),
            ts_start=float(r["ts_start"]),
            method=str(r["method"]),
            status_code=int(r["status_code"]) if r["status_code"] is not None else None,
            error_msg=str(r["error_msg"]) if r["error_msg"] is not None else None,
            host=str(r["pretty_host"]),
            path=str(r["path"]),
            query=str(r["query"]),
            req_size_dec=int(r["req_size_dec"]),
            resp_size_dec=int(r["resp_size_dec"]),
            is_noise=bool(r["is_noise"]),
            noise_reason=str(r["noise_reason"]) if r["noise_reason"] is not None else None,
            fingerprint=str(r["fingerprint"]) if r["fingerprint"] is not None else None,
            request_fingerprint=(
                str(r["request_fingerprint"]) if r["request_fingerprint"] is not None else None
            ),
            error_category=(
                str(r["error_category"]) if r["error_category"] is not None else None
            ),
            redirect_parent_id=(
                int(r["redirect_parent_id"]) if r["redirect_parent_id"] is not None else None
            ),
            feature_tags=_parse_tags(r["feature_tags_json"]),
        )
        for r in raw_rows
    ]

    all_entries, noise_by_reason = _assemble_timeline(
        flow_rows,
        base_ts,
        show_all=options.show_all,
        include_static=options.include_static,
    )
    noise_filtered_total = sum(noise_by_reason.values())
    total_timeline = len(all_entries)
    paged = all_entries[options.offset : options.offset + options.limit]

    return OverviewReport(
        meta=meta,
        hosts=tuple(hosts),
        timeline=tuple(paged),
        offset=options.offset,
        limit=options.limit,
        total_timeline=total_timeline,
        noise_filtered_total=noise_filtered_total,
        noise_by_reason=noise_by_reason,
        options=options,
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


def _format_id_label(entry: TimelineEntry) -> str:
    if entry.collapsed_kind == "redirect" and len(entry.flow_ids) >= 2:
        return "→".join(f"#{fid}" for fid in entry.flow_ids)
    if entry.count > 1 and entry.flow_ids:
        return f"×{entry.count} [#{entry.flow_ids[0]}..#{entry.flow_ids[-1]}]"
    return f"#{entry.id}"


def _format_status(entry: TimelineEntry) -> str:
    if entry.collapsed_kind == "redirect" and entry.status_chain:
        return "→".join(str(s) if s is not None else "ERR" for s in entry.status_chain)
    if entry.status_code is not None:
        return str(entry.status_code)
    if entry.error_msg is not None:
        return "ERR"
    if entry.flow_type == "tcp":
        return "TCP"
    return "..."


def _format_sizes(entry: TimelineEntry) -> str:
    req_s = format_bytes(entry.req_size_dec)
    if entry.resp_size_min is not None and entry.resp_size_min != entry.resp_size_dec:
        resp_s = f"{format_bytes(entry.resp_size_min)}..{format_bytes(entry.resp_size_dec)}"
    else:
        resp_s = format_bytes(entry.resp_size_dec)
    return f"{req_s}→{resp_s}"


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
            id_str = _format_id_label(entry)
            status_str = _format_status(entry)
            endpoint = f"{entry.host}{_truncate_path(entry.path)}"
            size_str = _format_sizes(entry)
            tags_str = f"  [{' '.join(entry.feature_tags)}]" if entry.feature_tags else ""
            rel_ts = f"+{entry.ts_rel_s:.1f}s"
            lines.append(
                f"  {id_str:<7} {rel_ts:>7}  "
                f"{entry.method:<4} {status_str:<4}  {endpoint}  {size_str}{tags_str}"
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
    has_more = report.limit >= 1 and shown_end < report.total_timeline
    if report.limit >= 1 and (has_more or report.offset > 0):
        if has_more:
            next_offset = report.offset + report.limit
            opts = report.options
            flag_parts: list[str] = []
            if opts.show_all:
                flag_parts.append("--all")
            if opts.include_static:
                flag_parts.append("--include-static")
            for host in opts.hosts:
                flag_parts.extend(["--host", shlex.quote(host)])
            for host in opts.exclude_hosts:
                flag_parts.extend(["--exclude-host", shlex.quote(host)])
            flag_suffix = (" " + " ".join(flag_parts)) if flag_parts else ""
            display_arg = shlex.quote(display_file)
            footer_lines.append(
                f"Showing {report.offset + 1}-{shown_end} of {report.total_timeline} flows "
                f"(cap {report.limit}). Next page: "
                f"mitm-inspect overview {display_arg} "
                f"--offset {next_offset} --limit {report.limit}{flag_suffix}"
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
                "flow_ids": list(e.flow_ids) if e.flow_ids else [e.id],
                "count": e.count,
                "collapsed_kind": e.collapsed_kind,
                "flow_type": e.flow_type,
                "ts_rel_s": e.ts_rel_s,
                "method": e.method,
                "status_code": e.status_code,
                "status_chain": list(e.status_chain) if e.status_chain else None,
                "duplicate_of": e.duplicate_of,
                "error_msg": e.error_msg,
                "error_category": e.error_category,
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
