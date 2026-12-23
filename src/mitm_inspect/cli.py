"""CLI entry point and stateless file addressing for `mitm-inspect`."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path
from typing import Any

from mitm_inspect import __version__
from mitm_inspect.cache import (
    clear_cache,
    compute_capture_fingerprint,
    ensure_index,
    list_cache,
    resolve_cache_dir,
)
from mitm_inspect.errors import MitmInspectError, UsageError
from mitm_inspect.schema import open_db, parse_flow_id

_DEFAULT_TIMELINE_LIMIT = 80
_DEFAULT_BUDGET_BYTES = 4096
_DEFAULT_WS_LIMIT = 50
_DEFAULT_SEARCH_LIMIT = 50

MITM_FILE_ENV = "MITM_FILE"


def _add_shared_flags(parser: argparse.ArgumentParser, *, suppress_defaults: bool) -> None:
    default_val = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument(
        "-f",
        "--file",
        dest="file_flag",
        default=default_val,
        metavar="CAPTURE",
        help="Path to .mitm Capture file (alternative to positional arg or MITM_FILE).",
    )
    parser.add_argument(
        "--cache-dir",
        dest="cache_dir",
        default=default_val,
        metavar="DIR",
        help="Override Index cache directory (default: $XDG_CACHE_HOME/mitm-analyzer).",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mitm-inspect",
        description="AI-native CLI tool for inspecting mitmproxy .mitm captures.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    _add_shared_flags(parser, suppress_defaults=False)

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    # 1. overview
    p_overview = subparsers.add_parser(
        "overview",
        help="Show full Host Summary Table and compact chronological Flow timeline.",
    )
    _add_shared_flags(p_overview, suppress_defaults=True)
    p_overview.add_argument(
        "file_pos",
        nargs="?",
        default=None,
        metavar="CAPTURE",
        help="Path to .mitm Capture file (or pass -f/--file or set MITM_FILE).",
    )
    p_overview.add_argument(
        "--host",
        action="append",
        default=[],
        help="Include only flows for this host (repeatable or comma-separated).",
    )
    p_overview.add_argument(
        "--exclude-host",
        action="append",
        default=[],
        help="Exclude flows for this host (repeatable or comma-separated).",
    )
    p_overview.add_argument(
        "--all",
        dest="show_all",
        action="store_true",
        help="Show all flows without noise filtering or collapsing.",
    )
    p_overview.add_argument(
        "--include-static",
        dest="include_static",
        action="store_true",
        help="Include static assets in the timeline while keeping other noise filters active.",
    )
    p_overview.add_argument(
        "--limit",
        type=int,
        default=_DEFAULT_TIMELINE_LIMIT,
        help=f"Maximum timeline rows to display (default: {_DEFAULT_TIMELINE_LIMIT}).",
    )
    p_overview.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Timeline pagination offset (default: 0).",
    )
    p_overview.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON to stdout.",
    )

    # 1b. flows
    p_flows = subparsers.add_parser(
        "flows",
        help="List and filter Flows by host, URL regex, method, status, and ID range.",
    )
    _add_shared_flags(p_flows, suppress_defaults=True)
    p_flows.add_argument(
        "file_pos",
        nargs="?",
        default=None,
        metavar="CAPTURE",
        help="Path to .mitm Capture file (or pass -f/--file or set MITM_FILE).",
    )
    p_flows.add_argument(
        "--host",
        action="append",
        default=[],
        help="Include only Flows for this host (repeatable or comma-separated).",
    )
    p_flows.add_argument(
        "--url-pattern",
        dest="url_pattern",
        default=None,
        metavar="REGEX",
        help="Only include Flows whose URL matches this regular expression.",
    )
    p_flows.add_argument(
        "--method",
        action="append",
        default=[],
        metavar="METHOD",
        help="Only include Flows with this HTTP method (repeatable or comma-separated).",
    )
    p_flows.add_argument(
        "--status",
        action="append",
        default=[],
        metavar="CODE|Nxx|ERR",
        help="Filter by status code (200), class (2xx/4xx), or ERR (repeatable or comma-separated).",
    )
    p_flows.add_argument(
        "--since",
        default=None,
        metavar="ID",
        help="Only include Flows with Flow ID >= ID.",
    )
    p_flows.add_argument(
        "--until",
        default=None,
        metavar="ID",
        help="Only include Flows with Flow ID <= ID.",
    )
    p_flows.add_argument(
        "--all",
        dest="show_all",
        action="store_true",
        help="Include Noise Flows (same default filtering as overview).",
    )
    p_flows.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output a JSON array of matching Flows to stdout.",
    )

    # 2. show <file> <id>
    p_show = subparsers.add_parser(
        "show",
        help="Inspect a single Flow with budget-safe headers and Skeleton bodies.",
    )
    _add_shared_flags(p_show, suppress_defaults=True)
    p_show.add_argument(
        "pos1",
        metavar="CAPTURE_OR_ID",
        help="Capture file path (when followed by ID), or Flow ID (154 / #154) when using -f or MITM_FILE.",
    )
    p_show.add_argument(
        "pos2",
        nargs="?",
        default=None,
        metavar="ID",
        help="Flow ID (e.g. 154 or #154).",
    )
    p_show.add_argument(
        "--all-headers",
        action="store_true",
        help="Show all request and response headers without boilerplate filtering.",
    )
    p_show.add_argument(
        "--max-bytes",
        type=int,
        default=_DEFAULT_BUDGET_BYTES,
        help=f"Maximum byte budget for show output (default: {_DEFAULT_BUDGET_BYTES}).",
    )
    p_show.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON to stdout.",
    )

    # 3. body <file> <id>
    p_body = subparsers.add_parser(
        "body",
        help="Inspect, drill (--path), list keys (--keys), or output raw (--raw) a Flow body.",
    )
    _add_shared_flags(p_body, suppress_defaults=True)
    p_body.add_argument(
        "pos1",
        metavar="CAPTURE_OR_ID",
        help="Capture file path (when followed by ID), or Flow ID when using -f or MITM_FILE.",
    )
    p_body.add_argument(
        "pos2",
        nargs="?",
        default=None,
        metavar="ID",
        help="Flow ID (e.g. 154 or #154).",
    )
    p_body.add_argument(
        "--side",
        choices=("req", "resp"),
        default="resp",
        help="Which body to inspect: req or resp (default: resp).",
    )
    p_body.add_argument(
        "--path",
        dest="drill_path",
        default=None,
        metavar="EXPR",
        help="JSON dot/bracket/slice path (e.g. .data.ancillaries[0], [0:3]).",
    )
    p_body.add_argument(
        "--keys",
        action="store_true",
        help="List object keys or array indices at root or --path.",
    )
    p_body.add_argument(
        "--schema",
        dest="schema_view",
        action="store_true",
        help="Render a typed JSON schema tree (types, nullability, array variants, enums, samples).",
    )
    p_body.add_argument(
        "--html",
        action="store_true",
        help="Extract structured HTML forms, hidden inputs, JS state, and redirects (also works on HTML-in-JSON).",
    )
    p_body.add_argument(
        "--raw",
        action="store_true",
        help="Output full decoded body or drilled JSON value without Skeleton downgrade.",
    )
    p_body.add_argument(
        "--max-bytes",
        type=int,
        default=_DEFAULT_BUDGET_BYTES,
        help=f"Maximum byte budget before Skeleton downgrade (default: {_DEFAULT_BUDGET_BYTES}).",
    )
    p_body.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON to stdout.",
    )

    # 4. export <file> <id> | export <file> --flows/... --out-dir DIR
    p_export = subparsers.add_parser(
        "export",
        help="Write one Flow's decoded body, or bulk-export fixture Flows plus manifest.json.",
    )
    _add_shared_flags(p_export, suppress_defaults=True)
    p_export.add_argument(
        "pos1",
        nargs="?",
        default=None,
        metavar="CAPTURE_OR_ID",
        help="Capture file path (when followed by ID), or Flow ID when using -f or MITM_FILE.",
    )
    p_export.add_argument(
        "pos2",
        nargs="?",
        default=None,
        metavar="ID",
        help="Flow ID for single-flow export (e.g. 154 or #154).",
    )
    p_export.add_argument(
        "--side",
        choices=("req", "resp", "both"),
        default=None,
        help="Which body to export: req or resp (single default: resp; bulk default: both).",
    )
    p_export.add_argument(
        "-o",
        "--output",
        dest="output_path",
        default=None,
        metavar="PATH",
        help="Destination file path for single-flow export (default: auto-generated temp file).",
    )
    p_export.add_argument(
        "--flows",
        action="append",
        default=[],
        metavar="IDS",
        help="Bulk export comma-separated Flow IDs (e.g. 155,156,157,182 or range 155-157).",
    )
    p_export.add_argument(
        "--url-pattern",
        dest="url_pattern",
        default=None,
        metavar="REGEX",
        help="Bulk export only Flows whose URL matches this regular expression.",
    )
    p_export.add_argument(
        "--host",
        action="append",
        default=[],
        metavar="HOST",
        help="Bulk export only Flows for this host (repeatable or comma-separated).",
    )
    p_export.add_argument(
        "--signal",
        action="store_true",
        help="Bulk export only Signal Flows (exclude Noise).",
    )
    p_export.add_argument(
        "--out-dir",
        dest="out_dir",
        default=None,
        metavar="DIR",
        help="Destination directory for bulk export fixtures and manifest.json.",
    )
    p_export.add_argument(
        "--max-bytes",
        dest="max_bytes",
        type=int,
        default=None,
        metavar="N",
        help="Bulk export cap per side in decoded bytes (default: 1000000); larger bodies are skipped.",
    )
    p_export.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON metadata to stdout.",
    )

    # 4b. diff <CAPTURE> <ID_A> <ID_B> | <CAPTURE_A> <ID_A> <CAPTURE_B> <ID_B>
    p_diff = subparsers.add_parser(
        "diff",
        help="Compare two Flows' request wires (headers, cookies, query, body) with structural diff.",
    )
    _add_shared_flags(p_diff, suppress_defaults=True)
    p_diff.add_argument(
        "pos1",
        nargs="?",
        default=None,
        metavar="CAPTURE_OR_ID_A",
        help=(
            "Capture path (3-arg same-capture), Capture A path (4-arg cross-capture), "
            "or Flow ID A when -f/MITM_FILE supplies the capture (2-arg form)."
        ),
    )
    p_diff.add_argument(
        "pos2",
        nargs="?",
        default=None,
        metavar="ID_OR_CAPTURE_B",
        help=(
            "Flow ID A (3/4-arg forms) or Flow ID B when -f/MITM_FILE supplies "
            "the capture (2-arg form)."
        ),
    )
    p_diff.add_argument(
        "pos3",
        nargs="?",
        default=None,
        metavar="ID_OR_CAPTURE_B",
        help="Flow ID B (3-arg same-capture) or Capture B path (4-arg cross-capture).",
    )
    p_diff.add_argument(
        "pos4",
        nargs="?",
        default=None,
        metavar="ID_B",
        help="Flow ID B (4-arg cross-capture form).",
    )
    p_diff.add_argument(
        "--ignore-values",
        action="append",
        default=[],
        metavar="FIELD",
        help="Ignore value differences for FIELD (repeatable; e.g. transactionId, body.sessionId, query.pnr).",
    )
    p_diff.add_argument(
        "--mask",
        action="append",
        nargs="?",
        const="*",
        default=[],
        metavar="FIELD",
        help="Mask FIELD value differences (repeatable); bare --mask masks auto-detected dynamic fields.",
    )
    p_diff.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON diff to stdout.",
    )

    # 5. cache <list|clear|rebuild>
    p_cache = subparsers.add_parser(
        "cache",
        help="Manage cached SQLite Indexes (list, clear, rebuild).",
    )
    _add_shared_flags(p_cache, suppress_defaults=True)
    cache_sub = p_cache.add_subparsers(dest="cache_action", metavar="ACTION")

    p_cache_list = cache_sub.add_parser(
        "list", help="List cached Indexes, or the Index for one Capture."
    )
    _add_shared_flags(p_cache_list, suppress_defaults=True)
    p_cache_list.add_argument(
        "file_pos",
        nargs="?",
        default=None,
        metavar="CAPTURE",
        help="Only show the cached Index for this .mitm Capture (default: list all).",
    )
    p_cache_list.add_argument("--json", dest="as_json", action="store_true")

    p_cache_clear = cache_sub.add_parser(
        "clear",
        help="Clear all cached Indexes, or only the Index for a specific Capture.",
    )
    _add_shared_flags(p_cache_clear, suppress_defaults=True)
    p_cache_clear.add_argument("file_pos", nargs="?", default=None, metavar="CAPTURE")
    p_cache_clear.add_argument("--json", dest="as_json", action="store_true")

    p_cache_rebuild = cache_sub.add_parser(
        "rebuild",
        help="Force-rebuild the cached Index for a Capture.",
    )
    _add_shared_flags(p_cache_rebuild, suppress_defaults=True)
    p_cache_rebuild.add_argument("file_pos", nargs="?", default=None, metavar="CAPTURE")
    p_cache_rebuild.add_argument("--json", dest="as_json", action="store_true")

    # 6. ws
    p_ws = subparsers.add_parser(
        "ws",
        help="Inspect WebSocket frames (collapses heartbeats and decodes text/JSON/SignalR).",
    )
    _add_shared_flags(p_ws, suppress_defaults=True)
    p_ws.add_argument(
        "pos1",
        metavar="CAPTURE_OR_ID",
        help="Capture file path (when followed by ID), or Flow ID when using -f or MITM_FILE.",
    )
    p_ws.add_argument(
        "pos2",
        nargs="?",
        default=None,
        metavar="ID",
        help="Flow ID (e.g. 154 or #154).",
    )
    p_ws.add_argument(
        "--all-frames",
        action="store_true",
        help="Expand collapsed heartbeat frames and show every individual frame.",
    )
    p_ws.add_argument(
        "--limit",
        type=int,
        default=_DEFAULT_WS_LIMIT,
        help=f"Maximum frame entries to display (default: {_DEFAULT_WS_LIMIT}).",
    )
    p_ws.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Frame entry pagination offset (default: 0).",
    )
    p_ws.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON to stdout.",
    )

    # 7. search <file> <pattern>
    p_search = subparsers.add_parser(
        "search",
        help="Fast full-text (FTS5) and regex search across URLs, headers, bodies, WS, and artifacts.",
    )
    _add_shared_flags(p_search, suppress_defaults=True)
    p_search.add_argument(
        "pos1",
        metavar="CAPTURE_OR_PATTERN",
        help="Capture file path (when followed by PATTERN), or PATTERN when using -f or MITM_FILE.",
    )
    p_search.add_argument(
        "pos2",
        nargs="?",
        default=None,
        metavar="PATTERN",
        help="Keyword or regex pattern to search for.",
    )
    p_search.add_argument(
        "--host",
        action="append",
        default=[],
        help="Include only matches on this host (repeatable or comma-separated).",
    )
    p_search.add_argument(
        "--side",
        choices=("req", "resp"),
        default=None,
        help="Restrict matches to request or response side.",
    )
    p_search.add_argument(
        "--all",
        dest="show_all",
        action="store_true",
        help="Include Noise flows (static assets, telemetry, soft-404s, etc.).",
    )
    p_search.add_argument(
        "--limit",
        type=int,
        default=_DEFAULT_SEARCH_LIMIT,
        help=f"Maximum matches to return (default: {_DEFAULT_SEARCH_LIMIT}).",
    )
    p_search.add_argument(
        "--regex",
        "-E",
        action="store_true",
        help="Treat pattern strictly as a regular expression.",
    )
    p_search.add_argument(
        "--case-sensitive",
        action="store_true",
        help="Perform case-sensitive matching.",
    )
    p_search.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON to stdout.",
    )

    # 8. cookies <file>
    p_cookies = subparsers.add_parser(
        "cookies",
        help="Show per-host cookie lifecycle (Server Set-Cookie, JS-written, Pre-existing).",
    )
    _add_shared_flags(p_cookies, suppress_defaults=True)
    p_cookies.add_argument(
        "file_pos",
        nargs="?",
        default=None,
        metavar="CAPTURE",
        help="Path to .mitm Capture file (or pass -f/--file or set MITM_FILE).",
    )
    p_cookies.add_argument(
        "--host",
        action="append",
        default=[],
        help="Include only cookies for this host (repeatable or comma-separated).",
    )
    p_cookies.add_argument(
        "--flow",
        dest="flow_range",
        default=None,
        metavar="A..B",
        help="Chain-scoped cross-host cookie hop view for a Flow ID range (e.g. 155..200).",
    )
    p_cookies.add_argument(
        "--host-chain",
        action="append",
        default=[],
        metavar="HOSTS",
        help="Chain-scoped view for a comma-separated cross-host chain (e.g. shop.test,pay.adyen.com).",
    )
    p_cookies.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON to stdout.",
    )

    # 9. trace <file> (<value> | <id> --field/--cookie/--header/--query <name>)
    p_trace = subparsers.add_parser(
        "trace",
        help="Trace dynamic parameter Provenance from origin across hops to downstream consumers.",
    )
    _add_shared_flags(p_trace, suppress_defaults=True)
    p_trace.add_argument(
        "pos1",
        metavar="CAPTURE_OR_TARGET",
        help="Capture file path (followed by VALUE or ID), or VALUE/ID when using -f or MITM_FILE.",
    )
    p_trace.add_argument(
        "pos2",
        nargs="?",
        default=None,
        metavar="TARGET",
        help="Raw parameter value to trace, or Flow ID (154 / #154) when using a locator flag.",
    )
    loc_group = p_trace.add_mutually_exclusive_group()
    loc_group.add_argument(
        "--field",
        dest="field_path",
        default=None,
        metavar="PATH",
        help="Extract value from Flow body/artifact field path (supports dot/bracket & Base64/JWT drilling).",
    )
    loc_group.add_argument(
        "--cookie",
        dest="cookie_name",
        default=None,
        metavar="NAME",
        help="Extract value from named Cookie (request) or Set-Cookie (response) on the Flow.",
    )
    loc_group.add_argument(
        "--header",
        dest="header_name",
        default=None,
        metavar="NAME",
        help="Extract value from named HTTP header on the Flow.",
    )
    loc_group.add_argument(
        "--query",
        dest="query_name",
        default=None,
        metavar="NAME",
        help="Extract value from named URL query parameter on the Flow.",
    )
    loc_group.add_argument(
        "--all-fields",
        dest="all_fields",
        action="store_true",
        help="Trace every non-constant leaf (JSON body fields, query params, cookies, custom headers) in one Flow.",
    )
    p_trace.add_argument(
        "--side",
        choices=("req", "resp"),
        default=None,
        help="Optional side override when extracting via --field/--cookie/--header.",
    )
    p_trace.add_argument(
        "--all",
        dest="show_all",
        action="store_true",
        help="Include Noise consumers (telemetry, static assets, etc.) in the Consumers list.",
    )
    p_trace.add_argument(
        "--max-bytes",
        type=int,
        default=4096,
        help="Byte budget for the --all-fields provenance table (default: 4096).",
    )
    p_trace.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON to stdout.",
    )

    return parser


def resolve_capture_path(
    file_pos: str | None,
    file_flag: str | None,
    *,
    allow_env: bool = True,
    required: bool = True,
) -> Path | None:
    """Resolve the `.mitm` Capture path statelessly (positional / -f / MITM_FILE)."""
    if file_pos and file_flag and Path(file_pos).expanduser() != Path(file_flag).expanduser():
        raise UsageError(
            f"Conflicting capture paths provided: positional '{file_pos}' vs --file '{file_flag}'"
        )
    chosen = file_pos or file_flag
    if not chosen and allow_env:
        chosen = os.environ.get(MITM_FILE_ENV, "").strip() or None
    if not chosen:
        if required:
            raise UsageError(
                f"No capture file specified. Pass <capture.mitm>, -f/--file, or set {MITM_FILE_ENV}."
            )
        return None
    return Path(chosen).expanduser()


def resolve_capture_and_flow_id(args: argparse.Namespace) -> tuple[Path, int]:
    """Resolve `(capture_path, flow_id)` from `<file> <id>` or `<id>` + `-f`/`MITM_FILE`."""
    pos1: str = args.pos1
    pos2: str | None = args.pos2
    if pos2 is not None:
        file_pos: str | None = pos1
        raw_id = pos2
    else:
        file_pos = None
        raw_id = pos1

    capture_path = resolve_capture_path(
        file_pos,
        getattr(args, "file_flag", None),
        allow_env=True,
        required=True,
    )
    assert capture_path is not None
    flow_id = parse_flow_id(raw_id)
    return capture_path, flow_id


def _ensure_index_with_notice(capture_path: Path, cache_dir: str | None):
    idx = ensure_index(capture_path, cache_dir=cache_dir)
    if idx.rebuilt:
        ms = idx.build_ms or 0.0
        print(
            f"Indexed {idx.meta.total_flows} flows in {ms:.0f} ms ({idx.db_path})",
            file=sys.stderr,
        )
    return idx


def _parse_host_list(values: list[str]) -> tuple[str, ...]:
    out: list[str] = []
    for raw in values:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned:
                out.append(cleaned)
    return tuple(out)


def _handle_overview(args: argparse.Namespace) -> int:
    from mitm_inspect.overview import (
        OverviewOptions,
        format_overview_text,
        overview_to_dict,
        query_overview,
    )

    if args.limit < 1:
        raise UsageError("--limit must be >= 1")
    if args.offset < 0:
        raise UsageError("--offset must be >= 0")

    capture_path = resolve_capture_path(
        getattr(args, "file_pos", None),
        getattr(args, "file_flag", None),
        allow_env=True,
        required=True,
    )
    assert capture_path is not None

    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))

    options = OverviewOptions(
        hosts=_parse_host_list(args.host),
        exclude_hosts=_parse_host_list(args.exclude_host),
        show_all=bool(args.show_all),
        include_static=bool(args.include_static),
        limit=args.limit,
        offset=args.offset,
    )

    conn = open_db(idx.db_path, read_only=True)
    try:
        report = query_overview(conn, options)
    finally:
        conn.close()

    if args.as_json:
        print(json.dumps(overview_to_dict(report), ensure_ascii=False))
    else:
        print(format_overview_text(report, display_file=str(capture_path)))
    return 0


def _handle_flows(args: argparse.Namespace) -> int:
    from mitm_inspect.flows import (
        FlowsOptions,
        format_flows_text,
        flows_to_list,
        query_flows,
    )

    capture_path = resolve_capture_path(
        getattr(args, "file_pos", None),
        getattr(args, "file_flag", None),
        allow_env=True,
        required=True,
    )
    assert capture_path is not None

    since_id = parse_flow_id(args.since) if args.since is not None else None
    until_id = parse_flow_id(args.until) if args.until is not None else None

    methods: list[str] = []
    for raw in args.method:
        for part in raw.split(","):
            cleaned = part.strip().upper()
            if cleaned:
                methods.append(cleaned)

    statuses: list[str] = []
    for raw in args.status:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned:
                statuses.append(cleaned)

    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))
    options = FlowsOptions(
        hosts=_parse_host_list(args.host),
        url_pattern=args.url_pattern,
        methods=tuple(methods),
        statuses=tuple(statuses),
        since=since_id,
        until=until_id,
        include_noise=bool(args.show_all),
    )

    conn = open_db(idx.db_path, read_only=True)
    try:
        report = query_flows(conn, options)
    finally:
        conn.close()

    if args.as_json:
        print(json.dumps(flows_to_list(report), ensure_ascii=False))
    else:
        print(format_flows_text(report, display_file=str(capture_path)))
    return 0


def _handle_show(args: argparse.Namespace) -> int:
    from mitm_inspect.inspect_flow import format_show_text, query_show, show_to_dict

    if args.max_bytes < 128:
        raise UsageError("--max-bytes must be >= 128")
    capture_path, flow_id = resolve_capture_and_flow_id(args)
    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))

    conn = open_db(idx.db_path, read_only=True)
    try:
        report = query_show(
            conn,
            flow_id,
            display_file=str(capture_path),
            all_headers=bool(args.all_headers),
            max_bytes=int(args.max_bytes),
        )
    finally:
        conn.close()

    if args.as_json:
        print(json.dumps(show_to_dict(report), ensure_ascii=False))
    else:
        print(format_show_text(report))
    return 0


def _handle_body(args: argparse.Namespace) -> int:
    from mitm_inspect.inspect_flow import body_to_dict, format_body_text, query_body

    if args.max_bytes < 128:
        raise UsageError("--max-bytes must be >= 128")
    capture_path, flow_id = resolve_capture_and_flow_id(args)
    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))

    conn = open_db(idx.db_path, read_only=True)
    try:
        report = query_body(
            conn,
            flow_id,
            display_file=str(capture_path),
            side=args.side,
            path=args.drill_path,
            keys_only=bool(args.keys),
            html_extract=bool(args.html),
            raw=bool(args.raw),
            schema=bool(args.schema_view),
            max_bytes=int(args.max_bytes),
        )
    finally:
        conn.close()

    if args.as_json:
        print(json.dumps(body_to_dict(report), ensure_ascii=False))
    else:
        print(format_body_text(report))
    return 0


def _handle_export(args: argparse.Namespace) -> int:
    from mitm_inspect.inspect_flow import export_body

    bulk_flags = bool(
        args.flows
        or args.url_pattern is not None
        or args.host
        or args.signal
        or args.out_dir is not None
    )
    is_bulk = args.pos2 is None and bulk_flags

    if args.pos2 is not None and bulk_flags:
        raise UsageError(
            "Bulk export selectors (--flows/--url-pattern/--host/--signal/--out-dir) "
            "cannot be combined with a single Flow ID."
        )

    if not is_bulk:
        if args.pos1 is None:
            raise UsageError(
                "Missing CAPTURE/ID for single-flow export (or use --flows ... --out-dir DIR for bulk export)."
            )
        side = args.side or "resp"
        if side == "both":
            raise UsageError("--side both is only valid for bulk export (--flows/--host/...).")
        capture_path, flow_id = resolve_capture_and_flow_id(args)
        idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))

        conn = open_db(idx.db_path, read_only=True)
        try:
            result = export_body(
                conn,
                flow_id,
                side=side,
                output_path=args.output_path,
            )
        finally:
            conn.close()

        if args.as_json:
            print(
                json.dumps(
                    {
                        "flow_id": result.flow_id,
                        "side": result.side,
                        "path": str(result.path),
                        "size_bytes": result.size_bytes,
                        "content_type": result.content_type,
                        "is_text": result.is_text,
                    },
                    ensure_ascii=False,
                )
            )
        else:
            print(str(result.path))
        return 0

    from mitm_inspect.bulk_export import (
        DEFAULT_BULK_MAX_BYTES,
        BulkExportOptions,
        format_bulk_export_text,
        parse_flow_id_list,
        query_bulk_export,
    )

    if args.out_dir is None:
        raise UsageError("Bulk export requires --out-dir DIR.")
    if args.url_pattern is not None:
        import re

        try:
            re.compile(args.url_pattern)
        except re.error as exc:
            raise UsageError(f"Invalid --url-pattern regex: {exc}") from exc

    capture_path = resolve_capture_path(
        args.pos1,
        getattr(args, "file_flag", None),
        allow_env=True,
        required=True,
    )
    assert capture_path is not None
    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))

    max_bytes = DEFAULT_BULK_MAX_BYTES if args.max_bytes is None else int(args.max_bytes)
    if max_bytes < 1:
        raise UsageError("--max-bytes must be >= 1")

    options = BulkExportOptions(
        flows=parse_flow_id_list(args.flows),
        hosts=_parse_host_list(args.host),
        url_pattern=args.url_pattern,
        signal=bool(args.signal),
        side=args.side or "both",
        out_dir=Path(args.out_dir),
        max_bytes=max_bytes,
    )
    conn = open_db(idx.db_path, read_only=True)
    try:
        bulk_result = query_bulk_export(conn, options)
    finally:
        conn.close()

    if args.as_json:
        print(json.dumps(bulk_result.manifest, ensure_ascii=False))
    else:
        print(format_bulk_export_text(bulk_result))
    return 0


def _handle_diff(args: argparse.Namespace) -> int:
    from mitm_inspect.wire_diff import (
        DiffOptions,
        diff_to_dict,
        format_diff_text,
        query_diff,
    )

    raw_pos = [p for p in (args.pos1, args.pos2, args.pos3, args.pos4) if p is not None]
    if len(raw_pos) == 4:
        capture_a = Path(raw_pos[0]).expanduser()
        id_a = parse_flow_id(raw_pos[1])
        capture_b = Path(raw_pos[2]).expanduser()
        id_b = parse_flow_id(raw_pos[3])
    elif len(raw_pos) == 3:
        capture_a = resolve_capture_path(
            raw_pos[0],
            getattr(args, "file_flag", None),
            allow_env=True,
            required=True,
        )
        assert capture_a is not None
        capture_b = capture_a
        id_a = parse_flow_id(raw_pos[1])
        id_b = parse_flow_id(raw_pos[2])
    elif len(raw_pos) == 2:
        capture_a = resolve_capture_path(
            None,
            getattr(args, "file_flag", None),
            allow_env=True,
            required=True,
        )
        assert capture_a is not None
        capture_b = capture_a
        id_a = parse_flow_id(raw_pos[0])
        id_b = parse_flow_id(raw_pos[1])
    else:
        raise UsageError(
            "diff requires <ID_A> <ID_B> with -f/MITM_FILE, "
            "<CAPTURE> <ID_A> <ID_B>, or <CAPTURE_A> <ID_A> <CAPTURE_B> <ID_B>."
        )

    same_capture = capture_a.resolve() == capture_b.resolve()
    idx_a = _ensure_index_with_notice(capture_a, getattr(args, "cache_dir", None))
    if capture_b.resolve() == capture_a.resolve():
        idx_b = idx_a
    else:
        idx_b = _ensure_index_with_notice(capture_b, getattr(args, "cache_dir", None))

    mask_values = list(args.mask or [])
    mask_fields = tuple(v for v in mask_values if v != "*")
    mask_all = any(v == "*" for v in mask_values)
    options = DiffOptions(
        ignore_values=tuple(args.ignore_values or ()),
        mask_fields=mask_fields,
        mask_all=mask_all,
        same_capture=same_capture,
    )

    conn_a = open_db(idx_a.db_path, read_only=True)
    conn_b = conn_a if idx_b.db_path == idx_a.db_path else open_db(idx_b.db_path, read_only=True)
    try:
        report = query_diff(
            conn_a,
            id_a,
            conn_b,
            id_b,
            capture_a=str(capture_a),
            capture_b=str(capture_b),
            options=options,
        )
    finally:
        if conn_b is not conn_a:
            conn_b.close()
        conn_a.close()

    if args.as_json:
        print(json.dumps(diff_to_dict(report), ensure_ascii=False))
    else:
        print(format_diff_text(report))
    return 0


def _handle_ws(args: argparse.Namespace) -> int:
    from mitm_inspect.ws import WsOptions, format_ws_text, query_ws, ws_to_dict

    if args.limit < 0:
        raise UsageError("--limit must be >= 0")
    if args.offset < 0:
        raise UsageError("--offset must be >= 0")

    capture_path, flow_id = resolve_capture_and_flow_id(args)
    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))

    options = WsOptions(
        all_frames=bool(args.all_frames),
        limit=args.limit,
        offset=args.offset,
    )

    conn = open_db(idx.db_path, read_only=True)
    try:
        report = query_ws(conn, flow_id, options)
    finally:
        conn.close()

    if args.as_json:
        print(json.dumps(ws_to_dict(report), ensure_ascii=False))
    else:
        print(format_ws_text(report, display_file=str(capture_path)))
    return 0


def _handle_cache(args: argparse.Namespace) -> int:
    action = getattr(args, "cache_action", None)
    if not action:
        raise UsageError("Specify a cache action: list, clear, or rebuild.")

    cache_dir = resolve_cache_dir(getattr(args, "cache_dir", None))
    as_json = bool(getattr(args, "as_json", False))

    if action == "list":
        from mitm_inspect.overview import format_bytes

        target = resolve_capture_path(
            getattr(args, "file_pos", None),
            getattr(args, "file_flag", None),
            allow_env=False,
            required=False,
        )
        entries = list_cache(cache_dir)
        if target is not None:
            target_resolved = target.expanduser().resolve()
            target_key: str | None = None
            if target_resolved.is_file():
                target_key = compute_capture_fingerprint(target_resolved).cache_key
            entries = [
                e
                for e in entries
                if (target_key is not None and e.cache_key == target_key)
                or (
                    e.meta is not None
                    and Path(e.meta.source_path).expanduser().resolve() == target_resolved
                )
            ]
        if as_json:
            payload: dict[str, Any] = {
                "cache_dir": str(cache_dir),
                "total_size_bytes": sum(e.index_size_bytes for e in entries),
                "entries": [
                    {
                        "cache_key": e.cache_key,
                        "db_path": str(e.db_path),
                        "index_size_bytes": e.index_size_bytes,
                        "last_used_ts": round(e.last_used_ts, 3),
                        "source_path": e.meta.source_path if e.meta else None,
                        "total_flows": e.meta.total_flows if e.meta else None,
                        "schema_version": e.meta.schema_version if e.meta else None,
                    }
                    for e in entries
                ],
            }
            print(json.dumps(payload, ensure_ascii=False))
            return 0

        if not entries:
            if target is not None:
                print(f"Cache directory: {cache_dir} | no cached Index for {target}")
            else:
                print(f"Cache directory: {cache_dir} (empty)")
            return 0

        total_bytes = sum(e.index_size_bytes for e in entries)
        print(
            f"Cache directory: {cache_dir} | {len(entries)} index(es) | "
            f"{format_bytes(total_bytes)}"
        )
        for e in entries:
            ts_str = dt.datetime.fromtimestamp(e.last_used_ts).strftime("%Y-%m-%d %H:%M:%S")
            src = e.meta.source_path if e.meta else "<unreadable>"
            flows_str = f"{e.meta.total_flows} flows" if e.meta else "?"
            ver_str = f"v{e.meta.schema_version}" if e.meta else "v?"
            print(
                f"  {e.cache_key[:12]}  {format_bytes(e.index_size_bytes):>6}  "
                f"{flows_str:>10}  {ver_str:<3}  {ts_str}  {src}"
            )
        return 0

    if action == "clear":
        # Only target a single capture when explicitly provided via positional arg or -f/--file.
        target = resolve_capture_path(
            getattr(args, "file_pos", None),
            getattr(args, "file_flag", None),
            allow_env=False,
            required=False,
        )
        removed = clear_cache(cache_dir, capture_path=target)
        if as_json:
            print(
                json.dumps(
                    {
                        "cache_dir": str(cache_dir),
                        "removed_count": len(removed),
                        "removed": [str(p) for p in removed],
                    },
                    ensure_ascii=False,
                )
            )
        else:
            print(f"Cleared {len(removed)} cached Index(es) from {cache_dir}.")
        return 0

    if action == "rebuild":
        target = resolve_capture_path(
            getattr(args, "file_pos", None),
            getattr(args, "file_flag", None),
            allow_env=True,
            required=True,
        )
        assert target is not None
        idx = ensure_index(target, cache_dir=cache_dir, force_rebuild=True)
        ms = idx.build_ms or 0.0
        if as_json:
            print(
                json.dumps(
                    {
                        "rebuilt": idx.rebuilt,
                        "db_path": str(idx.db_path),
                        "source_path": idx.meta.source_path,
                        "total_flows": idx.meta.total_flows,
                        "schema_version": idx.meta.schema_version,
                        "build_ms": round(ms, 2),
                    },
                    ensure_ascii=False,
                )
            )
        else:
            print(
                f"Rebuilt index for {target.name}: {idx.meta.total_flows} flows "
                f"in {ms:.0f} ms -> {idx.db_path}"
            )
        return 0

    raise UsageError(f"Unknown cache action: {action}")


def resolve_capture_and_pattern(args: argparse.Namespace) -> tuple[Path, str]:
    """Resolve `(capture_path, pattern)` from `<file> <pattern>` or `<pattern>` + `-f`/`MITM_FILE`."""
    pos1: str = args.pos1
    pos2: str | None = args.pos2
    if pos2 is not None:
        file_pos: str | None = pos1
        pattern = pos2
    else:
        file_pos = None
        pattern = pos1

    capture_path = resolve_capture_path(
        file_pos,
        getattr(args, "file_flag", None),
        allow_env=True,
        required=True,
    )
    assert capture_path is not None
    return capture_path, pattern


def _handle_search(args: argparse.Namespace) -> int:
    from mitm_inspect.search import (
        SearchOptions,
        format_search_text,
        query_search,
        search_to_dict,
    )

    if args.limit < 0:
        raise UsageError("--limit must be >= 0")

    capture_path, pattern = resolve_capture_and_pattern(args)
    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))

    options = SearchOptions(
        hosts=_parse_host_list(args.host),
        side=args.side,
        include_noise=bool(args.show_all),
        limit=int(args.limit),
        regex=bool(args.regex),
        case_sensitive=bool(args.case_sensitive),
    )

    conn = open_db(idx.db_path, read_only=True)
    try:
        report = query_search(conn, pattern, options)
    finally:
        conn.close()

    if args.as_json:
        print(json.dumps(search_to_dict(report), ensure_ascii=False))
    else:
        print(format_search_text(report, display_file=str(capture_path)))
    return 0


def _handle_cookies(args: argparse.Namespace) -> int:
    from mitm_inspect.cookies import (
        CookiesOptions,
        cookies_to_dict,
        format_cookies_text,
        query_cookies,
    )

    capture_path = resolve_capture_path(
        getattr(args, "file_pos", None),
        getattr(args, "file_flag", None),
        allow_env=True,
        required=True,
    )
    assert capture_path is not None

    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))
    host_chain = _parse_host_list(args.host_chain)
    per_host = _parse_host_list(args.host)

    if args.flow_range is not None or host_chain:
        if host_chain and per_host:
            raise UsageError("--host-chain cannot be combined with --host")
        from mitm_inspect.cookies import (
            CookieChainOptions,
            cookie_chain_to_dict,
            format_cookie_chain_text,
            parse_flow_range,
            query_cookie_chain,
        )

        flow_start: int | None = None
        flow_end: int | None = None
        if args.flow_range is not None:
            flow_start, flow_end = parse_flow_range(args.flow_range)
        chain_options = CookieChainOptions(
            flow_start=flow_start,
            flow_end=flow_end,
            hosts=host_chain or per_host,
            host_chain=host_chain,
        )
        conn = open_db(idx.db_path, read_only=True)
        try:
            chain_report = query_cookie_chain(conn, chain_options)
        finally:
            conn.close()
        if args.as_json:
            print(json.dumps(cookie_chain_to_dict(chain_report), ensure_ascii=False))
        else:
            print(format_cookie_chain_text(chain_report, display_file=str(capture_path)))
        return 0

    options = CookiesOptions(hosts=per_host)

    conn = open_db(idx.db_path, read_only=True)
    try:
        report = query_cookies(conn, options)
    finally:
        conn.close()

    if args.as_json:
        print(json.dumps(cookies_to_dict(report), ensure_ascii=False))
    else:
        print(format_cookies_text(report, display_file=str(capture_path)))
    return 0


def _handle_trace(args: argparse.Namespace) -> int:
    from mitm_inspect.trace import (
        TraceLocator,
        TraceOptions,
        format_trace_text,
        query_trace,
        trace_to_dict,
    )

    capture_path, target = resolve_capture_and_pattern(args)
    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))

    if args.all_fields:
        from mitm_inspect.trace import (
            AllFieldsOptions,
            format_trace_all_fields_json,
            format_trace_all_fields_text,
            query_trace_all_fields,
        )

        if args.max_bytes < 128:
            raise UsageError("--max-bytes must be >= 128")
        flow_id = parse_flow_id(target)
        options = AllFieldsOptions(
            side=args.side or "req",
            max_bytes=int(args.max_bytes),
        )
        conn = open_db(idx.db_path, read_only=True)
        try:
            batch_report = query_trace_all_fields(
                conn,
                flow_id,
                options=options,
                display_file=str(capture_path),
            )
        finally:
            conn.close()
        if args.as_json:
            print(format_trace_all_fields_json(batch_report))
        else:
            print(format_trace_all_fields_text(batch_report, display_file=str(capture_path)))
        return 0

    locator: TraceLocator | None = None
    raw_value: str | None = None

    if args.field_path is not None:
        locator = TraceLocator(
            flow_id=parse_flow_id(target),
            kind="field",
            name=str(args.field_path),
            side=args.side,
        )
    elif args.cookie_name is not None:
        locator = TraceLocator(
            flow_id=parse_flow_id(target),
            kind="cookie",
            name=str(args.cookie_name),
            side=args.side,
        )
    elif args.header_name is not None:
        locator = TraceLocator(
            flow_id=parse_flow_id(target),
            kind="header",
            name=str(args.header_name),
            side=args.side,
        )
    elif args.query_name is not None:
        locator = TraceLocator(
            flow_id=parse_flow_id(target),
            kind="query",
            name=str(args.query_name),
            side=args.side,
        )
    else:
        raw_value = target

    options = TraceOptions(include_noise_consumers=bool(args.show_all))
    conn = open_db(idx.db_path, read_only=True)
    try:
        report = query_trace(conn, value=raw_value, locator=locator, options=options)
    finally:
        conn.close()

    if args.as_json:
        print(json.dumps(trace_to_dict(report), ensure_ascii=False))
    else:
        print(format_trace_text(report, display_file=str(capture_path)))
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the `mitm-inspect` CLI and return a POSIX exit status code."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    if not args.command:
        parser.print_help(sys.stderr)
        return 2

    try:
        if args.command == "overview":
            return _handle_overview(args)
        if args.command == "flows":
            return _handle_flows(args)
        if args.command == "show":
            return _handle_show(args)
        if args.command == "body":
            return _handle_body(args)
        if args.command == "export":
            return _handle_export(args)
        if args.command == "diff":
            return _handle_diff(args)
        if args.command == "cache":
            return _handle_cache(args)
        if args.command == "ws":
            return _handle_ws(args)
        if args.command == "search":
            return _handle_search(args)
        if args.command == "cookies":
            return _handle_cookies(args)
        if args.command == "trace":
            return _handle_trace(args)
        raise UsageError(f"Unknown command: {args.command}")
    except MitmInspectError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
