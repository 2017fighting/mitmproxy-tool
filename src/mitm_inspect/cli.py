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
    ensure_index,
    list_cache,
    resolve_cache_dir,
)
from mitm_inspect.errors import MitmInspectError, UsageError
from mitm_inspect.inspect_flow import (
    body_to_dict,
    export_body,
    format_body_text,
    format_show_text,
    query_body,
    query_show,
    show_to_dict,
)
from mitm_inspect.overview import (
    DEFAULT_TIMELINE_LIMIT,
    OverviewOptions,
    format_bytes,
    format_overview_text,
    overview_to_dict,
    query_overview,
)
from mitm_inspect.schema import open_db, parse_flow_id
from mitm_inspect.skeleton import DEFAULT_BUDGET_BYTES
from mitm_inspect.ws import (
    DEFAULT_WS_LIMIT,
    WsOptions,
    format_ws_text,
    query_ws,
    ws_to_dict,
)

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
        default=DEFAULT_TIMELINE_LIMIT,
        help=f"Maximum timeline rows to display (default: {DEFAULT_TIMELINE_LIMIT}).",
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
        default=DEFAULT_BUDGET_BYTES,
        help=f"Maximum byte budget for show output (default: {DEFAULT_BUDGET_BYTES}).",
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
        help="Inspect, drill (--path), list keys (--keys), or dump (--raw) a Flow body.",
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
        default=DEFAULT_BUDGET_BYTES,
        help=f"Maximum byte budget before Skeleton downgrade (default: {DEFAULT_BUDGET_BYTES}).",
    )
    p_body.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON to stdout.",
    )

    # 4. export <file> <id>
    p_export = subparsers.add_parser(
        "export",
        help="Write a Flow's decoded raw body to disk (-o <path> or auto temp file).",
    )
    _add_shared_flags(p_export, suppress_defaults=True)
    p_export.add_argument(
        "pos1",
        metavar="CAPTURE_OR_ID",
        help="Capture file path (when followed by ID), or Flow ID when using -f or MITM_FILE.",
    )
    p_export.add_argument(
        "pos2",
        nargs="?",
        default=None,
        metavar="ID",
        help="Flow ID (e.g. 154 or #154).",
    )
    p_export.add_argument(
        "--side",
        choices=("req", "resp"),
        default="resp",
        help="Which body to export: req or resp (default: resp).",
    )
    p_export.add_argument(
        "-o",
        "--output",
        dest="output_path",
        default=None,
        metavar="PATH",
        help="Destination file path (default: auto-generated temp file).",
    )
    p_export.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON metadata to stdout.",
    )

    # 5. cache <list|clear|rebuild>
    p_cache = subparsers.add_parser(
        "cache",
        help="Manage cached SQLite Indexes (list, clear, rebuild).",
    )
    _add_shared_flags(p_cache, suppress_defaults=True)
    cache_sub = p_cache.add_subparsers(dest="cache_action", metavar="ACTION")

    p_cache_list = cache_sub.add_parser("list", help="List cached Indexes.")
    _add_shared_flags(p_cache_list, suppress_defaults=True)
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

    # 3. ws
    p_ws = subparsers.add_parser(
        "ws",
        help="Inspect WebSocket frames (collapses heartbeats and decodes text/JSON/SignalR).",
    )
    _add_shared_flags(p_ws, suppress_defaults=True)
    p_ws.add_argument(
        "ws_args",
        nargs="+",
        metavar="ARG",
        help="Capture file and Flow ID (`<file> <id>`), or just `<id>` when using -f/MITM_FILE.",
    )
    p_ws.add_argument(
        "--all-frames",
        action="store_true",
        help="Expand collapsed heartbeat frames and show every individual frame.",
    )
    p_ws.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_WS_LIMIT,
        help=f"Maximum frame entries to display (default: {DEFAULT_WS_LIMIT}).",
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
    if args.limit < 0:
        raise UsageError("--limit must be >= 0")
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


def _handle_show(args: argparse.Namespace) -> int:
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
    capture_path, flow_id = resolve_capture_and_flow_id(args)
    idx = _ensure_index_with_notice(capture_path, getattr(args, "cache_dir", None))

    conn = open_db(idx.db_path, read_only=True)
    try:
        result = export_body(
            conn,
            flow_id,
            side=args.side,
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


def _handle_ws(args: argparse.Namespace) -> int:
    if args.limit < 0:
        raise UsageError("--limit must be >= 0")
    if args.offset < 0:
        raise UsageError("--offset must be >= 0")

    ws_args: list[str] = list(args.ws_args)
    if len(ws_args) == 1:
        file_pos: str | None = None
        raw_id = ws_args[0]
    elif len(ws_args) == 2:
        file_pos = ws_args[0]
        raw_id = ws_args[1]
    else:
        raise UsageError(
            "Expected [<capture.mitm>] <flow_id> positional arguments for `ws`."
        )

    capture_path = resolve_capture_path(
        file_pos,
        getattr(args, "file_flag", None),
        allow_env=True,
        required=True,
    )
    assert capture_path is not None
    flow_id = parse_flow_id(raw_id)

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
        entries = list_cache(cache_dir)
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
            print(f"Cleared {len(removed)} cached index file(s) from {cache_dir}.")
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
        if args.command == "show":
            return _handle_show(args)
        if args.command == "body":
            return _handle_body(args)
        if args.command == "export":
            return _handle_export(args)
        if args.command == "cache":
            return _handle_cache(args)
        if args.command == "ws":
            return _handle_ws(args)
        raise UsageError(f"Unknown command: {args.command}")
    except MitmInspectError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
