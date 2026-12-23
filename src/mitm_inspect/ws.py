"""WebSocket frame models, heartbeat detection, decoding, and `ws` command queries."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
import json
import sqlite3
from typing import Any
import zlib

from mitm_inspect.errors import FlowNotFoundError, NotWebSocketFlowError
from mitm_inspect.overview import format_bytes

DEFAULT_WS_LIMIT = 50
DEFAULT_WS_MAX_BYTES = 4096
HEX_PREVIEW_BYTES = 64

_HEARTBEAT_MAX_BYTES = 64
_HEARTBEAT_MIN_REPEATS = 3
_HEARTBEAT_TEXT_LITERALS = frozenset(
    {
        "",
        "ping",
        "pong",
        "heartbeat",
        "hb",
        "keepalive",
        "ka",
        "ack",
        "ok",
        "h",
        "2",
        "3",
        "{}",
        "[]",
    }
)
_HEARTBEAT_KEYWORDS = frozenset({"ping", "pong", "heartbeat", "keepalive", "hb", "ka"})


@dataclass(frozen=True)
class WsFrame:
    """Single WebSocket frame loaded from the SQLite Index."""

    flow_id: int
    frame_idx: int
    ts: float | None
    from_client: bool
    is_text: bool
    is_heartbeat: bool
    size: int
    payload: bytes


@dataclass(frozen=True)
class DecodedWsPayload:
    """Decoded view of a WebSocket frame payload."""

    format: str  # "signalr-json" | "json" | "text" | "binary"
    text: str | None
    records: tuple[Any, ...]
    is_signalr: bool
    binary_as_text: bool
    hex_preview: str | None


@dataclass(frozen=True)
class WsOptions:
    """Query and formatting options for `mitm-inspect ws`."""

    all_frames: bool = False
    limit: int = DEFAULT_WS_LIMIT
    offset: int = 0
    max_bytes: int = DEFAULT_WS_MAX_BYTES


@dataclass(frozen=True)
class WsEntry:
    """Single rendered item in a WebSocket view (one frame or a collapsed heartbeat run)."""

    kind: str  # "frame" | "heartbeat_group"
    frame_idx_start: int
    frame_idx_end: int
    count: int
    from_client: bool | None  # None when bidirectional (C↔S)
    client_count: int
    server_count: int
    ts_start_rel_s: float | None
    ts_end_rel_s: float | None
    is_text: bool | None  # None if mixed within a collapsed heartbeat group
    is_heartbeat: bool
    size: int | None  # None if sizes vary across a collapsed heartbeat group
    decoded: DecodedWsPayload | None
    variant_summaries: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class WsReport:
    """Structured result of a `mitm-inspect ws <file> <id>` query."""

    flow_id: int
    host: str
    path: str
    query: str
    pretty_url: str
    status_code: int | None
    ts_start: float
    ts_end: float | None
    total_frames: int
    heartbeat_frames: int
    all_frames: bool
    offset: int
    limit: int
    max_bytes: int
    total_entries: int
    entries: tuple[WsEntry, ...]


def _try_parse_json_records(payload: bytes, *, is_text: bool) -> tuple[bool, list[Any]] | None:
    """Parse SignalR `\\x1e`-delimited JSON or plain JSON from TEXT or BINARY payload.

    Returns `(is_signalr, records)` if parsed as JSON, or `None` otherwise.
    """
    if not payload:
        return None
    if is_text:
        text = payload.decode("utf-8", errors="replace")
    else:
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            return None

    if "\x1e" in text:
        segments = [seg.strip() for seg in text.split("\x1e") if seg.strip()]
        if not segments:
            return None
        records: list[Any] = []
        for seg in segments:
            try:
                records.append(json.loads(seg))
            except json.JSONDecodeError:
                return None
        return True, records

    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return False, [json.loads(stripped)]
    except json.JSONDecodeError:
        return None


def _is_heartbeat_json_record(record: Any, payload_len: int) -> bool:
    if record == {} or record == []:
        return True
    if isinstance(record, dict):
        if record.get("type") == 6 and len(record) <= 2:
            return True
        has_keyword = False
        has_non_keyword_string = False
        for k, v in record.items():
            kl = str(k).lower()
            if kl in _HEARTBEAT_KEYWORDS:
                has_keyword = True
            if isinstance(v, str):
                if v.strip().lower() in _HEARTBEAT_KEYWORDS:
                    has_keyword = True
                else:
                    has_non_keyword_string = True
            elif isinstance(v, (dict, list)):
                has_non_keyword_string = True
        if has_keyword and not has_non_keyword_string:
            return True
        if payload_len <= 32 and not has_non_keyword_string:
            return True
        return False
    if isinstance(record, list):
        return payload_len <= 32 and all(
            isinstance(item, (int, float, bool)) or item is None for item in record
        )
    return False


def _is_heartbeat_candidate(is_text: bool, payload: bytes) -> bool:
    if len(payload) > _HEARTBEAT_MAX_BYTES:
        return False
    if not payload:
        return True

    parsed = _try_parse_json_records(payload, is_text=is_text)
    if parsed is not None:
        _, records = parsed
        return all(_is_heartbeat_json_record(rec, len(payload)) for rec in records)

    if not is_text:
        return True

    cleaned = payload.decode("utf-8", errors="replace").strip().strip("\x1e").strip().lower()
    if cleaned in _HEARTBEAT_TEXT_LITERALS:
        return True
    return len(payload) <= 16


def detect_ws_heartbeats(frames: Sequence[tuple[bool, bytes]]) -> list[bool]:
    """Return `is_heartbeat` booleans for a flow's `(is_text, payload_bytes)` frames."""
    if not frames:
        return []
    counts = Counter(frames)
    candidate_cache: dict[tuple[bool, bytes], bool] = {}
    result: list[bool] = []
    for key in frames:
        if counts[key] < _HEARTBEAT_MIN_REPEATS:
            result.append(False)
            continue
        is_cand = candidate_cache.get(key)
        if is_cand is None:
            is_cand = _is_heartbeat_candidate(key[0], key[1])
            candidate_cache[key] = is_cand
        result.append(is_cand)
    return result


def format_hex_ascii_preview(payload: bytes, *, max_bytes: int = HEX_PREVIEW_BYTES) -> str:
    """Format up to `max_bytes` of binary payload as hex + printable ASCII preview."""
    if not payload:
        return "(empty)"
    sample = payload[:max_bytes]
    extra = len(payload) - len(sample)

    if len(sample) <= 16:
        hex_part = " ".join(f"{b:02x}" for b in sample)
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in sample)
        suffix = f" ... (+{extra}B more)" if extra > 0 else ""
        return f"{hex_part}  |{ascii_part}|{suffix}"

    lines: list[str] = []
    for off in range(0, len(sample), 16):
        chunk = sample[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"{off:04x}: {hex_part:<47}  |{ascii_part}|")
    if extra > 0:
        lines.append(f"... (+{extra}B more, {len(payload)}B total)")
    return "\n".join(lines)


def decode_ws_payload(payload: bytes, *, is_text: bool) -> DecodedWsPayload:
    """Decode a WebSocket frame payload (SignalR JSON, JSON, UTF-8 text, or 64B hex preview)."""
    parsed = _try_parse_json_records(payload, is_text=is_text)
    if parsed is not None:
        is_signalr, records = parsed
        return DecodedWsPayload(
            format="signalr-json" if is_signalr else "json",
            text=None,
            records=tuple(records),
            is_signalr=is_signalr,
            binary_as_text=not is_text,
            hex_preview=None,
        )

    if is_text:
        return DecodedWsPayload(
            format="text",
            text=payload.decode("utf-8", errors="replace"),
            records=(),
            is_signalr=False,
            binary_as_text=False,
            hex_preview=None,
        )

    return DecodedWsPayload(
        format="binary",
        text=None,
        records=(),
        is_signalr=False,
        binary_as_text=False,
        hex_preview=format_hex_ascii_preview(payload, max_bytes=HEX_PREVIEW_BYTES),
    )


def extract_ws_searchable_text(payload: bytes, *, is_text: bool) -> str | None:
    """Return UTF-8 searchable text for text/JSON/SignalR WS frames, or None for opaque binary.

    Intended for downstream FTS5 indexing (Ticket 06) and Provenance search (Ticket 07).
    """
    decoded = decode_ws_payload(payload, is_text=is_text)
    if decoded.format in ("signalr-json", "json"):
        return "\n".join(
            json.dumps(rec, ensure_ascii=False, separators=(",", ":")) for rec in decoded.records
        )
    if decoded.format == "text" and decoded.text is not None:
        return decoded.text
    return None


def read_ws_frames(conn: sqlite3.Connection, flow_id: int) -> list[WsFrame]:
    """Load and decompress all WebSocket frames for `flow_id` in frame order."""
    rows = conn.execute(
        "SELECT flow_id, frame_idx, ts, from_client, is_text, is_heartbeat, size, payload_zlib "
        "FROM ws_messages WHERE flow_id = ? ORDER BY frame_idx ASC",
        (flow_id,),
    ).fetchall()
    frames: list[WsFrame] = []
    for row in rows:
        blob = row["payload_zlib"]
        payload = zlib.decompress(blob) if blob else b""
        frames.append(
            WsFrame(
                flow_id=int(row["flow_id"]),
                frame_idx=int(row["frame_idx"]),
                ts=float(row["ts"]) if row["ts"] is not None else None,
                from_client=bool(row["from_client"]),
                is_text=bool(row["is_text"]),
                is_heartbeat=bool(row["is_heartbeat"]),
                size=int(row["size"]),
                payload=payload,
            )
        )
    return frames


def _rel_ts(ts: float | None, base_ts: float) -> float | None:
    if ts is None:
        return None
    return round(max(0.0, ts - base_ts), 3)


def _frame_to_entry(frame: WsFrame, base_ts: float) -> WsEntry:
    rel = _rel_ts(frame.ts, base_ts)
    return WsEntry(
        kind="frame",
        frame_idx_start=frame.frame_idx,
        frame_idx_end=frame.frame_idx,
        count=1,
        from_client=frame.from_client,
        client_count=1 if frame.from_client else 0,
        server_count=0 if frame.from_client else 1,
        ts_start_rel_s=rel,
        ts_end_rel_s=rel,
        is_text=frame.is_text,
        is_heartbeat=frame.is_heartbeat,
        size=frame.size,
        decoded=decode_ws_payload(frame.payload, is_text=frame.is_text),
    )


def _variant_label(is_text: bool, payload: bytes) -> str:
    decoded = decode_ws_payload(payload, is_text=is_text)
    if decoded.format in ("signalr-json", "json"):
        return json.dumps(decoded.records[0], ensure_ascii=False, separators=(",", ":"))
    if decoded.format == "text" and decoded.text is not None:
        return json.dumps(decoded.text, ensure_ascii=False)
    return format_hex_ascii_preview(payload, max_bytes=16)


def _heartbeat_run_to_entry(run: list[WsFrame], base_ts: float) -> WsEntry:
    client_count = sum(1 for f in run if f.from_client)
    server_count = len(run) - client_count
    if client_count > 0 and server_count > 0:
        from_client: bool | None = None
    else:
        from_client = client_count > 0

    ts_values = [f.ts for f in run if f.ts is not None]
    ts_start_rel = _rel_ts(ts_values[0], base_ts) if ts_values else None
    ts_end_rel = _rel_ts(ts_values[-1], base_ts) if ts_values else None

    unique_keys = Counter((f.is_text, f.payload) for f in run)
    if len(unique_keys) == 1:
        first = run[0]
        return WsEntry(
            kind="heartbeat_group",
            frame_idx_start=run[0].frame_idx,
            frame_idx_end=run[-1].frame_idx,
            count=len(run),
            from_client=from_client,
            client_count=client_count,
            server_count=server_count,
            ts_start_rel_s=ts_start_rel,
            ts_end_rel_s=ts_end_rel,
            is_text=first.is_text,
            is_heartbeat=True,
            size=first.size,
            decoded=decode_ws_payload(first.payload, is_text=first.is_text),
        )

    is_text_set = {f.is_text for f in run}
    uniform_is_text: bool | None = next(iter(is_text_set)) if len(is_text_set) == 1 else None
    size_set = {f.size for f in run}
    uniform_size: int | None = next(iter(size_set)) if len(size_set) == 1 else None
    variants = tuple((_variant_label(it, pl), cnt) for (it, pl), cnt in unique_keys.most_common())
    return WsEntry(
        kind="heartbeat_group",
        frame_idx_start=run[0].frame_idx,
        frame_idx_end=run[-1].frame_idx,
        count=len(run),
        from_client=from_client,
        client_count=client_count,
        server_count=server_count,
        ts_start_rel_s=ts_start_rel,
        ts_end_rel_s=ts_end_rel,
        is_text=uniform_is_text,
        is_heartbeat=True,
        size=uniform_size,
        decoded=None,
        variant_summaries=variants,
    )


def query_ws(conn: sqlite3.Connection, flow_id: int, options: WsOptions) -> WsReport:
    """Query a WebSocket Flow and its frames (collapsed heartbeats by default)."""
    row = conn.execute(
        "SELECT id, flow_type, ts_start, ts_end, method, pretty_host, path, query, "
        "pretty_url, status_code FROM flows WHERE id = ?",
        (flow_id,),
    ).fetchone()
    if row is None:
        total = int(conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0])
        raise FlowNotFoundError(
            f"Flow #{flow_id} not found in capture (total flows: {total})."
        )
    if str(row["flow_type"]) != "ws":
        ws_ids = [
            f"#{r[0]}"
            for r in conn.execute(
                "SELECT id FROM flows WHERE flow_type = 'ws' ORDER BY id ASC LIMIT 10"
            ).fetchall()
        ]
        hint = f" WebSocket flows in this capture: {', '.join(ws_ids)}." if ws_ids else ""
        raise NotWebSocketFlowError(
            f"Flow #{flow_id} is not a WebSocket flow "
            f"(type: {row['flow_type']}, {row['method']} {row['pretty_host']}{row['path']}).{hint}"
        )

    ts_start = float(row["ts_start"])
    ts_end = float(row["ts_end"]) if row["ts_end"] is not None else None
    frames = read_ws_frames(conn, flow_id)
    heartbeat_frames = sum(1 for f in frames if f.is_heartbeat)

    all_entries: list[WsEntry] = []
    if options.all_frames:
        all_entries = [_frame_to_entry(f, ts_start) for f in frames]
    else:
        idx = 0
        n = len(frames)
        while idx < n:
            if not frames[idx].is_heartbeat:
                all_entries.append(_frame_to_entry(frames[idx], ts_start))
                idx += 1
            else:
                run_start = idx
                while idx < n and frames[idx].is_heartbeat:
                    idx += 1
                all_entries.append(_heartbeat_run_to_entry(frames[run_start:idx], ts_start))

    total_entries = len(all_entries)
    page_entries = tuple(all_entries[options.offset : options.offset + options.limit])

    return WsReport(
        flow_id=flow_id,
        host=str(row["pretty_host"]),
        path=str(row["path"]),
        query=str(row["query"]),
        pretty_url=str(row["pretty_url"]),
        status_code=int(row["status_code"]) if row["status_code"] is not None else None,
        ts_start=ts_start,
        ts_end=ts_end,
        total_frames=len(frames),
        heartbeat_frames=heartbeat_frames,
        all_frames=options.all_frames,
        offset=options.offset,
        limit=options.limit,
        max_bytes=options.max_bytes,
        total_entries=total_entries,
        entries=page_entries,
    )


def _direction_str(from_client: bool | None) -> str:
    if from_client is True:
        return "C→S"
    if from_client is False:
        return "S→C"
    return "C↔S"


def _opcode_str(is_text: bool | None) -> str:
    if is_text is True:
        return "TEXT"
    if is_text is False:
        return "BIN"
    return "MIX"


def _format_rel_ts(val: float | None) -> str:
    if val is None:
        return "+?"
    return f"+{val:.1f}s"


def _cap_text(text: str, max_chars: int, total_size: int) -> str:
    if len(text) <= max_chars:
        return text
    keep = max(32, max_chars - 36)
    return f"{text[:keep]}... [truncated, {format_bytes(total_size)} total]"


def _format_decoded_payload(
    decoded: DecodedWsPayload, *, size: int, per_frame_cap: int
) -> tuple[str, list[str]]:
    """Return `(inline_summary, extra_indented_lines)` for a decoded payload."""
    if decoded.format == "signalr-json":
        tag = "[bin→signalr-json]" if decoded.binary_as_text else "[signalr-json]"
        if len(decoded.records) == 1:
            body = json.dumps(decoded.records[0], ensure_ascii=False)
            return f"{tag} {_cap_text(body, per_frame_cap, size)}", []
        joined = " | ".join(json.dumps(r, ensure_ascii=False) for r in decoded.records)
        return (
            f"{tag} ({len(decoded.records)} records) {_cap_text(joined, per_frame_cap, size)}",
            [],
        )

    if decoded.format == "json":
        tag = "[bin→json]" if decoded.binary_as_text else "[json]"
        body = json.dumps(decoded.records[0], ensure_ascii=False)
        return f"{tag} {_cap_text(body, per_frame_cap, size)}", []

    if decoded.format == "text":
        raw_text = decoded.text or ""
        single_line = raw_text.replace("\r", "\\r").replace("\n", "\\n")
        return f"[text] {_cap_text(single_line, per_frame_cap, size)}", []

    preview = decoded.hex_preview or "(empty)"
    if "\n" not in preview:
        return f"[binary] {preview}", []
    return "[binary]", [f"    {line}" for line in preview.splitlines()]


def _format_entry(entry: WsEntry, *, per_frame_cap: int) -> list[str]:
    direction = _direction_str(entry.from_client)
    opcode = _opcode_str(entry.is_text)
    size_str = format_bytes(entry.size) if entry.size is not None else "var"

    if entry.kind == "heartbeat_group":
        idx_str = f"[{entry.frame_idx_start}..{entry.frame_idx_end}]"
        ts_str = (
            f"{_format_rel_ts(entry.ts_start_rel_s)}..{_format_rel_ts(entry.ts_end_rel_s)}"
            if entry.ts_start_rel_s is not None and entry.ts_end_rel_s is not None
            else "+?"
        )
        dir_detail = (
            f" ({entry.client_count} C→S, {entry.server_count} S→C)"
            if entry.from_client is None
            else ""
        )
        if entry.decoded is not None:
            inline, extra = _format_decoded_payload(
                entry.decoded, size=entry.size or 0, per_frame_cap=min(per_frame_cap, 160)
            )
            lines = [
                f"  {idx_str} {ts_str}  {direction}  {opcode:<4}  {size_str:>4}  "
                f"×{entry.count} heartbeat{dir_detail}  {inline}"
            ]
            lines.extend(extra)
            return lines
        variants_str = ", ".join(f"{lbl} ×{cnt}" for lbl, cnt in entry.variant_summaries)
        return [
            f"  {idx_str} {ts_str}  {direction}  {opcode:<4}  {size_str:>4}  "
            f"×{entry.count} heartbeat{dir_detail}  ({variants_str})"
        ]

    idx_str = f"[{entry.frame_idx_start}]"
    ts_str = _format_rel_ts(entry.ts_start_rel_s)
    hb_marker = " [heartbeat]" if entry.is_heartbeat else ""
    if entry.decoded is not None:
        inline, extra = _format_decoded_payload(
            entry.decoded, size=entry.size or 0, per_frame_cap=per_frame_cap
        )
    else:
        inline, extra = "", []
    lines = [
        f"  {idx_str:<6} {ts_str:>7}  {direction}  {opcode:<4}  {size_str:>4}{hb_marker}  {inline}"
    ]
    lines.extend(extra)
    return lines


def format_ws_text(report: WsReport, *, display_file: str) -> str:
    """Render `WsReport` as compact LLM-friendly plain text within output budget."""
    status_str = (
        f"duration {max(0.0, report.ts_end - report.ts_start):.1f}s"
        if report.ts_end is not None
        else "status: open"
    )
    hb_note = f" ({report.heartbeat_frames} heartbeat)" if report.heartbeat_frames > 0 else ""
    header = (
        f"WebSocket #{report.flow_id} | {report.host}{report.path} | "
        f"{report.total_frames} frames{hb_note} | {status_str}"
    )

    if report.total_frames == 0:
        return f"{header}\n\nNo WebSocket frames recorded (0 frames)."

    lines: list[str] = [header, ""]
    footer_reserve = 260
    used_bytes = len(header.encode("utf-8")) + 2
    budget_truncated = False
    shown_entries = 0

    if not report.entries:
        lines.append("  (no frames in this page)")
    else:
        per_frame_cap = (
            max(256, report.max_bytes - used_bytes - footer_reserve)
            if len(report.entries) == 1
            else min(1024, max(256, (report.max_bytes - used_bytes - footer_reserve) // 2))
        )
        for entry in report.entries:
            entry_lines = _format_entry(entry, per_frame_cap=per_frame_cap)
            block_bytes = sum(len(ln.encode("utf-8")) + 1 for ln in entry_lines)
            if shown_entries > 0 and (used_bytes + block_bytes + footer_reserve) > report.max_bytes:
                budget_truncated = True
                break
            lines.extend(entry_lines)
            used_bytes += block_bytes
            shown_entries += 1

    footer_lines: list[str] = []
    if not report.all_frames and report.heartbeat_frames > 0:
        footer_lines.append(
            f"Collapsed {report.heartbeat_frames} heartbeat frames. "
            f"Expand all: mitm-inspect ws {display_file} #{report.flow_id} --all-frames"
        )

    shown_end = report.offset + shown_entries
    has_more = shown_end < report.total_entries
    all_flag = " --all-frames" if report.all_frames else ""
    if budget_truncated:
        footer_lines.append(
            f"Output budget (~{format_bytes(report.max_bytes)}) reached after showing "
            f"{report.offset + 1}-{shown_end} of {report.total_entries} entries. "
            f"Next page: mitm-inspect ws {display_file} #{report.flow_id}{all_flag} "
            f"--offset {shown_end} --limit {report.limit}"
        )
    elif has_more or report.offset > 0:
        range_str = (
            f"{report.offset + 1}-{shown_end}" if shown_entries > 0 else "0"
        )
        if has_more:
            next_offset = report.offset + max(report.limit, 1)
            footer_lines.append(
                f"Showing {range_str} of {report.total_entries} entries. "
                f"Next page: mitm-inspect ws {display_file} #{report.flow_id}{all_flag} "
                f"--offset {next_offset} --limit {report.limit}"
            )
        else:
            footer_lines.append(
                f"Showing {range_str} of {report.total_entries} entries."
            )

    if footer_lines:
        lines.append("")
        lines.extend(footer_lines)

    return "\n".join(lines)


def _decoded_to_dict(decoded: DecodedWsPayload | None) -> dict[str, Any] | None:
    if decoded is None:
        return None
    out: dict[str, Any] = {
        "format": decoded.format,
        "is_signalr": decoded.is_signalr,
        "binary_as_text": decoded.binary_as_text,
    }
    if decoded.format in ("signalr-json", "json"):
        out["records"] = list(decoded.records)
    elif decoded.format == "text":
        out["text"] = decoded.text
    else:
        out["hex_preview"] = decoded.hex_preview
    return out


def ws_to_dict(report: WsReport) -> dict[str, Any]:
    """Serialize `WsReport` into a stable JSON-ready dictionary."""
    has_more = (report.offset + len(report.entries)) < report.total_entries
    return {
        "flow": {
            "id": report.flow_id,
            "host": report.host,
            "path": report.path,
            "query": report.query,
            "pretty_url": report.pretty_url,
            "status_code": report.status_code,
            "ts_start": report.ts_start,
            "ts_end": report.ts_end,
            "is_open": report.ts_end is None,
        },
        "summary": {
            "total_frames": report.total_frames,
            "heartbeat_frames": report.heartbeat_frames,
            "all_frames": report.all_frames,
        },
        "entries": [
            {
                "kind": e.kind,
                "frame_idx_start": e.frame_idx_start,
                "frame_idx_end": e.frame_idx_end,
                "count": e.count,
                "direction": _direction_str(e.from_client),
                "from_client": e.from_client,
                "client_count": e.client_count,
                "server_count": e.server_count,
                "ts_start_rel_s": e.ts_start_rel_s,
                "ts_end_rel_s": e.ts_end_rel_s,
                "opcode": _opcode_str(e.is_text),
                "is_text": e.is_text,
                "is_heartbeat": e.is_heartbeat,
                "size": e.size,
                "decoded": _decoded_to_dict(e.decoded),
                **(
                    {
                        "variants": [
                            {"label": lbl, "count": cnt} for lbl, cnt in e.variant_summaries
                        ]
                    }
                    if e.variant_summaries
                    else {}
                ),
            }
            for e in report.entries
        ],
        "pagination": {
            "offset": report.offset,
            "limit": report.limit,
            "returned": len(report.entries),
            "total": report.total_entries,
            "has_more": has_more,
        },
    }
