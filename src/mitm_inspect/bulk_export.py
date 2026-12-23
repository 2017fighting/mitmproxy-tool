"""Bulk fixture export (`mitm-inspect export --flows/--host/... --out-dir`).

Writes one decoded body file per selected Flow/side plus a `manifest.json`
describing provenance, wire metadata, size budgets, and extracted artifacts.
Pure Python stdlib (zero mitmproxy import) so warm exports stay fast.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mitm_inspect.errors import FlowNotFoundError, UsageError
from mitm_inspect.inspect_flow import _infer_export_suffix, load_flow_info
from mitm_inspect.flows import FlowsOptions, query_flows
from mitm_inspect.schema import ExtractedArtifact, read_artifacts, read_body

DEFAULT_BULK_MAX_BYTES = 1_000_000  # 1 MB decoded-body cap per side
_ARTIFACT_PREVIEW_CHARS = 120


@dataclass(frozen=True)
class BulkExportOptions:
    """Selection and budget options for a bulk fixture export."""

    flows: tuple[int, ...] = ()
    hosts: tuple[str, ...] = ()
    url_pattern: str | None = None
    signal: bool = False
    side: str = "both"  # "req" | "resp" | "both"
    out_dir: Path = Path(".")
    max_bytes: int = DEFAULT_BULK_MAX_BYTES


@dataclass(frozen=True)
class BulkExportResult:
    """Structured result of a bulk fixture export."""

    out_dir: Path
    manifest_path: Path
    manifest: dict[str, Any]
    written_files: tuple[Path, ...]
    skipped_sides: int


def parse_flow_id_list(raw_values: list[str] | tuple[str, ...]) -> tuple[int, ...]:
    """Parse `--flows 155,156,157,182` (also supports ranges like `155-157`)."""
    ids: list[int] = []
    for raw in raw_values:
        for part in str(raw).split(","):
            token = part.strip()
            if not token:
                continue
            token = token.lstrip("#")
            if "-" in token and ".." not in token:
                lo_s, hi_s = token.split("-", 1)
                if not lo_s.isdigit() or not hi_s.isdigit():
                    raise UsageError(
                        f"Invalid --flows value {part!r}; expected comma-separated IDs like 155,156 or a range 155-157."
                    )
                lo, hi = int(lo_s), int(hi_s)
                if lo < 1 or hi < 1:
                    raise UsageError(f"Invalid --flows value {part!r}; Flow IDs start at 1.")
                if lo > hi:
                    raise UsageError(f"Invalid --flows range {part!r}; start is after end.")
                ids.extend(range(lo, hi + 1))
            else:
                if not token.isdigit() or int(token) < 1:
                    raise UsageError(
                        f"Invalid --flows value {part!r}; expected comma-separated positive Flow IDs (e.g. 155,156)."
                    )
                ids.append(int(token))
    # Preserve caller order while removing duplicates.
    seen: set[int] = set()
    ordered: list[int] = []
    for flow_id in ids:
        if flow_id not in seen:
            seen.add(flow_id)
            ordered.append(flow_id)
    return tuple(ordered)


def _artifact_summary(art: ExtractedArtifact) -> str:
    """Build a compact one-line summary for one persisted extracted artifact."""
    payload: Any = art.decoded_text
    try:
        payload = json.loads(art.decoded_text)
    except (json.JSONDecodeError, ValueError):
        pass
    summary: str
    if isinstance(payload, dict):
        if art.kind == "decoded_blob":
            tag = str(payload.get("tag") or "decoded")
            raw_bytes = payload.get("raw_bytes")
            preview = str(payload.get("decoded_text") or "").replace("\n", " ")[
                :_ARTIFACT_PREVIEW_CHARS
            ]
            summary = f"{tag} {raw_bytes}B: {preview}" if raw_bytes is not None else f"{tag}: {preview}"
        elif art.kind == "html_form":
            method = payload.get("method") or "GET"
            action = payload.get("action") or ""
            inputs = payload.get("inputs") or []
            hidden = sum(1 for i in inputs if isinstance(i, dict) and i.get("is_hidden"))
            summary = f"form {method} {action} ({len(inputs)} inputs, {hidden} hidden)"
        elif art.kind == "html_input":
            name = payload.get("name") or "?"
            summary = f"input {name}={'<hidden>' if payload.get('is_hidden') else _preview(payload.get('value'))}"
        elif art.kind == "html_meta":
            skipped = payload.get("skipped_templates")
            summary = f"html meta skipped_templates={skipped}" if skipped else "html meta"
        elif art.kind == "js_state":
            summary = f"js state {payload.get('name', '?')}={_preview(payload.get('value'))}"
        elif art.kind == "js_redirect":
            summary = f"js redirect {payload.get('expression', 'location')}"
        else:
            summary = _preview(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    else:
        summary = _preview(str(payload))
    return summary[:240]


def _preview(value: Any, limit: int = _ARTIFACT_PREVIEW_CHARS) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\n", " ").replace("\r", " ")
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _raw_size_for_side(flow: Any, side: str) -> int:
    """Return best-available raw wire size for a Flow side."""
    if side == "resp":
        return int(flow.resp_size_raw)
    # The Index stores decoded request size only; compressed request raw size is not persisted.
    return int(flow.req_size_dec)


def _body_filename(flow_id: int, side: str, content_type: str | None, is_text: bool) -> str:
    if is_text:
        suffix = _infer_export_suffix(content_type, True)
    else:
        suffix = ".bin"
    return f"{flow_id:06d}_{side}{suffix}"


def _select_flows(conn: sqlite3.Connection, options: BulkExportOptions) -> list[Any]:
    # Validate explicit --flows IDs against the whole capture so typos surface clearly.
    if options.flows:
        rows = conn.execute("SELECT id FROM flows ORDER BY id ASC").fetchall()
        existing = {int(r["id"]) for r in rows}
        missing = [fid for fid in options.flows if fid not in existing]
        if missing:
            total = len(existing)
            first = missing[0]
            raise FlowNotFoundError(
                f"Flow #{first} not found (capture has {total} flows; valid range 1..{total})"
                if total > 0
                else f"Flow #{first} not found (capture has 0 flows)"
            )

    flows_options = FlowsOptions(
        hosts=options.hosts,
        url_pattern=options.url_pattern,
        include_noise=not options.signal,
    )
    report = query_flows(conn, flows_options)
    entries = list(report.flows)
    if options.flows:
        requested = set(options.flows)
        entries = [e for e in entries if e.id in requested]
        order = {fid: idx for idx, fid in enumerate(options.flows)}
        entries.sort(key=lambda e: order.get(e.id, len(order)))
    return entries


def query_bulk_export(
    conn: sqlite3.Connection,
    options: BulkExportOptions,
) -> BulkExportResult:
    """Export selected Flows' decoded bodies and write `manifest.json`."""
    if not options.flows and not options.hosts and not options.url_pattern and not options.signal:
        raise UsageError(
            "Bulk export needs a selector: --flows, --host, --url-pattern, or --signal."
        )
    if options.side not in ("req", "resp", "both"):
        raise UsageError("--side must be one of: req, resp, both")
    if options.max_bytes < 1:
        raise UsageError("--max-bytes must be >= 1")

    sides = ("req", "resp") if options.side == "both" else (options.side,)
    selected = _select_flows(conn, options)

    out_dir = options.out_dir.expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)

    flow_rows: list[dict[str, Any]] = []
    written_files: list[Path] = []
    skipped_sides = 0

    for entry in selected:
        flow = load_flow_info(conn, entry.id)
        side_rows: dict[str, Any] = {}
        for side in sides:
            content_type = flow.req_content_type if side == "req" else flow.resp_content_type
            body = read_body(conn, flow.id, side)
            base = {
                "content_type": content_type,
                "encoding": body.encoding_hint if body is not None else None,
                "encoding_tag": body.encoding_hint if body is not None else None,
                "is_text": body.is_text if body is not None else None,
                "decoded_size": body.size_dec if body is not None else 0,
                "raw_size": _raw_size_for_side(flow, side),
                "file": None,
                "written": False,
                "skipped": False,
                "skip_reason": None,
            }
            if body is None or body.size_dec == 0:
                base["present"] = False
                side_rows[side] = base
                continue
            base["present"] = True
            if body.size_dec > options.max_bytes:
                base["skipped"] = True
                base["skip_reason"] = (
                    f"decoded body {body.size_dec}B exceeds --max-bytes {options.max_bytes}B"
                )
                side_rows[side] = base
                skipped_sides += 1
                continue
            filename = _body_filename(flow.id, side, content_type, body.is_text)
            dest = out_dir / filename
            dest.write_bytes(body.data)
            written_files.append(dest)
            base["file"] = filename
            base["written"] = True
            base["written_bytes"] = len(body.data)
            side_rows[side] = base

        artifacts: list[dict[str, Any]] = []
        for art in read_artifacts(conn, flow.id):
            if art.side not in sides:
                continue
            artifacts.append(
                {
                    "side": art.side,
                    "kind": art.kind,
                    "locator": art.locator,
                    "summary": _artifact_summary(art),
                }
            )

        flow_rows.append(
            {
                "flow_id": flow.id,
                "flow_type": flow.flow_type,
                "timestamp_offset": flow.ts_rel_s,
                "timestamp_offset_s": flow.ts_rel_s,
                "method": flow.method,
                "url": flow.pretty_url,
                "status": flow.status_code,
                "error": flow.error_msg,
                "sides": side_rows,
                "artifacts": artifacts,
            }
        )

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "side": options.side,
        "max_bytes": options.max_bytes,
        "flow_count": len(flow_rows),
        "written_files": [p.name for p in written_files],
        "skipped_sides": skipped_sides,
        "flows": flow_rows,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    return BulkExportResult(
        out_dir=out_dir,
        manifest_path=manifest_path,
        manifest=manifest,
        written_files=tuple(written_files),
        skipped_sides=skipped_sides,
    )


def format_bulk_export_text(result: BulkExportResult) -> str:
    """Render a compact bulk-export summary for stdout."""
    manifest = result.manifest
    flows = manifest.get("flows") or []
    lines = [
        f"Exported {len(flows)} flow(s), {len(result.written_files)} file(s) to {result.out_dir}"
        + (f" ({result.skipped_sides} side(s) skipped by --max-bytes)" if result.skipped_sides else "")
    ]
    for entry in flows:
        files: list[str] = []
        for side_name, info in (entry.get("sides") or {}).items():
            if info.get("written") and info.get("file"):
                files.append(str(info["file"]))
            elif info.get("skipped"):
                files.append(f"{side_name}:skipped")
            elif info.get("present") is False:
                files.append(f"{side_name}:empty")
        status = entry.get("status") if entry.get("status") is not None else ("ERR" if entry.get("error") else "-")
        lines.append(
            f"  #{entry['flow_id']:<5} {entry['method']:<4} {status}  {entry['url']}  "
            + (", ".join(files) if files else "(no bodies)")
        )
    lines.append(f"Manifest: {result.manifest_path}")
    return "\n".join(lines)
