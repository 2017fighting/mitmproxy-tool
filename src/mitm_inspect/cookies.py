"""Cookie lifecycle classification and formatting for `mitm-inspect cookies`.

Pure Python stdlib (zero mitmproxy import) for millisecond warm queries.
Classifies every cookie per host into:
  1. `set_cookie`   — Server `Set-Cookie` (deduplicating sliding-TTL refreshes
                      to earliest issuance #ID + refresh count + value history)
  2. `js_written`   — JS-written from a prior response body/HTML/artifact field
  3. `pre_existing` — Pre-existing / client-generated (annotating `[jwt]` etc.)
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from mitm_inspect.auto_decode import decode_value
from mitm_inspect.search import ValueOrigin, find_prior_response_origin

_TRIVIAL_COOKIE_VALUES = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "undefined",
        "yes",
        "no",
        "ok",
        "on",
        "off",
        "direct",
        "basic",
        "economy",
        "business",
        "return",
        "one way",
        "round trip",
        "english",
        "arabic",
        "desktop",
        "mobile",
        "success",
        "failed",
        "error",
        "active",
        "default",
        "guest",
        "admin",
    }
)
_DATE_OR_TIME_RE = re.compile(
    r"^(?:\d{1,4}[-/:]\d{1,2}[-/:]\d{1,4}|\d{1,2}:\d{1,2}(?::\d{1,2})?)$"
)
_PURE_NUMBER_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_VOLATILE_ATTR_KEYS = frozenset({"expires", "max-age"})


@dataclass(frozen=True)
class CookiesOptions:
    """Query options for `mitm-inspect cookies`."""

    hosts: tuple[str, ...] = ()


@dataclass(frozen=True)
class CookieValueEntry:
    """One value in a cookie's chronological history (consecutive identical values collapsed)."""

    flow_id: int
    value: str
    count: int
    last_flow_id: int


@dataclass(frozen=True)
class CookieLifecycle:
    """Classified lifecycle record for one `(host, name)` cookie."""

    host: str
    name: str
    category: str  # "set_cookie" | "js_written" | "pre_existing"
    first_set_flow_id: int | None
    last_set_flow_id: int | None
    set_count: int
    refresh_count: int
    first_sent_flow_id: int | None
    last_sent_flow_id: int | None
    sent_count: int
    value_history: tuple[CookieValueEntry, ...]
    attrs: dict[str, Any]
    origin: ValueOrigin | None
    decoded_tag: str | None  # e.g. "[jwt]", "[url→json]", "[b64→json]"


@dataclass(frozen=True)
class HostCookies:
    """All cookies observed on a single host, grouped into the 3 lifecycle categories."""

    host: str
    signal_flows: int
    cookies: tuple[CookieLifecycle, ...]

    @property
    def set_cookie_items(self) -> tuple[CookieLifecycle, ...]:
        return tuple(c for c in self.cookies if c.category == "set_cookie")

    @property
    def js_written_items(self) -> tuple[CookieLifecycle, ...]:
        return tuple(c for c in self.cookies if c.category == "js_written")

    @property
    def pre_existing_items(self) -> tuple[CookieLifecycle, ...]:
        return tuple(c for c in self.cookies if c.category == "pre_existing")


@dataclass(frozen=True)
class CookiesReport:
    """Structured result of a `mitm-inspect cookies` query."""

    hosts_filter: tuple[str, ...]
    hosts: tuple[HostCookies, ...]


def _is_provenance_eligible_cookie_value(raw_value: str) -> bool:
    """Return True if `raw_value` is distinctive enough to match against prior responses.

    Filters out trivial booleans, short codes, pure numbers, dates/times, and generic
    English words that would cause false positives in prior response bodies.
    """
    val = unquote(raw_value).strip() if "%" in raw_value else raw_value.strip()
    if len(val) < 5:
        return False
    low = val.lower()
    if low in _TRIVIAL_COOKIE_VALUES:
        return False
    if _DATE_OR_TIME_RE.match(val):
        return False
    if _PURE_NUMBER_RE.match(val):
        return False
    # Short 5-7 char tokens (e.g. 6-char PNR `6VAP26`) must mix letters & digits (or separators)
    # so common 5-7 letter English words ("Basic", "direct") are not falsely matched.
    if len(val) <= 7:
        has_alpha = any(ch.isalpha() for ch in val)
        has_digit = any(ch.isdigit() for ch in val)
        return has_alpha and has_digit
    # Reject purely alphabetic + space phrases (e.g. "Air Arabia", "Mastercard Credit/Debit cards")
    if all(ch.isalpha() or ch in (" ", "/", "-", ".") for ch in val) and " " in val:
        return False
    return True


def _collapse_value_history(events: list[tuple[int, str]]) -> tuple[CookieValueEntry, ...]:
    """Collapse consecutive identical `(flow_id, value)` events into transitions."""
    if not events:
        return ()
    out: list[CookieValueEntry] = []
    cur_first_id, cur_val = events[0]
    cur_last_id = cur_first_id
    cur_count = 1
    for fid, val in events[1:]:
        if val == cur_val:
            cur_count += 1
            cur_last_id = fid
        else:
            out.append(
                CookieValueEntry(
                    flow_id=cur_first_id,
                    value=cur_val,
                    count=cur_count,
                    last_flow_id=cur_last_id,
                )
            )
            cur_first_id = fid
            cur_last_id = fid
            cur_val = val
            cur_count = 1
    out.append(
        CookieValueEntry(
            flow_id=cur_first_id,
            value=cur_val,
            count=cur_count,
            last_flow_id=cur_last_id,
        )
    )
    return tuple(out)


def _detect_decoded_tag(
    values: tuple[CookieValueEntry, ...],
    decode_cache: dict[str, str | None],
) -> str | None:
    """Return auto-decoded provenance tag (e.g. `[jwt]`) for the cookie's value, if any."""
    for entry in values:
        val = entry.value
        if len(val) < 16:
            continue
        if val in decode_cache:
            tag = decode_cache[val]
        else:
            blob = decode_value(val)
            tag = blob.tag if blob is not None else None
            decode_cache[val] = tag
        if tag is not None:
            return tag
    return None


def _parse_attrs(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, ValueError):
        return {}


def query_cookies(conn: sqlite3.Connection, options: CookiesOptions) -> CookiesReport:
    """Query and classify all cookies per host from an indexed Capture."""
    clauses: list[str] = []
    params: list[Any] = []
    if options.hosts:
        placeholders = ",".join("?" for _ in options.hosts)
        clauses.append(f"LOWER(host) IN ({placeholders})")
        params.extend(h.lower() for h in options.hosts)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = conn.execute(
        "SELECT flow_id, host, name, value, event_type, attrs_json "
        f"FROM cookies {where_sql} "
        "ORDER BY host ASC, name ASC, flow_id ASC, rowid ASC",
        params,
    ).fetchall()

    if not rows:
        return CookiesReport(hosts_filter=options.hosts, hosts=())

    # Load Signal flow counts per host for meaningful host ordering
    signal_counts: dict[str, int] = {
        str(r[0]): int(r[1])
        for r in conn.execute(
            "SELECT pretty_host, SUM(CASE WHEN is_noise = 0 THEN 1 ELSE 0 END) "
            "FROM flows GROUP BY pretty_host"
        ).fetchall()
    }
    earliest_signal_resp_row = conn.execute(
        "SELECT MIN(id) FROM flows WHERE is_noise = 0 AND status_code IS NOT NULL"
    ).fetchone()
    earliest_signal_resp_id: int | None = (
        int(earliest_signal_resp_row[0])
        if earliest_signal_resp_row and earliest_signal_resp_row[0] is not None
        else None
    )

    # Group raw cookie rows by (host, name)
    grouped: dict[str, dict[str, list[sqlite3.Row]]] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        grouped[str(r["host"])][str(r["name"])].append(r)

    decode_cache: dict[str, str | None] = {}
    origin_cache: dict[tuple[str, int], ValueOrigin | None] = {}

    host_results: list[HostCookies] = []
    for host, by_name in grouped.items():
        lifecycles: list[CookieLifecycle] = []
        for cname, events in by_name.items():
            set_events: list[tuple[int, str]] = []
            sent_events: list[tuple[int, str]] = []
            merged_attrs: dict[str, Any] = {}

            for ev in events:
                fid = int(ev["flow_id"])
                val = str(ev["value"])
                etype = str(ev["event_type"])
                if etype == "set_cookie":
                    set_events.append((fid, val))
                    merged_attrs.update(_parse_attrs(ev["attrs_json"]))
                else:
                    sent_events.append((fid, val))

            first_sent = sent_events[0][0] if sent_events else None
            last_sent = sent_events[-1][0] if sent_events else None
            sent_count = len(sent_events)

            if set_events:
                history = _collapse_value_history(set_events)
                refresh_count = len(set_events) - len(history)
                decoded_tag = _detect_decoded_tag(history, decode_cache)
                lifecycles.append(
                    CookieLifecycle(
                        host=host,
                        name=cname,
                        category="set_cookie",
                        first_set_flow_id=set_events[0][0],
                        last_set_flow_id=set_events[-1][0],
                        set_count=len(set_events),
                        refresh_count=refresh_count,
                        first_sent_flow_id=first_sent,
                        last_sent_flow_id=last_sent,
                        sent_count=sent_count,
                        value_history=history,
                        attrs=merged_attrs,
                        origin=None,
                        decoded_tag=decoded_tag,
                    )
                )
            else:
                history = _collapse_value_history(sent_events)
                decoded_tag = _detect_decoded_tag(history, decode_cache)
                found_origin: ValueOrigin | None = None

                if earliest_signal_resp_id is not None:
                    for entry in history:
                        if entry.flow_id <= earliest_signal_resp_id:
                            continue
                        if not _is_provenance_eligible_cookie_value(entry.value):
                            continue
                        cache_key = (entry.value, entry.flow_id)
                        if cache_key in origin_cache:
                            origin = origin_cache[cache_key]
                        else:
                            origin = find_prior_response_origin(
                                conn,
                                entry.value,
                                before_flow_id=entry.flow_id,
                                include_noise=False,
                            )
                            origin_cache[cache_key] = origin
                        if origin is not None:
                            found_origin = origin
                            break

                category = "js_written" if found_origin is not None else "pre_existing"
                lifecycles.append(
                    CookieLifecycle(
                        host=host,
                        name=cname,
                        category=category,
                        first_set_flow_id=None,
                        last_set_flow_id=None,
                        set_count=0,
                        refresh_count=0,
                        first_sent_flow_id=first_sent,
                        last_sent_flow_id=last_sent,
                        sent_count=sent_count,
                        value_history=history,
                        attrs={},
                        origin=found_origin,
                        decoded_tag=decoded_tag,
                    )
                )

        # Deterministic ordering within each category: earliest flow_id, then name
        cat_order = {"set_cookie": 0, "js_written": 1, "pre_existing": 2}
        lifecycles.sort(
            key=lambda c: (
                cat_order[c.category],
                0 if (c.category == "pre_existing" and c.decoded_tag == "[jwt]") else 1,
                c.first_set_flow_id
                if c.first_set_flow_id is not None
                else (c.first_sent_flow_id or 0),
                c.name.lower(),
            )
        )
        host_results.append(
            HostCookies(
                host=host,
                signal_flows=signal_counts.get(host, 0),
                cookies=tuple(lifecycles),
            )
        )

    # Order hosts: hosts with Signal flows first (by signal_flows DESC), then alphabetical
    host_results.sort(key=lambda h: (-h.signal_flows, h.host.lower()))
    return CookiesReport(hosts_filter=options.hosts, hosts=tuple(host_results))


def _short_value(val: str, *, max_len: int = 28) -> str:
    clean = " ".join(val.split())
    if len(clean) <= max_len:
        return f'"{clean}"'
    return f'"{clean[: max_len - 3]}..." ({len(val)}B)'


def _format_attrs_brief(attrs: dict[str, Any]) -> str:
    if not attrs:
        return ""
    bits: list[str] = []
    for k, v in attrs.items():
        if k.lower() in _VOLATILE_ATTR_KEYS:
            continue
        if v is True:
            bits.append(k)
        else:
            bits.append(f"{k}={v}")
    return f" [{'; '.join(bits)}]" if bits else ""


def _format_sent_range(c: CookieLifecycle) -> str:
    if c.sent_count == 0 or c.first_sent_flow_id is None:
        return "sent never"
    if c.first_sent_flow_id == c.last_sent_flow_id:
        return f"sent #{c.first_sent_flow_id} (×{c.sent_count})"
    return f"sent #{c.first_sent_flow_id}..#{c.last_sent_flow_id} (×{c.sent_count})"


def format_cookies_text(report: CookiesReport, *, display_file: str) -> str:
    """Format `CookiesReport` into a compact, LLM-friendly lifecycle view."""
    if not report.hosts:
        if report.hosts_filter:
            return f"Cookies for host {', '.join(report.hosts_filter)}: (none observed)"
        return f"Cookies in {display_file}: (none observed)"

    lines: list[str] = []
    for idx, hc in enumerate(report.hosts):
        if idx > 0:
            lines.append("")
        set_items = hc.set_cookie_items
        js_items = hc.js_written_items
        pre_items = hc.pre_existing_items
        lines.append(
            f"=== {hc.host} ({len(hc.cookies)} cookies: "
            f"{len(set_items)} Set-Cookie, {len(js_items)} JS-written, "
            f"{len(pre_items)} pre-existing) ==="
        )

        if set_items:
            lines.append(f"  1. Server Set-Cookie ({len(set_items)}):")
            for c in set_items:
                tag_str = f" {c.decoded_tag}" if c.decoded_tag else ""
                refresh_str = (
                    f" (×{c.set_count}, {c.refresh_count} refreshes)"
                    if c.refresh_count > 0
                    else (f" (×{c.set_count})" if c.set_count > 1 else "")
                )
                if len(c.value_history) == 1:
                    val_str = _short_value(c.value_history[0].value)
                else:
                    val_str = " → ".join(
                        f"#{e.flow_id}:{_short_value(e.value, max_len=16)}"
                        for e in c.value_history[:4]
                    )
                    if len(c.value_history) > 4:
                        val_str += f" (+{len(c.value_history) - 4} more)"
                attrs_str = _format_attrs_brief(c.attrs)
                lines.append(
                    f"     - {c.name}{tag_str}  set #{c.first_set_flow_id}{refresh_str}  "
                    f"{_format_sent_range(c)}{attrs_str}  val={val_str}"
                )

        if js_items:
            lines.append(f"  2. JS-written from prior response ({len(js_items)}):")
            for c in js_items:
                tag_str = f" {c.decoded_tag}" if c.decoded_tag else ""
                orig = c.origin
                orig_str = (
                    f"origin #{orig.flow_id} {orig.method} {orig.path} {orig.field_path}"
                    if orig is not None
                    else "origin ?"
                )
                val_str = _short_value(c.value_history[0].value) if c.value_history else '""'
                lines.append(
                    f"     - {c.name}{tag_str}  {orig_str}  {_format_sent_range(c)}  val={val_str}"
                )

        if pre_items:
            lines.append(f"  3. Pre-existing / client-generated ({len(pre_items)}):")
            for c in pre_items:
                tag_str = f" {c.decoded_tag}" if c.decoded_tag else ""
                if len(c.value_history) <= 1:
                    val_str = _short_value(c.value_history[0].value) if c.value_history else '""'
                else:
                    val_str = (
                        f"{_short_value(c.value_history[0].value, max_len=18)} "
                        f"({len(c.value_history)} vals)"
                    )
                lines.append(
                    f"     - {c.name}{tag_str}  {_format_sent_range(c)}  val={val_str}"
                )

    return "\n".join(lines)


def _origin_to_dict(origin: ValueOrigin | None) -> dict[str, Any] | None:
    if origin is None:
        return None
    return {
        "flow_id": origin.flow_id,
        "method": origin.method,
        "host": origin.host,
        "path": origin.path,
        "side": origin.side,
        "kind": origin.kind,
        "locator": origin.locator,
        "field_path": origin.field_path,
        "encoding_tag": origin.encoding_tag,
    }


def cookies_to_dict(report: CookiesReport) -> dict[str, Any]:
    """Serialize `CookiesReport` into a stable JSON-ready dictionary."""
    return {
        "hosts_filter": list(report.hosts_filter),
        "hosts": [
            {
                "host": hc.host,
                "signal_flows": hc.signal_flows,
                "summary": {
                    "total": len(hc.cookies),
                    "set_cookie": len(hc.set_cookie_items),
                    "js_written": len(hc.js_written_items),
                    "pre_existing": len(hc.pre_existing_items),
                },
                "cookies": [
                    {
                        "name": c.name,
                        "category": c.category,
                        "first_set_flow_id": c.first_set_flow_id,
                        "last_set_flow_id": c.last_set_flow_id,
                        "set_count": c.set_count,
                        "refresh_count": c.refresh_count,
                        "first_sent_flow_id": c.first_sent_flow_id,
                        "last_sent_flow_id": c.last_sent_flow_id,
                        "sent_count": c.sent_count,
                        "value_history": [
                            {
                                "flow_id": e.flow_id,
                                "last_flow_id": e.last_flow_id,
                                "value": e.value,
                                "count": e.count,
                            }
                            for e in c.value_history
                        ],
                        "attrs": c.attrs,
                        "origin": _origin_to_dict(c.origin),
                        "decoded_tag": c.decoded_tag,
                    }
                    for c in hc.cookies
                ],
            }
            for hc in report.hosts
        ],
    }
