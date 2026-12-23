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
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from mitm_inspect.auto_decode import decode_value
from mitm_inspect.errors import UsageError
from mitm_inspect.schema import parse_flow_id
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


@dataclass(frozen=True)
class CookieChainOptions:
    """Options for the chain-scoped `cookies --flow/--host-chain` view."""

    flow_start: int | None = None
    flow_end: int | None = None
    hosts: tuple[str, ...] = ()
    host_chain: tuple[str, ...] = ()


@dataclass(frozen=True)
class ChainCookieEvent:
    """A cookie set, written, or sent on one hop of a cookie chain."""

    name: str
    value: str
    attrs: dict[str, Any] = field(default_factory=dict)
    origin: ValueOrigin | None = None
    carried_from_host: str | None = None
    carried_from_flow_id: int | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class CookieChainHop:
    """One chronological Flow hop in a cross-host cookie chain."""

    flow_id: int
    ts_start: float
    method: str
    status_code: int | None
    error_msg: str | None
    host: str
    path: str
    set_cookies: tuple[ChainCookieEvent, ...]
    js_written: tuple[ChainCookieEvent, ...]
    sent_cookies: tuple[ChainCookieEvent, ...]
    notes: tuple[str, ...]


@dataclass(frozen=True)
class CarriedCookie:
    """One cookie carried from a different host to a later hop."""

    name: str
    value: str
    from_host: str
    from_flow_id: int
    to_host: str
    to_flow_id: int
    attrs: dict[str, Any]


@dataclass(frozen=True)
class CookieChainReport:
    """Structured result of the chain-scoped cookies view."""

    flow_start: int | None
    flow_end: int | None
    hosts_filter: tuple[str, ...]
    host_chain: tuple[str, ...]
    hops: tuple[CookieChainHop, ...]
    carried_cookies: tuple[CarriedCookie, ...]
    restrictions: tuple[str, ...]
    noise_hops_skipped: int


def parse_flow_range(raw: str) -> tuple[int, int]:
    """Parse `A..B` (or a single `A`) into an inclusive Flow ID range."""
    cleaned = raw.strip()
    if ".." in cleaned:
        parts = cleaned.split("..")
        if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
            raise UsageError(f"Invalid --flow range {raw!r}; expected A..B (e.g. 155..200).")
        start = parse_flow_id(parts[0])
        end = parse_flow_id(parts[1])
    else:
        start = end = parse_flow_id(cleaned)
    if start > end:
        raise UsageError(f"Invalid --flow range {raw!r}; start #{start} is after end #{end}.")
    return start, end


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


# ---------------------------------------------------------------------------
# Cross-host cookie hop chain (`cookies --flow A..B` / `--host-chain`)
# ---------------------------------------------------------------------------


def _attr_ci(attrs: dict[str, Any], key: str) -> Any:
    target = key.lower()
    for k, v in attrs.items():
        if str(k).lower() == target:
            return v
    return None


def _domain_matches(host: str, domain: str) -> bool:
    h = host.lower()
    d = domain.strip().lstrip(".").lower()
    if not d:
        return False
    return h == d or h.endswith("." + d)


def _carry_restriction_notes(
    name: str,
    *,
    from_host: str,
    to_host: str,
    attrs: dict[str, Any],
) -> list[str]:
    notes: list[str] = []
    domain_val = _attr_ci(attrs, "domain")
    if domain_val is not None and str(domain_val).strip():
        if not _domain_matches(to_host, str(domain_val)):
            notes.append(
                f"{name}: Domain={domain_val} does not match host {to_host} "
                "(browser would not send this cookie cross-host)"
            )
    else:
        notes.append(
            f"{name}: host-only cookie from {from_host} sent on {to_host} "
            f"(browser would restrict it to {from_host})"
        )
    same_site = _attr_ci(attrs, "samesite")
    if same_site is not None and str(same_site).lower() in ("lax", "strict"):
        notes.append(
            f"{name}: SameSite={same_site} cookie sent cross-host to {to_host} "
            "may be blocked in a third-party context"
        )
    if _attr_ci(attrs, "partitioned") is True:
        notes.append(
            f"{name}: Partitioned (CHIPS) cookie is scoped to the top-level site"
        )
    return notes


def query_cookie_chain(
    conn: sqlite3.Connection,
    options: CookieChainOptions,
) -> CookieChainReport:
    """Build a chronological hop view of cookies across hosts in a Flow range."""
    clauses: list[str] = []
    params: list[Any] = []
    if options.flow_start is not None:
        clauses.append("id >= ?")
        params.append(options.flow_start)
    if options.flow_end is not None:
        clauses.append("id <= ?")
        params.append(options.flow_end)
    if options.hosts:
        placeholders = ",".join("?" for _ in options.hosts)
        clauses.append(f"LOWER(pretty_host) IN ({placeholders})")
        params.extend(h.lower() for h in options.hosts)
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    flow_rows = conn.execute(
        "SELECT id, flow_type, ts_start, method, status_code, error_msg, "
        "pretty_host, path, is_noise FROM flows "
        f"{where_sql} ORDER BY id ASC",
        params,
    ).fetchall()

    kept_rows: list[sqlite3.Row] = []
    noise_hops = 0
    for r in flow_rows:
        if str(r["flow_type"]) not in ("http", "ws"):
            continue
        if bool(r["is_noise"]):
            noise_hops += 1
            continue
        kept_rows.append(r)

    if not kept_rows:
        return CookieChainReport(
            flow_start=options.flow_start,
            flow_end=options.flow_end,
            hosts_filter=options.hosts,
            host_chain=options.host_chain,
            hops=(),
            carried_cookies=(),
            restrictions=(),
            noise_hops_skipped=noise_hops,
        )

    flow_ids = [int(r["id"]) for r in kept_rows]
    ph = ",".join("?" for _ in flow_ids)
    cookie_rows = conn.execute(
        "SELECT flow_id, host, name, value, event_type, attrs_json FROM cookies "
        f"WHERE flow_id IN ({ph}) ORDER BY flow_id ASC, rowid ASC",
        flow_ids,
    ).fetchall()
    events_by_flow: dict[int, list[sqlite3.Row]] = defaultdict(list)
    for cr in cookie_rows:
        events_by_flow[int(cr["flow_id"])].append(cr)

    # Reuse the per-host lifecycle classifier for JS-written cookie origins.
    chain_hosts = tuple(sorted({str(r["pretty_host"]) for r in kept_rows}))
    lifecycle_map: dict[tuple[str, str], CookieLifecycle] = {}
    if chain_hosts:
        host_report = query_cookies(conn, CookiesOptions(hosts=chain_hosts))
        for hc in host_report.hosts:
            for c in hc.cookies:
                lifecycle_map[(hc.host, c.name)] = c

    last_seen: dict[tuple[str, str], tuple[str, int]] = {}
    attrs_by_name_value: dict[tuple[str, str], dict[str, Any]] = {}
    attrs_by_name_host: dict[tuple[str, str], dict[str, Any]] = {}
    carried: list[CarriedCookie] = []
    restrictions: list[str] = []
    restrictions_seen: set[str] = set()
    hops: list[CookieChainHop] = []

    def _record_note(note: str, hop_notes: list[str]) -> None:
        if note not in hop_notes:
            hop_notes.append(note)
        if note not in restrictions_seen:
            restrictions_seen.add(note)
            restrictions.append(note)

    for r in kept_rows:
        fid = int(r["id"])
        host = str(r["pretty_host"])
        rows = events_by_flow.get(fid, [])
        sent_rows = [cr for cr in rows if str(cr["event_type"]) == "sent"]
        set_rows = [cr for cr in rows if str(cr["event_type"]) == "set_cookie"]

        hop_notes: list[str] = []
        sent_events: list[ChainCookieEvent] = []
        js_written_events: list[ChainCookieEvent] = []
        set_events: list[ChainCookieEvent] = []

        for cr in sent_rows:
            name = str(cr["name"])
            value = str(cr["value"])
            constraints = dict(
                attrs_by_name_value.get((name, value))
                or attrs_by_name_host.get((host, name))
                or {}
            )
            prev = last_seen.get((name, value))
            from_host: str | None = None
            from_fid: int | None = None
            event_notes: list[str] = []
            if prev is not None and prev[0].lower() != host.lower():
                from_host, from_fid = prev
                carried.append(
                    CarriedCookie(
                        name=name,
                        value=value,
                        from_host=from_host,
                        from_flow_id=from_fid,
                        to_host=host,
                        to_flow_id=fid,
                        attrs=dict(constraints),
                    )
                )
                for note in _carry_restriction_notes(
                    name, from_host=from_host, to_host=host, attrs=constraints
                ):
                    if note not in event_notes:
                        event_notes.append(note)
            elif _attr_ci(constraints, "partitioned") is True:
                event_notes.append(
                    f"{name}: Partitioned (CHIPS) cookie is scoped to the top-level site"
                )

            lc = lifecycle_map.get((host, name))
            js_origin: ValueOrigin | None = None
            if lc is not None and lc.category == "js_written":
                js_origin = lc.origin
                if lc.first_sent_flow_id == fid:
                    js_written_events.append(
                        ChainCookieEvent(
                            name=name,
                            value=value,
                            attrs={},
                            origin=lc.origin,
                        )
                    )
            sent_events.append(
                ChainCookieEvent(
                    name=name,
                    value=value,
                    attrs=constraints,
                    origin=js_origin,
                    carried_from_host=from_host,
                    carried_from_flow_id=from_fid,
                    notes=tuple(event_notes),
                )
            )
            for note in event_notes:
                _record_note(note, hop_notes)
            last_seen[(name, value)] = (host, fid)

        for cr in set_rows:
            name = str(cr["name"])
            value = str(cr["value"])
            attrs = _parse_attrs(cr["attrs_json"])
            event_notes: list[str] = []
            if _attr_ci(attrs, "partitioned") is True:
                event_notes.append(
                    f"{name}: Partitioned (CHIPS) cookie is scoped to the top-level site"
                )
                if _attr_ci(attrs, "secure") is not True:
                    event_notes.append(
                        f"{name}: Partitioned requires Secure"
                    )
            same_site = _attr_ci(attrs, "samesite")
            if (
                same_site is not None
                and str(same_site).lower() == "none"
                and _attr_ci(attrs, "secure") is not True
            ):
                event_notes.append(
                    f"{name}: SameSite=None without Secure will be rejected by browsers"
                )
            set_events.append(
                ChainCookieEvent(
                    name=name,
                    value=value,
                    attrs=attrs,
                    notes=tuple(event_notes),
                )
            )
            for note in event_notes:
                _record_note(note, hop_notes)
            attrs_by_name_value[(name, value)] = attrs
            attrs_by_name_host[(host, name)] = attrs
            last_seen[(name, value)] = (host, fid)

        hops.append(
            CookieChainHop(
                flow_id=fid,
                ts_start=float(r["ts_start"]),
                method=str(r["method"]),
                status_code=int(r["status_code"]) if r["status_code"] is not None else None,
                error_msg=str(r["error_msg"]) if r["error_msg"] is not None else None,
                host=host,
                path=str(r["path"]),
                set_cookies=tuple(set_events),
                js_written=tuple(js_written_events),
                sent_cookies=tuple(sent_events),
                notes=tuple(hop_notes),
            )
        )

    return CookieChainReport(
        flow_start=options.flow_start,
        flow_end=options.flow_end,
        hosts_filter=options.hosts,
        host_chain=options.host_chain,
        hops=tuple(hops),
        carried_cookies=tuple(carried),
        restrictions=tuple(restrictions),
        noise_hops_skipped=noise_hops,
    )


def _format_chain_event(ev: ChainCookieEvent, *, is_set: bool) -> str:
    attrs_s = _format_attrs_brief(ev.attrs)
    bits = f"{ev.name}={_short_value(ev.value)}"
    if attrs_s:
        bits += f" {attrs_s.strip()}"
    if ev.carried_from_host is not None:
        bits += f" [CROSS-HOST carried from {ev.carried_from_host} #{ev.carried_from_flow_id}]"
    if not is_set and ev.origin is not None:
        orig = ev.origin
        bits += (
            f" (JS-written origin #{orig.flow_id} {orig.method} "
            f"{orig.host}{orig.path} {orig.field_path})"
        )
    return bits


def _format_chain_js_event(ev: ChainCookieEvent) -> str:
    bits = f"{ev.name}={_short_value(ev.value)}"
    if ev.origin is not None:
        orig = ev.origin
        bits += (
            f" (origin #{orig.flow_id} {orig.method} {orig.host}{orig.path} "
            f"{orig.field_path})"
        )
    return bits


def format_cookie_chain_text(report: CookieChainReport, *, display_file: str) -> str:
    """Render a cross-host cookie hop chain chronologically."""
    if report.flow_start is not None and report.flow_end is not None:
        range_label = (
            f"#{report.flow_start}"
            if report.flow_start == report.flow_end
            else f"#{report.flow_start}..#{report.flow_end}"
        )
    else:
        range_label = "all flows"
    chain_hosts = report.host_chain or report.hosts_filter
    host_label = f", hosts: {', '.join(chain_hosts)}" if chain_hosts else ""
    lines = [
        f"Cookie hop chain ({range_label}{host_label}) — {len(report.hops)} hop(s)"
    ]
    if report.noise_hops_skipped:
        lines.append(
            f"({report.noise_hops_skipped} Noise Flow(s) in range hidden; pass a narrower range or host chain)"
        )
    if not report.hops:
        lines.append("(no matching Flows in chain)")
        return "\n".join(lines)

    for hop in report.hops:
        status = (
            str(hop.status_code)
            if hop.status_code is not None
            else ("ERR" if hop.error_msg else "...")
        )
        lines.append(f"#{hop.flow_id} {hop.method} {status} {hop.host}{hop.path}")
        lines.append(f"  host: {hop.host}")
        if hop.set_cookies:
            lines.append(
                "  set: "
                + "; ".join(_format_chain_event(ev, is_set=True) for ev in hop.set_cookies)
            )
        else:
            lines.append("  set: (none)")
        if hop.js_written:
            lines.append(
                "  js-written: "
                + "; ".join(_format_chain_js_event(ev) for ev in hop.js_written)
            )
        if hop.sent_cookies:
            lines.append(
                "  sent: "
                + "; ".join(_format_chain_event(ev, is_set=False) for ev in hop.sent_cookies)
            )
        else:
            lines.append("  sent: (none)")
        if hop.notes:
            lines.append("  notes: " + "; ".join(hop.notes))
        lines.append("")

    if report.carried_cookies:
        lines.append(f"Carried across hosts ({len(report.carried_cookies)}):")
        for cc in report.carried_cookies:
            attrs_s = _format_attrs_brief(cc.attrs)
            lines.append(
                f"  - {cc.name}={_short_value(cc.value)} "
                f"from {cc.from_host} #{cc.from_flow_id} -> {cc.to_host} #{cc.to_flow_id}"
                + (f" {attrs_s.strip()}" if attrs_s else "")
            )
    else:
        lines.append("Carried across hosts: (none)")

    if report.restrictions:
        lines.append(f"Restrictions ({len(report.restrictions)}):")
        for note in report.restrictions:
            lines.append(f"  - {note}")

    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines)


def _chain_event_to_dict(ev: ChainCookieEvent) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": ev.name,
        "value": ev.value,
        "attrs": ev.attrs,
    }
    if ev.origin is not None:
        out["origin"] = _origin_to_dict(ev.origin)
    if ev.carried_from_host is not None:
        out["carried_from"] = {
            "host": ev.carried_from_host,
            "flow_id": ev.carried_from_flow_id,
        }
    if ev.notes:
        out["notes"] = list(ev.notes)
    return out


def cookie_chain_to_dict(report: CookieChainReport) -> dict[str, Any]:
    """Serialize a `CookieChainReport` into a stable JSON-ready dictionary."""
    return {
        "mode": "chain",
        "flow_range": (
            [report.flow_start, report.flow_end]
            if report.flow_start is not None and report.flow_end is not None
            else None
        ),
        "host_chain": list(report.host_chain),
        "hosts_filter": list(report.hosts_filter),
        "noise_hops_skipped": report.noise_hops_skipped,
        "hops": [
            {
                "flow_id": hop.flow_id,
                "ts_start": hop.ts_start,
                "method": hop.method,
                "status_code": hop.status_code,
                "error_msg": hop.error_msg,
                "host": hop.host,
                "path": hop.path,
                "set_cookies": [_chain_event_to_dict(ev) for ev in hop.set_cookies],
                "js_written": [_chain_event_to_dict(ev) for ev in hop.js_written],
                "sent_cookies": [_chain_event_to_dict(ev) for ev in hop.sent_cookies],
                "notes": list(hop.notes),
            }
            for hop in report.hops
        ],
        "carried_cookies": [
            {
                "name": cc.name,
                "value": cc.value,
                "from_host": cc.from_host,
                "from_flow_id": cc.from_flow_id,
                "to_host": cc.to_host,
                "to_flow_id": cc.to_flow_id,
                "attrs": cc.attrs,
            }
            for cc in report.carried_cookies
        ],
        "restrictions": list(report.restrictions),
    }
