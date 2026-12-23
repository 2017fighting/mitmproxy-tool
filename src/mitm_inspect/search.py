"""Full-text FTS5 & regex search across indexed Captures (`mitm-inspect search`).

Pure Python stdlib (zero mitmproxy import) for millisecond warm queries.
Also exports FTS5 & structural provenance helpers reused by `cookies` and `trace`.
"""

from __future__ import annotations

import json
import re
import shlex
import sqlite3
import zlib
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from mitm_inspect.errors import UsageError
from mitm_inspect.schema import FTS_NOISE_BODY_MAX_BYTES

DEFAULT_SEARCH_LIMIT = 50
_SNIPPET_BEFORE = 40
_SNIPPET_AFTER = 80
_SNIPPET_MAX_LEN = 160

_FTS_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)
_REGEX_INDICATOR_RE = re.compile(
    r"(?:"
    r"\[[^\]]+\]"  # character class e.g. [A-Z], [qs]
    r"|(?<!\\)\([^)]*\|[^)]*\)"  # alternation group (a|b)
    r"|(?<!\\)\([^)]+\)[?*+{]"  # quantified group (abc)+
    r"|(?<!\\)\|"  # alternation a|b
    r"|\\[dDwWsSbB]"  # regex shorthand escapes
    r"|\.\*|\.\+|\.\?"  # dot quantifiers
    r"|\{\d+(?:,\d*)?\}"  # brace quantifiers {6}, {1,4}
    r"|^\^"  # start anchor ^foo
    r"|\$$"  # end anchor foo$
    r")"
)
_KIND_ORDER = {"url": 0, "header": 1, "body": 2, "artifact": 3, "ws": 4}
_SIDE_ORDER = {"req": 0, "resp": 1}


@dataclass(frozen=True)
class SearchOptions:
    """Query options for `mitm-inspect search`."""

    hosts: tuple[str, ...] = ()
    side: str | None = None  # "req" | "resp" | None
    include_noise: bool = False
    limit: int = DEFAULT_SEARCH_LIMIT
    regex: bool = False
    case_sensitive: bool = False


@dataclass(frozen=True)
class SearchMatch:
    """One compact matched document hit returned by `query_search`."""

    flow_id: int
    method: str
    status_code: int | None
    error_msg: str | None
    host: str
    path: str
    is_noise: bool
    noise_reason: str | None
    side: str
    kind: str  # "url" | "header" | "body" | "artifact" | "ws"
    locator: str
    match_count: int
    match_text: str
    snippet: str


@dataclass(frozen=True)
class SearchReport:
    """Structured result of a `mitm-inspect search` query."""

    pattern: str
    mode: str  # "keyword" | "regex"
    include_noise: bool
    hosts: tuple[str, ...]
    side: str | None
    limit: int
    total_matches: int
    hidden_noise_matches: int
    matches: tuple[SearchMatch, ...]
    regex: bool = False
    case_sensitive: bool = False


@dataclass(frozen=True)
class ValueOrigin:
    """Earliest observed producer of a value in a prior response (reused by cookies & trace)."""

    flow_id: int
    method: str
    host: str
    path: str
    side: str
    kind: str  # "body" | "artifact" | "header" | "ws"
    locator: str
    field_path: str
    encoding_tag: str | None = None
    is_noise: bool = False
    noise_reason: str | None = None


def extract_fts_tokens(text: str) -> list[str]:
    """Extract FTS5 unicode61-compatible word tokens from arbitrary text."""
    return _FTS_TOKEN_RE.findall(text)


def build_fts_phrase_query(text: str, *, prefix_last: bool = False) -> str | None:
    """Build a safe FTS5 MATCH expression for a literal string, or None if no tokens exist."""
    tokens = extract_fts_tokens(text)
    if not tokens:
        return None
    escaped = [tok.replace('"', '""') for tok in tokens]
    if len(escaped) == 1:
        return f'"{escaped[0]}"*' if prefix_last else f'"{escaped[0]}"'
    phrase = '"' + " ".join(escaped) + '"'
    return f"{phrase}*" if prefix_last else phrase


def _looks_like_regex(pattern: str) -> bool:
    if not pattern:
        return False
    return _REGEX_INDICATOR_RE.search(pattern) is not None


_REGEX_LEFT_DELIMS = frozenset("_-/:= \"' ,;@~`#%&!<>")
_REGEX_AFTER_FORBIDDEN = frozenset("\\[(?*+{")


def _extract_regex_fts_prefilter(pattern: str) -> str | None:
    """Best-effort FTS5 pre-filter for regex patterns with unambiguous literal anchors.

    Only returns a query when a literal token MUST begin an FTS5 token in every regex
    match: no top-level alternation `|`, explicit left boundary (`^`, `\\b`, `\\A`, or a
    literal non-word delimiter — never bare pattern start), and no quantifier on the
    token itself. Returns None when no guaranteed boundary anchor exists.
    """
    if not pattern or "|" in pattern:
        return None

    n = len(pattern)
    i = 0
    in_class = False
    paren_depth = 0
    runs: list[tuple[int, int, str]] = []
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            i += 1
            continue
        if ch.isascii() and ch.isalnum():
            j = i
            while j < n and pattern[j].isascii() and pattern[j].isalnum():
                j += 1
            if paren_depth == 0:
                runs.append((i, j, pattern[i:j]))
            i = j
            continue
        i += 1

    candidates: list[str] = []
    for start, end, tok in runs:
        if len(tok) < 4:
            continue
        escaped_boundary = start >= 2 and pattern[start - 2 : start] in ("\\b", "\\A")
        if end < n and (pattern[end].isalnum() or pattern[end] == "_"):
            continue
        if not escaped_boundary and start > 0 and (pattern[start - 1].isalnum() or pattern[start - 1] == "_"):
            continue
        if end < n and pattern[end] in _REGEX_AFTER_FORBIDDEN:
            continue
        if start == 0:
            # Unanchored regexes can match `tok` as an infix of a larger FTS token.
            continue
        prev = pattern[start - 1]
        if escaped_boundary or prev == "^":
            candidates.append(tok)
        elif prev in _REGEX_LEFT_DELIMS:
            # Reject group syntax such as `(?:token)` where `:` is not literal match text.
            if start >= 2 and pattern[start - 2] == "?" and pattern[start - 3 : start - 1] == "(?":
                continue
            candidates.append(tok)

    if not candidates:
        return None
    longest = max(candidates, key=len)
    return f'"{longest}"*'


def _collapse_ws(text: str) -> str:
    return " ".join(text.split())


def _extract_snippet(content: str, start: int, end: int) -> str:
    """Return a single-line compact context snippet around `content[start:end]`."""
    n = len(content)
    win_start = max(0, start - _SNIPPET_BEFORE)
    win_end = min(n, end + _SNIPPET_AFTER)
    raw = content[win_start:win_end]
    collapsed = _collapse_ws(raw)
    if len(collapsed) > _SNIPPET_MAX_LEN:
        # Center around the match if match itself is compact
        matched = _collapse_ws(content[start:end])
        if len(matched) >= _SNIPPET_MAX_LEN - 6:
            collapsed = matched[: _SNIPPET_MAX_LEN - 3] + "..."
        else:
            collapsed = collapsed[: _SNIPPET_MAX_LEN - 3] + "..."
    prefix = "..." if win_start > 0 else ""
    suffix = "..." if win_end < n else ""
    return f"{prefix}{collapsed}{suffix}"


def _refine_header_match(
    content: str, start: int, end: int
) -> tuple[str, str]:
    """Refine a matched header block to `(header.<name>, compact_line_snippet)`."""
    line_start = content.rfind("\n", 0, start) + 1
    line_end = content.find("\n", end)
    if line_end == -1:
        line_end = len(content)
    line = content[line_start:line_end]
    locator = "headers"
    if ":" in line:
        hname = line.split(":", 1)[0].strip().lower()
        if hname:
            locator = f"header.{hname}"
    rel_start = max(0, start - line_start)
    rel_end = max(rel_start, end - line_start)
    snippet = _extract_snippet(line, rel_start, rel_end)
    return locator, snippet


def _match_in_content(
    content: str,
    *,
    pattern: str,
    compiled_re: re.Pattern[str] | None,
    case_sensitive: bool,
) -> tuple[int, int, int, str] | None:
    """Return `(start, end, match_count, match_text)` for first match in `content`, or None."""
    if compiled_re is not None:
        m = compiled_re.search(content)
        if m is None:
            return None
        count = 1
        pos = m.end()
        if pos == m.start():
            pos += 1
        # Count additional matches (cap scanning at 500 for speed on giant bodies)
        while count < 500:
            nxt = compiled_re.search(content, pos)
            if nxt is None:
                break
            count += 1
            pos = nxt.end() if nxt.end() > nxt.start() else nxt.start() + 1
        return m.start(), m.end(), count, m.group(0)

    if case_sensitive:
        haystack = content
        needle = pattern
    else:
        haystack = content.lower()
        needle = pattern.lower()

    idx = haystack.find(needle)
    if idx == -1:
        return None
    count = haystack.count(needle)
    return idx, idx + len(pattern), count, content[idx : idx + len(pattern)]


def _build_flow_filters(
    *,
    include_noise: bool,
    hosts: tuple[str, ...],
    side: str | None,
    side_col: str,
) -> tuple[list[str], list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if not include_noise:
        clauses.append("f.is_noise = 0")
    if hosts:
        placeholders = ",".join("?" for _ in hosts)
        clauses.append(f"LOWER(f.pretty_host) IN ({placeholders})")
        params.extend(h.lower() for h in hosts)
    if side is not None:
        clauses.append(f"{side_col} = ?")
        params.append(side)
    return clauses, params


def _fetch_fts_candidates(
    conn: sqlite3.Connection,
    *,
    fts_query: str | None,
    include_noise: bool,
    hosts: tuple[str, ...],
    side: str | None,
    only_noise: bool = False,
) -> list[sqlite3.Row]:
    clauses, params = _build_flow_filters(
        include_noise=include_noise or only_noise,
        hosts=hosts,
        side=side,
        side_col="s.side",
    )
    if only_noise:
        clauses.append("f.is_noise = 1")
    if fts_query is not None:
        clauses.insert(0, "search_fts MATCH ?")
        params.insert(0, fts_query)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        "SELECT s.flow_id, s.side, s.kind, s.locator, s.content, "
        "f.method, f.status_code, f.error_msg, f.pretty_host, f.path, "
        "f.is_noise, f.noise_reason "
        "FROM search_fts s "
        "JOIN flows f ON f.id = s.flow_id "
        f"{where_sql} "
        "ORDER BY s.flow_id ASC"
    )
    return conn.execute(sql, params).fetchall()


def _fetch_large_noise_bodies(
    conn: sqlite3.Connection,
    *,
    hosts: tuple[str, ...],
    side: str | None,
) -> list[tuple[dict[str, Any], str]]:
    """Load Noise text bodies > FTS_NOISE_BODY_MAX_BYTES skipped during FTS5 build."""
    clauses = ["f.is_noise = 1", "b.is_text = 1", "b.size_dec > ?"]
    params: list[Any] = [FTS_NOISE_BODY_MAX_BYTES]
    if hosts:
        placeholders = ",".join("?" for _ in hosts)
        clauses.append(f"LOWER(f.pretty_host) IN ({placeholders})")
        params.extend(h.lower() for h in hosts)
    if side is not None:
        clauses.append("b.side = ?")
        params.append(side)

    sql = (
        "SELECT b.flow_id, b.side, b.blob_zlib, "
        "f.method, f.status_code, f.error_msg, f.pretty_host, f.path, "
        "f.is_noise, f.noise_reason "
        "FROM bodies b "
        "JOIN flows f ON f.id = b.flow_id "
        "WHERE " + " AND ".join(clauses) + " "
        "ORDER BY b.flow_id ASC"
    )
    rows = conn.execute(sql, params).fetchall()
    out: list[tuple[dict[str, Any], str]] = []
    for r in rows:
        blob = r["blob_zlib"]
        if not blob:
            continue
        text = zlib.decompress(blob).decode("utf-8", errors="replace")
        out.append((dict(r), text))
    return out


def _collect_matches(
    rows: list[sqlite3.Row],
    large_noise_bodies: list[tuple[dict[str, Any], str]],
    *,
    pattern: str,
    compiled_re: re.Pattern[str] | None,
    case_sensitive: bool,
) -> list[SearchMatch]:
    matches: list[SearchMatch] = []

    def _process(
        flow_id: int,
        method: str,
        status_code: int | None,
        error_msg: str | None,
        host: str,
        path: str,
        is_noise: bool,
        noise_reason: str | None,
        side: str,
        kind: str,
        locator: str,
        content: str,
    ) -> None:
        hit = _match_in_content(
            content,
            pattern=pattern,
            compiled_re=compiled_re,
            case_sensitive=case_sensitive,
        )
        if hit is None:
            return
        start, end, count, match_text = hit
        if kind == "header":
            refined_loc, snippet = _refine_header_match(content, start, end)
        else:
            refined_loc = locator
            snippet = _extract_snippet(content, start, end)
        matches.append(
            SearchMatch(
                flow_id=flow_id,
                method=method,
                status_code=status_code,
                error_msg=error_msg,
                host=host,
                path=path,
                is_noise=is_noise,
                noise_reason=noise_reason,
                side=side,
                kind=kind,
                locator=refined_loc,
                match_count=count,
                match_text=match_text,
                snippet=snippet,
            )
        )

    for r in rows:
        _process(
            flow_id=int(r["flow_id"]),
            method=str(r["method"]),
            status_code=int(r["status_code"]) if r["status_code"] is not None else None,
            error_msg=str(r["error_msg"]) if r["error_msg"] is not None else None,
            host=str(r["pretty_host"]),
            path=str(r["path"]),
            is_noise=bool(r["is_noise"]),
            noise_reason=str(r["noise_reason"]) if r["noise_reason"] is not None else None,
            side=str(r["side"]),
            kind=str(r["kind"]),
            locator=str(r["locator"]),
            content=str(r["content"]),
        )

    for meta, text in large_noise_bodies:
        _process(
            flow_id=int(meta["flow_id"]),
            method=str(meta["method"]),
            status_code=int(meta["status_code"]) if meta["status_code"] is not None else None,
            error_msg=str(meta["error_msg"]) if meta["error_msg"] is not None else None,
            host=str(meta["pretty_host"]),
            path=str(meta["path"]),
            is_noise=bool(meta["is_noise"]),
            noise_reason=str(meta["noise_reason"]) if meta["noise_reason"] is not None else None,
            side=str(meta["side"]),
            kind="body",
            locator="body",
            content=text,
        )

    matches.sort(
        key=lambda m: (
            m.flow_id,
            _SIDE_ORDER.get(m.side, 9),
            _KIND_ORDER.get(m.kind, 9),
            m.locator,
        )
    )
    return matches


def query_search(
    conn: sqlite3.Connection,
    pattern: str,
    options: SearchOptions,
) -> SearchReport:
    """Execute keyword or regex search over an indexed Capture."""
    if not pattern:
        raise UsageError("Search pattern must not be empty.")
    if options.limit < 0:
        raise UsageError("--limit must be >= 0")

    flags = 0 if options.case_sensitive else re.IGNORECASE
    compiled_re: re.Pattern[str] | None = None
    mode = "keyword"

    if options.regex:
        try:
            compiled_re = re.compile(pattern, flags)
        except re.error as exc:
            raise UsageError(f"Invalid regex pattern {pattern!r}: {exc}") from exc
        mode = "regex"
    elif _looks_like_regex(pattern):
        try:
            compiled_re = re.compile(pattern, flags)
            mode = "regex"
        except re.error:
            compiled_re = None
            mode = "keyword"

    if mode == "regex":
        fts_query = _extract_regex_fts_prefilter(pattern)
        rows = _fetch_fts_candidates(
            conn,
            fts_query=fts_query,
            include_noise=options.include_noise,
            hosts=options.hosts,
            side=options.side,
        )
    else:
        # Exact substring semantics for keyword search (FTS5 prefix lookup misses infix matches).
        fts_query = None
        rows = _fetch_fts_candidates(
            conn,
            fts_query=None,
            include_noise=options.include_noise,
            hosts=options.hosts,
            side=options.side,
        )

    large_noise = (
        _fetch_large_noise_bodies(conn, hosts=options.hosts, side=options.side)
        if options.include_noise
        else []
    )
    matches = _collect_matches(
        rows,
        large_noise,
        pattern=pattern,
        compiled_re=compiled_re,
        case_sensitive=options.case_sensitive,
    )

    hidden_noise = 0
    if not options.include_noise:
        noise_rows = _fetch_fts_candidates(
            conn,
            fts_query=None,
            include_noise=True,
            hosts=options.hosts,
            side=options.side,
            only_noise=True,
        )
        hidden_noise = sum(
            1
            for r in noise_rows
            if _match_in_content(
                str(r["content"]),
                pattern=pattern,
                compiled_re=compiled_re,
                case_sensitive=options.case_sensitive,
            )
            is not None
        )
        # If FTS5-indexed Noise found 0 hits and Signal also found 0 hits, check large noise bodies too
        if hidden_noise == 0 and not matches:
            for _, txt in _fetch_large_noise_bodies(conn, hosts=options.hosts, side=options.side):
                if _match_in_content(
                    txt,
                    pattern=pattern,
                    compiled_re=compiled_re,
                    case_sensitive=options.case_sensitive,
                ) is not None:
                    hidden_noise += 1

    total_matches = len(matches)
    sliced = tuple(matches[: options.limit]) if options.limit > 0 else ()
    return SearchReport(
        pattern=pattern,
        mode=mode,
        include_noise=options.include_noise,
        hosts=options.hosts,
        side=options.side,
        limit=options.limit,
        total_matches=total_matches,
        hidden_noise_matches=hidden_noise,
        matches=sliced,
        regex=options.regex,
        case_sensitive=options.case_sensitive,
    )


def format_search_text(report: SearchReport, *, display_file: str) -> str:
    """Format `SearchReport` into compact, LLM-friendly plain text."""
    scope = "all flows" if report.include_noise else "Signal flows"
    filter_bits: list[str] = [f"mode={report.mode}", scope]
    if report.hosts:
        filter_bits.append(f"host={','.join(report.hosts)}")
    if report.side:
        filter_bits.append(f"side={report.side}")

    lines: list[str] = [
        f"Search {report.pattern!r} ({', '.join(filter_bits)}) — "
        f"{report.total_matches} match(es)"
    ]
    if not report.matches:
        lines.append("  (no matches)")
    else:
        for m in report.matches:
            if m.error_msg:
                status_str = "ERR"
            elif m.status_code is not None:
                status_str = str(m.status_code)
            else:
                status_str = "---"
            noise_tag = f" [noise:{m.noise_reason}]" if m.is_noise else ""
            cnt_tag = f" ×{m.match_count}" if m.match_count > 1 else ""
            path_short = m.path if len(m.path) <= 44 else m.path[:41] + "..."
            lines.append(
                f"  #{m.flow_id:<3d} {m.method:<4s} {status_str:<3s} "
                f"{m.host}{path_short}{noise_tag}"
            )
            lines.append(f"       [{m.side} {m.kind}:{m.locator}{cnt_tag}] {m.snippet}")

    footer: list[str] = []
    if report.total_matches > len(report.matches):
        footer.append(
            f"Showing {len(report.matches)} of {report.total_matches} matches. "
            f"Narrow with --host/--side or pass --limit {report.total_matches}."
        )
    if not report.include_noise and report.hidden_noise_matches > 0:
        cmd_parts = ["mitm-inspect", "search", shlex.quote(display_file), shlex.quote(report.pattern)]
        for host in report.hosts:
            cmd_parts.extend(["--host", shlex.quote(host)])
        if report.side:
            cmd_parts.extend(["--side", report.side])
        if report.regex:
            cmd_parts.append("--regex")
        if report.case_sensitive:
            cmd_parts.append("--case-sensitive")
        cmd_parts.append("--all")
        footer.append(
            f"Hidden: {report.hidden_noise_matches} Noise match(es). "
            f"Include with: {' '.join(cmd_parts)}"
        )
    if footer:
        lines.append("")
        lines.extend(footer)
    return "\n".join(lines)


def search_to_dict(report: SearchReport) -> dict[str, Any]:
    """Serialize `SearchReport` to a stable JSON-ready dictionary."""
    return {
        "query": {
            "pattern": report.pattern,
            "mode": report.mode,
            "include_noise": report.include_noise,
            "hosts": list(report.hosts),
            "side": report.side,
        },
        "matches": [
            {
                "flow_id": m.flow_id,
                "method": m.method,
                "status_code": m.status_code,
                "error_msg": m.error_msg,
                "host": m.host,
                "path": m.path,
                "is_noise": m.is_noise,
                "noise_reason": m.noise_reason,
                "side": m.side,
                "kind": m.kind,
                "locator": m.locator,
                "match_count": m.match_count,
                "match_text": m.match_text,
                "snippet": m.snippet,
            }
            for m in report.matches
        ],
        "hidden_noise_matches": report.hidden_noise_matches,
        "pagination": {
            "limit": report.limit,
            "returned": len(report.matches),
            "total": report.total_matches,
            "has_more": report.total_matches > len(report.matches),
        },
    }


# ---------------------------------------------------------------------------
# Reusable structural value-origin helpers (shared by `cookies` and `trace`)
# ---------------------------------------------------------------------------


def find_value_in_json(
    data: Any,
    target: str,
    *,
    max_hits: int = 5,
) -> list[str]:
    """Find exact structural JSON paths whose scalar value equals `target`."""
    hits: list[str] = []

    def _walk(node: Any, path: str) -> None:
        if len(hits) >= max_hits:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                key_str = str(k)
                child = f"{path}.{key_str}" if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", key_str) else f"{path}[{key_str!r}]"
                _walk(v, child)
                if len(hits) >= max_hits:
                    return
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")
                if len(hits) >= max_hits:
                    return
        elif isinstance(node, str):
            if node == target:
                hits.append(path or ".")
        elif isinstance(node, (int, float)) and not isinstance(node, bool):
            if str(node) == target:
                hits.append(path or ".")

    _walk(data, "")
    return hits


def find_value_in_artifact(
    kind: str,
    locator: str,
    decoded_text: str,
    target: str,
) -> tuple[str, str | None] | None:
    """Locate `target` inside a persisted `extracted_artifacts` JSON payload.

    Returns `(field_path, encoding_tag)` if found cleanly, or `None`.
    """
    if target not in decoded_text:
        return None
    try:
        obj = json.loads(decoded_text)
    except (json.JSONDecodeError, ValueError):
        return None

    if kind == "html_form" and isinstance(obj, dict):
        for inp in obj.get("inputs") or ():
            if not isinstance(inp, dict):
                continue
            iname = inp.get("name") or "?"
            if inp.get("value") == target:
                return f'{locator}.input[name="{iname}"]', obj.get("provenance_tag")
            dec = inp.get("decoded")
            if isinstance(dec, dict):
                sub_paths = find_value_in_json(dec.get("decoded"), target, max_hits=1)
                if sub_paths:
                    return (
                        f'{locator}.input[name="{iname}"]{dec.get("tag", "")}{sub_paths[0]}',
                        dec.get("tag"),
                    )
        return None

    if kind == "html_input" and isinstance(obj, dict):
        if obj.get("value") == target:
            return locator, None
        dec = obj.get("decoded")
        if isinstance(dec, dict):
            sub_paths = find_value_in_json(dec.get("decoded"), target, max_hits=1)
            if sub_paths:
                return f'{locator}{dec.get("tag", "")}{sub_paths[0]}', dec.get("tag")
        return None

    if kind == "js_state" and isinstance(obj, dict):
        paths = find_value_in_json(obj.get("value"), target, max_hits=1)
        if paths:
            return f"{locator}{paths[0]}", None
        dec_fields = obj.get("decoded_fields")
        if isinstance(dec_fields, dict):
            for fname, fdec in dec_fields.items():
                if isinstance(fdec, dict):
                    sub_paths = find_value_in_json(fdec.get("decoded"), target, max_hits=1)
                    if sub_paths:
                        return f"{locator}.{fname}{fdec.get('tag', '')}{sub_paths[0]}", fdec.get("tag")
        return None

    if kind == "js_redirect" and isinstance(obj, dict):
        qparams = obj.get("query_params")
        if isinstance(qparams, dict):
            for k, v in qparams.items():
                if v == target:
                    return f"{locator}?{k}", None
        if obj.get("url") == target:
            return locator, None
        return None

    if kind == "decoded_blob" and isinstance(obj, dict):
        sub_paths = find_value_in_json(obj.get("decoded"), target, max_hits=1)
        if sub_paths:
            return f"{locator}{obj.get('tag', '')}{sub_paths[0]}", obj.get("tag")
        return None

    return None


def find_prior_response_origin(
    conn: sqlite3.Connection,
    value: str,
    *,
    before_flow_id: int,
    include_noise: bool = False,
) -> ValueOrigin | None:
    """Find the earliest prior response (`flow_id < before_flow_id`) that produced `value`.

    Checks Signal responses via `search_fts` (artifacts + JSON/text bodies + WS frames),
    preferring exact structural JSON/HTML/artifact field matches to avoid prose false positives.
    """
    candidates = [value]
    if "%" in value:
        decoded_val = unquote(value)
        if decoded_val and decoded_val != value:
            candidates.append(decoded_val)

    for candidate in candidates:
        fts_q = build_fts_phrase_query(candidate, prefix_last=False)
        if not fts_q:
            continue

        clauses = [
            "search_fts MATCH ?",
            "s.flow_id < ?",
            "s.side = 'resp'",
            "s.kind IN ('body', 'artifact', 'ws')",
        ]
        params: list[Any] = [fts_q, before_flow_id]
        if not include_noise:
            clauses.append("f.is_noise = 0")

        rows = conn.execute(
            "SELECT s.flow_id, s.side, s.kind, s.locator, s.content, "
            "f.method, f.pretty_host, f.path, f.resp_content_type, f.is_noise, f.noise_reason "
            "FROM search_fts s "
            "JOIN flows f ON f.id = s.flow_id "
            "WHERE " + " AND ".join(clauses) + " "
            "ORDER BY s.flow_id ASC, "
            "CASE s.kind WHEN 'artifact' THEN 0 WHEN 'ws' THEN 1 ELSE 2 END ASC",
            params,
        ).fetchall()

        for r in rows:
            content = str(r["content"])
            if candidate not in content:
                continue
            kind = str(r["kind"])
            locator = str(r["locator"])
            flow_id = int(r["flow_id"])
            method = str(r["method"])
            host = str(r["pretty_host"])
            path = str(r["path"])
            is_noise = bool(r["is_noise"])
            noise_reason = str(r["noise_reason"]) if r["noise_reason"] is not None else None

            if kind == "artifact":
                art_kind, _, art_loc = locator.partition(":")
                found = find_value_in_artifact(art_kind, art_loc, content, candidate)
                if found is not None:
                    field_path, enc_tag = found
                    return ValueOrigin(
                        flow_id=flow_id,
                        method=method,
                        host=host,
                        path=path,
                        side="resp",
                        kind="artifact",
                        locator=locator,
                        field_path=field_path,
                        encoding_tag=enc_tag,
                        is_noise=is_noise,
                        noise_reason=noise_reason,
                    )
            elif kind == "body":
                ct = (str(r["resp_content_type"]) if r["resp_content_type"] else "").lower()
                stripped = content.lstrip()
                if "json" in ct or stripped.startswith(("{", "[")):
                    try:
                        parsed = json.loads(content)
                    except (json.JSONDecodeError, ValueError):
                        parsed = None
                    if parsed is not None:
                        paths = find_value_in_json(parsed, candidate, max_hits=1)
                        if paths:
                            return ValueOrigin(
                                flow_id=flow_id,
                                method=method,
                                host=host,
                                path=path,
                                side="resp",
                                kind="body",
                                locator="body",
                                field_path=paths[0],
                                encoding_tag=None,
                                is_noise=is_noise,
                                noise_reason=noise_reason,
                            )
                elif len(candidate) >= 12:
                    # Non-JSON text body: only match sufficiently long non-prose tokens with boundary check
                    if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(candidate)}(?![A-Za-z0-9_-])", content):
                        return ValueOrigin(
                            flow_id=flow_id,
                            method=method,
                            host=host,
                            path=path,
                            side="resp",
                            kind="body",
                            locator="body",
                            field_path="body",
                            encoding_tag=None,
                            is_noise=is_noise,
                            noise_reason=noise_reason,
                        )
            elif kind == "ws":
                try:
                    for line in content.splitlines():
                        parsed = json.loads(line)
                        paths = find_value_in_json(parsed, candidate, max_hits=1)
                        if paths:
                            return ValueOrigin(
                                flow_id=flow_id,
                                method=method,
                                host=host,
                                path=path,
                                side="resp",
                                kind="ws",
                                locator=locator,
                                field_path=f"{locator}{paths[0]}",
                                encoding_tag=None,
                                is_noise=is_noise,
                                noise_reason=noise_reason,
                            )
                except (json.JSONDecodeError, ValueError):
                    pass

    return None
