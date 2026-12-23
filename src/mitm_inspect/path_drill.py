"""Dot, bracket, and slice path drilling for JSON payloads."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from mitm_inspect.errors import PathResolutionError


@dataclass(frozen=True)
class KeyToken:
    """Object key lookup (`.foo` or `["foo.bar"]`)."""

    key: str


@dataclass(frozen=True)
class IndexToken:
    """List index lookup (`[0]`, `[-1]`)."""

    index: int


@dataclass(frozen=True)
class SliceToken:
    """List slice lookup (`[0:3]`, `[:2]`, `[1:]`, `[0:6:2]`)."""

    start: int | None
    stop: int | None
    step: int | None


PathToken = KeyToken | IndexToken | SliceToken


def _parse_int_opt(raw: str, full_expr: str) -> int | None:
    stripped = raw.strip()
    if not stripped:
        return None
    try:
        return int(stripped)
    except ValueError as exc:
        raise PathResolutionError(
            f"Invalid integer {raw!r} in path expression {full_expr!r}"
        ) from exc


def parse_path(expr: str) -> list[PathToken]:
    """Parse a dot/bracket/slice JSON path expression into tokens."""
    s = expr.strip()
    if not s or s == ".":
        return []

    tokens: list[PathToken] = []
    pos = 0
    n = len(s)

    while pos < n:
        ch = s[pos]
        if ch == ".":
            pos += 1
            if pos >= n:
                raise PathResolutionError(f"Trailing '.' in path expression {expr!r}")
            if s[pos] in ".[":
                raise PathResolutionError(
                    f"Unexpected '{s[pos]}' after '.' at position {pos} in {expr!r}"
                )
            start = pos
            while pos < n and s[pos] not in ".[":
                pos += 1
            key = s[start:pos]
            tokens.append(KeyToken(key=key))
            continue

        if ch == "[":
            pos += 1
            if pos >= n:
                raise PathResolutionError(f"Unclosed '[' in path expression {expr!r}")
            if s[pos] in ('"', "'"):
                quote = s[pos]
                pos += 1
                buf: list[str] = []
                closed = False
                while pos < n:
                    c = s[pos]
                    if c == "\\" and pos + 1 < n:
                        buf.append(s[pos + 1])
                        pos += 2
                        continue
                    if c == quote:
                        pos += 1
                        closed = True
                        break
                    buf.append(c)
                    pos += 1
                if not closed or pos >= n or s[pos] != "]":
                    raise PathResolutionError(
                        f"Malformed quoted key bracket in path expression {expr!r}"
                    )
                pos += 1  # consume ']'
                tokens.append(KeyToken(key="".join(buf)))
                continue

            close = s.find("]", pos)
            if close == -1:
                raise PathResolutionError(f"Unclosed '[' in path expression {expr!r}")
            inner = s[pos:close].strip()
            pos = close + 1
            if not inner:
                raise PathResolutionError(f"Empty '[]' bracket in path expression {expr!r}")
            if ":" in inner:
                parts = inner.split(":")
                if len(parts) > 3:
                    raise PathResolutionError(
                        f"Invalid slice '[{inner}]' in path expression {expr!r}"
                    )
                start_i = _parse_int_opt(parts[0], expr)
                stop_i = _parse_int_opt(parts[1], expr)
                step_i = _parse_int_opt(parts[2], expr) if len(parts) == 3 else None
                if step_i == 0:
                    raise PathResolutionError(
                        f"Slice step cannot be 0 in path expression {expr!r}"
                    )
                tokens.append(SliceToken(start=start_i, stop=stop_i, step=step_i))
            else:
                idx = _parse_int_opt(inner, expr)
                assert idx is not None
                tokens.append(IndexToken(index=idx))
            continue

        # Leading bare key without '.' (e.g., `data.sessionId`)
        if not tokens:
            start = pos
            while pos < n and s[pos] not in ".[":
                pos += 1
            tokens.append(KeyToken(key=s[start:pos]))
            continue

        raise PathResolutionError(
            f"Unexpected character '{ch}' at position {pos} in path expression {expr!r}"
        )

    return tokens


def format_path_prefix(expr: str | None) -> str:
    """Normalize a path prefix for constructing runnable drill hints."""
    if not expr or expr.strip() in ("", "."):
        return ""
    cleaned = expr.strip()
    if cleaned.startswith((".", "[")):
        return cleaned
    return f".{cleaned}"


def resolve_path(data: Any, expr: str) -> Any:
    """Resolve a dot/bracket/slice path expression against a decoded JSON structure."""
    tokens = parse_path(expr)
    current = data
    traversed = ""

    for tok in tokens:
        if isinstance(tok, KeyToken):
            if not isinstance(current, dict):
                at = traversed or "<root>"
                raise PathResolutionError(
                    f"Cannot access key {tok.key!r} at {at}: value is {type(current).__name__}, not a dict/object"
                )
            if tok.key not in current:
                at = traversed or "<root>"
                avail = list(current.keys())[:10]
                more = f", ... (+{len(current) - 10} more)" if len(current) > 10 else ""
                raise PathResolutionError(
                    f"Key {tok.key!r} not found at {at}. Available keys: {avail}{more}"
                )
            current = current[tok.key]
            if "." in tok.key or " " in tok.key or "[" in tok.key:
                traversed += f'["{tok.key}"]'
            else:
                traversed += f".{tok.key}"
        elif isinstance(tok, IndexToken):
            if not isinstance(current, list):
                at = traversed or "<root>"
                raise PathResolutionError(
                    f"Cannot index [{tok.index}] at {at}: value is {type(current).__name__}, not a list"
                )
            if tok.index < -len(current) or tok.index >= len(current):
                at = traversed or "<root>"
                raise PathResolutionError(
                    f"Index [{tok.index}] out of range at {at} (list length is {len(current)})"
                )
            current = current[tok.index]
            traversed += f"[{tok.index}]"
        elif isinstance(tok, SliceToken):
            if not isinstance(current, list):
                at = traversed or "<root>"
                raise PathResolutionError(
                    f"Cannot slice at {at}: value is {type(current).__name__}, not a list"
                )
            current = current[slice(tok.start, tok.stop, tok.step)]
            traversed += f"[{'' if tok.start is None else tok.start}:{'' if tok.stop is None else tok.stop}]"

    return current
