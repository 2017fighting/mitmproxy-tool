"""Smart JSON Skeleton, form/HTML structural Skeletons, and binary 64B preview."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl

DEFAULT_BUDGET_BYTES = 4096
DEFAULT_INLINE_BODY_LIMIT = 2048
DEFAULT_BINARY_PREVIEW_BYTES = 64

DISCRIMINATOR_KEYS: tuple[str, ...] = (
    "ancillaryType",
    "type",
    "kind",
    "code",
    "name",
    "id",
)
_DISCRIMINATOR_PRIORITY: dict[str, int] = {
    key.lower(): idx for idx, key in enumerate(DISCRIMINATOR_KEYS)
}

_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_B64URL_PART_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HTML_TAG_RE = re.compile(r"<\s*(?:!doctype|html|head|body|form|div|span|script|table|p|input)\b", re.IGNORECASE)
_HTML_FORM_RE = re.compile(r"<\s*form\b", re.IGNORECASE)
_MAX_MERGE_SAMPLES = 64


@dataclass(frozen=True)
class SkeletonResult:
    """Rendered structural Skeleton and metadata."""

    text: str
    structure: Any
    kind: str
    raw_bytes: int
    depth_used: int = 0
    node_count: int = 0
    hints: tuple[str, ...] = ()


@dataclass(frozen=True)
class BinaryPreview:
    """Safe metadata + 64-byte hex/ASCII preview for binary/opaque payloads."""

    size_bytes: int
    content_type: str | None
    magic_hint: str
    preview_bytes: int
    hex_ascii: str

    def to_text(self) -> str:
        mime_part = f"MIME: {self.content_type}" if self.content_type else "MIME: (none)"
        header = (
            f"[binary payload | {self.size_bytes:,} B | {mime_part} | magic: {self.magic_hint}]"
        )
        if not self.hex_ascii:
            return header
        return f"{header}\nHex preview (first {self.preview_bytes}B):\n{self.hex_ascii}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "size_bytes": self.size_bytes,
            "content_type": self.content_type,
            "magic_hint": self.magic_hint,
            "preview_bytes": self.preview_bytes,
            "hex_ascii": self.hex_ascii,
        }


def detect_magic_hint(data: bytes) -> str:
    """Identify common binary formats from leading magic bytes."""
    if not data:
        return "empty"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG image"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF image"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WebP image"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12]
        if brand in (b"avif", b"avis"):
            return "AVIF image"
        if brand in (b"heic", b"heix", b"mif1"):
            return "HEIF/HEIC image"
        return "ISO BMFF / MP4"
    if data.startswith(b"%PDF-"):
        return "PDF document"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP archive"
    if data.startswith(b"\x1f\x8b"):
        return "GZIP stream"
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        return "Zstandard stream"
    if data.startswith(b"\x00asm"):
        return "WebAssembly"
    if data.startswith(b"wOF2"):
        return "WOFF2 font"
    if data.startswith(b"wOFF"):
        return "WOFF font"
    if data.startswith(b"OTTO"):
        return "OpenType font"
    if data.startswith(b"\x00\x01\x00\x00"):
        return "TrueType font"
    if data.startswith(b"\x00\x00\x01\x00"):
        return "ICO icon"
    if data.startswith(b"\x7fELF"):
        return "ELF binary"
    if data.startswith(b"SQLite format 3\x00"):
        return "SQLite database"
    return "opaque binary"


def format_hex_ascii(data: bytes, max_bytes: int = DEFAULT_BINARY_PREVIEW_BYTES) -> str:
    """Render up to `max_bytes` as canonical 16-byte hex + printable ASCII rows."""
    chunk = data[:max_bytes]
    if not chunk:
        return ""
    lines: list[str] = []
    for offset in range(0, len(chunk), 16):
        row = chunk[offset : offset + 16]
        left_hex = " ".join(f"{b:02x}" for b in row[:8])
        right_hex = " ".join(f"{b:02x}" for b in row[8:])
        hex_col = f"{left_hex:<23}  {right_hex:<23}"
        ascii_col = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in row)
        lines.append(f"{offset:04x}: {hex_col}  |{ascii_col}|")
    return "\n".join(lines)


def build_binary_preview(
    data: bytes,
    content_type: str | None = None,
    *,
    preview_bytes: int = DEFAULT_BINARY_PREVIEW_BYTES,
) -> BinaryPreview:
    """Create a safe metadata + 64-byte hex/ASCII preview for binary data."""
    shown = min(len(data), preview_bytes)
    return BinaryPreview(
        size_bytes=len(data),
        content_type=content_type,
        magic_hint=detect_magic_hint(data),
        preview_bytes=shown,
        hex_ascii=format_hex_ascii(data, max_bytes=preview_bytes),
    )


def _is_jwt(value: str) -> bool:
    if len(value) < 40 or value.count(".") != 2:
        return False
    parts = value.split(".")
    if any(not p or not _B64URL_PART_RE.match(p) for p in parts):
        return False
    if len(parts[0]) < 8 or len(parts[1]) < 8:
        return False
    try:
        hdr_raw = parts[0] + "=" * (-len(parts[0]) % 4)
        decoded = base64.urlsafe_b64decode(hdr_raw.encode("ascii"))
        parsed = json.loads(decoded.decode("utf-8"))
        return isinstance(parsed, dict)
    except Exception:
        return False


def _is_base64_blob(value: str) -> bool:
    if len(value) < 64:
        return False
    if value.startswith(("http://", "https://", "/")):
        return False
    if not _B64_CHARS_RE.match(value):
        return False
    # Exclude pure decimal/word strings or simple repeated characters
    has_upper = any("A" <= c <= "Z" for c in value)
    has_lower = any("a" <= c <= "z" for c in value)
    has_digit = any("0" <= c <= "9" for c in value)
    has_b64_sym = any(c in "+/_-=" for c in value)
    if not ((has_upper and has_lower) or (has_b64_sym and (has_upper or has_lower or has_digit))):
        return False
    try:
        normalized = value.replace("-", "+").replace("_", "/")
        padded = normalized + "=" * (-len(normalized) % 4)
        base64.b64decode(padded.encode("ascii"), validate=True)
        return True
    except Exception:
        return False


def classify_string_hint(value: str) -> str | None:
    """Return a semantic placeholder hint for JWT, HTML, or long Base64 strings."""
    size_b = len(value.encode("utf-8"))
    if _is_jwt(value):
        return f"<jwt {size_b}B>"
    if size_b >= 64 and _HTML_TAG_RE.search(value[:512]):
        if _HTML_FORM_RE.search(value):
            return f"<html form {size_b}B>"
        return f"<html {size_b}B>"
    if _is_base64_blob(value):
        return f"<b64 {size_b}B>"
    return None


def cap_string_value(value: str, max_len: int = 80) -> str:
    """Format a string value safely with semantic hint or length cap."""
    hint = classify_string_hint(value)
    if hint is not None:
        return hint
    size_b = len(value.encode("utf-8"))
    if len(value) <= max_len and "\n" not in value and "\r" not in value:
        return json.dumps(value, ensure_ascii=False)
    if value.startswith(("http://", "https://")) and size_b > max_len:
        preview = value[: min(40, max(16, max_len // 2))]
        return f'"{preview}..." <url {size_b}B>'
    preview_len = min(36, max(12, max_len // 2))
    collapsed = " ".join(value[: preview_len * 2].split())[:preview_len]
    if not collapsed:
        return f"<str {size_b}B>"
    return f"{json.dumps(collapsed + '...', ensure_ascii=False)} <str {size_b}B>"


# --- Internal JSON Schema IR ---


@dataclass
class _SchemaNode:
    types: set[str] = field(default_factory=set)
    # Scalar tracking
    scalar_count: int = 0
    sample_scalar: Any = None
    has_sample_scalar: bool = False
    distinct_scalars_all_same: bool = True
    # Dict tracking
    dict_count: int = 0
    fields: dict[str, _SchemaNode] = field(default_factory=dict)
    field_counts: dict[str, int] = field(default_factory=dict)
    # List tracking
    list_count: int = 0
    list_min_len: int = 0
    list_max_len: int = 0
    element: _SchemaNode | None = None
    disc_key: str | None = None
    disc_values: list[str] = field(default_factory=list)
    disc_total_distinct: int = 0


def _count_nodes_and_merge(value: Any, node: _SchemaNode, *, depth: int = 0) -> int:
    if value is None:
        node.types.add("null")
        return 1
    if isinstance(value, bool):
        node.types.add("bool")
        _record_scalar(node, value)
        return 1
    if isinstance(value, int):
        node.types.add("int")
        _record_scalar(node, value)
        return 1
    if isinstance(value, float):
        node.types.add("float")
        _record_scalar(node, value)
        return 1
    if isinstance(value, str):
        node.types.add("str")
        _record_scalar(node, value)
        return 1
    if isinstance(value, dict):
        node.types.add("dict")
        node.dict_count += 1
        nodes = 1
        for k, v in value.items():
            key_str = str(k)
            child = node.fields.get(key_str)
            if child is None:
                child = _SchemaNode()
                node.fields[key_str] = child
            node.field_counts[key_str] = node.field_counts.get(key_str, 0) + 1
            nodes += _count_nodes_and_merge(v, child, depth=depth + 1)
        return nodes
    if isinstance(value, list):
        node.types.add("list")
        length = len(value)
        if node.list_count == 0:
            node.list_min_len = length
            node.list_max_len = length
        else:
            node.list_min_len = min(node.list_min_len, length)
            node.list_max_len = max(node.list_max_len, length)
        node.list_count += 1
        nodes = 1
        if length == 0:
            return nodes

        if node.element is None:
            node.element = _SchemaNode()

        # Scan discriminator values across ALL dict elements (cheap O(N) lookup)
        _collect_discriminators(value, node)

        # Sample representative elements for huge arrays to keep build < 20ms
        if length <= _MAX_MERGE_SAMPLES:
            sample_indices = range(length)
        else:
            head = list(range(24))
            tail = list(range(length - 8, length))
            step = max(1, (length - 32) // 32)
            mid = list(range(24, length - 8, step))[:32]
            sample_indices = sorted(set(head + mid + tail))

        for idx in sample_indices:
            nodes += _count_nodes_and_merge(value[idx], node.element, depth=depth + 1)
        if length > len(sample_indices):
            # Approximate total node count proportionally for metadata
            avg = max(1, (nodes - 1) // max(1, len(sample_indices)))
            nodes = 1 + avg * length
        return nodes

    node.types.add(type(value).__name__)
    return 1


def _record_scalar(node: _SchemaNode, value: Any) -> None:
    node.scalar_count += 1
    if not node.has_sample_scalar:
        node.sample_scalar = value
        node.has_sample_scalar = True
    elif node.distinct_scalars_all_same and node.sample_scalar != value:
        node.distinct_scalars_all_same = False


def _collect_discriminators(items: list[Any], node: _SchemaNode) -> None:
    dict_items = [item for item in items if isinstance(item, dict)]
    if not dict_items:
        return

    # Find highest-priority discriminator key present in at least half of dict items
    candidate_keys: dict[str, str] = {}  # lower -> original spelling
    key_freq: dict[str, int] = {}
    for item in dict_items:
        for k, v in item.items():
            kl = str(k).lower()
            if kl in _DISCRIMINATOR_PRIORITY and isinstance(v, (str, int, float)) and not isinstance(v, bool):
                sv = str(v).strip()
                if sv and len(sv) <= 48 and "\n" not in sv:
                    candidate_keys.setdefault(kl, str(k))
                    key_freq[kl] = key_freq.get(kl, 0) + 1

    if not candidate_keys:
        return

    min_needed = max(1, (len(dict_items) + 1) // 2)
    viable = [kl for kl, cnt in key_freq.items() if cnt >= min_needed]
    if not viable:
        return
    viable.sort(key=lambda kl: _DISCRIMINATOR_PRIORITY[kl])
    chosen_lower = viable[0]
    chosen_key = candidate_keys[chosen_lower]

    # If node already picked a discriminator from an earlier merged list, keep consistent if possible
    if node.disc_key is not None and node.disc_key.lower() != chosen_lower:
        if node.disc_key.lower() in viable:
            chosen_key = node.disc_key
            chosen_lower = chosen_key.lower()
        else:
            return

    node.disc_key = chosen_key
    seen = set(node.disc_values)
    for item in dict_items:
        val = item.get(chosen_key)
        if isinstance(val, (str, int, float)) and not isinstance(val, bool):
            sv = str(val).strip()
            if sv and len(sv) <= 48 and "\n" not in sv and sv not in seen:
                seen.add(sv)
                if len(node.disc_values) < 12:
                    node.disc_values.append(sv)
    node.disc_total_distinct = max(node.disc_total_distinct, len(seen))


def _format_scalar_node(node: _SchemaNode, *, show_sample: bool, max_str_len: int) -> str:
    non_null = sorted(t for t in node.types if t != "null")
    nullable = "null" in node.types
    if not non_null:
        return "null"

    if show_sample and node.has_sample_scalar and len(non_null) == 1:
        t = non_null[0]
        if node.scalar_count == 1 or node.distinct_scalars_all_same:
            val = node.sample_scalar
            if t == "str":
                rendered = cap_string_value(str(val), max_len=max_str_len)
            elif t == "bool":
                rendered = "true" if val else "false"
            else:
                rendered = str(val)
            return f"{rendered} | null" if nullable else rendered

    if len(non_null) == 1 and non_null[0] == "str" and node.has_sample_scalar:
        hint = classify_string_hint(str(node.sample_scalar))
        if hint is not None:
            return f"{hint} | null" if nullable else hint

    base = " | ".join(non_null)
    if nullable:
        return f"{base} | null"
    return base


def _format_list_len(node: _SchemaNode) -> str:
    if node.list_min_len == node.list_max_len:
        return f"list[{node.list_max_len}]"
    return f"list[{node.list_min_len}..{node.list_max_len}]"


def _format_discriminator_suffix(node: _SchemaNode, max_disc_values: int) -> str:
    if not node.disc_key or not node.disc_values or max_disc_values <= 0:
        return ""
    shown = node.disc_values[:max_disc_values]
    has_more = node.disc_total_distinct > len(shown)
    vals = ", ".join(shown)
    if has_more:
        vals = f"{vals}, ..."
    return f" ({node.disc_key} ∈ [{vals}])"


def _render_inline_dict(
    node: _SchemaNode,
    *,
    max_keys: int,
    show_sample: bool,
    max_str_len: int,
) -> str:
    keys = list(node.fields.keys())
    if not keys:
        return "{}"
    if len(keys) <= max_keys:
        parts = []
        for k in keys:
            opt = "?" if node.dict_count > 1 and node.field_counts.get(k, 0) < node.dict_count else ""
            child = node.fields[k]
            parts.append(f"{k}{opt}: {_render_leaf_summary(child, show_sample=show_sample, max_str_len=max_str_len)}")
        return "{ " + ", ".join(parts) + " }"

    head_n = max(1, max_keys // 2)
    tail_n = max(1, max_keys - head_n)
    head_keys = keys[:head_n]
    tail_keys = keys[-tail_n:]
    omitted = len(keys) - len(head_keys) - len(tail_keys)
    parts = [f"{k}" for k in head_keys]
    parts.append(f"...(+{omitted} keys)...")
    parts.extend(f"{k}" for k in tail_keys)
    return "{ " + ", ".join(parts) + " }"


def _render_leaf_summary(node: _SchemaNode, *, show_sample: bool, max_str_len: int) -> str:
    non_null = node.types - {"null"}
    nullable = "null" in node.types
    suffix = " | null" if nullable else ""
    if not non_null:
        return "null"
    if non_null == {"dict"}:
        n = len(node.fields)
        if n == 0:
            return "{}" + suffix
        sample_keys = list(node.fields.keys())
        if n <= 4:
            return "{" + ", ".join(sample_keys) + "}" + suffix
        return "{" + ", ".join(sample_keys[:3]) + f", ... ({n} keys)" + "}" + suffix
    if non_null == {"list"}:
        len_str = _format_list_len(node)
        disc = _format_discriminator_suffix(node, 4)
        if node.element is None:
            return len_str + suffix
        elem_non_null = node.element.types - {"null"}
        if elem_non_null == {"dict"}:
            return f"{len_str}{disc} of {{{len(node.element.fields)} keys}}" + suffix
        elem_s = _render_leaf_summary(node.element, show_sample=False, max_str_len=max_str_len)
        return f"{len_str}{disc} of {elem_s}" + suffix
    if "dict" not in non_null and "list" not in non_null:
        return _format_scalar_node(node, show_sample=show_sample, max_str_len=max_str_len)
    return " | ".join(sorted(non_null)) + suffix


def _render_node(
    node: _SchemaNode,
    *,
    indent: int,
    depth: int,
    max_depth: int,
    inline_from_depth: int,
    max_keys: int,
    max_inline_keys: int,
    max_disc_values: int,
    show_sample: bool,
    max_str_len: int,
) -> str:
    non_null = node.types - {"null"}
    nullable_suffix = " | null" if ("null" in node.types and non_null) else ""

    if not non_null:
        return "null"

    if non_null == {"dict"}:
        if not node.fields:
            return "{}" + nullable_suffix
        if depth >= max_depth:
            return _render_leaf_summary(node, show_sample=show_sample, max_str_len=max_str_len)
        if depth >= inline_from_depth:
            return (
                _render_inline_dict(
                    node,
                    max_keys=max_inline_keys,
                    show_sample=show_sample,
                    max_str_len=max_str_len,
                )
                + nullable_suffix
            )
        return (
            _render_multiline_dict(
                node,
                indent=indent,
                depth=depth,
                max_depth=max_depth,
                inline_from_depth=inline_from_depth,
                max_keys=max_keys,
                max_inline_keys=max_inline_keys,
                max_disc_values=max_disc_values,
                show_sample=show_sample,
                max_str_len=max_str_len,
            )
            + nullable_suffix
        )

    if non_null == {"list"}:
        len_str = _format_list_len(node)
        if node.list_max_len == 0 or node.element is None:
            return f"{len_str} []{nullable_suffix}"
        disc = _format_discriminator_suffix(node, max_disc_values)
        if depth >= max_depth:
            elem_summary = _render_leaf_summary(
                node.element, show_sample=False, max_str_len=max_str_len
            )
            return f"{len_str}{disc} of {elem_summary}{nullable_suffix}"
        elem_rendered = _render_node(
            node.element,
            indent=indent,
            depth=depth + 1,
            max_depth=max_depth,
            inline_from_depth=inline_from_depth,
            max_keys=max_keys,
            max_inline_keys=max_inline_keys,
            max_disc_values=max_disc_values,
            show_sample=False,
            max_str_len=max_str_len,
        )
        return f"{len_str}{disc} of {elem_rendered}{nullable_suffix}"

    if "dict" not in non_null and "list" not in non_null:
        return _format_scalar_node(node, show_sample=show_sample, max_str_len=max_str_len)

    # Mixed container/scalar union
    return " | ".join(sorted(non_null)) + nullable_suffix


def _render_multiline_dict(
    node: _SchemaNode,
    *,
    indent: int,
    depth: int,
    max_depth: int,
    inline_from_depth: int,
    max_keys: int,
    max_inline_keys: int,
    max_disc_values: int,
    show_sample: bool,
    max_str_len: int,
) -> str:
    keys = list(node.fields.keys())
    pad = " " * (indent + 2)
    close_pad = " " * indent
    lines = ["{"]

    if len(keys) <= max_keys:
        selected: list[str | None] = list(keys)
        omitted = 0
    else:
        # Preserve BOTH head keys and tail keys (never tail-truncate!)
        head_n = max(1, (max_keys * 2) // 3)
        tail_n = max(1, max_keys - head_n)
        selected = list(keys[:head_n]) + [None] + list(keys[-tail_n:])
        omitted = len(keys) - head_n - tail_n

    for k in selected:
        if k is None:
            lines.append(f"{pad}... (+{omitted} more keys; use --keys to list all)")
            continue
        opt = "?" if node.dict_count > 1 and node.field_counts.get(k, 0) < node.dict_count else ""
        child = node.fields[k]
        val_str = _render_node(
            child,
            indent=indent + 2,
            depth=depth + 1,
            max_depth=max_depth,
            inline_from_depth=inline_from_depth,
            max_keys=max_keys,
            max_inline_keys=max_inline_keys,
            max_disc_values=max_disc_values,
            show_sample=show_sample,
            max_str_len=max_str_len,
        )
        lines.append(f"{pad}{k}{opt}: {val_str}")
    lines.append(f"{close_pad}}}")
    return "\n".join(lines)


def _node_to_structure(node: _SchemaNode, *, depth: int = 0, max_depth: int = 4) -> Any:
    """Convert internal schema IR into a compact JSON-serializable structure."""
    non_null = node.types - {"null"}
    nullable = "null" in node.types
    if not non_null:
        return "null"
    if non_null == {"dict"}:
        if depth >= max_depth:
            return {"_type": "dict", "key_count": len(node.fields), "keys": list(node.fields.keys())[:20]}
        out: dict[str, Any] = {}
        for k, child in list(node.fields.items())[:50]:
            out[k] = _node_to_structure(child, depth=depth + 1, max_depth=max_depth)
        if len(node.fields) > 50:
            out["..."] = f"+{len(node.fields) - 50} more keys"
        return out
    if non_null == {"list"}:
        info: dict[str, Any] = {
            "_type": "list",
            "length": node.list_max_len if node.list_min_len == node.list_max_len else [node.list_min_len, node.list_max_len],
        }
        if node.disc_key and node.disc_values:
            info["discriminator"] = {
                "key": node.disc_key,
                "values": list(node.disc_values[:8]),
                "total_distinct": node.disc_total_distinct,
            }
        if node.element is not None and depth < max_depth:
            info["item"] = _node_to_structure(node.element, depth=depth + 1, max_depth=max_depth)
        return info
    if "dict" not in non_null and "list" not in non_null:
        return _format_scalar_node(node, show_sample=True, max_str_len=80)
    return " | ".join(sorted(non_null)) + (" | null" if nullable else "")


def build_json_skeleton(
    value: Any,
    *,
    max_bytes: int = DEFAULT_BUDGET_BYTES,
    max_depth: int = 6,
) -> SkeletonResult:
    """Build a smart, budget-safe JSON Skeleton that never tail-truncates the tree."""
    root = _SchemaNode()
    node_count = _count_nodes_and_merge(value, root)
    raw_bytes = len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    # Progressive compaction schedule: reduce depth & inline inner dicts BEFORE trimming keys.
    profiles: list[tuple[int, int, int, int, int, bool, int]] = [
        # (max_depth, inline_from, max_keys, max_inline_keys, max_disc, show_sample, max_str_len)
        (min(max_depth, 5), 5, 48, 8, 8, True, 80),
        (min(max_depth, 4), 4, 48, 8, 8, True, 80),
        (min(max_depth, 3), 3, 48, 8, 8, True, 80),
        (min(max_depth, 3), 2, 48, 6, 8, True, 80),
        (min(max_depth, 2), 2, 48, 6, 8, True, 80),
        (min(max_depth, 2), 1, 48, 5, 7, True, 64),
        (min(max_depth, 2), 1, 32, 4, 6, True, 64),
        (min(max_depth, 2), 1, 24, 3, 5, True, 56),
        (1, 1, 20, 3, 4, True, 56),
        (1, 1, 12, 2, 3, False, 40),
        (1, 1, 6, 2, 2, False, 32),
        (1, 1, 4, 1, 2, False, 24),
    ]

    best_text = ""
    best_depth = 1
    for m_depth, inline_d, m_keys, m_in_keys, m_disc, show_samp, m_str in profiles:
        candidate = _render_node(
            root,
            indent=0,
            depth=0,
            max_depth=m_depth,
            inline_from_depth=inline_d,
            max_keys=m_keys,
            max_inline_keys=m_in_keys,
            max_disc_values=m_disc,
            show_sample=show_samp,
            max_str_len=m_str,
        )
        best_text = candidate
        best_depth = m_depth
        if len(candidate.encode("utf-8")) <= max_bytes:
            break

    # Absolute last-resort guarantee if max_bytes is tiny (e.g., < 200B): keep head + tail lines
    if len(best_text.encode("utf-8")) > max_bytes and max_bytes >= 64:
        lines = best_text.splitlines()
        if len(lines) > 3:
            kept_head = [lines[0]]
            kept_tail = [lines[-1]]
            marker = "  ... (budget limit reached; pass --max-bytes or --keys)"
            # Greedily add head + tail lines alternately
            lo, hi = 1, len(lines) - 2
            while lo <= hi:
                cand_lines = kept_head + [lines[lo]] + [marker] + kept_tail
                if len("\n".join(cand_lines).encode("utf-8")) <= max_bytes:
                    kept_head.append(lines[lo])
                    lo += 1
                else:
                    break
                if lo <= hi:
                    cand_lines = kept_head + [marker, lines[hi]] + kept_tail
                    if len("\n".join(cand_lines).encode("utf-8")) <= max_bytes:
                        kept_tail.insert(0, lines[hi])
                        hi -= 1
                    else:
                        break
            best_text = "\n".join(kept_head + [marker] + kept_tail)
        if len(best_text.encode("utf-8")) > max_bytes:
            encoded = best_text.encode("utf-8")[: max(0, max_bytes - 3)]
            best_text = encoded.decode("utf-8", errors="ignore") + "..."

    return SkeletonResult(
        text=best_text,
        structure=_node_to_structure(root, max_depth=min(best_depth + 1, 4)),
        kind="json",
        raw_bytes=raw_bytes,
        depth_used=best_depth,
        node_count=node_count,
    )


# --- Form & HTML Structural Skeletons ---


def _extract_multipart_boundary(content_type: str | None, text: str) -> str | None:
    if content_type:
        m = re.search(r'boundary=(?:"([^"]+)"|([^\s;]+))', content_type, re.IGNORECASE)
        if m:
            return m.group(1) or m.group(2)
    first_line = text.splitlines()[0].strip() if text else ""
    if first_line.startswith("--") and len(first_line) > 2:
        return first_line[2:]
    return None


def build_form_skeleton(
    text: str,
    content_type: str | None,
    *,
    max_bytes: int = DEFAULT_BUDGET_BYTES,
) -> SkeletonResult:
    """Build a compact structural Skeleton for form-urlencoded or multipart/form-data."""
    raw_bytes = len(text.encode("utf-8"))
    ct_lower = (content_type or "").lower()

    fields_info: list[dict[str, Any]] = []
    if "multipart/form-data" in ct_lower:
        boundary = _extract_multipart_boundary(content_type, text)
        if boundary:
            parts = text.split(f"--{boundary}")
            for part in parts:
                stripped = part.strip()
                if not stripped or stripped == "--":
                    continue
                if "\r\n\r\n" in part:
                    hdr_blk, body_blk = part.split("\r\n\r\n", 1)
                elif "\n\n" in part:
                    hdr_blk, body_blk = part.split("\n\n", 1)
                else:
                    continue
                body_blk = body_blk.rstrip("\r\n")
                name_m = re.search(r'name="([^"]*)"', hdr_blk)
                fname_m = re.search(r'filename="([^"]*)"', hdr_blk)
                part_ct_m = re.search(r"content-type:\s*([^\r\n]+)", hdr_blk, re.IGNORECASE)
                fields_info.append(
                    {
                        "name": name_m.group(1) if name_m else "<unnamed>",
                        "filename": fname_m.group(1) if fname_m else None,
                        "content_type": part_ct_m.group(1).strip() if part_ct_m else None,
                        "size_bytes": len(body_blk.encode("utf-8")),
                        "preview": cap_string_value(body_blk, max_len=64),
                    }
                )
        kind = "multipart"
    else:
        for k, v in parse_qsl(text, keep_blank_values=True):
            fields_info.append(
                {
                    "name": k,
                    "size_bytes": len(v.encode("utf-8")),
                    "preview": cap_string_value(v, max_len=64),
                }
            )
        kind = "form"

    lines = [f"[{kind} skeleton | {len(fields_info)} fields | {raw_bytes:,} B]"]
    for item in fields_info:
        extra = ""
        if item.get("filename"):
            extra += f" filename={item['filename']!r}"
        if item.get("content_type"):
            extra += f" ({item['content_type']})"
        size_suffix = "" if item["preview"].endswith("B>") else f" ({item['size_bytes']}B)"
        lines.append(f"  {item['name']}{extra}: {item['preview']}{size_suffix}")

    rendered = _fit_lines_preserving_ends(lines, max_bytes=max_bytes)
    return SkeletonResult(
        text=rendered,
        structure={"kind": kind, "field_count": len(fields_info), "fields": fields_info},
        kind=kind,
        raw_bytes=raw_bytes,
    )


class _HtmlSkeletonParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.title_parts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None
        self.total_inputs = 0
        self.hidden_inputs = 0
        self.scripts_total = 0
        self.scripts_external = 0
        self.scripts_inline = 0
        self.scripts_inline_bytes = 0
        self.templates_count = 0
        self.templates_bytes = 0
        self._in_script_kind: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "title":
            self.in_title = True
        elif t == "form":
            form_info: dict[str, Any] = {
                "id": attr_map.get("id") or attr_map.get("name") or None,
                "method": (attr_map.get("method") or "GET").upper(),
                "action": attr_map.get("action") or "",
                "inputs": 0,
                "hidden_inputs": 0,
            }
            self.forms.append(form_info)
            self._current_form = form_info
        elif t == "input":
            self.total_inputs += 1
            is_hidden = attr_map.get("type", "").lower() == "hidden"
            if is_hidden:
                self.hidden_inputs += 1
            if self._current_form is not None:
                self._current_form["inputs"] += 1
                if is_hidden:
                    self._current_form["hidden_inputs"] += 1
        elif t == "script":
            self.scripts_total += 1
            stype = attr_map.get("type", "").lower().strip()
            if stype == "text/x-template":
                self.templates_count += 1
                self._in_script_kind = "template"
            elif attr_map.get("src"):
                self.scripts_external += 1
                self._in_script_kind = None
            else:
                self.scripts_inline += 1
                self._in_script_kind = "inline"

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "form":
            self._current_form = None
        elif t == "script":
            self._in_script_kind = None

    def handle_data(self, data: str) -> None:
        if self.in_title and len("".join(self.title_parts)) < 120:
            self.title_parts.append(data)
        elif self._in_script_kind == "template":
            self.templates_bytes += len(data.encode("utf-8"))
        elif self._in_script_kind == "inline":
            self.scripts_inline_bytes += len(data.encode("utf-8"))


def build_html_skeleton(
    text: str,
    *,
    max_bytes: int = DEFAULT_BUDGET_BYTES,
) -> SkeletonResult:
    """Build a compact structural Skeleton for an HTML document or fragment."""
    raw_bytes = len(text.encode("utf-8"))
    parser = _HtmlSkeletonParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        pass

    title = " ".join("".join(parser.title_parts).split())[:100]
    lines = [f"[HTML skeleton | {raw_bytes:,} B]"]
    if title:
        lines.append(f"  title: {title}")
    lines.append(
        f"  forms: {len(parser.forms)} | inputs: {parser.total_inputs} "
        f"(hidden: {parser.hidden_inputs})"
    )
    script_summary = (
        f"  scripts: {parser.scripts_total} "
        f"(inline: {parser.scripts_inline} [{parser.scripts_inline_bytes:,}B], "
        f"external: {parser.scripts_external}"
    )
    if parser.templates_count > 0:
        pct = (parser.templates_bytes / raw_bytes * 100.0) if raw_bytes else 0.0
        script_summary += (
            f", text/x-template: {parser.templates_count} "
            f"[{parser.templates_bytes:,}B / {pct:.1f}%]"
        )
    script_summary += ")"
    lines.append(script_summary)

    for idx, form in enumerate(parser.forms[:6]):
        ident = f" id/name={form['id']!r}" if form["id"] else ""
        action = form["action"]
        if len(action) > 72:
            action = action[:69] + "..."
        lines.append(
            f"  form[{idx}]: {form['method']} {action or '(no action)'}{ident} "
            f"(inputs={form['inputs']}, hidden={form['hidden_inputs']})"
        )
    if len(parser.forms) > 6:
        lines.append(f"  ... (+{len(parser.forms) - 6} more forms)")

    rendered = _fit_lines_preserving_ends(lines, max_bytes=max_bytes)
    structure = {
        "title": title or None,
        "size_bytes": raw_bytes,
        "forms": parser.forms[:12],
        "total_inputs": parser.total_inputs,
        "hidden_inputs": parser.hidden_inputs,
        "scripts": {
            "total": parser.scripts_total,
            "inline": parser.scripts_inline,
            "inline_bytes": parser.scripts_inline_bytes,
            "external": parser.scripts_external,
            "x_template_count": parser.templates_count,
            "x_template_bytes": parser.templates_bytes,
        },
    }
    return SkeletonResult(
        text=rendered,
        structure=structure,
        kind="html",
        raw_bytes=raw_bytes,
    )


def _fit_lines_preserving_ends(lines: list[str], *, max_bytes: int) -> str:
    full = "\n".join(lines)
    if len(full.encode("utf-8")) <= max_bytes:
        return full
    if len(lines) <= 2:
        encoded = full.encode("utf-8")[: max(0, max_bytes - 3)]
        return encoded.decode("utf-8", errors="ignore") + "..."

    kept_head = [lines[0]]
    kept_tail = [lines[-1]]
    marker = "  ... (omitted to fit budget)"
    lo, hi = 1, len(lines) - 2
    while lo <= hi:
        cand = "\n".join(kept_head + [lines[lo], marker] + kept_tail)
        if len(cand.encode("utf-8")) <= max_bytes:
            kept_head.append(lines[lo])
            lo += 1
        else:
            break
        if lo <= hi:
            cand = "\n".join(kept_head + [marker, lines[hi]] + kept_tail)
            if len(cand.encode("utf-8")) <= max_bytes:
                kept_tail.insert(0, lines[hi])
                hi -= 1
            else:
                break
    return "\n".join(kept_head + [marker] + kept_tail)
