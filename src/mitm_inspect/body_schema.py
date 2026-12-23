"""Typed JSON schema tree for `mitm-inspect body --schema`.

Infers JSON types, nullability, object required/optional fields, heterogeneous
array-of-object variants (grouped by discriminator or key-set with counts),
truncated sample values, and enum candidates for low-cardinality strings.
Rendering is budget-safe and downgrades progressively like the Skeleton view.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from mitm_inspect.skeleton import (
    DISCRIMINATOR_KEYS,
    build_json_skeleton,  # noqa: F401  (kept for callers importing helpers)
    cap_string_value,
    fit_lines_preserving_ends,
)

SCHEMA_ENUM_MAX_DISTINCT = 8
SCHEMA_MAX_ARRAY_SAMPLES = 64
SCHEMA_MAX_DEPTH = 8

_DISCRIMINATOR_PRIORITY: dict[str, int] = {
    key.lower(): idx for idx, key in enumerate(DISCRIMINATOR_KEYS)
}


@dataclass
class SchemaVariant:
    """One observed object variant inside an array."""

    key_set: tuple[str, ...]
    discriminator_key: str | None
    discriminator_value: str | None
    count: int
    node: "SchemaNode"


@dataclass
class SchemaNode:
    """Internal typed schema node accumulated across observed instances."""

    types: set[str] = field(default_factory=set)
    count: int = 0
    has_sample: bool = False
    sample: Any = None
    distinct_strs: list[str] = field(default_factory=list)
    distinct_strs_overflow: bool = False
    object_count: int = 0
    fields: dict[str, "SchemaNode"] = field(default_factory=dict)
    field_counts: dict[str, int] = field(default_factory=dict)
    array_count: int = 0
    min_len: int = 0
    max_len: int = 0
    item: "SchemaNode | None" = None
    variants: list[SchemaVariant] = field(default_factory=list)
    depth_truncated: bool = False


@dataclass(frozen=True)
class _RenderProfile:
    max_depth: int
    max_fields: int
    max_variants: int
    max_enum: int
    max_sample_len: int
    show_samples: bool
    show_enums: bool
    name: str


@dataclass(frozen=True)
class BodySchemaResult:
    """Rendered typed schema text plus its JSON-ready structure."""

    text: str
    structure: dict[str, Any]
    downgraded: bool
    depth_used: int
    profile: str


def _record_scalar(node: SchemaNode, type_name: str, value: Any) -> None:
    node.types.add(type_name)
    node.count += 1
    if not node.has_sample:
        node.sample = value
        node.has_sample = True
    if isinstance(value, str):
        if len(value) <= 80 and not node.distinct_strs_overflow:
            if value not in node.distinct_strs:
                if len(node.distinct_strs) < SCHEMA_ENUM_MAX_DISTINCT:
                    node.distinct_strs.append(value)
                else:
                    node.distinct_strs_overflow = True
        else:
            node.distinct_strs_overflow = True


def _sample_indices(length: int) -> list[int]:
    if length <= SCHEMA_MAX_ARRAY_SAMPLES:
        return list(range(length))
    head = list(range(24))
    tail = list(range(length - 8, length))
    remaining = SCHEMA_MAX_ARRAY_SAMPLES - len(head) - len(tail)
    mid_step = max(1, (length - 32) // max(1, remaining))
    mid = list(range(24, length - 8, mid_step))[:remaining]
    return sorted(set(head + mid + tail))


def _choose_discriminator(dict_items: list[dict[str, Any]]) -> str | None:
    if not dict_items:
        return None
    candidate_keys: dict[str, str] = {}
    counts: dict[str, int] = {}
    for item in dict_items:
        seen: set[str] = set()
        for k, v in item.items():
            kl = str(k).lower()
            if kl not in _DISCRIMINATOR_PRIORITY or kl in seen:
                continue
            if isinstance(v, bool) or not isinstance(v, (str, int, float)):
                continue
            sv = str(v).strip()
            if not sv or len(sv) > 48 or "\n" in sv:
                continue
            seen.add(kl)
            candidate_keys.setdefault(kl, str(k))
            counts[kl] = counts.get(kl, 0) + 1
    min_needed = max(1, (len(dict_items) + 1) // 2)
    viable = [
        (_DISCRIMINATOR_PRIORITY[kl], kl) for kl, cnt in counts.items() if cnt >= min_needed
    ]
    if not viable:
        return None
    viable.sort()
    disc_key = candidate_keys[viable[0][1]]
    # Ignore a discriminator whose values are all unique while every object has
    # the same key-set (e.g. per-row `code` on a homogeneous list): key-set
    # grouping keeps those as one variant with a count.
    keysets = {tuple(sorted(str(k) for k in item.keys())) for item in dict_items}
    values = []
    for item in dict_items:
        val = _get_ci(item, disc_key)
        if isinstance(val, bool) or not isinstance(val, (str, int, float)):
            return disc_key
        values.append(str(val).strip())
    if len(keysets) == 1 and len(set(values)) == len(values) and len(values) > 1:
        return None
    return disc_key


def _get_ci(item: dict[str, Any], key: str) -> Any:
    if key in item:
        return item[key]
    low = key.lower()
    for k, v in item.items():
        if str(k).lower() == low:
            return v
    return None


def _disc_value(item: dict[str, Any], disc_key: str | None) -> tuple[str | None, str | None]:
    if disc_key is None:
        return None, None
    val = _get_ci(item, disc_key)
    if isinstance(val, bool) or not isinstance(val, (str, int, float)):
        return None, None
    sv = str(val).strip()
    if not sv or len(sv) > 48 or "\n" in sv:
        return None, None
    return disc_key, sv


def _merge_array_items(node: SchemaNode, items: list[Any], *, depth: int, max_depth: int) -> None:
    dict_items = [it for it in items if isinstance(it, dict)]
    non_dict_items = [it for it in items if not isinstance(it, dict)]

    if node.item is None:
        node.item = SchemaNode()

    for it in non_dict_items:
        _merge_value(node.item, it, depth=depth + 1, max_depth=max_depth)

    if not dict_items:
        return

    # Dict items are merged once into variant nodes; the item node only records
    # their type so nested arrays of objects do not get an exponential double walk.
    node.item.types.add("object")
    node.item.count += len(dict_items)
    node.item.object_count += len(dict_items)

    disc_key = _choose_discriminator(dict_items)
    existing: dict[tuple[str | None, str | None, tuple[str, ...]], SchemaVariant] = {}
    for v in node.variants:
        ekey = (
            (v.discriminator_key, v.discriminator_value, ())
            if v.discriminator_value is not None
            else (None, None, v.key_set)
        )
        existing[ekey] = v
    for item in dict_items:
        keyset = tuple(sorted(str(k) for k in item.keys()))
        dkey, dval = _disc_value(item, disc_key)
        gkey = (dkey, dval, ()) if dval is not None else (None, None, keyset)
        variant = existing.get(gkey)
        if variant is None:
            variant = SchemaVariant(
                key_set=keyset,
                discriminator_key=dkey,
                discriminator_value=dval,
                count=0,
                node=SchemaNode(),
            )
            existing[gkey] = variant
            node.variants.append(variant)
        elif dval is not None:
            variant.key_set = tuple(sorted(set(variant.key_set) | set(keyset)))
        variant.count += 1
        _merge_value(variant.node, item, depth=depth + 1, max_depth=max_depth)


def _merge_value(node: SchemaNode, value: Any, *, depth: int, max_depth: int) -> None:
    if depth > max_depth:
        node.depth_truncated = True
        node.types.add("truncated")
        return
    if value is None:
        node.types.add("null")
        node.count += 1
        return
    if isinstance(value, bool):
        _record_scalar(node, "bool", value)
        return
    if isinstance(value, int):
        _record_scalar(node, "int", value)
        return
    if isinstance(value, float):
        _record_scalar(node, "float", value)
        return
    if isinstance(value, str):
        _record_scalar(node, "str", value)
        return
    if isinstance(value, dict):
        node.types.add("object")
        node.count += 1
        node.object_count += 1
        for k, v in value.items():
            ks = str(k)
            child = node.fields.get(ks)
            if child is None:
                child = SchemaNode()
                node.fields[ks] = child
            node.field_counts[ks] = node.field_counts.get(ks, 0) + 1
            _merge_value(child, v, depth=depth + 1, max_depth=max_depth)
        return
    if isinstance(value, list):
        node.types.add("array")
        node.count += 1
        node.array_count += 1
        length = len(value)
        if node.array_count == 1:
            node.min_len = length
            node.max_len = length
        else:
            node.min_len = min(node.min_len, length)
            node.max_len = max(node.max_len, length)
        if length == 0:
            return
        indices = _sample_indices(length)
        sampled = [value[i] for i in indices]
        _merge_array_items(node, sampled, depth=depth, max_depth=max_depth)
        return
    node.types.add(type(value).__name__)
    node.count += 1


def _required_optional(node: SchemaNode) -> tuple[list[str], list[str]]:
    required: list[str] = []
    optional: list[str] = []
    for key in node.fields:
        if node.object_count > 0 and node.field_counts.get(key, 0) == node.object_count:
            required.append(key)
        else:
            optional.append(key)
    return required, optional


def _is_enum_candidate(node: SchemaNode) -> bool:
    return (
        "str" in node.types
        and node.count >= 2
        and bool(node.distinct_strs)
        and not node.distinct_strs_overflow
        and len(node.distinct_strs) <= SCHEMA_ENUM_MAX_DISTINCT
    )


def _format_sample(value: Any, max_len: int) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return cap_string_value(value, max_len=max_len)
    return json.dumps(value, ensure_ascii=False)[:max_len]


def _json_sample_value(value: Any, max_len: int) -> Any:
    if isinstance(value, str):
        if len(value) <= max_len and "\n" not in value and "\r" not in value:
            return value
        return value[: max(0, max_len - 3)] + "..."
    return value


def _scalar_type_str(node: SchemaNode) -> str:
    non_null = sorted(t for t in node.types if t != "null")
    if not non_null:
        return "null"
    base = " | ".join(non_null)
    if "null" in node.types:
        base += " | null"
    return base


def _render_scalar_desc(node: SchemaNode, profile: _RenderProfile) -> str:
    base = _scalar_type_str(node)
    parts = [base]
    if profile.show_samples and node.has_sample:
        parts.append(f"sample={_format_sample(node.sample, profile.max_sample_len)}")
    if profile.show_enums and _is_enum_candidate(node):
        vals = node.distinct_strs[: profile.max_enum]
        rendered_vals = [
            json.dumps(
                v if len(v) <= profile.max_sample_len else v[: profile.max_sample_len] + "...",
                ensure_ascii=False,
            )
            for v in vals
        ]
        if len(node.distinct_strs) > len(vals):
            rendered_vals.append("...")
        parts.append(f"enum=[{', '.join(rendered_vals)}]")
    return " ".join(parts)


def _render_object_lines(
    node: SchemaNode,
    profile: _RenderProfile,
    *,
    depth: int,
    indent: int,
    suffix: str,
) -> list[str]:
    pad = " " * indent
    keys = list(node.fields.keys())
    if not keys or depth >= profile.max_depth:
        tail = f" ({len(keys)} keys)" if keys else ""
        truncated = " [depth limit]" if keys and depth >= profile.max_depth else ""
        return [f"{pad}object{tail}{suffix}{truncated}"]

    lines = [f"{pad}object{suffix} {{"]
    child_pad = " " * (indent + 2)
    if len(keys) <= profile.max_fields:
        ordered: list[str | None] = list(keys)
        omitted = 0
    elif profile.max_fields <= 1:
        ordered = [keys[0], None]
        omitted = len(keys) - 1
    else:
        head_n = max(1, (profile.max_fields * 2) // 3)
        tail_n = max(1, profile.max_fields - head_n)
        ordered = list(keys[:head_n]) + [None] + list(keys[-tail_n:])
        omitted = len(keys) - head_n - tail_n
    for key in ordered:
        if key is None:
            lines.append(f"{child_pad}... (+{omitted} more keys)")
            continue
        child = node.fields[key]
        optional = "?" if node.field_counts.get(key, 0) < node.object_count else ""
        child_lines = _render_node_lines(child, profile, depth=depth + 1, indent=indent + 2)
        first = child_lines[0][indent + 2 :]
        lines.append(f"{child_pad}{key}{optional}: {first}")
        lines.extend(child_lines[1:])
    lines.append(f"{pad}}}")
    return lines


def _render_array_lines(
    node: SchemaNode,
    profile: _RenderProfile,
    *,
    depth: int,
    indent: int,
    suffix: str,
) -> list[str]:
    pad = " " * indent
    len_str = f"[{node.min_len}]" if node.min_len == node.max_len else f"[{node.min_len}..{node.max_len}]"

    if node.variants:
        item_types = sorted(t for t in (node.item.types if node.item else {"object"}) if t != "null")
        item_kind = " | ".join(item_types) if item_types else "object"
        lines = [
            f"{pad}array{len_str}{suffix} of {item_kind} variants ({len(node.variants)}):"
        ]
        if depth >= profile.max_depth:
            lines.append(f"{pad}  ... (depth limit)")
            return lines
        shown = node.variants[: profile.max_variants]
        for v in shown:
            req, opt = _required_optional(v.node)
            if v.discriminator_key is not None and v.discriminator_value is not None:
                disc = f"{v.discriminator_key}={v.discriminator_value}"
            else:
                disc = f"keys=[{', '.join(v.key_set)}]"
            keys_note = (
                f" keys=[{', '.join(v.key_set)}]"
                if v.discriminator_key is not None and v.key_set
                else ""
            )
            lines.append(
                f"{pad}  - [{disc}]{keys_note} ×{v.count} "
                f"required=[{', '.join(req)}] optional=[{', '.join(opt)}]"
            )
            variant_lines = _render_object_lines(
                v.node,
                profile,
                depth=depth + 1,
                indent=indent + 4,
                suffix="",
            )
            lines.extend(variant_lines)
        if len(node.variants) > len(shown):
            lines.append(f"{pad}  ... (+{len(node.variants) - len(shown)} more variants)")
        return lines

    if node.item is None:
        return [f"{pad}array{len_str}{suffix}"]

    item_lines = _render_node_lines(node.item, profile, depth=depth + 1, indent=indent)
    first = item_lines[0][indent:]
    combined = [f"{pad}array{len_str}{suffix} of {first}"]
    combined.extend(item_lines[1:])
    return combined


def _render_node_lines(
    node: SchemaNode, profile: _RenderProfile, *, depth: int, indent: int
) -> list[str]:
    pad = " " * indent
    non_null = sorted(t for t in node.types if t != "null")
    nullable = "null" in node.types
    suffix = " | null" if nullable and non_null else ""

    if not non_null:
        return [f"{pad}null"]
    if "truncated" in non_null and len(non_null) == 1:
        return [f"{pad}... (depth limit)"]

    if non_null == ["object"]:
        return _render_object_lines(node, profile, depth=depth, indent=indent, suffix=suffix)
    if non_null == ["array"]:
        return _render_array_lines(node, profile, depth=depth, indent=indent, suffix=suffix)
    if "object" not in non_null and "array" not in non_null:
        return [f"{pad}{_render_scalar_desc(node, profile)}"]

    # Mixed scalar/container union: show the type union and recurse into container parts.
    lines = [f"{pad}{' | '.join(non_null)}{suffix}"]
    if "object" in non_null and node.fields:
        lines.extend(
            _render_object_lines(node, profile, depth=depth, indent=indent, suffix="")
        )
    if "array" in non_null and (node.item is not None or node.variants):
        lines.extend(
            _render_array_lines(node, profile, depth=depth, indent=indent, suffix="")
        )
    return lines


def _node_to_dict(
    node: SchemaNode,
    profile: _RenderProfile,
    *,
    depth: int = 0,
) -> dict[str, Any]:
    out: dict[str, Any] = {"types": sorted(node.types), "count": node.count}
    if node.depth_truncated:
        out["depth_truncated"] = True
    if profile.show_samples and node.has_sample:
        out["sample"] = _json_sample_value(node.sample, profile.max_sample_len)
    if profile.show_enums and _is_enum_candidate(node):
        vals = node.distinct_strs[: profile.max_enum]
        out["enum"] = vals
        if len(node.distinct_strs) > len(vals):
            out["enum_overflow"] = True

    if "object" in node.types and node.fields and depth < profile.max_depth:
        req, opt = _required_optional(node)
        keys = list(node.fields.keys())
        if len(keys) > profile.max_fields:
            selected = set(keys[: max(1, profile.max_fields // 2)] + keys[-max(1, profile.max_fields // 2) :])
            omitted = [k for k in keys if k not in selected]
        else:
            selected = set(keys)
            omitted = []
        out["required"] = req
        out["optional"] = opt
        out["properties"] = {
            k: _node_to_dict(node.fields[k], profile, depth=depth + 1)
            for k in keys
            if k in selected
        }
        if omitted:
            out["omitted_properties"] = omitted
    elif "object" in node.types and node.fields:
        out["key_count"] = len(node.fields)

    if "array" in node.types:
        out["length"] = {
            "min": node.min_len,
            "max": node.max_len,
        }
        if node.variants and depth < profile.max_depth:
            variants_out: list[dict[str, Any]] = []
            shown = node.variants[: profile.max_variants]
            for v in shown:
                vreq, vopt = _required_optional(v.node)
                entry: dict[str, Any] = {
                    "key_set": list(v.key_set),
                    "count": v.count,
                    "required": vreq,
                    "optional": vopt,
                    "schema": _node_to_dict(v.node, profile, depth=depth + 1),
                }
                if v.discriminator_key is not None and v.discriminator_value is not None:
                    entry["discriminator"] = {
                        "key": v.discriminator_key,
                        "value": v.discriminator_value,
                    }
                variants_out.append(entry)
            out["variants"] = variants_out
            if len(node.variants) > len(shown):
                out["omitted_variants"] = len(node.variants) - len(shown)
            if node.item is not None:
                out["items"] = {
                    "types": sorted(node.item.types),
                    "count": node.item.count,
                }
        elif node.item is not None and depth < profile.max_depth:
            out["items"] = _node_to_dict(node.item, profile, depth=depth + 1)
        elif node.variants:
            out["variant_count"] = len(node.variants)
    return out


_PROFILES: tuple[_RenderProfile, ...] = (
    _RenderProfile(6, 40, 12, 8, 60, True, True, "full"),
    _RenderProfile(5, 30, 8, 6, 48, True, True, "compact"),
    _RenderProfile(4, 20, 6, 5, 40, True, True, "compact-2"),
    _RenderProfile(3, 14, 5, 4, 32, True, True, "compact-3"),
    _RenderProfile(3, 10, 4, 4, 24, True, False, "compact-4"),
    _RenderProfile(2, 8, 3, 3, 20, False, False, "minimal"),
    _RenderProfile(2, 6, 2, 2, 16, False, False, "minimal-2"),
    _RenderProfile(1, 4, 1, 2, 12, False, False, "minimal-3"),
)


def build_body_schema(
    value: Any,
    *,
    max_bytes: int = 4096,
    max_depth: int = SCHEMA_MAX_DEPTH,
) -> BodySchemaResult:
    """Build a typed JSON schema tree and a budget-safe text rendering."""
    root = SchemaNode()
    _merge_value(root, value, depth=0, max_depth=max_depth)

    best_text = ""
    best_index = 0
    best_profile = _PROFILES[0]
    for idx, profile in enumerate(_PROFILES):
        effective = _RenderProfile(
            max_depth=min(profile.max_depth, max_depth),
            max_fields=profile.max_fields,
            max_variants=profile.max_variants,
            max_enum=profile.max_enum,
            max_sample_len=profile.max_sample_len,
            show_samples=profile.show_samples,
            show_enums=profile.show_enums,
            name=profile.name,
        )
        candidate = "\n".join(
            _render_node_lines(root, effective, depth=0, indent=0)
        )
        best_text = candidate
        best_index = idx
        best_profile = effective
        if len(candidate.encode("utf-8")) <= max_bytes:
            break

    downgraded = best_index > 0 or root.depth_truncated
    if len(best_text.encode("utf-8")) > max_bytes and max_bytes >= 64:
        best_text = fit_lines_preserving_ends(
            best_text.splitlines(),
            max_bytes=max_bytes,
            marker="  ... (schema compacted to fit --max-bytes; pass a larger --max-bytes or --raw)",
        )
        downgraded = True
    if len(best_text.encode("utf-8")) > max_bytes:
        encoded = best_text.encode("utf-8")[: max(0, max_bytes - 3)]
        best_text = encoded.decode("utf-8", errors="ignore") + "..."
        downgraded = True

    structure = _node_to_dict(root, best_profile, depth=0)
    return BodySchemaResult(
        text=best_text,
        structure=structure,
        downgraded=downgraded,
        depth_used=best_profile.max_depth,
        profile=best_profile.name,
    )
