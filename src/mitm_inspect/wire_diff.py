"""Request-wire diff/compare (`mitm-inspect diff`).

Compares two Flows (same or different Captures) per wire section:
headers, cookies, query parameters, and request body. Body comparison is
structural for JSON and form payloads (missing/extra keys, type changes,
array length changes, sample value changes) and detects encoding-assumption
mismatches such as padded vs unpadded Base64url.
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import json
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl

from mitm_inspect.auto_decode import decode_multipart_bytes
from mitm_inspect.errors import UsageError
from mitm_inspect.inspect_flow import FlowInfo, load_flow_info
from mitm_inspect.schema import read_body

_MAX_DISPLAY_CHARS = 260
_MASK = "***"
_MASK_ALL = "*"
_JSON_VALUE_PREVIEW_BYTES = 400

_DYNAMIC_KEY_TOKENS = frozenset(
    {
        "id",
        "uuid",
        "guid",
        "token",
        "session",
        "nonce",
        "ts",
        "timestamp",
        "time",
        "date",
        "datetime",
        "sign",
        "signature",
        "hash",
        "rand",
        "random",
        "trace",
        "requestid",
        "transaction",
        "paymentid",
        "card",
        "cardnumber",
        "pan",
        "cvv",
        "auth",
        "authorization",
        "secret",
        "otp",
        "pnr",
        "key",
        "apikey",
    }
)
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_EPOCH_RE = re.compile(r"^\d{10,13}$")
_B64_BODY_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")


@dataclass(frozen=True)
class DiffOptions:
    """Options for a request-wire diff."""

    ignore_values: tuple[str, ...] = ()
    mask_fields: tuple[str, ...] = ()
    mask_all: bool = False
    same_capture: bool = False


@dataclass(frozen=True)
class DiffSide:
    """One Flow endpoint metadata snapshot."""

    capture: str
    flow_id: int
    method: str
    url: str
    host: str
    path: str
    status_code: int | None
    error_msg: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "capture": self.capture,
            "flow_id": self.flow_id,
            "method": self.method,
            "url": self.url,
            "host": self.host,
            "path": self.path,
            "status": self.status_code,
            "error": self.error_msg,
        }


@dataclass
class DiffReport:
    """Structured result of a request-wire diff."""

    left: DiffSide
    right: DiffSide
    same_capture: bool
    headers: dict[str, Any]
    cookies: dict[str, Any]
    query: dict[str, Any]
    body: dict[str, Any]
    semantic_changes: list[dict[str, Any]] = field(default_factory=list)
    dynamic_changes: list[dict[str, Any]] = field(default_factory=list)
    ignored_fields: list[str] = field(default_factory=list)
    masked_fields: list[str] = field(default_factory=list)

    @property
    def has_differences(self) -> bool:
        if self.semantic_changes or self.dynamic_changes:
            return True
        for section in (self.headers, self.cookies, self.query, self.body):
            for key in ("missing", "extra", "changed", "type_changes", "ordering_changes"):
                if section.get(key):
                    return True
        return False


class _CompareContext:
    def __init__(self, options: DiffOptions) -> None:
        self.options = options
        self.ignored_fields: set[str] = set()
        self.masked_fields: set[str] = set()
        self.semantic_changes: list[dict[str, Any]] = []
        self.dynamic_changes: list[dict[str, Any]] = []

    def matches_ignore(self, section: str, path: str, leaf: str) -> bool:
        return _matches_patterns(self.options.ignore_values, section, path, leaf)

    def mask_decision(
        self,
        section: str,
        path: str,
        leaf: str,
        left: Any = None,
        right: Any = None,
    ) -> bool:
        if _matches_patterns(self.options.mask_fields, section, path, leaf):
            return True
        if not self.options.mask_all:
            return False
        return _is_dynamic_field(leaf, left, right)


def _camel_tokens(name: str) -> list[str]:
    spaced = _CAMEL_BOUNDARY_RE.sub("_", name)
    tokens = [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]
    low = name.lower()
    if len(low) > 3 and low.endswith("id") and "id" not in tokens:
        tokens.append("id")
    return tokens


def _is_dynamic_key(name: str) -> bool:
    tokens = _camel_tokens(name)
    if any(t in _DYNAMIC_KEY_TOKENS for t in tokens):
        return True
    low = name.lower()
    if low.endswith("id") and low not in {"paid", "valid", "void", "grid", "humid", "rapid"}:
        return True
    return False


def _looks_dynamic_value(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip()
    if not s or len(s) < 8:
        return False
    if s.count(".") == 2 and all(re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", p or "") for p in s.split(".")):
        if len(s) >= 24:
            return True
    if _UUID_RE.match(s) or _HEX_TOKEN_RE.match(s) or _EPOCH_RE.match(s):
        return True
    # Long mixed-content token (base64url/opaque session token)
    if len(s) >= 16 and not any(ch.isspace() for ch in s):
        classes = sum(
            [
                any(ch.islower() for ch in s),
                any(ch.isupper() for ch in s),
                any(ch.isdigit() for ch in s),
                1 if any(ch in "-_+/=" for ch in s) else 0,
            ]
        )
        if classes >= 2:
            return True
    return False


def _is_dynamic_field(name: str, left: Any, right: Any) -> bool:
    if _is_dynamic_key(name):
        return True
    return _looks_dynamic_value(left) or _looks_dynamic_value(right)


def _normalize_field_pattern(pattern: str) -> str:
    return pattern.strip().lower().lstrip(".")


def _field_candidates(section: str, path: str, leaf: str) -> list[str]:
    path_no_dot = path.lstrip(".")
    leaf_norm = leaf.strip().lower()
    candidates = {path_no_dot.lower(), leaf_norm}
    if section:
        section_aliases = {section.lower()}
        if section == "headers":
            section_aliases.add("header")
        elif section == "cookies":
            section_aliases.add("cookie")
        for alias in section_aliases:
            candidates.add(f"{alias}.{path_no_dot.lower()}" if path_no_dot else alias)
            if leaf_norm:
                candidates.add(f"{alias}.{leaf_norm}")
    return [c for c in candidates if c and c != "."]


def _matches_patterns(patterns: tuple[str, ...], section: str, path: str, leaf: str) -> bool:
    if not patterns:
        return False
    candidates = _field_candidates(section, path, leaf)
    for raw in patterns:
        for piece in str(raw).split(","):
            pat = _normalize_field_pattern(piece)
            if not pat:
                continue
            for cand in candidates:
                if pat == cand or fnmatch.fnmatchcase(cand, pat):
                    return True
    return False


def _leaf_name_for_json_path(path: str) -> str:
    if not path or path == ".":
        return ""
    tail = path.rsplit(".", 1)[-1]
    tail = tail.split("[", 1)[0]
    return tail


def _display_scalar(value: Any) -> Any:
    if isinstance(value, str) and len(value) > _MAX_DISPLAY_CHARS:
        return value[: _MAX_DISPLAY_CHARS - 3] + "..."
    return value


def _display_value(value: Any) -> Any:
    try:
        rendered = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return _display_scalar(value)
    if len(rendered.encode("utf-8")) > _JSON_VALUE_PREVIEW_BYTES:
        return rendered[: _JSON_VALUE_PREVIEW_BYTES - 3] + "..."
    return value


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _b64_decode_style(raw: str) -> dict[str, Any] | None:
    """Classify a Base64/Base64url string and return decoded bytes + style."""
    s = raw.strip()
    if len(s) < 8 or not _B64_BODY_RE.fullmatch(s):
        return None
    if "=" in s and not re.fullmatch(r"[A-Za-z0-9+/_-]+={1,2}", s):
        return None
    body = s.rstrip("=")
    if not body:
        return None
    has_url = "-" in body or "_" in body
    has_std = "+" in body or "/" in body
    if has_url and has_std:
        return None
    padded = "=" in s
    pad_needed = (-len(body)) % 4
    candidate = body + "=" * pad_needed
    try:
        if has_std:
            decoded = base64.b64decode(candidate.encode("ascii"), validate=True)
        else:
            decoded = base64.urlsafe_b64decode(candidate.encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    if not decoded:
        return None
    # Require decoded bytes to look like text/JSON so ordinary words/tokens do not classify.
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any((ord(ch) < 0x20 and ch not in "\t\r\n") or ord(ch) == 0x7F for ch in text[:512]):
        return None
    if has_url:
        alphabet = "base64url"
    elif has_std:
        alphabet = "base64"
    else:
        alphabet = "base64/base64url"
    return {
        "alphabet": alphabet,
        "padding": "padded" if padded else "unpadded",
        "decoded_bytes": decoded,
        "decoded_text": text,
    }


def _encoding_mismatch(left: Any, right: Any) -> dict[str, Any] | None:
    if not isinstance(left, str) or not isinstance(right, str):
        return None
    if left == right:
        return None
    lstyle = _b64_decode_style(left)
    rstyle = _b64_decode_style(right)
    if lstyle is None or rstyle is None:
        return None
    if lstyle["decoded_bytes"] != rstyle["decoded_bytes"]:
        return None
    l_label = f"{lstyle['padding']} {lstyle['alphabet']}"
    r_label = f"{rstyle['padding']} {rstyle['alphabet']}"
    if l_label == r_label:
        return None
    return {
        "left_encoding": l_label,
        "right_encoding": r_label,
        "same_decoded_payload": True,
    }


def _mask_mapping_value(value: Any) -> Any:
    if isinstance(value, list):
        return [_MASK for _ in value]
    return _MASK


def _compare_mapping(
    left: dict[str, list[str]],
    right: dict[str, list[str]],
    *,
    section: str,
    ctx: _CompareContext,
    path_prefix: str = "",
    report_key: str = "name",
) -> dict[str, Any]:
    missing: list[dict[str, Any]] = []
    extra: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    encoding_mismatches: list[dict[str, Any]] = []

    left_names = list(left.keys())
    right_names = list(right.keys())
    all_names = list(left_names) + [n for n in right_names if n not in left]

    for name in all_names:
        path = f"{path_prefix}{name}" if path_prefix else name
        reported = path if path_prefix else name
        ignored = ctx.matches_ignore(section, path, name)
        if ignored:
            ctx.ignored_fields.add(f"{section}:{path}")

        in_left = name in left
        in_right = name in right
        if in_left and not in_right:
            val = left[name][0] if len(left[name]) == 1 else left[name]
            masked = ctx.mask_decision(section, path, name, val, None)
            if masked:
                ctx.masked_fields.add(f"{section}:{path}")
            missing.append(
                {
                    report_key: reported,
                    "left": _mask_mapping_value(val) if masked else _display_value(val),
                }
            )
            continue
        if in_right and not in_left:
            val = right[name][0] if len(right[name]) == 1 else right[name]
            masked = ctx.mask_decision(section, path, name, None, val)
            if masked:
                ctx.masked_fields.add(f"{section}:{path}")
            extra.append(
                {
                    report_key: reported,
                    "right": _mask_mapping_value(val) if masked else _display_value(val),
                }
            )
            continue

        lvals = left[name]
        rvals = right[name]
        if lvals == rvals:
            continue
        lval: Any = lvals[0] if len(lvals) == 1 else lvals
        rval: Any = rvals[0] if len(rvals) == 1 else rvals
        masked = ctx.mask_decision(section, path, name, lval, rval)
        if ignored or masked:
            if masked:
                ctx.masked_fields.add(f"{section}:{path}")
            continue
        mismatch = _encoding_mismatch(lval, rval) if isinstance(lval, str) and isinstance(rval, str) else None
        if mismatch is None and (isinstance(lval, list) or isinstance(rval, list)):
            # Try first element for multi-valued params/headers.
            if isinstance(lval, list) and isinstance(rval, list) and len(lval) == len(rval):
                elem_mismatch = _encoding_mismatch(lval[0], rval[0]) if lval else None
                if elem_mismatch is not None:
                    mismatch = elem_mismatch
        leaf = name
        dynamic = (not mismatch) and ctx.options.same_capture and _is_dynamic_field(leaf, lval, rval)
        entry: dict[str, Any] = {
            report_key: reported,
            "left": _display_value(lval),
            "right": _display_value(rval),
            "dynamic": bool(dynamic),
        }
        if mismatch is not None:
            entry["encoding_mismatch"] = mismatch
            encoding_mismatches.append({report_key: reported, **mismatch})
            ctx.semantic_changes.append({"section": section, report_key: reported, **mismatch})
        elif dynamic:
            ctx.dynamic_changes.append(
                {"section": section, report_key: reported, "left": entry["left"], "right": entry["right"]}
            )
        else:
            ctx.semantic_changes.append(
                {
                    "section": section,
                    report_key: reported,
                    "left": entry["left"],
                    "right": entry["right"],
                }
            )
        changed.append(entry)

    return {
        "identical": not (missing or extra or changed),
        "missing": missing,
        "extra": extra,
        "changed": changed,
        "encoding_mismatches": encoding_mismatches,
    }


def _diff_json_values(
    left: Any,
    right: Any,
    *,
    path: str,
    ctx: _CompareContext,
    out: dict[str, Any],
) -> None:
    ltype = _json_type(left)
    rtype = _json_type(right)
    if ltype != rtype:
        masked = ctx.mask_decision(
            "body", path, _leaf_name_for_json_path(path), left, right
        )
        if ctx.matches_ignore("body", path, _leaf_name_for_json_path(path)):
            ctx.ignored_fields.add(f"body:{path}")
            return
        if masked:
            ctx.masked_fields.add(f"body:{path}")
            lshow: Any = _MASK
            rshow: Any = _MASK
        else:
            lshow = _display_value(left)
            rshow = _display_value(right)
        entry = {
            "path": path or ".",
            "left_type": ltype,
            "right_type": rtype,
            "left": lshow,
            "right": rshow,
        }
        out["type_changes"].append(entry)
        if not ctx.matches_ignore("body", path, _leaf_name_for_json_path(path)) and not masked:
            ctx.semantic_changes.append({"section": "body", **entry})
        return

    if ltype == "object":
        lkeys = list(left.keys())
        rkeys = list(right.keys())
        if lkeys != rkeys and set(lkeys) == set(rkeys):
            out["ordering_changes"].append(
                {"path": path or ".", "left_order": lkeys, "right_order": rkeys}
            )
        for key in lkeys:
            if key not in right:
                child = f"{path}.{key}" if path else f".{key}"
                name = str(key)
                ignored = ctx.matches_ignore("body", child, name)
                masked = ctx.mask_decision("body", child, name, left[key], None)
                if ignored:
                    ctx.ignored_fields.add(f"body:{child}")
                    continue
                if masked:
                    ctx.masked_fields.add(f"body:{child}")
                val = _MASK if masked else _display_value(left[key])
                out["missing"].append({"path": child, "left": val})
                continue
            child = f"{path}.{key}" if path else f".{key}"
            _diff_json_values(left[key], right[key], path=child, ctx=ctx, out=out)
        for key in rkeys:
            if key not in left:
                child = f"{path}.{key}" if path else f".{key}"
                name = str(key)
                ignored = ctx.matches_ignore("body", child, name)
                masked = ctx.mask_decision("body", child, name, None, right[key])
                if ignored:
                    ctx.ignored_fields.add(f"body:{child}")
                    continue
                if masked:
                    ctx.masked_fields.add(f"body:{child}")
                val = _MASK if masked else _display_value(right[key])
                out["extra"].append({"path": child, "right": val})
        return

    if ltype == "array":
        common = min(len(left), len(right))
        for idx in range(common):
            _diff_json_values(
                left[idx], right[idx], path=f"{path}[{idx}]", ctx=ctx, out=out
            )
        for idx in range(common, len(left)):
            child = f"{path}[{idx}]"
            ignored = ctx.matches_ignore("body", child, _leaf_name_for_json_path(child))
            masked = ctx.mask_decision(
                "body", child, _leaf_name_for_json_path(child), left[idx], None
            )
            if ignored:
                ctx.ignored_fields.add(f"body:{child}")
                continue
            if masked:
                ctx.masked_fields.add(f"body:{child}")
            out["missing"].append(
                {"path": child, "left": _MASK if masked else _display_value(left[idx])}
            )
        for idx in range(common, len(right)):
            child = f"{path}[{idx}]"
            ignored = ctx.matches_ignore("body", child, _leaf_name_for_json_path(child))
            masked = ctx.mask_decision(
                "body", child, _leaf_name_for_json_path(child), None, right[idx]
            )
            if ignored:
                ctx.ignored_fields.add(f"body:{child}")
                continue
            if masked:
                ctx.masked_fields.add(f"body:{child}")
            out["extra"].append(
                {"path": child, "right": _MASK if masked else _display_value(right[idx])}
            )
        return

    # Scalar leaf
    if left == right:
        return
    leaf = _leaf_name_for_json_path(path)
    ignored = ctx.matches_ignore("body", path, leaf)
    masked = ctx.mask_decision("body", path, leaf, left, right)
    if ignored:
        ctx.ignored_fields.add(f"body:{path}")
        return
    if masked:
        ctx.masked_fields.add(f"body:{path}")
        return
    mismatch = _encoding_mismatch(left, right)
    dynamic = (mismatch is None) and ctx.options.same_capture and _is_dynamic_field(leaf, left, right)
    entry: dict[str, Any] = {
        "path": path or ".",
        "left": _display_value(left),
        "right": _display_value(right),
        "left_type": ltype,
        "right_type": rtype,
        "dynamic": bool(dynamic),
    }
    if mismatch is not None:
        entry["encoding_mismatch"] = mismatch
        out["encoding_mismatches"].append({"path": path or ".", **mismatch})
        ctx.semantic_changes.append(
            {"section": "body", "path": path or ".", "kind": "encoding_mismatch", **mismatch}
        )
    elif dynamic:
        ctx.dynamic_changes.append(
            {
                "section": "body",
                "path": path or ".",
                "left": entry["left"],
                "right": entry["right"],
            }
        )
    else:
        ctx.semantic_changes.append(
            {
                "section": "body",
                "path": path or ".",
                "left": entry["left"],
                "right": entry["right"],
            }
        )
    out["changed"].append(entry)


def _load_request_headers(conn: sqlite3.Connection, flow_id: int) -> tuple[dict[str, list[str]], list[str]]:
    """Return request headers grouped case-insensitively, excluding `Cookie`."""
    rows = conn.execute(
        "SELECT name, value FROM headers WHERE flow_id = ? AND side = 'req' ORDER BY rowid",
        (flow_id,),
    ).fetchall()
    grouped: dict[str, list[str]] = {}
    display_names: dict[str, str] = {}
    cookie_headers: list[str] = []
    order: list[str] = []
    for row in rows:
        name = str(row["name"])
        value = str(row["value"])
        low = name.lower()
        if low == "cookie":
            cookie_headers.append(value)
            continue
        if low not in grouped:
            grouped[low] = []
            display_names[low] = name
            order.append(low)
        grouped[low].append(value)
    ordered = {display_names[low]: grouped[low] for low in order}
    return ordered, cookie_headers


def _parse_cookie_headers(cookie_headers: list[str]) -> dict[str, list[str]]:
    cookies: dict[str, list[str]] = {}
    for header in cookie_headers:
        for piece in header.split(";"):
            item = piece.strip()
            if not item:
                continue
            if "=" in item:
                name, value = item.split("=", 1)
            else:
                name, value = item, ""
            name = name.strip()
            if not name:
                continue
            cookies.setdefault(name, []).append(value.strip())
    return cookies


def _parse_query_map(query: str) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for key, value in parse_qsl(query, keep_blank_values=True):
        grouped.setdefault(key, []).append(value)
    return grouped


def _parse_request_body(flow: FlowInfo, body_bytes: bytes | None) -> tuple[str, Any]:
    if not body_bytes:
        return "empty", None
    ct = (flow.req_content_type or "").lower()
    text: str | None = None
    try:
        text = body_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    if "multipart/form-data" in ct:
        fields = decode_multipart_bytes(body_bytes, flow.req_content_type)
        grouped: dict[str, list[str]] = {}
        for f in fields:
            grouped.setdefault(f.name, []).append(f.value)
        return "form(multipart)", grouped

    if text is not None:
        stripped = text.strip()
        if "json" in ct or (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                return "json", json.loads(stripped)
            except (json.JSONDecodeError, ValueError):
                pass
        if "x-www-form-urlencoded" in ct:
            grouped = {}
            for key, value in parse_qsl(text, keep_blank_values=True):
                grouped.setdefault(key, []).append(value)
            return "form(urlencoded)", grouped
        # Whole-body encoded JSON (plain base64/base64url payload)
        style = _b64_decode_style(stripped)
        if style is not None:
            try:
                parsed = json.loads(style["decoded_text"])
            except (json.JSONDecodeError, ValueError):
                parsed = None
            if parsed is not None:
                return f"encoded_json({style['padding']} {style['alphabet']})", parsed
        return "text", text

    return "binary", body_bytes


def _body_byte_summary(data: bytes | None) -> dict[str, Any] | None:
    if data is None:
        return None
    if len(data) <= 64:
        try:
            text = data.decode("utf-8")
            if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
                return {"size": len(data), "text": text}
        except UnicodeDecodeError:
            pass
    return {"size": len(data), "hex_prefix": data[:32].hex()}


def _compare_bodies(
    left_bytes: bytes | None,
    right_bytes: bytes | None,
    left_flow: FlowInfo,
    right_flow: FlowInfo,
    *,
    ctx: _CompareContext,
) -> dict[str, Any]:
    lfmt, lval = _parse_request_body(left_flow, left_bytes)
    rfmt, rval = _parse_request_body(right_flow, right_bytes)
    out: dict[str, Any] = {
        "identical": False,
        "format": {"left": lfmt, "right": rfmt},
        "missing": [],
        "extra": [],
        "changed": [],
        "type_changes": [],
        "ordering_changes": [],
        "encoding_mismatches": [],
    }

    if lfmt == "empty" and rfmt == "empty":
        out["identical"] = True
        return out
    if lfmt == "empty":
        out["extra"].append({"path": ".", "right": _display_value(rval)})
        ctx.semantic_changes.append({"section": "body", "path": ".", "right": _display_value(rval), "kind": "added_body"})
        return out
    if rfmt == "empty":
        out["missing"].append({"path": ".", "left": _display_value(lval)})
        ctx.semantic_changes.append({"section": "body", "path": ".", "left": _display_value(lval), "kind": "removed_body"})
        return out

    if lfmt.startswith("encoded_json") and rfmt.startswith("encoded_json"):
        # Compare decoded JSON structurally; also surface encoding style mismatch at root.
        mismatch = _encoding_mismatch(
            left_bytes.decode("utf-8", errors="replace") if left_bytes else "",
            right_bytes.decode("utf-8", errors="replace") if right_bytes else "",
        )
        if mismatch is not None:
            out["encoding_mismatches"].append({"path": ".", **mismatch})
            ctx.semantic_changes.append(
                {"section": "body", "path": ".", "kind": "encoding_mismatch", **mismatch}
            )
        _diff_json_values(lval, rval, path="", ctx=ctx, out=out)
        out["identical"] = not any(
            out[k]
            for k in ("missing", "extra", "changed", "type_changes", "ordering_changes", "encoding_mismatches")
        )
        return out

    if lfmt == "json" and rfmt == "json":
        _diff_json_values(lval, rval, path="", ctx=ctx, out=out)
    elif lfmt.startswith("form") and rfmt.startswith("form"):
        mapping_diff = _compare_mapping(
            lval, rval, section="body", ctx=ctx, path_prefix=".", report_key="path"
        )
        for key in ("missing", "extra", "changed", "encoding_mismatches"):
            out[key] = mapping_diff[key]
        # Form missing/extra entries should be flagged as semantic body changes.
        for entry in out["missing"]:
            ctx.semantic_changes.append({"section": "body", "path": entry["path"], "left": entry.get("left"), "kind": "missing_form_field"})
        for entry in out["extra"]:
            ctx.semantic_changes.append({"section": "body", "path": entry["path"], "right": entry.get("right"), "kind": "extra_form_field"})
    elif lfmt == "text" and rfmt == "text" and lval == rval:
        out["identical"] = True
        return out
    else:
        if left_bytes == right_bytes:
            out["identical"] = True
            return out
        masked = ctx.options.mask_all
        out["changed"].append(
            {
                "path": ".",
                "left": _MASK if masked else _body_byte_summary(left_bytes),
                "right": _MASK if masked else _body_byte_summary(right_bytes),
                "left_type": lfmt,
                "right_type": rfmt,
                "dynamic": False,
            }
        )
        if not masked:
            ctx.semantic_changes.append(
                {
                    "section": "body",
                    "path": ".",
                    "left": _body_byte_summary(left_bytes),
                    "right": _body_byte_summary(right_bytes),
                }
            )
        out["identical"] = False
        return out

    out["identical"] = not any(
        out[k]
        for k in ("missing", "extra", "changed", "type_changes", "ordering_changes", "encoding_mismatches")
    )
    return out


def query_diff(
    conn_a: sqlite3.Connection,
    flow_id_a: int,
    conn_b: sqlite3.Connection,
    flow_id_b: int,
    *,
    capture_a: str,
    capture_b: str,
    options: DiffOptions,
) -> DiffReport:
    """Compare two Flows' request wires section by section."""
    flow_a = load_flow_info(conn_a, flow_id_a)
    flow_b = load_flow_info(conn_b, flow_id_b)
    ctx = _CompareContext(options)

    left_side = DiffSide(
        capture=capture_a,
        flow_id=flow_a.id,
        method=flow_a.method,
        url=flow_a.pretty_url,
        host=flow_a.pretty_host,
        path=flow_a.path,
        status_code=flow_a.status_code,
        error_msg=flow_a.error_msg,
    )
    right_side = DiffSide(
        capture=capture_b,
        flow_id=flow_b.id,
        method=flow_b.method,
        url=flow_b.pretty_url,
        host=flow_b.pretty_host,
        path=flow_b.path,
        status_code=flow_b.status_code,
        error_msg=flow_b.error_msg,
    )

    for key, lval, rval in (
        ("method", flow_a.method, flow_b.method),
        ("host", flow_a.pretty_host, flow_b.pretty_host),
        ("path", flow_a.path, flow_b.path),
        ("status", flow_a.status_code, flow_b.status_code),
        ("error", flow_a.error_msg, flow_b.error_msg),
    ):
        if lval != rval:
            ctx.semantic_changes.append(
                {"section": "flow", "field": key, "left": lval, "right": rval}
            )

    left_headers, left_cookie_headers = _load_request_headers(conn_a, flow_a.id)
    right_headers, right_cookie_headers = _load_request_headers(conn_b, flow_b.id)
    headers_diff = _compare_mapping(left_headers, right_headers, section="headers", ctx=ctx)

    cookies_diff = _compare_mapping(
        _parse_cookie_headers(left_cookie_headers),
        _parse_cookie_headers(right_cookie_headers),
        section="cookies",
        ctx=ctx,
    )

    query_diff = _compare_mapping(
        _parse_query_map(flow_a.query),
        _parse_query_map(flow_b.query),
        section="query",
        ctx=ctx,
    )

    left_body = read_body(conn_a, flow_a.id, "req")
    right_body = read_body(conn_b, flow_b.id, "req")
    body_diff = _compare_bodies(
        left_body.data if left_body is not None and left_body.size_dec > 0 else None,
        right_body.data if right_body is not None and right_body.size_dec > 0 else None,
        flow_a,
        flow_b,
        ctx=ctx,
    )

    return DiffReport(
        left=left_side,
        right=right_side,
        same_capture=options.same_capture,
        headers=headers_diff,
        cookies=cookies_diff,
        query=query_diff,
        body=body_diff,
        semantic_changes=ctx.semantic_changes,
        dynamic_changes=ctx.dynamic_changes,
        ignored_fields=sorted(ctx.ignored_fields),
        masked_fields=sorted(ctx.masked_fields),
    )


def diff_to_dict(report: DiffReport) -> dict[str, Any]:
    """Serialize a `DiffReport` into the `--json` shape."""
    return {
        "left": report.left.to_dict(),
        "right": report.right.to_dict(),
        "same_capture": report.same_capture,
        "has_differences": report.has_differences,
        "semantic_changes": report.semantic_changes,
        "dynamic_changes": report.dynamic_changes,
        "ignored_fields": report.ignored_fields,
        "masked_fields": report.masked_fields,
        "sections": {
            "headers": report.headers,
            "cookies": report.cookies,
            "query": report.query,
            "body": report.body,
        },
    }


def _fmt_value(value: Any) -> str:
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _render_mapping_section(section: str, data: dict[str, Any], key: str = "name") -> list[str]:
    lines: list[str] = []
    for entry in data.get("missing", []):
        lines.append(f"  - missing {section[:-1] if section.endswith('s') else section} {entry[key]!r}: {_fmt_value(entry.get('left'))}")
    for entry in data.get("extra", []):
        lines.append(f"  + extra {section[:-1] if section.endswith('s') else section} {entry[key]!r}: {_fmt_value(entry.get('right'))}")
    for entry in data.get("changed", []):
        mismatch = entry.get("encoding_mismatch")
        tag = " [dynamic]" if entry.get("dynamic") else ""
        if mismatch:
            tag += f" [encoding: {mismatch['left_encoding']} -> {mismatch['right_encoding']}, same decoded payload]"
        lines.append(
            f"  ~ {entry[key]!r}{tag}: {_fmt_value(entry.get('left'))} -> {_fmt_value(entry.get('right'))}"
        )
    return lines


def _render_body_section(data: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for entry in data.get("missing", []):
        lines.append(f"  - missing {entry['path']}: {_fmt_value(entry.get('left'))}")
    for entry in data.get("extra", []):
        lines.append(f"  + extra {entry['path']}: {_fmt_value(entry.get('right'))}")
    for entry in data.get("type_changes", []):
        lines.append(
            f"  ! type {entry['path']}: {entry['left_type']} -> {entry['right_type']} "
            f"({_fmt_value(entry.get('left'))} -> {_fmt_value(entry.get('right'))})"
        )
    for entry in data.get("changed", []):
        mismatch = entry.get("encoding_mismatch")
        tag = " [dynamic]" if entry.get("dynamic") else ""
        if mismatch:
            tag += (
                f" [encoding: {mismatch['left_encoding']} -> {mismatch['right_encoding']}"
                ", same decoded payload]"
            )
        lines.append(
            f"  ~ {entry['path']}{tag}: {_fmt_value(entry.get('left'))} -> {_fmt_value(entry.get('right'))}"
        )
    for entry in data.get("ordering_changes", []):
        lines.append(
            f"  ~ order {entry['path']}: {entry.get('left_order')} -> {entry.get('right_order')}"
        )
    return lines


def format_diff_text(report: DiffReport) -> str:
    """Render a `DiffReport` as a readable per-section plain-text report."""
    lines = [
        f"Diff: {report.left.capture} #{report.left.flow_id} vs "
        f"{report.right.capture} #{report.right.flow_id}"
        + (" (same capture: dynamic values normalized)" if report.same_capture else "")
    ]
    ls = report.left.status_code if report.left.status_code is not None else ("ERR" if report.left.error_msg else "-")
    rs = report.right.status_code if report.right.status_code is not None else ("ERR" if report.right.error_msg else "-")
    lines.append(f"  left:  {report.left.method} {report.left.url} -> {ls}")
    lines.append(f"  right: {report.right.method} {report.right.url} -> {rs}")

    if report.semantic_changes:
        lines.append("")
        lines.append("SEMANTIC CHANGES:")
        for ch in report.semantic_changes:
            if ch.get("section") == "flow":
                field = ch["field"]
                lines.append(f"  ~ {field}: {_fmt_value(ch.get('left'))} -> {_fmt_value(ch.get('right'))}")
            elif ch.get("kind") == "encoding_mismatch":
                loc = ch.get("path", ch.get("name", "?"))
                lines.append(
                    f"  ! encoding {loc}: {ch['left_encoding']} -> {ch['right_encoding']} "
                    "(same decoded payload)"
                )
            else:
                loc = ch.get("path", ch.get("name", "?"))
                lines.append(
                    f"  ~ {loc}: {_fmt_value(ch.get('left'))} -> {_fmt_value(ch.get('right'))}"
                )

    if report.dynamic_changes:
        lines.append("")
        lines.append("DYNAMIC VALUE DIFFERENCES (normalized for same-capture comparison):")
        for ch in report.dynamic_changes:
            loc = ch.get("path", ch.get("name", "?"))
            lines.append(
                f"  ~ {loc}: {_fmt_value(ch.get('left'))} -> {_fmt_value(ch.get('right'))}"
            )

    for title, section, data, key in (
        ("HEADERS", "headers", report.headers, "name"),
        ("COOKIES", "cookies", report.cookies, "name"),
        ("QUERY", "query", report.query, "name"),
    ):
        lines.append("")
        if data.get("identical"):
            lines.append(f"{title}: identical")
            continue
        lines.append(f"{title}:")
        lines.extend(_render_mapping_section(section, data, key=key))

    lines.append("")
    if report.body.get("identical"):
        lines.append("BODY: identical")
    else:
        fmt = report.body.get("format") or {}
        lines.append(f"BODY ({fmt.get('left')} vs {fmt.get('right')}):")
        lines.extend(_render_body_section(report.body))

    if report.ignored_fields:
        lines.append("")
        lines.append("Ignored fields: " + ", ".join(report.ignored_fields))
    if report.masked_fields:
        lines.append("")
        lines.append("Masked fields: " + ", ".join(report.masked_fields))
    if not report.has_differences:
        lines.append("")
        lines.append("No differences.")
    return "\n".join(lines)
