"""Structured HTML extraction (<form>, hidden inputs, 4 targeted <script> patterns).

Uses Python stdlib `html.parser` (resilient to missing attribute whitespace)
and regex + balanced-brace extraction (no full JS AST parser).
Zero `mitmproxy` import so cache-hit queries stay fast.
"""

from __future__ import annotations

import html as html_stdlib
import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from mitm_inspect.auto_decode import DecodedBlob, decode_url_components, decode_value
from mitm_inspect.skeleton import build_json_skeleton

OVERSIZED_JS_BYTES = 2048

_SCRIPT_BLOCK_RE = re.compile(
    r"<script\b([^>]*)>(.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)
_FORM_BLOCK_RE = re.compile(
    r"<form\b[^>]*>.*?</form>",
    re.IGNORECASE | re.DOTALL,
)
_INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_TITLE_TAG_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(
    r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?"""
)
_SCALAR_LITERAL_RE = re.compile(r"(true|false|-?\d+(?:\.\d+)?)\b\s*(?:[;\n\r]|$)")

# Pattern 2: global state assignments
_GLOBAL_ASSIGN_RE = re.compile(
    r"(?:^|[;\n\r{}()]\s*)"
    r"((?:window|self|globalThis)\.[A-Za-z_$][\w$]*)\s*=\s*",
    re.MULTILINE,
)
_TOP_DECL_OBJ_RE = re.compile(
    r"(?:^|[;\n\r]\s*)(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*(?=[{\[])",
    re.MULTILINE,
)

# Pattern 3: function-call hydration objects
_HYDRATION_CALL_RE = re.compile(
    r"\b((?:(?:window|self|globalThis)\.[A-Za-z_$][\w$]*)"
    r"|(?:(?:[A-Za-z_$][\w$]*\.)?(?:hydrate[A-Za-z0-9_$]*|init[A-Za-z0-9_$]*|"
    r"bootstrap[A-Za-z0-9_$]*|mount[A-Za-z0-9_$]*|setup[A-Za-z0-9_$]*|"
    r"configure[A-Za-z0-9_$]*|render[A-Za-z0-9_$]*|createApp|start[A-Za-z0-9_$]*)))\s*\(\s*(?=\{)",
)
_IGNORED_CALL_NAMES = frozenset(
    {
        "fetch",
        "window.fetch",
        "self.fetch",
        "globalThis.fetch",
        "addEventListener",
        "window.addEventListener",
        "removeEventListener",
        "window.removeEventListener",
        "postMessage",
        "window.postMessage",
        "open",
        "window.open",
        "setTimeout",
        "window.setTimeout",
        "setInterval",
        "window.setInterval",
        "requestAnimationFrame",
        "window.requestAnimationFrame",
        "push",
        "defineProperty",
    }
)
_IGNORED_GLOBAL_PROPS = frozenset(
    {
        "onload",
        "onerror",
        "onbeforeunload",
        "onunload",
        "onresize",
        "onscroll",
        "onmessage",
        "onclick",
        "location",
        "document",
        "name",
    }
)

# Pattern 4: explicit JS redirects
_JS_REDIRECT_RE = re.compile(
    r"\b((?:(?:window|document|top|parent|self)\.)?location"
    r"(?:\.(?:href|replace|assign))?)\s*(?:=\s*|\(\s*)(['\"`])",
)

# Auto-submit detection inside inline scripts
_FORM_SUBMIT_ID_RE = re.compile(
    r"""getElementById\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\.submit\s*\(""",
    re.IGNORECASE,
)
_FORM_SUBMIT_NAME_RE = re.compile(
    r"""(?:document\.forms\s*\[\s*['"]([^'"]+)['"]\s*\]|document\.([A-Za-z_$][\w$]*))\s*\.submit\s*\(""",
    re.IGNORECASE,
)
_FORM_SUBMIT_GENERIC_RE = re.compile(
    r"""(?:document\.forms\s*\[\s*0\s*\]|querySelector\s*\(\s*['"]form[^'"]*['"]\s*\))\s*\.submit\s*\(""",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class HtmlInput:
    """One `<input>` element extracted from an HTML form or fragment."""

    name: str
    input_type: str
    value: str
    raw_bytes: int
    is_hidden: bool
    decoded: DecodedBlob | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "type": self.input_type,
            "value": self.value,
            "raw_bytes": self.raw_bytes,
            "is_hidden": self.is_hidden,
        }
        if self.decoded is not None:
            out["decoded"] = self.decoded.to_dict()
        return out


@dataclass(frozen=True)
class HtmlForm:
    """One `<form>` element extracted from HTML or HTML-in-JSON."""

    action: str
    method: str
    id: str | None
    name: str | None
    inputs: tuple[HtmlInput, ...]
    auto_submit: bool = False
    is_self_post: bool = False
    source_path: str | None = None
    provenance_tag: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "action": self.action,
            "method": self.method,
            "id": self.id,
            "name": self.name,
            "auto_submit": self.auto_submit,
            "is_self_post": self.is_self_post,
            "inputs": [inp.to_dict() for inp in self.inputs],
        }
        if self.source_path is not None:
            out["source_path"] = self.source_path
        if self.provenance_tag is not None:
            out["provenance_tag"] = self.provenance_tag
        return out


@dataclass(frozen=True)
class JsStateItem:
    """One extracted JS state object/scalar from patterns 1, 2, or 3."""

    pattern: str  # "json_script" | "global_state" | "hydration_call"
    name: str
    raw_bytes: int
    value: Any
    oversized: bool = False
    skeleton_text: str | None = None
    decoded_fields: dict[str, DecodedBlob] = field(default_factory=dict)

    def to_dict(self, *, include_raw_if_oversized: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "pattern": self.pattern,
            "name": self.name,
            "raw_bytes": self.raw_bytes,
            "oversized": self.oversized,
        }
        if self.oversized and self.skeleton_text is not None and not include_raw_if_oversized:
            out["skeleton_text"] = self.skeleton_text
        else:
            out["value"] = self.value
            if self.skeleton_text is not None:
                out["skeleton_text"] = self.skeleton_text
        if self.decoded_fields:
            out["decoded_fields"] = {k: v.to_dict() for k, v in self.decoded_fields.items()}
        return out


@dataclass(frozen=True)
class JsRedirect:
    """One explicit JS redirect extracted from pattern 4 (`location.href` / `replace` / `assign`)."""

    expression: str
    url: str
    query_params: dict[str, str]
    decoded_params: dict[str, DecodedBlob] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "expression": self.expression,
            "url": self.url,
            "query_params": dict(self.query_params),
        }
        if self.decoded_params:
            out["decoded_params"] = {k: v.to_dict() for k, v in self.decoded_params.items()}
        return out


@dataclass(frozen=True)
class HtmlExtractionResult:
    """Structured extraction result for an HTML document or fragment."""

    title: str | None
    raw_bytes: int
    forms: tuple[HtmlForm, ...]
    standalone_inputs: tuple[HtmlInput, ...]
    js_states: tuple[JsStateItem, ...]
    js_redirects: tuple[JsRedirect, ...]
    skipped_templates_count: int
    skipped_templates_bytes: int
    skipped_templates_ratio: float
    scripts_total: int
    scripts_inline: int
    scripts_external: int

    @property
    def has_artifacts(self) -> bool:
        return bool(self.forms or self.standalone_inputs or self.js_states or self.js_redirects)

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "raw_bytes": self.raw_bytes,
            "forms": [f.to_dict() for f in self.forms],
            "standalone_inputs": [i.to_dict() for i in self.standalone_inputs],
            "js_states": [s.to_dict() for s in self.js_states],
            "js_redirects": [r.to_dict() for r in self.js_redirects],
            "skipped_templates": {
                "count": self.skipped_templates_count,
                "bytes": self.skipped_templates_bytes,
                "ratio": round(self.skipped_templates_ratio, 4),
            },
            "scripts": {
                "total": self.scripts_total,
                "inline": self.scripts_inline,
                "external": self.scripts_external,
            },
        }


@dataclass(frozen=True)
class EmbeddedHtmlResult:
    """HTML extraction result for an HTML fragment embedded inside a JSON string field."""

    json_path: str
    provenance_tag: str
    raw_bytes: int
    extraction: HtmlExtractionResult


# --- HTML Parser ---


class _RawFormBuilder:
    def __init__(self, action: str, method: str, form_id: str | None, form_name: str | None) -> None:
        self.action = action
        self.method = method
        self.id = form_id
        self.name = form_name
        self.inputs: list[HtmlInput] = []


_HTML_CANDIDATE_RE = re.compile(
    r"<\s*(?:!doctype\s+html|html\b|form\b|input\b|script\b)",
    re.IGNORECASE,
)


def _parse_tag_attrs(raw_attrs: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in _ATTR_RE.finditer(raw_attrs):
        key = m.group(1).lower()
        val = m.group(2) if m.group(2) is not None else (
            m.group(3) if m.group(3) is not None else (m.group(4) or "")
        )
        attrs[key] = html_stdlib.unescape(val)
    return attrs


class _FormInputParser(HTMLParser):
    """Focused `html.parser` parser for `<form>` and `<input>` elements (resilient to missing whitespace)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[_RawFormBuilder] = []
        self._current_form: _RawFormBuilder | None = None
        self.standalone_inputs: list[HtmlInput] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "form":
            attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
            fb = _RawFormBuilder(
                action=attr_map.get("action", ""),
                method=(attr_map.get("method") or "GET").upper(),
                form_id=attr_map.get("id") or None,
                form_name=attr_map.get("name") or None,
            )
            self.forms.append(fb)
            self._current_form = fb
        elif t == "input":
            attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
            name = attr_map.get("name") or attr_map.get("id") or ""
            itype = (attr_map.get("type") or "text").lower()
            value = attr_map.get("value", "")
            raw_b = len(value.encode("utf-8"))
            is_hidden = itype == "hidden"
            decoded = decode_value(value) if value else None
            inp = HtmlInput(
                name=name,
                input_type=itype,
                value=value,
                raw_bytes=raw_b,
                is_hidden=is_hidden,
                decoded=decoded,
            )
            if self._current_form is not None:
                self._current_form.inputs.append(inp)
            elif is_hidden or name:
                self.standalone_inputs.append(inp)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current_form = None


# --- Balanced-brace & lightweight JS literal parsing ---


def _extract_balanced(text: str, start_idx: int) -> tuple[str, int] | None:
    """Extract balanced `{...}` or `[...]` from `text` starting at `start_idx`."""
    n = len(text)
    if start_idx >= n or text[start_idx] not in "{[":
        return None
    open_ch = text[start_idx]
    close_ch = "}" if open_ch == "{" else "]"
    depth = 0
    i = start_idx
    in_quote: str | None = None

    while i < n:
        ch = text[i]
        if in_quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue

        # Skip JS comments
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                nl = text.find("\n", i + 2)
                i = n if nl == -1 else nl + 1
                continue
            if nxt == "*":
                end_c = text.find("*/", i + 2)
                i = n if end_c == -1 else end_c + 2
                continue

        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[start_idx : i + 1], i + 1
        i += 1
    return None


def _extract_js_quoted_string(text: str, quote_idx: int) -> tuple[str, int] | None:
    """Extract a JS single-, double-, or backtick-quoted string literal."""
    n = len(text)
    if quote_idx >= n or text[quote_idx] not in ("'", '"', "`"):
        return None
    quote = text[quote_idx]
    i = quote_idx + 1
    chars: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "n":
                chars.append("\n")
            elif nxt == "r":
                chars.append("\r")
            elif nxt == "t":
                chars.append("\t")
            elif nxt in ("'", '"', "`", "\\", "/"):
                chars.append(nxt)
            elif nxt == "u" and i + 5 < n:
                hex_part = text[i + 2 : i + 6]
                try:
                    chars.append(chr(int(hex_part, 16)))
                    i += 6
                    continue
                except ValueError:
                    chars.append(nxt)
            else:
                chars.append(nxt)
            i += 2
            continue
        if ch == quote:
            return "".join(chars), i + 1
        chars.append(ch)
        i += 1
    return None


def _js_literal_to_json(raw: str) -> str:
    """Convert a JS object/array literal (unquoted keys, single quotes, trailing commas) to JSON."""
    out: list[str] = []
    n = len(raw)
    i = 0

    while i < n:
        ch = raw[i]

        # Skip whitespace
        if ch in " \t\r\n":
            out.append(ch)
            i += 1
            continue

        # Skip comments
        if ch == "/" and i + 1 < n:
            if raw[i + 1] == "/":
                nl = raw.find("\n", i + 2)
                i = n if nl == -1 else nl + 1
                continue
            if raw[i + 1] == "*":
                end_c = raw.find("*/", i + 2)
                i = n if end_c == -1 else end_c + 2
                continue

        # Double-quoted string: copy verbatim (converting invalid JS escapes like \')
        if ch == '"':
            j = i + 1
            buf = ['"']
            while j < n:
                c = raw[j]
                if c == "\\" and j + 1 < n:
                    nxt = raw[j + 1]
                    if nxt in ('"', "\\", "/", "b", "f", "n", "r", "t", "u"):
                        buf.append("\\" + nxt)
                    else:
                        buf.append(nxt)
                    j += 2
                    continue
                if c == '"':
                    buf.append('"')
                    j += 1
                    break
                buf.append(c)
                j += 1
            out.append("".join(buf))
            i = j
            continue

        # Single-quoted or backtick string -> JSON double-quoted string
        if ch in ("'", "`"):
            res = _extract_js_quoted_string(raw, i)
            if res is None:
                return raw
            val, next_i = res
            out.append(json.dumps(val, ensure_ascii=False))
            i = next_i
            continue

        # Unquoted identifier: could be object key (followed by `:`), or `true`/`false`/`null`/`undefined`
        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (raw[j].isalnum() or raw[j] in ("_", "$")):
                j += 1
            ident = raw[i:j]
            k = j
            while k < n and raw[k] in " \t\r\n":
                k += 1
            if k < n and raw[k] == ":":
                out.append(json.dumps(ident))
            elif ident == "undefined":
                out.append("null")
            else:
                out.append(ident)
            i = j
            continue

        # Comma: drop trailing commas before `}` or `]` outside strings/comments
        if ch == ",":
            j = i + 1
            while j < n:
                c = raw[j]
                if c in " \t\r\n":
                    j += 1
                    continue
                if c == "/" and j + 1 < n:
                    if raw[j + 1] == "/":
                        nl = raw.find("\n", j + 2)
                        j = n if nl == -1 else nl + 1
                        continue
                    if raw[j + 1] == "*":
                        end_c = raw.find("*/", j + 2)
                        j = n if end_c == -1 else end_c + 2
                        continue
                break
            if j < n and raw[j] in "}]":
                i += 1
                continue

        out.append(ch)
        i += 1

    return "".join(out)


_JSON_DECODER = json.JSONDecoder()


def _parse_js_object_or_array(raw: str) -> tuple[bool, Any]:
    """Parse a JSON or JS object/array literal safely without `eval`."""
    try:
        return True, json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        converted = _js_literal_to_json(raw)
        return True, json.loads(converted)
    except (json.JSONDecodeError, ValueError):
        return False, None


def _extract_object_or_array_at(script_body: str, pos: int) -> tuple[bool, Any, str] | None:
    """Fast C-accelerated JSON `raw_decode` first, fallback to balanced JS-literal parser."""
    try:
        parsed, end_idx = _JSON_DECODER.raw_decode(script_body, pos)
        if isinstance(parsed, (dict, list)):
            return True, parsed, script_body[pos:end_idx]
    except (json.JSONDecodeError, ValueError):
        pass

    bal = _extract_balanced(script_body, pos)
    if bal is None:
        return None
    raw_lit, _ = bal
    ok, parsed = _parse_js_object_or_array(raw_lit)
    if not ok:
        return None
    return True, parsed, raw_lit


def _scan_decoded_fields(value: Any, *, prefix: str = "", depth: int = 0, limit: int = 32) -> dict[str, DecodedBlob]:
    """Walk an extracted JS dict/list and auto-decode any Base64/JWT/gzip/URL string fields."""
    found: dict[str, DecodedBlob] = {}

    def _walk(obj: Any, path: str, d: int) -> None:
        if d > 5 or len(found) >= limit:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                key = f"{path}.{k}" if path else str(k)
                if isinstance(v, str):
                    if len(v) >= 16:
                        blob = decode_value(v, in_json=True)
                        if blob is not None:
                            found[key] = blob
                elif isinstance(v, (dict, list)):
                    _walk(v, key, d + 1)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj[:20]):
                key = f"{path}[{idx}]"
                if isinstance(item, str):
                    if len(item) >= 16:
                        blob = decode_value(item, in_json=True)
                        if blob is not None:
                            found[key] = blob
                elif isinstance(item, (dict, list)):
                    _walk(item, key, d + 1)

    _walk(value, prefix, depth)
    return found


def _make_js_state_item(
    *,
    pattern: str,
    name: str,
    raw_text: str,
    parsed: Any,
    oversized_bytes: int = OVERSIZED_JS_BYTES,
) -> JsStateItem:
    raw_bytes = len(raw_text.encode("utf-8"))
    decoded_fields = _scan_decoded_fields(parsed) if isinstance(parsed, (dict, list)) else {}
    if isinstance(parsed, str) and len(parsed) >= 16:
        scalar_blob = decode_value(parsed)
        if scalar_blob is not None:
            decoded_fields[name] = scalar_blob

    oversized = raw_bytes > oversized_bytes and isinstance(parsed, (dict, list))
    skeleton_text: str | None = None
    if oversized:
        skel = build_json_skeleton(parsed, max_bytes=1536)
        skeleton_text = skel.text

    return JsStateItem(
        pattern=pattern,
        name=name,
        raw_bytes=raw_bytes,
        value=parsed,
        oversized=oversized,
        skeleton_text=skeleton_text,
        decoded_fields=decoded_fields,
    )


def _extract_single_inline_script(
    script_body: str,
    *,
    oversized_bytes: int,
) -> tuple[list[JsStateItem], list[JsRedirect], set[str], bool]:
    """Run patterns 2, 3, 4 and form auto-submit detection on one inline `<script>` body."""
    states: list[JsStateItem] = []
    redirects: list[JsRedirect] = []
    seen_state_keys: set[tuple[str, str]] = set()
    seen_redirects: set[tuple[str, str]] = set()
    submit_targets: set[str] = set()
    generic_submit = False

    # Fast pre-checks to skip irrelevant regex passes on giant lookup scripts
    if "submit" in script_body:
        for m in _FORM_SUBMIT_ID_RE.finditer(script_body):
            submit_targets.add(m.group(1))
        for m in _FORM_SUBMIT_NAME_RE.finditer(script_body):
            target = m.group(1) or m.group(2)
            if target:
                submit_targets.add(target)
        if _FORM_SUBMIT_GENERIC_RE.search(script_body):
            generic_submit = True

    # Pattern 2a: `window.<ident> = <object|array|scalar>`
    if "window." in script_body or "self." in script_body or "globalThis." in script_body:
        for m in _GLOBAL_ASSIGN_RE.finditer(script_body):
            name = m.group(1)
            prop = name.split(".", 1)[1]
            if prop in _IGNORED_GLOBAL_PROPS or prop.startswith("on"):
                continue
            pos = m.end()
            if pos >= len(script_body):
                continue
            ch = script_body[pos]
            if ch in "{[":
                ext_res = _extract_object_or_array_at(script_body, pos)
                if ext_res is None:
                    continue
                _, parsed, raw_lit = ext_res
                if ("global_state", name) not in seen_state_keys:
                    states.append(
                        _make_js_state_item(
                            pattern="global_state",
                            name=name,
                            raw_text=raw_lit,
                            parsed=parsed,
                            oversized_bytes=oversized_bytes,
                        )
                    )
                    seen_state_keys.add(("global_state", name))
            elif ch in ("'", '"', "`"):
                qres = _extract_js_quoted_string(script_body, pos)
                if qres is not None and ("global_state", name) not in seen_state_keys:
                    val_str, end_i = qres
                    states.append(
                        _make_js_state_item(
                            pattern="global_state",
                            name=name,
                            raw_text=script_body[pos:end_i],
                            parsed=val_str,
                            oversized_bytes=oversized_bytes,
                        )
                    )
                    seen_state_keys.add(("global_state", name))
            else:
                sm = _SCALAR_LITERAL_RE.match(script_body, pos)
                if sm and ("global_state", name) not in seen_state_keys:
                    tok = sm.group(1)
                    val_scalar: Any = (
                        True
                        if tok == "true"
                        else False
                        if tok == "false"
                        else (float(tok) if "." in tok else int(tok))
                    )
                    states.append(
                        _make_js_state_item(
                            pattern="global_state",
                            name=name,
                            raw_text=tok,
                            parsed=val_scalar,
                            oversized_bytes=oversized_bytes,
                        )
                    )
                    seen_state_keys.add(("global_state", name))

    # Pattern 2b: top-level `var/let/const <ident> = { ... } | [ ... ]`
    if "var " in script_body or "let " in script_body or "const " in script_body:
        for m in _TOP_DECL_OBJ_RE.finditer(script_body):
            name = m.group(1)
            if ("global_state", name) in seen_state_keys:
                continue
            pos = m.end()
            ext_res = _extract_object_or_array_at(script_body, pos)
            if ext_res is None:
                continue
            _, parsed, raw_lit = ext_res
            states.append(
                _make_js_state_item(
                    pattern="global_state",
                    name=name,
                    raw_text=raw_lit,
                    parsed=parsed,
                    oversized_bytes=oversized_bytes,
                )
            )
            seen_state_keys.add(("global_state", name))

    # Pattern 3: function-call hydration objects (`window.hydrateClient({...})`, `init({...})`)
    if "({" in script_body or "( {" in script_body or "(\n" in script_body or "(\r" in script_body:
        for m in _HYDRATION_CALL_RE.finditer(script_body):
            call_name = m.group(1)
            if call_name in _IGNORED_CALL_NAMES or ("hydration_call", call_name) in seen_state_keys:
                continue
            pos = m.end()
            ext_res = _extract_object_or_array_at(script_body, pos)
            if ext_res is None:
                continue
            _, parsed, raw_lit = ext_res
            if isinstance(parsed, dict):
                states.append(
                    _make_js_state_item(
                        pattern="hydration_call",
                        name=call_name,
                        raw_text=raw_lit,
                        parsed=parsed,
                        oversized_bytes=oversized_bytes,
                    )
                )
                seen_state_keys.add(("hydration_call", call_name))

    # Pattern 4: explicit JS redirects (`location.href = ...`, `location.replace(...)`)
    if "location" in script_body:
        for m in _JS_REDIRECT_RE.finditer(script_body):
            expr = m.group(1)
            quote_pos = m.start(2)
            qres = _extract_js_quoted_string(script_body, quote_pos)
            if qres is None:
                continue
            raw_url, _ = qres
            url = html_stdlib.unescape(raw_url).strip()
            if not url:
                continue
            key = (expr, url)
            if key in seen_redirects:
                continue
            seen_redirects.add(key)

            split = urlsplit(url)
            q_params: dict[str, str] = {}
            decoded_params: dict[str, DecodedBlob] = {}
            if split.query:
                for qk, qv in parse_qsl(split.query, keep_blank_values=True):
                    q_params[qk] = qv
                    blob = decode_value(qv)
                    if blob is not None:
                        decoded_params[qk] = blob
            for loc, blob in decode_url_components(split.path, ""):
                decoded_params[loc] = blob

            redirects.append(
                JsRedirect(
                    expression=expr,
                    url=url,
                    query_params=q_params,
                    decoded_params=decoded_params,
                )
            )

    return states, redirects, submit_targets, generic_submit


def _extract_scripts_patterns(
    json_scripts: list[tuple[dict[str, str], str]],
    inline_scripts: list[tuple[dict[str, str], str]],
    *,
    oversized_bytes: int = OVERSIZED_JS_BYTES,
    script_memo: dict[str, tuple[list[JsStateItem], list[JsRedirect], set[str], bool]] | None = None,
) -> tuple[list[JsStateItem], list[JsRedirect], set[str], bool]:
    """Run the 4 targeted `<script>` extraction patterns and form auto-submit detection."""
    states: list[JsStateItem] = []
    redirects: list[JsRedirect] = []
    seen_state_keys: set[tuple[str, str]] = set()
    seen_redirects: set[tuple[str, str]] = set()
    submit_targets: set[str] = set()
    generic_submit = False

    # Pattern 1: JSON script tags (`application/json`, `#__NEXT_DATA__`, `#__NUXT__`)
    for idx, (attrs, body) in enumerate(json_scripts):
        sid = attrs.get("id", "").strip()
        name = f"script#{sid}" if sid else f"script[json:{idx}]"
        ok, parsed = _parse_js_object_or_array(body)
        if ok:
            states.append(
                _make_js_state_item(
                    pattern="json_script",
                    name=name,
                    raw_text=body,
                    parsed=parsed,
                    oversized_bytes=oversized_bytes,
                )
            )
            seen_state_keys.add(("json_script", name))

    for _, script_body in inline_scripts:
        cached = script_memo.get(script_body) if script_memo is not None else None
        if cached is None:
            cached = _extract_single_inline_script(script_body, oversized_bytes=oversized_bytes)
            if script_memo is not None:
                script_memo[script_body] = cached
        s_states, s_redirects, s_targets, s_generic = cached
        submit_targets.update(s_targets)
        if s_generic:
            generic_submit = True
        for st in s_states:
            sk = (st.pattern, st.name)
            if sk not in seen_state_keys:
                states.append(st)
                seen_state_keys.add(sk)
        for rd in s_redirects:
            rk = (rd.expression, rd.url)
            if rk not in seen_redirects:
                redirects.append(rd)
                seen_redirects.add(rk)

    return states, redirects, submit_targets, generic_submit


_HAS_SCRIPT_RE = re.compile(r"<script\b", re.IGNORECASE)
_HAS_FORM_RE = re.compile(r"<form\b", re.IGNORECASE)
_HAS_INPUT_RE = re.compile(r"<input\b", re.IGNORECASE)


def _pos_in_spans(pos: int, spans: list[tuple[int, int]]) -> bool:
    for a, b in spans:
        if pos < a:
            return False
        if pos < b:
            return True
    return False


def extract_html(
    text: str,
    *,
    oversized_bytes: int = OVERSIZED_JS_BYTES,
    source_path: str | None = None,
    provenance_tag: str | None = None,
    script_memo: dict[str, tuple[list[JsStateItem], list[JsRedirect], set[str], bool]] | None = None,
) -> HtmlExtractionResult:
    """Extract forms, inputs, 4 targeted `<script>` patterns, and Vue template stats from HTML."""
    raw_bytes = len(text.encode("utf-8"))

    title_m = _TITLE_TAG_RE.search(text[:16384])
    title = " ".join(html_stdlib.unescape(title_m.group(1)).split())[:120] if title_m else None

    has_script = _HAS_SCRIPT_RE.search(text) is not None
    has_form = _HAS_FORM_RE.search(text) is not None
    has_input = _HAS_INPUT_RE.search(text) is not None

    if not (has_form or has_script or has_input):
        return HtmlExtractionResult(
            title=title or None,
            raw_bytes=raw_bytes,
            forms=(),
            standalone_inputs=(),
            js_states=(),
            js_redirects=(),
            skipped_templates_count=0,
            skipped_templates_bytes=0,
            skipped_templates_ratio=0.0,
            scripts_total=0,
            scripts_inline=0,
            scripts_external=0,
        )

    scripts_total = 0
    scripts_inline = 0
    scripts_external = 0
    skipped_templates_count = 0
    skipped_templates_bytes = 0
    json_scripts: list[tuple[dict[str, str], str]] = []
    inline_scripts: list[tuple[dict[str, str], str]] = []
    script_spans: list[tuple[int, int]] = []

    if has_script:
        for match in _SCRIPT_BLOCK_RE.finditer(text):
            script_spans.append((match.start(), match.end()))
            scripts_total += 1
            attrs = _parse_tag_attrs(match.group(1))
            body = match.group(2)
            stype = attrs.get("type", "").strip().lower().split(";", 1)[0].strip()
            sid = attrs.get("id", "").strip()
            if stype == "text/x-template":
                skipped_templates_count += 1
                skipped_templates_bytes += len(body.encode("utf-8"))
                continue
            if attrs.get("src"):
                scripts_external += 1
                continue
            scripts_inline += 1
            stripped = body.strip()
            if stripped:
                if stype in ("application/json", "application/ld+json") or sid in (
                    "__NEXT_DATA__",
                    "__NUXT__",
                ):
                    json_scripts.append((attrs, stripped))
                else:
                    inline_scripts.append((attrs, stripped))

    states, redirects, submit_targets, generic_submit = _extract_scripts_patterns(
        json_scripts,
        inline_scripts,
        oversized_bytes=oversized_bytes,
        script_memo=script_memo,
    )

    # Parse `<form>` and `<input>` via real `html.parser.HTMLParser` (excluding matches inside `<script>`)
    raw_forms: list[_RawFormBuilder] = []
    standalone_inputs: list[HtmlInput] = []
    if has_form or has_input:
        form_spans: list[tuple[int, int]] = []
        snippets: list[str] = []
        if has_form:
            for fm in _FORM_BLOCK_RE.finditer(text):
                if _pos_in_spans(fm.start(), script_spans):
                    continue
                form_spans.append((fm.start(), fm.end()))
                snippets.append(fm.group(0))
            if not form_spans:
                # Unclosed <form> fragment fallback: find first <form outside <script>
                for fm_open in _HAS_FORM_RE.finditer(text):
                    if not _pos_in_spans(fm_open.start(), script_spans):
                        idx_f = fm_open.start()
                        snippets.append(text[idx_f:])
                        form_spans.append((idx_f, len(text)))
                        break
        if has_input:
            for im in _INPUT_TAG_RE.finditer(text):
                pos_s = im.start()
                if _pos_in_spans(pos_s, script_spans) or _pos_in_spans(pos_s, form_spans):
                    continue
                snippets.append(im.group(0))

        if snippets:
            parser = _FormInputParser()
            try:
                parser.feed("\n".join(snippets))
                parser.close()
            except Exception:
                pass
            raw_forms = parser.forms
            standalone_inputs = parser.standalone_inputs

    forms: list[HtmlForm] = []
    for idx, fb in enumerate(raw_forms):
        is_auto = False
        if fb.id and fb.id in submit_targets:
            is_auto = True
        elif fb.name and fb.name in submit_targets:
            is_auto = True
        elif generic_submit and idx == 0:
            is_auto = True

        forms.append(
            HtmlForm(
                action=fb.action,
                method=fb.method,
                id=fb.id,
                name=fb.name,
                inputs=tuple(fb.inputs),
                auto_submit=is_auto,
                is_self_post=(fb.action == ""),
                source_path=source_path,
                provenance_tag=provenance_tag,
            )
        )

    ratio = (skipped_templates_bytes / raw_bytes) if raw_bytes > 0 else 0.0

    return HtmlExtractionResult(
        title=title or None,
        raw_bytes=raw_bytes,
        forms=tuple(forms),
        standalone_inputs=tuple(standalone_inputs),
        js_states=tuple(states),
        js_redirects=tuple(redirects),
        skipped_templates_count=skipped_templates_count,
        skipped_templates_bytes=skipped_templates_bytes,
        skipped_templates_ratio=ratio,
        scripts_total=scripts_total,
        scripts_inline=scripts_inline,
        scripts_external=scripts_external,
    )


def extract_html_from_json(
    parsed_json: Any,
    *,
    oversized_bytes: int = OVERSIZED_JS_BYTES,
    max_depth: int = 8,
    max_hits: int = 16,
) -> list[EmbeddedHtmlResult]:
    """Find and extract HTML fragments embedded inside JSON string fields."""
    results: list[EmbeddedHtmlResult] = []

    def _walk(obj: Any, path: str, depth: int) -> None:
        if depth > max_depth or len(results) >= max_hits:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                seg = f'["{k}"]' if any(c in str(k) for c in (".", "[", " ")) else f".{k}"
                child_path = f"{path}{seg}"
                if isinstance(v, str):
                    if len(v) >= 16 and "<" in v and ">" in v and _HTML_CANDIDATE_RE.search(v[:512]):
                        ext = extract_html(
                            v,
                            oversized_bytes=oversized_bytes,
                            source_path=child_path,
                            provenance_tag="[html-in-json]",
                        )
                        if ext.has_artifacts:
                            results.append(
                                EmbeddedHtmlResult(
                                    json_path=child_path,
                                    provenance_tag="[html-in-json]",
                                    raw_bytes=len(v.encode("utf-8")),
                                    extraction=ext,
                                )
                            )
                elif isinstance(v, (dict, list)):
                    _walk(v, child_path, depth + 1)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj[:50]):
                child_path = f"{path}[{idx}]"
                if isinstance(item, str):
                    if len(item) >= 16 and "<" in item and ">" in item and _HTML_CANDIDATE_RE.search(item[:512]):
                        ext = extract_html(
                            item,
                            oversized_bytes=oversized_bytes,
                            source_path=child_path,
                            provenance_tag="[html-in-json]",
                        )
                        if ext.has_artifacts:
                            results.append(
                                EmbeddedHtmlResult(
                                    json_path=child_path,
                                    provenance_tag="[html-in-json]",
                                    raw_bytes=len(item.encode("utf-8")),
                                    extraction=ext,
                                )
                            )
                elif isinstance(item, (dict, list)):
                    _walk(item, child_path, depth + 1)

    _walk(parsed_json, "", 0)
    return results
