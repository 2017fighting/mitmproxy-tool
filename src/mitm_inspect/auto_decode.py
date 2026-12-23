"""Non-destructive auto-decoding with explicit encoding provenance tags.

Pure Python stdlib (zero mitmproxy import) so both cold indexing and warm
SQLite Index queries can decode protocol layers and nested blobs.
"""

from __future__ import annotations

import base64
import json
import re
import zlib
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import parse_qsl, unquote

_B64_FULL_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_B64URL_PART_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HTML_FRAGMENT_RE = re.compile(
    r"<\s*(?:!doctype\s+html|html\b|head\b|body\b|form\b|input\b|script\b|div\b|table\b|iframe\b)",
    re.IGNORECASE,
)
_QUERY_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")
_GZIP_MAGIC = b"\x1f\x8b"
_MAX_DECOMPRESS_BYTES = 2 * 1024 * 1024  # 2 MB safety cap against zip bombs


@dataclass(frozen=True)
class DecodedBlob:
    """Result of non-destructively decoding an encoded wire value."""

    tag: str  # e.g. "[jwt]", "[b64→json]", "[b64url+gzip→query]", "[html-in-json]"
    kind: str  # "jwt" | "json" | "html" | "query"
    raw_bytes: int
    decoded: Any
    decoded_text: str
    signature_bytes: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "tag": self.tag,
            "kind": self.kind,
            "raw_bytes": self.raw_bytes,
            "decoded": self.decoded,
            "decoded_text": self.decoded_text,
        }
        if self.signature_bytes is not None:
            out["signature_bytes"] = self.signature_bytes
        return out


@dataclass(frozen=True)
class FormField:
    """One decoded field from `application/x-www-form-urlencoded` or `multipart/form-data`."""

    name: str
    value: str
    raw_bytes: int
    filename: str | None = None
    content_type: str | None = None
    decoded: DecodedBlob | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "value": self.value,
            "raw_bytes": self.raw_bytes,
        }
        if self.filename is not None:
            out["filename"] = self.filename
        if self.content_type is not None:
            out["content_type"] = self.content_type
        if self.decoded is not None:
            out["decoded"] = self.decoded.to_dict()
        return out


def format_decoded_tag(blob: DecodedBlob) -> str:
    """Render provenance tag + raw wire byte length, e.g. `[b64→json 520B]`."""
    inner = blob.tag.strip("[]")
    return f"[{inner} {blob.raw_bytes}B]"


def _b64url_decode_bytes(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _try_decode_jwt(raw: str, raw_bytes: int) -> DecodedBlob | None:
    if len(raw) < 32 or raw.count(".") != 2:
        return None
    parts = raw.split(".")
    if any(not p or not _B64URL_PART_RE.match(p) for p in parts):
        return None
    if len(parts[0]) < 8 or len(parts[1]) < 4:
        return None
    try:
        hdr_bytes = _b64url_decode_bytes(parts[0])
        pay_bytes = _b64url_decode_bytes(parts[1])
        sig_bytes = _b64url_decode_bytes(parts[2])
        header = json.loads(hdr_bytes.decode("utf-8"))
        payload = json.loads(pay_bytes.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    decoded_obj = {
        "header": header,
        "payload": payload,
        "signature_bytes": len(sig_bytes),
    }
    decoded_text = json.dumps(decoded_obj, ensure_ascii=False, separators=(",", ":"))
    return DecodedBlob(
        tag="[jwt]",
        kind="jwt",
        raw_bytes=raw_bytes,
        decoded=decoded_obj,
        decoded_text=decoded_text,
        signature_bytes=len(sig_bytes),
    )


def _is_valid_strict_utf8_text(data: bytes) -> str | None:
    if not data or b"\x00" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Reject strings with non-whitespace control characters (likely random binary)
    for ch in text[:512]:
        code = ord(ch)
        if code < 0x20 and ch not in ("\t", "\n", "\r"):
            return None
    return text


def _classify_decoded_text(text: str) -> tuple[str, Any, str] | None:
    """Classify decoded UTF-8 text as `json`, `html`, or `query` (or None)."""
    stripped = text.strip()
    if not stripped:
        return None

    # 1. JSON object or array
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, (dict, list)):
                canonical = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
                return "json", parsed, canonical
        except (json.JSONDecodeError, ValueError):
            pass

    # 2. HTML fragment
    if len(stripped) >= 12 and "<" in stripped and ">" in stripped:
        if _HTML_FRAGMENT_RE.search(stripped[:512]):
            return "html", stripped, stripped

    # 3. Query string (`k=v&k2=v2...`)
    if "=" in stripped and "\n" not in stripped and "\r" not in stripped:
        pairs = parse_qsl(stripped, keep_blank_values=True, strict_parsing=False)
        if len(pairs) >= 2 or (len(pairs) == 1 and "&" in stripped):
            valid_keys = all(_QUERY_KEY_RE.match(k) is not None for k, _ in pairs)
            if valid_keys:
                result: dict[str, Any] = {}
                for k, v in pairs:
                    if k in result:
                        existing = result[k]
                        if isinstance(existing, list):
                            existing.append(v)
                        else:
                            result[k] = [existing, v]
                    else:
                        result[k] = v
                return "query", result, stripped

    return None


_HAS_UPPER_RE = re.compile(r"[A-Z]")
_HAS_LOWER_RE = re.compile(r"[a-z]")
_HAS_DIGIT_RE = re.compile(r"[0-9]")
_HAS_B64_SYM_RE = re.compile(r"[+/_=-]")


def _looks_like_base64_candidate(value: str) -> bool:
    n = len(value)
    if n < 16:
        return False
    if value.startswith(("http://", "https://", "/")):
        return False
    if "=" not in value and (n % 4) == 1:
        return False
    if not _B64_FULL_RE.match(value):
        return False
    if n == 36 and _UUID_RE.match(value):
        return False
    classes = (
        int(_HAS_UPPER_RE.search(value) is not None)
        + int(_HAS_LOWER_RE.search(value) is not None)
        + int(_HAS_DIGIT_RE.search(value) is not None)
        + int(_HAS_B64_SYM_RE.search(value) is not None)
    )
    return classes >= 2


def _decompress_gzip_bounded(data: bytes, *, max_bytes: int) -> bytes | None:
    """Decompress a gzip stream with a strict output cap (prevents zip-bomb OOM)."""
    remaining = data
    chunks: list[bytes] = []
    total = 0
    while remaining:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            chunk = decomp.decompress(remaining, max_bytes - total + 1)
        except zlib.error:
            return None
        if decomp.unconsumed_tail:
            return None
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
        if not decomp.eof:
            return None
        remaining = decomp.unused_data
    return b"".join(chunks)


def _try_decode_base64_layer(raw: str, raw_bytes: int) -> DecodedBlob | None:
    if not _looks_like_base64_candidate(raw):
        return None

    is_b64url = ("-" in raw) or ("_" in raw) or ("=" not in raw and len(raw) % 4 != 0)
    prefix = "b64url" if is_b64url else "b64"

    normalized = raw.replace("-", "+").replace("_", "/")
    padded = normalized + "=" * (-len(normalized) % 4)
    try:
        decoded_bytes = base64.b64decode(padded.encode("ascii"), validate=True)
    except Exception:
        return None
    if not decoded_bytes:
        return None

    # Check gzip magic bytes (`\x1f\x8b`, e.g., Adyen `H4sI...` segments)
    used_gzip = False
    payload_bytes = decoded_bytes
    if decoded_bytes.startswith(_GZIP_MAGIC):
        decompressed = _decompress_gzip_bounded(decoded_bytes, max_bytes=_MAX_DECOMPRESS_BYTES)
        if decompressed is None:
            return None
        payload_bytes = decompressed
        used_gzip = True

    text = _is_valid_strict_utf8_text(payload_bytes)
    if text is None:
        return None

    classified = _classify_decoded_text(text)
    if classified is None:
        return None
    kind, obj, canonical_text = classified
    enc_chain = f"{prefix}+gzip" if used_gzip else prefix
    return DecodedBlob(
        tag=f"[{enc_chain}→{kind}]",
        kind=kind,
        raw_bytes=raw_bytes,
        decoded=obj,
        decoded_text=canonical_text,
    )


def _try_decode_url_layer(raw: str, raw_bytes: int, depth: int) -> DecodedBlob | None:
    if "%" not in raw or depth >= 2:
        return None
    # Skip full URLs (their query params are decoded individually elsewhere)
    if raw.startswith(("http://", "https://")):
        return None
    unquoted = unquote(raw)
    if unquoted == raw:
        return None

    classified = _classify_decoded_text(unquoted)
    if classified is not None:
        kind, obj, canonical_text = classified
        return DecodedBlob(
            tag=f"[url→{kind}]",
            kind=kind,
            raw_bytes=raw_bytes,
            decoded=obj,
            decoded_text=canonical_text,
        )

    # Check if URL-unquoting exposed a JWT or Base64/gzip blob
    inner = decode_value(unquoted, in_json=False, _depth=depth + 1)
    if inner is not None:
        inner_tag = inner.tag.strip("[]")
        return DecodedBlob(
            tag=f"[url+{inner_tag}]",
            kind=inner.kind,
            raw_bytes=raw_bytes,
            decoded=inner.decoded,
            decoded_text=inner.decoded_text,
            signature_bytes=inner.signature_bytes,
        )
    return None


def decode_value(raw: str, *, in_json: bool = False, _depth: int = 0) -> DecodedBlob | None:
    """Attempt non-destructive auto-decoding of a single wire string.

    Returns a `DecodedBlob` with explicit encoding provenance tag and raw byte
    length when the value decodes cleanly to structured JSON, HTML, query, or JWT.
    Returns `None` for plain values so wire semantics are never guessed or corrupted.
    """
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None
    raw_bytes = len(raw.encode("utf-8"))

    # 1. HTML fragment embedded inside a JSON string field
    if in_json and len(s) >= 12 and "<" in s and ">" in s:
        if _HTML_FRAGMENT_RE.search(s[:512]):
            return DecodedBlob(
                tag="[html-in-json]",
                kind="html",
                raw_bytes=raw_bytes,
                decoded=s,
                decoded_text=s,
            )

    # 2. JWT (header.payload.signature)
    jwt_blob = _try_decode_jwt(s, raw_bytes)
    if jwt_blob is not None:
        return jwt_blob

    # 3. Base64 / unpadded Base64url / Base64url(gzip)
    b64_blob = _try_decode_base64_layer(s, raw_bytes)
    if b64_blob is not None:
        return b64_blob

    # 4. URL-encoded structured payloads
    url_blob = _try_decode_url_layer(s, raw_bytes, _depth)
    if url_blob is not None:
        return url_blob

    return None


def decode_header_value(name: str, value: str) -> DecodedBlob | None:
    """Auto-decode a header value (supporting `Authorization: Bearer <token>`)."""
    stripped = value.strip()
    if name.lower() == "authorization" and stripped.lower().startswith("bearer "):
        token = stripped[7:].strip()
        return decode_value(token)
    return decode_value(stripped)


def decode_form_urlencoded(text: str) -> list[FormField]:
    """Decode `application/x-www-form-urlencoded` body and auto-decode nested field values."""
    fields: list[FormField] = []
    for k, v in parse_qsl(text, keep_blank_values=True):
        raw_b = len(v.encode("utf-8"))
        blob = decode_value(v)
        fields.append(FormField(name=k, value=v, raw_bytes=raw_b, decoded=blob))
    return fields


def _decode_multipart_part_value(raw_val: bytes, part_ct: str | None = None) -> tuple[str, DecodedBlob | None]:
    raw_bytes = len(raw_val)
    try:
        text = raw_val.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_val.decode("utf-8", errors="replace")

    stripped = text.strip()
    # Detect nested JSON parts in multipart/form-data (e.g. Adyen #183 `data` part)
    ct_lower = (part_ct or "").lower()
    if stripped and (
        "json" in ct_lower
        or (stripped.startswith("{") and stripped.endswith("}"))
        or (stripped.startswith("[") and stripped.endswith("]"))
    ):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, (dict, list)):
                canonical = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
                return text, DecodedBlob(
                    tag="[multipart→json]",
                    kind="json",
                    raw_bytes=raw_bytes,
                    decoded=parsed,
                    decoded_text=canonical,
                )
        except (json.JSONDecodeError, ValueError):
            pass

    return text, decode_value(text)


def decode_multipart_items(
    items: Iterable[tuple[bytes | str, bytes | str]],
) -> list[FormField]:
    """Decode multipart items (supports mitmproxy's `MultiDictView[bytes, bytes]`)."""
    fields: list[FormField] = []
    for raw_k, raw_v in items:
        name = raw_k.decode("utf-8", errors="replace") if isinstance(raw_k, bytes) else str(raw_k)
        val_bytes = raw_v if isinstance(raw_v, bytes) else str(raw_v).encode("utf-8")
        val_text, blob = _decode_multipart_part_value(val_bytes)
        fields.append(
            FormField(
                name=name,
                value=val_text,
                raw_bytes=len(val_bytes),
                decoded=blob,
            )
        )
    return fields


def _extract_boundary_bytes(content_type: str | None, raw: bytes) -> bytes | None:
    if content_type:
        m = re.search(r'boundary=(?:"([^"]+)"|([^\s;]+))', content_type, re.IGNORECASE)
        if m:
            b = m.group(1) or m.group(2)
            return b.encode("latin-1", errors="ignore")
    first_nl = raw.find(b"\n")
    first_line = (raw[:first_nl] if first_nl != -1 else raw).strip()
    if first_line.startswith(b"--") and len(first_line) > 2:
        return first_line[2:]
    return None


def decode_multipart_bytes(raw: bytes, content_type: str | None) -> list[FormField]:
    """Parse raw `multipart/form-data` bytes (stdlib-only) and auto-decode parts."""
    boundary = _extract_boundary_bytes(content_type, raw)
    if not boundary:
        return []
    delim = b"--" + boundary
    parts = raw.split(delim)
    fields: list[FormField] = []
    for part in parts:
        stripped = part.strip()
        if not stripped or stripped == b"--":
            continue
        if b"\r\n\r\n" in part:
            hdr_blk, body_blk = part.split(b"\r\n\r\n", 1)
        elif b"\n\n" in part:
            hdr_blk, body_blk = part.split(b"\n\n", 1)
        else:
            continue
        if body_blk.endswith(b"\r\n"):
            body_blk = body_blk[:-2]
        elif body_blk.endswith(b"\n"):
            body_blk = body_blk[:-1]

        hdr_text = hdr_blk.decode("utf-8", errors="replace")
        name_m = re.search(r'name="([^"]*)"', hdr_text)
        fname_m = re.search(r'filename="([^"]*)"', hdr_text)
        ct_m = re.search(r"content-type:\s*([^\r\n]+)", hdr_text, re.IGNORECASE)
        name = name_m.group(1) if name_m else "<unnamed>"
        filename = fname_m.group(1) if fname_m else None
        part_ct = ct_m.group(1).strip() if ct_m else None

        val_text, blob = _decode_multipart_part_value(body_blk, part_ct=part_ct)
        fields.append(
            FormField(
                name=name,
                value=val_text,
                raw_bytes=len(body_blk),
                filename=filename,
                content_type=part_ct,
                decoded=blob,
            )
        )
    return fields


def decode_url_components(path: str, query: str) -> list[tuple[str, DecodedBlob]]:
    """Decode encoded URL path segments (e.g. `H4sI...`) and query parameters."""
    results: list[tuple[str, DecodedBlob]] = []
    if path:
        segments = [seg for seg in path.split("/") if seg]
        for idx, seg in enumerate(segments):
            if len(seg) < 16:
                continue
            blob = decode_value(seg)
            if blob is not None:
                results.append((f"url.path[{idx}]", blob))

    if query:
        for k, v in parse_qsl(query, keep_blank_values=True):
            blob = decode_value(v)
            if blob is not None:
                results.append((f"url.query.{k}", blob))

    return results
