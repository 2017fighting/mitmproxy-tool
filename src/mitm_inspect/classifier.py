"""Rule-based Noise classification, Soft-404 detection, fingerprinting, and redirect linking.

Pure Python stdlib (zero `mitmproxy` imports) so it remains decoupled and fast.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

_STATIC_EXTENSIONS = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".css",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".avif",
        ".ico",
        ".bmp",
        ".cur",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp4",
        ".webm",
        ".mp3",
        ".wav",
        ".ogg",
        ".wasm",
    }
)

_STATIC_MIME_PREFIXES = (
    "image/",
    "font/",
    "audio/",
    "video/",
)

_STATIC_MIME_EXACT = frozenset(
    {
        "text/css",
        "text/javascript",
        "application/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "application/wasm",
        "application/font-woff",
        "application/font-woff2",
        "application/vnd.ms-fontobject",
        "application/x-font-ttf",
        "application/x-font-opentype",
    }
)

_LOCALE_JSON_RE = re.compile(
    r"/(?:translations|locales|i18n)/[a-z]{2}(?:[-_][a-z0-9]{2,4})?\.json$",
    re.IGNORECASE,
)

_TELEMETRY_HOST_RE = re.compile(
    r"(?:^|\.)(?:"
    r"analytics|nel|telemetry|metrics|doubleclick\.net|googlesyndication\.com|"
    r"googletagmanager\.com|google-analytics\.com|sentry\.io|datadoghq\.com|"
    r"hotjar\.com|clarity\.ms|segment\.io|mixpanel\.com|amplitude\.com|"
    r"beacons\d*(?:\.[a-z0-9-]+)*\.gvt2\.com"
    r")(?:$|\.)",
    re.IGNORECASE,
)

_TELEMETRY_PATH_RE = re.compile(
    r"(?:/domainreliability/upload|/safebrowsing/|/report/v\d+(?:/|$)|/upload-reports(?:/|$))",
    re.IGNORECASE,
)

_CLIENT_LOG_PATH_RE = re.compile(
    r"/(?:logs?|client[-_]?logs?|telemetry|beacons?)(?:\.[a-z0-9]+)?$",
    re.IGNORECASE,
)

_BROWSER_BG_ENDPOINTS: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...] = (
    (
        re.compile(r"^accounts\.google\.com$", re.IGNORECASE),
        re.compile(r"^/(?:RotateBoundCookies|ListAccounts|CheckConnection)(?:/|$)", re.IGNORECASE),
    ),
    (
        re.compile(r"^(?:www\.)?google\.com$", re.IGNORECASE),
        re.compile(r"^/complete/(?:s|search)(?:/|$)", re.IGNORECASE),
    ),
    (
        re.compile(
            r"^(?:clients\d*\.google\.com|update\.googleapis\.com|optimizationguide-pa\.googleapis\.com)$",
            re.IGNORECASE,
        ),
        re.compile(r"^/"),
    ),
)

_TELEMETRY_MIME_SUBSTRINGS = (
    "application/reports+json",
    "application/csp-report",
    "message/ohttp-req",
    "message/ohttp-res",
)

_MANIFEST_PROBE_PATH_RE = re.compile(
    r"(?:/(?:payment_method_manifest|web_manifest)\.json|\.webmanifest)$",
    re.IGNORECASE,
)

_GOOGLE_PAY_PROBE_HOSTS = frozenset({"google.com", "www.google.com", "pay.google.com"})

_SOFT404_PATH_RE = re.compile(
    r"(?:^|/)(?:not[-_]?found|page[-_]?not[-_]?found|404|error[-_]?404)(?:/|$)",
    re.IGNORECASE,
)

_SOFT404_HTML_TITLE_RE = re.compile(
    r"<(?:title|h1)\b[^>]*>[^<]*(?:404|not\s+found|page\s+not\s+found)[^<]*</(?:title|h1)>",
    re.IGNORECASE,
)

_CACHE_BUSTER_PARAMS = frozenset(
    {"_", "t", "ts", "timestamp", "cb", "cachebuster", "rand", "rnd", "nocache", "_t"}
)

_VOLATILE_JSON_KEYS = frozenset({"_", "_ts", "ts", "timestamp", "clientTimestamp", "serverTime", "serverTimestamp", "now"})

_POLLING_PATH_RE = re.compile(
    r"(?:long[-_]?poll|polling|/poll(?:/|$)|/heartbeat(?:/|$)|/keep[-_]?alive(?:/|$)|/ping(?:/|$)|/comet(?:/|$)|/check[-_]?updates(?:/|$))",
    re.IGNORECASE,
)

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class FlowClassificationInput:
    """Minimal view of a chronologically ordered Flow needed for classification."""

    flow_id: int
    flow_type: str
    ts_start: float
    method: str
    scheme: str
    pretty_host: str
    path: str
    query: str
    pretty_url: str
    status_code: int | None
    error_msg: str | None
    req_content_type: str | None
    resp_content_type: str | None
    req_size_dec: int
    resp_size_dec: int
    req_body_bytes: bytes | None
    resp_body_bytes: bytes | None
    resp_headers: tuple[tuple[str, str], ...]


@dataclass
class FlowClassification:
    """Computed classification fields persisted in the SQLite `flows` table."""

    is_noise: bool = False
    noise_reason: str | None = None
    fingerprint: str | None = None
    request_fingerprint: str | None = None
    redirect_parent_id: int | None = None


def _mime_only(content_type: str | None) -> str:
    if not content_type:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def _path_extension(path: str) -> str:
    clean = unquote(path).rstrip("/")
    last_seg = clean.rsplit("/", 1)[-1]
    if "." not in last_seg:
        return ""
    return "." + last_seg.rsplit(".", 1)[-1].lower()


def _normalize_url_key(url: str) -> tuple[str, str, str, str]:
    """Normalize a URL into `(scheme, host, unquoted_path, query)` for redirect matching."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if parts.port is not None:
        default_port = 443 if scheme == "https" else (80 if scheme == "http" else None)
        if parts.port != default_port:
            host = f"{host}:{parts.port}"
    path = unquote(parts.path or "/")
    return (scheme, host, path, parts.query)


def _normalize_host_path(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    path = unquote(parts.path or "/").lower().rstrip("/") or "/"
    return (host, path)


def _first_header(headers: tuple[tuple[str, str], ...], name_lower: str) -> str | None:
    for k, v in headers:
        if k.lower() == name_lower:
            return v
    return None


def _is_static_asset(item: FlowClassificationInput) -> bool:
    if item.method.upper() not in ("GET", "HEAD"):
        return False

    ext = _path_extension(item.path)
    if ext in _STATIC_EXTENSIONS:
        return True

    if _LOCALE_JSON_RE.search(item.path):
        return True

    resp_mime = _mime_only(item.resp_content_type)
    if resp_mime:
        if resp_mime.startswith(_STATIC_MIME_PREFIXES) or resp_mime in _STATIC_MIME_EXACT:
            # Avoid classifying error responses or 3xx HTML redirects solely by MIME
            if item.status_code is None or item.status_code < 300 or item.status_code == 304:
                return True
    return False


def _is_telemetry(item: FlowClassificationInput) -> bool:
    host = item.pretty_host.lower()
    path = item.path
    req_mime = _mime_only(item.req_content_type)
    resp_mime = _mime_only(item.resp_content_type)

    if any(sub in req_mime or sub in resp_mime for sub in _TELEMETRY_MIME_SUBSTRINGS):
        return True
    if "safebrowsing" in host:
        return True
    if _TELEMETRY_HOST_RE.search(host):
        return True
    if _TELEMETRY_PATH_RE.search(path):
        return True
    if item.method.upper() == "POST" and _CLIENT_LOG_PATH_RE.search(path):
        return True
    for host_re, path_re in _BROWSER_BG_ENDPOINTS:
        if host_re.search(host) and path_re.search(path):
            return True
    return False


def _is_payment_probe(item: FlowClassificationInput) -> bool:
    method = item.method.upper()
    host = item.pretty_host.lower()
    path = item.path

    if method == "GET" and _MANIFEST_PROBE_PATH_RE.search(path):
        return True

    if method == "HEAD":
        for k, v in item.resp_headers:
            if k.lower() == "link" and "payment-method-manifest" in v.lower():
                return True
        if host in _GOOGLE_PAY_PROBE_HOSTS and (
            path == "/pay" or path.startswith("/pay/") or path.startswith("/about/redirect")
        ):
            return True

    return False


def _is_html_response(item: FlowClassificationInput) -> bool:
    return "html" in _mime_only(item.resp_content_type)


def _normalize_query_for_fp(query: str) -> str:
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    kept = []
    for k, v in pairs:
        if k.lower() in _CACHE_BUSTER_PARAMS and re.fullmatch(r"[0-9a-fA-F._-]+", v):
            continue
        kept.append((k, v))
    kept.sort()
    return "&".join(f"{k}={v}" for k, v in kept)


def _strip_volatile_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k in sorted(obj.keys()):
            v = obj[k]
            if k in _VOLATILE_JSON_KEYS and isinstance(v, (int, float)) and v >= 1_000_000_000_000:
                out[k] = "<ts>"
            else:
                out[k] = _strip_volatile_json(v)
        return out
    if isinstance(obj, list):
        return [_strip_volatile_json(x) for x in obj]
    return obj


_JSON_NORMALIZE_MAX_BYTES = 64 * 1024


def _hash_body(data: bytes | None, content_type: str | None) -> str:
    if not data:
        return ""
    if len(data) <= _JSON_NORMALIZE_MAX_BYTES:
        mime = _mime_only(content_type)
        if "json" in mime or (not mime and data[:1] in (b"{", b"[")):
            try:
                parsed = json.loads(data.decode("utf-8"))
                normalized = _strip_volatile_json(parsed)
                canonical = json.dumps(
                    normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                )
                return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
            except (ValueError, UnicodeDecodeError):
                pass
    return hashlib.sha256(data).hexdigest()[:16]


def _compute_fingerprint(item: FlowClassificationInput) -> str:
    norm_q = _normalize_query_for_fp(item.query)
    req_h = _hash_body(item.req_body_bytes, item.req_content_type)
    resp_h = _hash_body(item.resp_body_bytes, item.resp_content_type)
    raw = "|".join(
        [
            item.flow_type,
            item.method.upper(),
            item.pretty_host.lower(),
            item.path,
            norm_q,
            str(item.status_code),
            item.error_msg or "",
            req_h,
            resp_h,
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _compute_request_fingerprint(item: FlowClassificationInput) -> str:
    """Hash method + URL (normalized query) + request body for repeat detection."""
    norm_q = _normalize_query_for_fp(item.query)
    req_h = _hash_body(item.req_body_bytes, item.req_content_type)
    raw = "|".join(
        [
            item.flow_type,
            item.scheme.lower(),
            item.method.upper(),
            item.pretty_host.lower(),
            item.path,
            norm_q,
            req_h,
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _has_cache_buster_query(query: str) -> bool:
    if not query:
        return False
    for k, v in parse_qsl(query, keep_blank_values=True):
        if k.lower() in _CACHE_BUSTER_PARAMS and v:
            return True
    return False


def _is_failed_flow(item: FlowClassificationInput) -> bool:
    if item.error_msg is not None:
        return True
    if item.status_code is not None and item.status_code >= 400:
        return True
    return False


def classify_flows(items: list[FlowClassificationInput]) -> list[FlowClassification]:
    """Classify all chronologically sorted Flows in a Capture."""
    n = len(items)
    results = [FlowClassification() for _ in range(n)]
    if n == 0:
        return results

    # Pass 1: Direct noise rules (tcp, preflight, telemetry, probe, static) + forms + fingerprint
    static_redirect_targets: set[tuple[str, str]] = set()
    probe_redirect_targets: set[tuple[str, str]] = set()

    for idx, item in enumerate(items):
        res = results[idx]
        res.fingerprint = _compute_fingerprint(item)
        res.request_fingerprint = _compute_request_fingerprint(item)

        if item.flow_type in ("tcp", "other"):
            res.is_noise = True
            res.noise_reason = "tcp" if item.flow_type == "tcp" else "other"
            continue

        if item.flow_type == "http" and item.method.upper() == "OPTIONS":
            res.is_noise = True
            res.noise_reason = "preflight"
            continue

        if _is_payment_probe(item):
            res.is_noise = True
            res.noise_reason = "probe"
            if item.status_code in _REDIRECT_STATUS_CODES:
                loc = _first_header(item.resp_headers, "location")
                if loc:
                    resolved = urljoin(item.pretty_url, loc)
                    probe_redirect_targets.add(_normalize_host_path(resolved))
            continue

        if _is_telemetry(item):
            res.is_noise = True
            res.noise_reason = "telemetry"
            continue

        if _is_static_asset(item):
            res.is_noise = True
            res.noise_reason = "static"
            if item.status_code in _REDIRECT_STATUS_CODES:
                loc = _first_header(item.resp_headers, "location")
                if loc:
                    resolved = urljoin(item.pretty_url, loc)
                    static_redirect_targets.add(_normalize_host_path(resolved))
            continue

    # Pass 2: Transitive static-triggered Soft-404s & probe redirect targets
    # Iterate in chronological order so multi-hop 302 -> 301 -> 200 propagates cleanly.
    changed = True
    while changed:
        changed = False
        for idx, item in enumerate(items):
            res = results[idx]
            if res.is_noise or item.flow_type != "http":
                continue
            hp = _normalize_host_path(item.pretty_url)

            if hp in probe_redirect_targets and item.method.upper() == "HEAD":
                res.is_noise = True
                res.noise_reason = "probe"
                changed = True
                if item.status_code in _REDIRECT_STATUS_CODES:
                    loc = _first_header(item.resp_headers, "location")
                    if loc:
                        probe_redirect_targets.add(_normalize_host_path(urljoin(item.pretty_url, loc)))
                continue

            if hp in static_redirect_targets and item.method.upper() == "GET":
                if item.status_code in _REDIRECT_STATUS_CODES:
                    res.is_noise = True
                    res.noise_reason = "soft-404"
                    changed = True
                    loc = _first_header(item.resp_headers, "location")
                    if loc:
                        static_redirect_targets.add(_normalize_host_path(urljoin(item.pretty_url, loc)))
                elif item.status_code == 200 and _is_html_response(item):
                    res.is_noise = True
                    res.noise_reason = "soft-404"
                    changed = True

    # Pass 2b: Repeated identical error HTML pages returning 200 OK (no static redirect needed)
    error_html_groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    for idx, item in enumerate(items):
        res = results[idx]
        if res.is_noise or item.flow_type != "http":
            continue
        if item.method.upper() == "GET" and item.status_code == 200 and _is_html_response(item):
            body_head = (item.resp_body_bytes or b"")[:4096].decode("utf-8", errors="replace")
            looks_like_404 = bool(
                _SOFT404_PATH_RE.search(item.path) or _SOFT404_HTML_TITLE_RE.search(body_head)
            )
            if looks_like_404:
                body_hash = _hash_body(item.resp_body_bytes, item.resp_content_type)
                error_html_groups[(item.pretty_host.lower(), body_hash)].append(idx)

    for idxs in error_html_groups.values():
        if len(idxs) >= 2:
            for idx in idxs:
                results[idx].is_noise = True
                results[idx].noise_reason = "soft-404"

    # Pass 3: Interleaved background polling detection
    poll_groups: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for idx, item in enumerate(items):
        res = results[idx]
        if res.is_noise or item.flow_type != "http":
            continue
        if _is_failed_flow(item):
            continue
        method = item.method.upper()
        if method == "GET" or (method == "POST" and _POLLING_PATH_RE.search(item.path)):
            poll_groups[(method, item.pretty_host.lower(), item.path)].append(idx)

    for (method, _host, path), idxs in poll_groups.items():
        if len(idxs) < 4:
            continue
        first_id = items[idxs[0]].flow_id
        last_id = items[idxs[-1]].flow_id
        interleaved_others = (last_id - first_id + 1) - len(idxs)
        is_interleaved = interleaved_others >= 2

        has_poll_path = bool(_POLLING_PATH_RE.search(path))
        cb_count = sum(1 for i in idxs if _has_cache_buster_query(items[i].query))
        has_cache_buster = cb_count >= (len(idxs) // 2 + 1)

        sizes = sorted(items[i].resp_size_dec for i in idxs if items[i].status_code is not None)
        median_size = sizes[len(sizes) // 2] if sizes else 0
        statuses = Counter(items[i].status_code for i in idxs if items[i].status_code is not None)
        mostly_ok = all(st in (200, 204, 304) for st in statuses)

        is_polling = False
        if has_poll_path and (is_interleaved or len(idxs) >= 4):
            is_polling = True
        elif method == "GET" and has_cache_buster and is_interleaved:
            is_polling = True
        elif (
            method == "GET"
            and len(idxs) >= 6
            and is_interleaved
            and mostly_ok
            and median_size <= 4096
        ):
            is_polling = True

        if is_polling:
            for idx in idxs:
                results[idx].is_noise = True
                results[idx].noise_reason = "polling"

    # Pass 4: Link 3xx Redirect Chains (`redirect_parent_id`)
    claimed_children: set[int] = set()
    for idx, item in enumerate(items):
        if item.flow_type != "http" or item.status_code not in _REDIRECT_STATUS_CODES:
            continue
        loc = _first_header(item.resp_headers, "location")
        if not loc:
            continue
        target_key = _normalize_url_key(urljoin(item.pretty_url, loc))
        parent_method = item.method.upper()
        for j in range(idx + 1, n):
            cand = items[j]
            if cand.flow_type != "http":
                continue
            if cand.ts_start - item.ts_start > 30.0:
                break
            if j in claimed_children:
                continue
            cand_method = cand.method.upper()
            if item.status_code in (307, 308):
                if cand_method != parent_method:
                    continue
            else:
                if cand_method not in ("GET", parent_method):
                    continue
            if _normalize_url_key(cand.pretty_url) == target_key:
                results[j].redirect_parent_id = item.flow_id
                claimed_children.add(j)
                break

    return results
