"""Derivable error categories and connection metadata helpers."""

from __future__ import annotations

import re
from typing import Any

from mitm_inspect.schema import sanitize_str

ERROR_CATEGORIES = ("tcp_reset", "timeout", "tls", "dns", "unknown")

_DNS_PATTERNS = (
    "dns",
    "getaddrinfo",
    "gaierror",
    "name or service not known",
    "nodename nor servname",
    "name resolution",
    "temporary failure in name resolution",
    "no address associated",
    "nxdomain",
    "could not resolve",
    "failed to resolve",
    "unknown host",
)
_TLS_PATTERNS = (
    "tls",
    "ssl",
    "certificate",
    "handshake",
    "x509",
    "unknown_ca",
    "wrong_version_number",
    "eof occurred in violation of protocol",
)
_TIMEOUT_PATTERNS = (
    "timeout",
    "timed out",
    "time out",
    "deadline exceeded",
)
_RESET_PATTERNS = (
    "reset",
    "econnreset",
    "broken pipe",
    "connection aborted",
    "stream aborted",
)
_RST_RE = re.compile(r"\brst\b", re.IGNORECASE)


def classify_error_category(*texts: str | None) -> str | None:
    """Derive `tcp_reset` / `timeout` / `tls` / `dns` / `unknown` from recorded error text.

    Returns `None` when no error text is available at all.
    """
    joined_parts = [str(t) for t in texts if t]
    if not joined_parts:
        return None
    joined = " ".join(joined_parts).lower()
    if any(p in joined for p in _DNS_PATTERNS):
        return "dns"
    if any(p in joined for p in _TLS_PATTERNS):
        return "tls"
    if any(p in joined for p in _TIMEOUT_PATTERNS):
        return "timeout"
    if any(p in joined for p in _RESET_PATTERNS) or _RST_RE.search(joined):
        return "tcp_reset"
    return "unknown"


def format_address(addr: Any) -> str | None:
    """Format a mitmproxy `(host, port)` address tuple compactly."""
    if not addr:
        return None
    if isinstance(addr, (tuple, list)) and len(addr) >= 2:
        host = str(addr[0])
        port = addr[1]
        if ":" in host and not host.startswith("["):
            return f"[{host}]:{port}"
        return f"{host}:{port}"
    return sanitize_str(str(addr)) or None


def _decode_alpn(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", errors="replace").strip()
        return sanitize_str(text) or None
    text = str(value).strip()
    return sanitize_str(text) or None


def _safe_get(obj: Any, name: str, default: Any = None) -> Any:
    if obj is None:
        return default
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _cert_subject(cert: Any) -> str | None:
    if cert is None:
        return None
    subject = _safe_get(cert, "subject")
    if isinstance(subject, (list, tuple)):
        parts: list[str] = []
        for item in subject:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                parts.append(f"{item[0]}={item[1]}")
            elif item is not None:
                parts.append(str(item))
        if parts:
            return sanitize_str(", ".join(parts)) or None
    elif subject:
        return sanitize_str(str(subject)) or None
    cn = _safe_get(cert, "cn")
    if cn:
        return sanitize_str(str(cn)) or None
    return None


def _extract_cert_subject(conn: Any) -> str | None:
    certs = _safe_get(conn, "certificate_list")
    if certs:
        try:
            first = certs[0]
        except (IndexError, TypeError):
            first = None
        subject = _cert_subject(first)
        if subject:
            return subject
    # Synthetic/fake objects may carry a plain `cert` / `clientcert` attribute.
    raw_dict = getattr(conn, "__dict__", {})
    for attr in ("cert", "clientcert"):
        cert = raw_dict.get(attr)
        if cert is not None:
            subject = _cert_subject(cert)
            if subject:
                return subject
    return None


def _timestamp(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _bool_or_none(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _state_text(value: Any) -> str | None:
    if value is None:
        return None
    name = _safe_get(value, "name")
    if isinstance(name, str) and name:
        return sanitize_str(name.lower()) or None
    return sanitize_str(str(value)) or None


def _extract_conn_side(conn: Any, *, client: bool) -> dict[str, Any]:
    if conn is None:
        return {}
    peername = _safe_get(conn, "peername")
    if client:
        primary = peername
        if primary is None:
            primary = _safe_get(conn, "address")
    else:
        address_attr = _safe_get(conn, "address")
        primary = address_attr if address_attr is not None else peername
    cipher = _safe_get(conn, "cipher")
    if cipher is None:
        raw_dict = getattr(conn, "__dict__", {})
        if "cipher_name" in raw_dict:
            cipher = raw_dict.get("cipher_name")
    alpn = _safe_get(conn, "alpn")
    if alpn is None:
        raw_dict = getattr(conn, "__dict__", {})
        if "alpn_proto_negotiated" in raw_dict:
            alpn = raw_dict.get("alpn_proto_negotiated")
    conn_id = _safe_get(conn, "id")
    out: dict[str, Any] = {
        "id": sanitize_str(str(conn_id)) if conn_id else None,
        "state": _state_text(_safe_get(conn, "state")),
        "address": format_address(primary),
        "peername": format_address(peername),
        "sockname": format_address(_safe_get(conn, "sockname")),
        "tls_established": _bool_or_none(_safe_get(conn, "tls_established")),
        "tls_version": sanitize_str(str(v)) if (v := _safe_get(conn, "tls_version")) else None,
        "cipher": sanitize_str(str(cipher)) if cipher else None,
        "subject": _extract_cert_subject(conn),
        "alpn": _decode_alpn(alpn),
        "sni": sanitize_str(str(v)) if (v := _safe_get(conn, "sni")) else None,
        "error": sanitize_str(str(v)) if (v := _safe_get(conn, "error")) else None,
        "timestamp_start": _timestamp(_safe_get(conn, "timestamp_start")),
        "timestamp_tcp_setup": _timestamp(_safe_get(conn, "timestamp_tcp_setup")),
        "timestamp_tls_setup": _timestamp(_safe_get(conn, "timestamp_tls_setup")),
        "timestamp_end": _timestamp(_safe_get(conn, "timestamp_end")),
    }
    return out


def normalize_replay_state(is_replay: Any) -> str:
    """Normalize mitmproxy's `flow.is_replay` into `initial` / `replayed:<mode>`."""
    if is_replay is None or is_replay is False:
        return "initial"
    if is_replay is True:
        return "replayed:unknown"
    text = sanitize_str(str(is_replay)).lower()
    if not text:
        return "initial"
    return f"replayed:{text}"


def extract_connection_metadata(
    client_conn: Any,
    server_conn: Any,
    *,
    is_replay: Any = None,
) -> dict[str, Any]:
    """Capture client/server connection + TLS + replay metadata stored by mitmproxy."""
    client = _extract_conn_side(client_conn, client=True)
    server = _extract_conn_side(server_conn, client=False)
    return {
        "replay_state": normalize_replay_state(is_replay),
        "client": client,
        "server": server,
    }


_CLIENT_ABORT_PATTERNS = (
    "reset by client",
    "client (cancel)",
    "client disconnected",
    "client aborted",
    "client closed",
)


def derive_failure_stage(error_msg: str | None, conn_meta: dict[str, Any] | None) -> str | None:
    """Derive the connection stage where an ERR Flow failed.

    Returns `client_abort`, `tls_handshake`, `tcp_connect`, `after_tls`, or `None`
    when the Capture does not carry enough connection metadata.
    """
    conn = conn_meta or {}
    client = conn.get("client") or {}
    server = conn.get("server") or {}
    text = (error_msg or "").lower()
    if any(p in text for p in _CLIENT_ABORT_PATTERNS):
        return "client_abort"
    if not (server.get("address") or server.get("peername")):
        return None
    tls_established = server.get("tls_established")
    if tls_established is False:
        if server.get("timestamp_tcp_setup") is not None:
            return "tls_handshake"
        return "tcp_connect"
    if tls_established is True and (server.get("tls_version") or server.get("cipher")):
        return "after_tls"
    return None


def derive_error_category(
    error_msg: str | None,
    conn_meta: dict[str, Any] | None,
    *,
    scheme: str | None = None,
) -> str | None:
    """Classify an ERR Flow using error text first, then connection TLS state.

    An HTTPS Flow whose upstream TCP connection was set up but whose TLS handshake
    never completed is classified as `tls` even when the recorded error text is a
    generic `connection closed`.
    """
    conn = conn_meta or {}
    client = conn.get("client") or {}
    server = conn.get("server") or {}
    client_err = client.get("error")
    server_err = server.get("error")
    base = classify_error_category(error_msg, client_err, server_err)
    if base == "unknown" and (scheme or "").lower() == "https":
        tls_established = server.get("tls_established")
        if (
            tls_established is False
            and server.get("timestamp_tcp_setup") is not None
            and (server.get("sni") or server.get("address") or server.get("peername"))
        ):
            return "tls"
    return base
