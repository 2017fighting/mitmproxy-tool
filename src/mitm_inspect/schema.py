"""SQLite Index schema, version management, and shared query helpers."""

from __future__ import annotations

import codecs
import os
import sqlite3
import zlib
from dataclasses import dataclass
from pathlib import Path

from mitm_inspect.errors import UsageError

SCHEMA_VERSION = 10
FTS_NOISE_BODY_MAX_BYTES = 65536

SCHEMA_DDL = """
CREATE TABLE meta (
    schema_version INTEGER NOT NULL,
    source_path TEXT NOT NULL,
    source_size INTEGER NOT NULL,
    source_mtime_ns INTEGER NOT NULL,
    source_hash TEXT NOT NULL,
    capture_span_s REAL NOT NULL,
    total_flows INTEGER NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE flows (
    id INTEGER PRIMARY KEY,
    file_seq INTEGER NOT NULL,
    mitm_uuid TEXT NOT NULL,
    flow_type TEXT NOT NULL,
    ts_start REAL NOT NULL,
    ts_end REAL,
    method TEXT NOT NULL,
    scheme TEXT NOT NULL,
    pretty_host TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL,
    pretty_url TEXT NOT NULL,
    status_code INTEGER,
    error_msg TEXT,
    req_content_type TEXT,
    resp_content_type TEXT,
    req_size_raw INTEGER NOT NULL DEFAULT 0,
    req_size_dec INTEGER NOT NULL DEFAULT 0,
    resp_size_raw INTEGER NOT NULL DEFAULT 0,
    resp_size_dec INTEGER NOT NULL DEFAULT 0,
    is_noise INTEGER NOT NULL DEFAULT 0,
    noise_reason TEXT,
    fingerprint TEXT,
    request_fingerprint TEXT,
    redirect_parent_id INTEGER,
    feature_tags_json TEXT NOT NULL DEFAULT '[]',
    error_category TEXT,
    conn_json TEXT
);

CREATE INDEX idx_flows_pretty_host ON flows(pretty_host);
CREATE INDEX idx_flows_is_noise ON flows(is_noise);
CREATE INDEX idx_flows_flow_type ON flows(flow_type);
CREATE INDEX idx_flows_fingerprint ON flows(fingerprint);
CREATE INDEX idx_flows_request_fingerprint ON flows(request_fingerprint);
CREATE INDEX idx_flows_redirect_parent ON flows(redirect_parent_id);

CREATE TABLE headers (
    flow_id INTEGER NOT NULL,
    side TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL
);

CREATE INDEX idx_headers_flow_side ON headers(flow_id, side);
CREATE INDEX idx_headers_name ON headers(name);

CREATE TABLE bodies (
    flow_id INTEGER NOT NULL,
    side TEXT NOT NULL,
    encoding_hint TEXT,
    is_text INTEGER NOT NULL DEFAULT 0,
    size_dec INTEGER NOT NULL DEFAULT 0,
    blob_zlib BLOB,
    PRIMARY KEY (flow_id, side)
);

CREATE TABLE cookies (
    flow_id INTEGER NOT NULL,
    host TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    event_type TEXT NOT NULL,
    attrs_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_cookies_flow ON cookies(flow_id);
CREATE INDEX idx_cookies_host_name ON cookies(host, name);

CREATE TABLE ws_messages (
    flow_id INTEGER NOT NULL,
    frame_idx INTEGER NOT NULL,
    ts REAL,
    from_client INTEGER NOT NULL,
    is_text INTEGER NOT NULL,
    is_heartbeat INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL DEFAULT 0,
    payload_zlib BLOB,
    PRIMARY KEY (flow_id, frame_idx)
);

CREATE TABLE extracted_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id INTEGER NOT NULL,
    side TEXT NOT NULL,
    kind TEXT NOT NULL,
    locator TEXT NOT NULL,
    decoded_text TEXT NOT NULL
);

CREATE INDEX idx_artifacts_flow_side ON extracted_artifacts(flow_id, side);

CREATE VIRTUAL TABLE search_fts USING fts5(
    flow_id UNINDEXED,
    side UNINDEXED,
    kind UNINDEXED,
    locator UNINDEXED,
    content
);
"""


@dataclass(frozen=True)
class IndexMeta:
    """Metadata stored in the SQLite Index `meta` table."""

    schema_version: int
    source_path: str
    source_size: int
    source_mtime_ns: int
    source_hash: str
    capture_span_s: float
    total_flows: int
    created_at: float


@dataclass(frozen=True)
class BodyRecord:
    """Decoded body record loaded from the SQLite Index."""

    flow_id: int
    side: str
    encoding_hint: str | None
    is_text: bool
    size_dec: int
    data: bytes

    def text(self) -> str:
        """Return body as clean UTF-8 text without surrogate characters."""
        return self.data.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class ExtractedArtifact:
    """One persisted row from the SQLite Index `extracted_artifacts` table."""

    id: int
    flow_id: int
    side: str
    kind: str  # "html_form" | "html_input" | "html_meta" | "js_state" | "js_redirect" | "decoded_blob"
    locator: str
    decoded_text: str


def init_schema(conn: sqlite3.Connection) -> None:
    """Create all Index tables and indexes on a fresh SQLite Index."""
    conn.executescript(SCHEMA_DDL)


_URI_SAFE_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/"
)


def _sqlite_file_uri(path: Path, *, query: str) -> str:
    """Build a percent-encoded SQLite `file:` URI without importing `urllib`."""
    raw = os.fsencode(path.resolve())
    encoded = "".join(chr(b) if b in _URI_SAFE_BYTES else f"%{b:02X}" for b in raw)
    return f"file://{encoded}?{query}"


def open_db(db_path: Path, *, read_only: bool = True) -> sqlite3.Connection:
    """Open a SQLite connection to an Index with Row factory enabled."""
    if read_only:
        conn = sqlite3.connect(_sqlite_file_uri(db_path, query="mode=ro"), uri=True)
    else:
        conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def read_meta(conn: sqlite3.Connection) -> IndexMeta | None:
    """Read the single metadata row from an open Index, or None if invalid."""
    try:
        row = conn.execute(
            "SELECT schema_version, source_path, source_size, source_mtime_ns, "
            "source_hash, capture_span_s, total_flows, created_at FROM meta LIMIT 1"
        ).fetchone()
    except sqlite3.Error:
        return None
    if row is None:
        return None
    return IndexMeta(
        schema_version=int(row["schema_version"]),
        source_path=str(row["source_path"]),
        source_size=int(row["source_size"]),
        source_mtime_ns=int(row["source_mtime_ns"]),
        source_hash=str(row["source_hash"]),
        capture_span_s=float(row["capture_span_s"]),
        total_flows=int(row["total_flows"]),
        created_at=float(row["created_at"]),
    )


def read_body(conn: sqlite3.Connection, flow_id: int, side: str) -> BodyRecord | None:
    """Load and decompress a Flow body (`side` is `'req'` or `'resp'`)."""
    row = conn.execute(
        "SELECT flow_id, side, encoding_hint, is_text, size_dec, blob_zlib "
        "FROM bodies WHERE flow_id = ? AND side = ?",
        (flow_id, side),
    ).fetchone()
    if row is None:
        return None
    blob = row["blob_zlib"]
    data = zlib.decompress(blob) if blob else b""
    return BodyRecord(
        flow_id=int(row["flow_id"]),
        side=str(row["side"]),
        encoding_hint=row["encoding_hint"],
        is_text=bool(row["is_text"]),
        size_dec=int(row["size_dec"]),
        data=data,
    )


def read_artifacts(
    conn: sqlite3.Connection,
    flow_id: int,
    *,
    side: str | None = None,
    kinds: tuple[str, ...] | None = None,
) -> list[ExtractedArtifact]:
    """Load persisted `extracted_artifacts` rows for a Flow."""
    sql = "SELECT id, flow_id, side, kind, locator, decoded_text FROM extracted_artifacts WHERE flow_id = ?"
    params: list[object] = [flow_id]
    if side is not None:
        sql += " AND side = ?"
        params.append(side)
    if kinds:
        placeholders = ",".join("?" for _ in kinds)
        sql += f" AND kind IN ({placeholders})"
        params.extend(kinds)
    sql += " ORDER BY id ASC"
    rows = conn.execute(sql, params).fetchall()
    return [
        ExtractedArtifact(
            id=int(r["id"]),
            flow_id=int(r["flow_id"]),
            side=str(r["side"]),
            kind=str(r["kind"]),
            locator=str(r["locator"]),
            decoded_text=str(r["decoded_text"]),
        )
        for r in rows
    ]


def parse_flow_id(raw: str) -> int:
    """Parse a CLI Flow ID (`154` or `#154`) into a positive 1-based integer."""
    cleaned = raw.strip()
    if cleaned.startswith("#"):
        cleaned = cleaned[1:]
    if not cleaned.isdigit():
        raise UsageError(f"Invalid Flow ID: {raw!r} (expected positive integer like 154 or #154)")
    value = int(cleaned)
    if value < 1:
        raise UsageError(f"Invalid Flow ID: {raw!r} (Flow IDs start at 1)")
    return value


def sanitize_str(value: str | bytes | None) -> str:
    """Ensure a string is valid UTF-8 with no unpaired UTF-16 surrogates."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if value.isascii():
        return value
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        return value.encode("utf-8", errors="replace").decode("utf-8")


def normalize_charset(charset: str | None) -> str:
    """Resolve a declared charset to a valid Python codec name, defaulting to utf-8."""
    if not charset:
        return "utf-8"
    cleaned = charset.strip().strip('"').strip("'")
    if not cleaned:
        return "utf-8"
    try:
        return codecs.lookup(cleaned).name
    except LookupError:
        return "utf-8"
