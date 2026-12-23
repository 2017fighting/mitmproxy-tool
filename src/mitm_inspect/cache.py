"""XDG cache management, fingerprinting, atomic Index creation, and LRU/TTL pruning."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from mitm_inspect.errors import CaptureNotFoundError
from mitm_inspect.schema import IndexMeta, SCHEMA_VERSION, open_db, read_meta

CACHE_DIR_ENV = "MITM_ANALYZER_CACHE_DIR"
CACHE_SUBDIR_NAME = "mitm-analyzer"
FINGERPRINT_CHUNK_BYTES = 64 * 1024
DEFAULT_MAX_CACHE_BYTES = 500 * 1024 * 1024  # 500 MB
DEFAULT_MAX_CACHE_AGE_DAYS = 30
_STALE_TMP_AGE_SECONDS = 3600


@dataclass(frozen=True)
class CaptureFingerprint:
    """Fast content + metadata fingerprint for a `.mitm` Capture."""

    file_size: int
    mtime_ns: int
    content_hash: str
    cache_key: str


@dataclass(frozen=True)
class IndexResult:
    """Result of ensuring or rebuilding a Capture's SQLite Index."""

    db_path: Path
    rebuilt: bool
    meta: IndexMeta
    build_ms: float | None = None


@dataclass(frozen=True)
class CacheEntry:
    """Metadata for one cached SQLite Index file."""

    db_path: Path
    cache_key: str
    index_size_bytes: int
    last_used_ts: float
    meta: IndexMeta | None


def resolve_cache_dir(cache_dir: Path | str | None = None) -> Path:
    """Resolve the Index cache directory using CLI > env > XDG > ~/.cache precedence."""
    if cache_dir is not None:
        return Path(cache_dir).expanduser()
    env_override = os.environ.get(CACHE_DIR_ENV, "").strip()
    if env_override:
        return Path(env_override).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / CACHE_SUBDIR_NAME
    return Path.home() / ".cache" / CACHE_SUBDIR_NAME


def compute_capture_fingerprint(capture_path: Path) -> CaptureFingerprint:
    """Compute `(file_size, mtime_ns, sha256(head_64KB + tail_64KB))` fingerprint."""
    if not capture_path.is_file():
        raise CaptureNotFoundError(f"Capture file not found: {capture_path}")

    st = capture_path.stat()
    file_size = st.st_size
    mtime_ns = st.st_mtime_ns

    hasher = hashlib.sha256()
    with capture_path.open("rb") as fh:
        head = fh.read(FINGERPRINT_CHUNK_BYTES)
        hasher.update(head)
        if file_size > FINGERPRINT_CHUNK_BYTES:
            fh.seek(file_size - FINGERPRINT_CHUNK_BYTES)
            tail = fh.read(FINGERPRINT_CHUNK_BYTES)
        else:
            tail = head
        hasher.update(tail)

    content_hash = hasher.hexdigest()
    key_input = f"{file_size}:{mtime_ns}:{content_hash}".encode("ascii")
    cache_key = hashlib.sha256(key_input).hexdigest()[:32]
    return CaptureFingerprint(
        file_size=file_size,
        mtime_ns=mtime_ns,
        content_hash=content_hash,
        cache_key=cache_key,
    )


def _validate_cached_db(db_path: Path, fp: CaptureFingerprint) -> IndexMeta | None:
    """Return `IndexMeta` if `db_path` is a valid cache hit, else `None`."""
    if not db_path.is_file():
        return None
    try:
        conn = open_db(db_path, read_only=True)
    except sqlite3.Error:
        return None
    try:
        meta = read_meta(conn)
    finally:
        conn.close()
    if meta is None:
        return None
    if meta.schema_version != SCHEMA_VERSION:
        return None
    if meta.source_size != fp.file_size or meta.source_mtime_ns != fp.mtime_ns:
        return None
    if meta.source_hash != fp.content_hash:
        return None
    return meta


def prune_cache(
    cache_dir: Path,
    *,
    max_bytes: int = DEFAULT_MAX_CACHE_BYTES,
    max_age_days: float = DEFAULT_MAX_CACHE_AGE_DAYS,
    keep_paths: set[Path] | None = None,
) -> list[Path]:
    """Opportunistically evict expired (TTL) and oldest-accessed (LRU) cache files."""
    if not cache_dir.is_dir():
        return []

    protected = {p.resolve() for p in (keep_paths or set())}
    now = time.time()
    cutoff_ts = now - (max_age_days * 86400.0)
    removed: list[Path] = []

    # Clean up any stale orphaned temporary files left by crashed builds.
    for tmp_file in cache_dir.glob("*.sqlite.tmp.*"):
        try:
            st = tmp_file.stat()
            if (now - st.st_mtime) > _STALE_TMP_AGE_SECONDS:
                tmp_file.unlink(missing_ok=True)
        except OSError:
            pass

    candidates: list[tuple[float, int, Path]] = []
    total_size = 0

    for db_file in cache_dir.glob("*.sqlite"):
        try:
            st = db_file.stat()
        except OSError:
            continue
        resolved = db_file.resolve()
        if resolved not in protected and st.st_mtime < cutoff_ts:
            try:
                db_file.unlink(missing_ok=True)
                removed.append(db_file)
            except OSError:
                pass
            continue
        total_size += st.st_size
        candidates.append((st.st_mtime, st.st_size, db_file))

    if total_size > max_bytes:
        candidates.sort(key=lambda entry: entry[0])  # oldest mtime first (LRU)
        for _mtime, size, db_file in candidates:
            if total_size <= max_bytes:
                break
            if db_file.resolve() in protected:
                continue
            try:
                db_file.unlink(missing_ok=True)
                removed.append(db_file)
                total_size -= size
            except OSError:
                pass

    return removed


def ensure_index(
    capture_path: Path | str,
    *,
    cache_dir: Path | str | None = None,
    force_rebuild: bool = False,
    max_cache_bytes: int = DEFAULT_MAX_CACHE_BYTES,
    max_cache_age_days: float = DEFAULT_MAX_CACHE_AGE_DAYS,
) -> IndexResult:
    """Return a validated SQLite Index for `capture_path`, building atomically if needed."""
    src = Path(capture_path).expanduser()
    resolved_cache_dir = resolve_cache_dir(cache_dir)
    fp = compute_capture_fingerprint(src)
    db_path = resolved_cache_dir / f"{fp.cache_key}.sqlite"

    if not force_rebuild:
        cached_meta = _validate_cached_db(db_path, fp)
        if cached_meta is not None:
            try:
                os.utime(db_path, None)
            except OSError:
                pass
            return IndexResult(db_path=db_path, rebuilt=False, meta=cached_meta, build_ms=None)

    resolved_cache_dir.mkdir(parents=True, exist_ok=True)
    tmp_name = f"{fp.cache_key}.sqlite.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    tmp_path = resolved_cache_dir / tmp_name

    # Import indexer lazily only on cache miss / rebuild.
    from mitm_inspect.indexer import build_index_db

    try:
        stats = build_index_db(
            src,
            tmp_path,
            source_size=fp.file_size,
            source_mtime_ns=fp.mtime_ns,
            source_hash=fp.content_hash,
        )
        os.replace(tmp_path, db_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    prune_cache(
        resolved_cache_dir,
        max_bytes=max_cache_bytes,
        max_age_days=max_cache_age_days,
        keep_paths={db_path},
    )

    conn = open_db(db_path, read_only=True)
    try:
        meta = read_meta(conn)
    finally:
        conn.close()
    assert meta is not None
    return IndexResult(db_path=db_path, rebuilt=True, meta=meta, build_ms=stats.elapsed_ms)


def list_cache(cache_dir: Path | str | None = None) -> list[CacheEntry]:
    """List all cached SQLite Index files in `cache_dir`, newest-used first."""
    resolved = resolve_cache_dir(cache_dir)
    if not resolved.is_dir():
        return []

    entries: list[CacheEntry] = []
    for db_file in resolved.glob("*.sqlite"):
        try:
            st = db_file.stat()
        except OSError:
            continue
        meta: IndexMeta | None = None
        try:
            conn = open_db(db_file, read_only=True)
            try:
                meta = read_meta(conn)
            finally:
                conn.close()
        except sqlite3.Error:
            meta = None
        entries.append(
            CacheEntry(
                db_path=db_file,
                cache_key=db_file.stem,
                index_size_bytes=st.st_size,
                last_used_ts=st.st_mtime,
                meta=meta,
            )
        )
    entries.sort(key=lambda e: e.last_used_ts, reverse=True)
    return entries


def clear_cache(
    cache_dir: Path | str | None = None,
    *,
    capture_path: Path | str | None = None,
) -> list[Path]:
    """Remove all cached Indexes in `cache_dir`, or only those matching `capture_path`."""
    resolved = resolve_cache_dir(cache_dir)
    if not resolved.is_dir():
        return []

    removed: list[Path] = []
    if capture_path is None:
        for db_file in list(resolved.glob("*.sqlite")) + list(resolved.glob("*.sqlite.tmp.*")):
            try:
                db_file.unlink(missing_ok=True)
                removed.append(db_file)
            except OSError:
                pass
        return removed

    target_path = Path(capture_path).expanduser().resolve()
    target_key: str | None = None
    if target_path.is_file():
        target_key = compute_capture_fingerprint(target_path).cache_key

    for entry in list_cache(resolved):
        matches_key = target_key is not None and entry.cache_key == target_key
        matches_source = entry.meta is not None and entry.meta.source_path == str(target_path)
        if matches_key or matches_source:
            try:
                entry.db_path.unlink(missing_ok=True)
                removed.append(entry.db_path)
            except OSError:
                pass
    return removed
