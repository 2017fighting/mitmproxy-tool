"""Tests for Index building, SQLite schema, cache validation, and LRU/TTL pruning."""

from __future__ import annotations

import os
import sqlite3
import time
import zlib
from pathlib import Path

import pytest

from conftest import make_http_flow, make_tcp_flow, write_capture
from mitm_inspect.cache import (
    ensure_index,
    prune_cache,
    resolve_cache_dir,
)
from mitm_inspect.schema import SCHEMA_VERSION


def test_resolve_cache_dir_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    explicit = tmp_path / "explicit"
    env_dir = tmp_path / "env_cache"
    xdg_dir = tmp_path / "xdg"

    monkeypatch.setenv("MITM_ANALYZER_CACHE_DIR", str(env_dir))
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_dir))
    assert resolve_cache_dir(explicit) == explicit

    assert resolve_cache_dir(None) == env_dir

    monkeypatch.delenv("MITM_ANALYZER_CACHE_DIR")
    assert resolve_cache_dir(None) == xdg_dir / "mitm-analyzer"

    monkeypatch.delenv("XDG_CACHE_HOME")
    assert resolve_cache_dir(None) == Path.home() / ".cache" / "mitm-analyzer"


def test_index_sorts_chronologically_uses_pretty_host_and_sni(tmp_path: Path) -> None:
    capture_dir = tmp_path / "captures"
    capture_dir.mkdir()
    cache_dir = tmp_path / "cache"

    # Intentionally write flows out of timestamp_start order (and include a TCPFlow inversion)
    f_late = make_http_flow(
        method="POST",
        host_ip="120.46.72.103",
        pretty_host="www.airarabia.com",
        path="/api/book?step=2",
        req_headers={"content-type": "application/json"},
        req_content=b'{"pnr":"ABC123"}',
        resp_headers={"content-type": "application/json; charset=utf-8"},
        resp_content=b'{"ok":true}',
        ts_start=100.5,
        ts_end=100.8,
    )
    f_tcp = make_tcp_flow(sni="mtalk.google.com", server_port=5228, ts_start=98.0, ts_end=105.0)
    f_early = make_http_flow(
        method="GET",
        host_ip="120.46.72.103",
        pretty_host="www.airarabia.com",
        path="/en",
        resp_headers={
            "content-type": "text/html; charset=utf-8",
            "set-cookie": "SID=xyz; Path=/; HttpOnly; Secure",
        },
        resp_content=b"<html>hi</html>",
        ts_start=100.0,
        ts_end=100.1,
    )

    cap = write_capture(capture_dir / "session.mitm", [f_late, f_tcp, f_early])

    result = ensure_index(cap, cache_dir=cache_dir)
    assert result.rebuilt is True
    assert result.db_path.parent == cache_dir
    # Never write files into the capture's source directory
    assert [p.name for p in capture_dir.iterdir()] == ["session.mitm"]
    # Atomic creation leaves no temp files
    assert list(cache_dir.glob("*.tmp*")) == []

    with sqlite3.connect(result.db_path) as conn:
        conn.row_factory = sqlite3.Row
        meta = conn.execute("SELECT * FROM meta").fetchone()
        assert meta["schema_version"] == SCHEMA_VERSION
        assert meta["total_flows"] == 3
        assert meta["capture_span_s"] == pytest.approx(2.5, abs=0.01)

        rows = conn.execute("SELECT * FROM flows ORDER BY id ASC").fetchall()
        assert [r["id"] for r in rows] == [1, 2, 3]
        assert [r["flow_type"] for r in rows] == ["tcp", "http", "http"]
        assert rows[0]["pretty_host"] == "mtalk.google.com"
        assert rows[1]["pretty_host"] == "www.airarabia.com"
        assert rows[1]["pretty_url"] == "https://www.airarabia.com/en"
        assert rows[2]["path"] == "/api/book"
        assert rows[2]["query"] == "step=2"
        assert rows[2]["req_size_raw"] == len(b'{"pnr":"ABC123"}')
        assert rows[2]["req_size_dec"] == len(b'{"pnr":"ABC123"}')
        assert rows[2]["resp_size_dec"] == len(b'{"ok":true}')

        # Verify zlib-compressed bodies stored accurately
        body_row = conn.execute(
            "SELECT is_text, size_dec, blob_zlib FROM bodies WHERE flow_id = 3 AND side = 'resp'"
        ).fetchone()
        assert body_row["is_text"] == 1
        assert body_row["size_dec"] == len(b'{"ok":true}')
        assert zlib.decompress(body_row["blob_zlib"]) == b'{"ok":true}'

        # Verify cookies captured
        cookie_row = conn.execute(
            "SELECT host, name, value, event_type FROM cookies WHERE flow_id = 2"
        ).fetchone()
        assert cookie_row["host"] == "www.airarabia.com"
        assert cookie_row["name"] == "SID"
        assert cookie_row["value"] == "xyz"
        assert cookie_row["event_type"] == "set_cookie"


def test_cache_hit_and_invalidation_on_change_and_schema_bump(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(tmp_path / "a.mitm", [make_http_flow(path="/one", ts_start=10.0)])

    r1 = ensure_index(cap, cache_dir=cache_dir)
    assert r1.rebuilt is True

    # Warm hit: same db, not rebuilt
    r2 = ensure_index(cap, cache_dir=cache_dir)
    assert r2.rebuilt is False
    assert r2.db_path == r1.db_path

    # Simulate schema_version mismatch inside SQLite meta -> triggers transparent rebuild
    with sqlite3.connect(r1.db_path) as conn:
        conn.execute("UPDATE meta SET schema_version = ?", (SCHEMA_VERSION - 1,))
        conn.commit()
    r3 = ensure_index(cap, cache_dir=cache_dir)
    assert r3.rebuilt is True
    assert r3.db_path == r1.db_path

    # Modify the .mitm file (size + content + mtime) -> new fingerprint and rebuild
    write_capture(
        cap,
        [
            make_http_flow(path="/one", ts_start=10.0),
            make_http_flow(path="/two", ts_start=11.0),
        ],
    )
    os.utime(cap, (time.time() + 5, time.time() + 5))
    r4 = ensure_index(cap, cache_dir=cache_dir)
    assert r4.rebuilt is True
    assert r4.db_path != r1.db_path
    with sqlite3.connect(r4.db_path) as conn:
        assert conn.execute("SELECT total_flows FROM meta").fetchone()[0] == 2


def test_prune_cache_evicts_expired_and_lru_over_size_cap(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()

    now = time.time()
    old_ttl = cache_dir / "expired.sqlite"
    lru_oldest = cache_dir / "oldest.sqlite"
    lru_mid = cache_dir / "mid.sqlite"
    newest = cache_dir / "newest.sqlite"

    for p, size, age_s in [
        (old_ttl, 100, 31 * 86400),
        (lru_oldest, 600, 1000),
        (lru_mid, 600, 500),
        (newest, 600, 10),
    ]:
        p.write_bytes(b"x" * size)
        os.utime(p, (now - age_s, now - age_s))

    removed = prune_cache(cache_dir, max_bytes=1250, max_age_days=30, keep_paths={newest})
    assert old_ttl in removed
    assert lru_oldest in removed
    assert not old_ttl.exists()
    assert not lru_oldest.exists()
    assert lru_mid.exists()
    assert newest.exists()
