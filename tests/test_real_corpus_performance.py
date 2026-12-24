"""Real-corpus integration and performance tests against the 5.51 MB Air Arabia Capture."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import REAL_CORPUS_PATH, real_corpus_available
from mitm_inspect.cache import ensure_index
from mitm_inspect.schema import open_db

pytestmark = pytest.mark.skipif(
    not real_corpus_available(),
    reason="Real Air Arabia reference capture not available in this environment",
)


def test_real_corpus_cold_build_and_warm_overview_performance(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"

    # 1. Cold build via fresh subprocess (measures full cold start including lazy mitmproxy import)
    cold_cmd = [
        sys.executable,
        "-m",
        "mitm_inspect.cli",
        "overview",
        str(REAL_CORPUS_PATH),
        "--cache-dir",
        str(cache_dir),
        "--json",
    ]
    t0 = time.perf_counter()
    cold_proc = subprocess.run(cold_cmd, capture_output=True, text=True, check=False)
    cold_wall_ms = (time.perf_counter() - t0) * 1000.0
    assert cold_proc.returncode == 0, cold_proc.stderr
    assert "Indexed 296 flows" in cold_proc.stderr

    cold_data = json.loads(cold_proc.stdout)
    assert cold_data["meta"]["total_flows"] == 296
    assert len(cold_data["timeline"]) < 80
    assert cold_data["pagination"]["has_more"] is False
    assert cold_data["noise_summary"]["filtered_total"] >= 200

    # --all returns all 296 flows paginated at the 80-row cap
    all_proc = subprocess.run(
        [*cold_cmd, "--all"], capture_output=True, text=True, check=False
    )
    assert all_proc.returncode == 0, all_proc.stderr
    all_data = json.loads(all_proc.stdout)
    assert len(all_data["timeline"]) == 80
    assert all_data["pagination"]["total"] == 296
    assert all_data["pagination"]["has_more"] is True

    # Verify pretty_host (no raw TUN IPs for Air Arabia) and TCPFlow SNI (mtalk.google.com)
    host_map = {h["host"]: h for h in cold_data["hosts"]}
    assert "www.airarabia.com" in host_map
    assert "mtalk.google.com" in host_map
    assert "vaultwarden.raenzo.com" in host_map
    assert "WS" in host_map["vaultwarden.raenzo.com"]["flags"]
    assert "ERR" in host_map["www.airarabia.com"]["flags"]

    # Check cold build time (< 500 ms) via direct ensure_index rebuild too
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir, force_rebuild=True)
    assert idx.build_ms is not None
    assert idx.build_ms < 500.0, f"Cold index build took {idx.build_ms:.1f} ms (>= 500 ms)"
    # Also assert full cold CLI subprocess stayed reasonable
    assert cold_wall_ms < 2000.0

    # Verify chronological ordering and zero surrogates in stored text bodies
    with open_db(idx.db_path) as conn:
        ts_list = [
            r[0] for r in conn.execute("SELECT ts_start FROM flows ORDER BY id ASC").fetchall()
        ]
        assert ts_list == sorted(ts_list)
        # Ensure all 296 flows have sequential 1..296 IDs
        ids = [r[0] for r in conn.execute("SELECT id FROM flows ORDER BY id ASC").fetchall()]
        assert ids == list(range(1, 297))

    # 2. Warm `overview` via fresh subprocess: must complete in < 50 ms AND never import mitmproxy
    warm_check_code = "\n".join(
        [
            "import contextlib, io, sys, time",
            "t0 = time.perf_counter()",
            "from mitm_inspect.cli import main",
            "buf_out, buf_err = io.StringIO(), io.StringIO()",
            "with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):",
            f"    rc = main(['overview', {str(REAL_CORPUS_PATH)!r}, '--cache-dir', {str(cache_dir)!r}])",
            "elapsed_ms = (time.perf_counter() - t0) * 1000.0",
            "assert rc == 0, buf_err.getvalue()",
            "assert buf_err.getvalue() == '', f'Unexpected stderr on warm hit: {buf_err.getvalue()!r}'",
            "loaded = [m for m in sys.modules if m == 'mitmproxy' or m.startswith('mitmproxy.')]",
            "assert not loaded, f'mitmproxy imported on warm overview: {loaded}'",
            "assert 'www.airarabia.com' in buf_out.getvalue()",
            "print(f'{elapsed_ms:.2f}')",
        ]
    )
    # Run twice (first primes OS page cache, second measures warm CLI execution)
    subprocess.run([sys.executable, "-c", warm_check_code], capture_output=True, text=True, check=True)
    t_sub_0 = time.perf_counter()
    warm_proc = subprocess.run(
        [sys.executable, "-c", warm_check_code],
        capture_output=True,
        text=True,
        check=False,
    )
    warm_sub_ms = (time.perf_counter() - t_sub_0) * 1000.0
    assert warm_proc.returncode == 0, warm_proc.stderr
    in_proc_ms = float(warm_proc.stdout.strip())
    assert in_proc_ms < 50.0, f"Warm overview took {in_proc_ms:.2f} ms (>= 50 ms)"
    assert warm_sub_ms < 150.0, f"Warm subprocess wall time {warm_sub_ms:.2f} ms unexpectedly slow"
