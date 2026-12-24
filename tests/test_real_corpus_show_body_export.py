"""Real-corpus acceptance tests for `show`, `body`, `export`, and warm zero-mitmproxy performance."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import REAL_CORPUS_PATH, real_corpus_available
from mitm_inspect.cache import ensure_index
from mitm_inspect.cli import main
from mitm_inspect.schema import open_db

pytestmark = pytest.mark.skipif(
    not real_corpus_available(),
    reason="Real Air Arabia reference capture not available in this environment",
)


def _find_flow_id(db_path: Path, path_substring: str, *, min_resp_size: int = 0) -> int:
    with open_db(db_path) as conn:
        row = conn.execute(
            "SELECT id FROM flows WHERE path LIKE ? AND resp_size_dec >= ? ORDER BY id ASC LIMIT 1",
            (f"%{path_substring}%", min_resp_size),
        ).fetchone()
    assert row is not None, f"Could not find flow matching {path_substring!r}"
    return int(row["id"])


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_real_corpus_show_body_skeleton_and_export(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)

    get_app_id = _find_flow_id(idx.db_path, "/api/masterdata/GetAppData")
    anc_id = _find_flow_id(idx.db_path, "/api/extras/AncillariesAvailable", min_resp_size=240_000)
    search_id = _find_flow_id(idx.db_path, "/api/flight-results/Flightsearch")
    booking_id = _find_flow_id(idx.db_path, "/api/PaymentConfirmation/bookingloadDetails")
    reserve_id = _find_flow_id(idx.db_path, "/api/payment/ReservationCreate")

    # 1. GetAppData (733 KB) renders under 4 KB with all 15 .data keys including tail keys
    code, out_app, err_app = _run_cli(
        ["show", str(REAL_CORPUS_PATH), f"#{get_app_id}", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0, err_app
    assert len(out_app.encode("utf-8")) <= 4096
    assert "countries" in out_app
    assert "airports" in out_app
    assert "currencyRatesForAllCarriers" in out_app
    assert "mitm-inspect body" in out_app

    # 2. AncillariesAvailable (242 KB) renders under 4 KB with ancillaryType discriminators
    code, out_anc, err_anc = _run_cli(
        ["show", str(REAL_CORPUS_PATH), str(anc_id), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0, err_anc
    assert len(out_anc.encode("utf-8")) <= 4096
    assert "ancillaryType ∈ [" in out_anc
    for expected_type in ("BAGGAGE", "INSURANCE", "MEAL", "SEAT"):
        assert expected_type in out_anc

    # 3. .data.ancillaries[0] returns full BAGGAGE JSON; .data.ancillaries[5] downgrades to SEAT Skeleton
    code, out_bag_json, _ = _run_cli(
        [
            "body",
            str(REAL_CORPUS_PATH),
            f"#{anc_id}",
            "--path",
            ".data.ancillaries[0]",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    bag_payload = json.loads(out_bag_json)
    assert bag_payload["mode"] == "full"
    assert bag_payload["downgraded"] is False
    assert bag_payload["value"]["ancillaryType"] == "BAGGAGE"

    code, out_seat, _ = _run_cli(
        [
            "body",
            str(REAL_CORPUS_PATH),
            f"#{anc_id}",
            "--path",
            ".data.ancillaries[5]",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    assert len(out_seat.encode("utf-8")) <= 4096
    assert "SEAT" in out_seat
    assert "Downgraded to Skeleton" in out_seat
    assert "--max-bytes" in out_seat

    code, out_seat_json, _ = _run_cli(
        [
            "body",
            str(REAL_CORPUS_PATH),
            f"#{anc_id}",
            "--path",
            ".data.ancillaries[5]",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    seat_payload = json.loads(out_seat_json)
    assert seat_payload["mode"] == "skeleton"
    assert seat_payload["downgraded"] is True

    # 4. Flightsearch (32 KB) and bookingloadDetails (13.6 KB) surface tail-located .data.sessionId
    for fid in (search_id, booking_id):
        code, out_tail, _ = _run_cli(
            ["show", str(REAL_CORPUS_PATH), str(fid), "--cache-dir", str(cache_dir)], capsys
        )
        assert code == 0
        assert len(out_tail.encode("utf-8")) <= 4096
        assert "sessionId" in out_tail

    # 5. ReservationCreate caps duplicate 6.5 KB HTML strings as <html form 6488B>
    code, out_res, _ = _run_cli(
        ["show", str(REAL_CORPUS_PATH), f"#{reserve_id}", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert len(out_res.encode("utf-8")) <= 4096
    assert out_res.count("<html form 6488B>") == 2
    assert "ContactLastName" in out_res

    # 6. Binary image flow renders AVIF/WebP magic + 64B hex preview, never raw binary
    with open_db(idx.db_path) as conn:
        bin_row = conn.execute(
            "SELECT b.flow_id FROM bodies b JOIN flows f ON b.flow_id = f.id "
            "WHERE b.is_text = 0 AND f.resp_content_type = 'image/avif' LIMIT 1"
        ).fetchone()
    assert bin_row is not None
    bin_id = int(bin_row["flow_id"])
    code, out_bin, _ = _run_cli(
        ["body", str(REAL_CORPUS_PATH), str(bin_id), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "AVIF image" in out_bin
    assert "ftypavif" in out_bin
    assert "0030:" in out_bin  # 4th row of 64-byte hex dump

    # 7. Export writes exact decoded 733 KB JSON for GetAppData
    export_dest = tmp_path / "get_app_data.json"
    code, out_exp, _ = _run_cli(
        [
            "export",
            str(REAL_CORPUS_PATH),
            str(get_app_id),
            "-o",
            str(export_dest),
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    assert out_exp.strip() == str(export_dest)
    exported_obj = json.loads(export_dest.read_text(encoding="utf-8"))
    assert "currencyRatesForAllCarriers" in exported_obj["data"]


def test_real_corpus_warm_show_body_export_zero_mitmproxy_import_and_fast(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)
    anc_id = _find_flow_id(idx.db_path, "/api/extras/AncillariesAvailable", min_resp_size=240_000)
    export_dest = tmp_path / "anc.json"

    check_code = "\n".join(
        [
            "import contextlib, io, sys, time",
            "from mitm_inspect.cli import main",
            "def run_timed(argv):",
            "    t0 = time.perf_counter()",
            "    out, err = io.StringIO(), io.StringIO()",
            "    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):",
            "        rc = main(argv)",
            "    ms = (time.perf_counter() - t0) * 1000.0",
            "    assert rc == 0, err.getvalue()",
            "    assert err.getvalue() == '', f'Unexpected stderr: {err.getvalue()!r}'",
            "    return ms, out.getvalue()",
            f"ms_show, out_show = run_timed(['show', {str(REAL_CORPUS_PATH)!r}, '#{anc_id}', '--cache-dir', {str(cache_dir)!r}])",
            f"ms_body, out_body = run_timed(['body', {str(REAL_CORPUS_PATH)!r}, '#{anc_id}', '--path', '.data.ancillaries[0]', '--cache-dir', {str(cache_dir)!r}])",
            f"ms_exp, out_exp = run_timed(['export', {str(REAL_CORPUS_PATH)!r}, '#{anc_id}', '-o', {str(export_dest)!r}, '--cache-dir', {str(cache_dir)!r}])",
            "loaded = [m for m in sys.modules if m == 'mitmproxy' or m.startswith('mitmproxy.')]",
            "assert not loaded, f'mitmproxy imported on warm cache hit: {loaded}'",
            "assert 'BAGGAGE' in out_show and 'BAGGAGE' in out_body",
            "print(f'{ms_show:.2f},{ms_body:.2f},{ms_exp:.2f}')",
        ]
    )
    # Prime OS page cache then measure
    subprocess.run([sys.executable, "-c", check_code], capture_output=True, text=True, check=True)
    proc = subprocess.run([sys.executable, "-c", check_code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    ms_show, ms_body, ms_exp = (float(x) for x in proc.stdout.strip().split(","))
    assert ms_show < 50.0, f"Warm show took {ms_show:.2f} ms (>= 50 ms)"
    assert ms_body < 50.0, f"Warm body took {ms_body:.2f} ms (>= 50 ms)"
    assert ms_exp < 50.0, f"Warm export took {ms_exp:.2f} ms (>= 50 ms)"
    assert export_dest.is_file()
