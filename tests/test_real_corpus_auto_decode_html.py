"""Real-corpus acceptance tests for Ticket 04 auto-decoding & HTML/3DS extraction."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import REAL_CORPUS_PATH, real_corpus_available
from mitm_inspect.cache import ensure_index
from mitm_inspect.cli import main
from mitm_inspect.schema import open_db, read_artifacts

pytestmark = pytest.mark.skipif(
    not real_corpus_available(),
    reason="Real Air Arabia reference capture not available in this environment",
)


def _find_flow_by_file_seq(db_path: Path, file_seq: int) -> int:
    with open_db(db_path) as conn:
        row = conn.execute("SELECT id FROM flows WHERE file_seq = ?", (file_seq,)).fetchone()
    assert row is not None, f"Could not find flow with file_seq={file_seq}"
    return int(row["id"])


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_real_corpus_html_3ds_and_auto_decoding_acceptance(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)

    # Resolve real corpus flows (corpus research doc indexed 0-based file_seq: #113, #154, #155, #156, #177, #181, #183, #186)
    payment_html_id = _find_flow_by_file_seq(idx.db_path, 113)  # GET /en/booking/payment
    reserve_create_id = _find_flow_by_file_seq(idx.db_path, 154)  # POST /api/payment/ReservationCreate
    checkout_redir_id = _find_flow_by_file_seq(idx.db_path, 155)  # POST .../threeDS/checkoutRedirect/H4sI...
    threeds2_id = _find_flow_by_file_seq(idx.db_path, 156)  # POST .../threeDS2.shtml
    method_start_id = _find_flow_by_file_seq(idx.db_path, 177)  # POST 3ds.sunrate.com/3ds-method-start
    multipart_log_id = _find_flow_by_file_seq(idx.db_path, 183)  # POST .../threeDS2/log.shtml
    js_redirect_id = _find_flow_by_file_seq(idx.db_path, 186)  # POST .../threeDS/return/H4sI...

    # 1. #113 (/en/booking/payment): skips Vue text/x-template (~82.7%) and extracts window.$appSettings
    code, out_113, _ = _run_cli(
        ["body", str(REAL_CORPUS_PATH), f"#{payment_html_id}", "--html", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code == 0
    assert len(out_113.encode("utf-8")) <= 4096
    assert "text/x-template" in out_113
    assert "82.7%" in out_113
    assert "window.$appSettings" in out_113
    assert "202612073" in out_113

    code, out_113_json, _ = _run_cli(
        [
            "body",
            str(REAL_CORPUS_PATH),
            f"#{payment_html_id}",
            "--html",
            "--json",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    d113 = json.loads(out_113_json)["html_extraction"]
    assert d113["meta"]["skipped_templates"]["count"] >= 2
    assert 0.80 <= d113["meta"]["skipped_templates"]["ratio"] <= 0.85
    assert any(
        s["name"] == "window.$appSettings" and s["value"].get("apiVersion") == "202612073"
        for s in d113["js_states"]
    )

    # 2. #154 (ReservationCreate): extracts JSON-embedded <form> with MD/PaReq (missing attr whitespace)
    code, out_154, _ = _run_cli(
        ["body", str(REAL_CORPUS_PATH), f"#{reserve_create_id}", "--html", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code == 0
    assert "[html-in-json]" in out_154
    assert "paymentForm" in out_154
    assert "MD" in out_154
    assert "PaReq" in out_154

    code, out_154_show, _ = _run_cli(
        ["show", str(REAL_CORPUS_PATH), f"#{reserve_create_id}", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code == 0
    assert len(out_154_show.encode("utf-8")) <= 4096
    assert "[html-in-json]" in out_154_show
    assert "--html" in out_154_show

    # 3. #155 (checkoutRedirect): Base64url(gzip) URL path decoded with [b64url+gzip→query] + auto-submit form
    code, out_155_show, _ = _run_cli(
        ["show", str(REAL_CORPUS_PATH), f"#{checkout_redir_id}", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code == 0
    assert "[b64url+gzip→query" in out_155_show
    assert "api_auth" in out_155_show

    code, out_155_html, _ = _run_cli(
        [
            "body",
            str(REAL_CORPUS_PATH),
            f"#{checkout_redir_id}",
            "--html",
            "--json",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    d155 = json.loads(out_155_html)["html_extraction"]
    assert len(d155["forms"]) == 1
    assert d155["forms"][0]["auto_submit"] is True
    assert {i["name"] for i in d155["forms"][0]["inputs"]} >= {"MD", "PaReq", "TermUrl"}

    # 4. #156 (threeDS2.shtml): extracts window.hydrateClient({...}) and auto-decodes Base64 fingerprintToken
    code, out_156, _ = _run_cli(
        ["body", str(REAL_CORPUS_PATH), f"#{threeds2_id}", "--html", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code == 0
    assert len(out_156.encode("utf-8")) <= 4096
    assert "window.hydrateClient" in out_156
    assert "[b64→json" in out_156
    assert "threeDSServerTransID" in out_156
    assert "threeDSMethodUrl" in out_156

    code, out_156_json, _ = _run_cli(
        [
            "body",
            str(REAL_CORPUS_PATH),
            f"#{threeds2_id}",
            "--html",
            "--json",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    d156 = json.loads(out_156_json)["html_extraction"]
    hyd = next(s for s in d156["js_states"] if s["name"] == "window.hydrateClient")
    fp_decoded = hyd["decoded_fields"]["fingerprintToken"]
    assert fp_decoded["tag"] == "[b64→json]"
    trans_id_from_fp = fp_decoded["decoded"]["threeDSServerTransID"]
    assert len(trans_id_from_fp) == 36

    # 5. #177 (3ds-method-start): form-urlencoded unpadded Base64url threeDSMethodData matches same threeDSServerTransID
    code, out_177_show, _ = _run_cli(
        ["show", str(REAL_CORPUS_PATH), f"#{method_start_id}", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code == 0
    assert "[b64url→json" in out_177_show
    assert trans_id_from_fp in out_177_show

    # 6. #183 (threeDS2/log.shtml): multipart/form-data with nested JSON `data` part
    code, out_183_show, _ = _run_cli(
        ["show", str(REAL_CORPUS_PATH), f"#{multipart_log_id}", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code == 0
    assert "[multipart→json" in out_183_show
    assert "PaRes received" in out_183_show

    # 7. #186 (threeDS/return): extracts window.location.href carrying redirectResult
    code, out_186, _ = _run_cli(
        ["body", str(REAL_CORPUS_PATH), f"#{js_redirect_id}", "--html", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code == 0
    assert "window.location.href" in out_186
    assert "redirectResult" in out_186

    code, out_186_json, _ = _run_cli(
        [
            "body",
            str(REAL_CORPUS_PATH),
            f"#{js_redirect_id}",
            "--html",
            "--json",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    d186 = json.loads(out_186_json)["html_extraction"]
    assert len(d186["js_redirects"]) == 1
    assert d186["js_redirects"][0]["expression"] == "window.location.href"
    assert "redirectResult" in d186["js_redirects"][0]["query_params"]
    assert len(d186["js_redirects"][0]["query_params"]["redirectResult"]) > 1000

    # 8. Persisted JWT artifacts in extracted_artifacts (e.g., afd_azwaf_jsclearance cookie)
    with open_db(idx.db_path) as conn:
        jwt_row = conn.execute(
            "SELECT flow_id, locator, decoded_text FROM extracted_artifacts "
            "WHERE kind = 'decoded_blob' AND locator = 'cookie.afd_azwaf_jsclearance' LIMIT 1"
        ).fetchone()
    assert jwt_row is not None
    jwt_data = json.loads(jwt_row["decoded_text"])
    assert jwt_data["tag"] == "[jwt]"
    assert jwt_data["signature_bytes"] > 0
    assert "header" in jwt_data["decoded"] and "payload" in jwt_data["decoded"]

    # Also verify extracted_artifacts rows exist for #156
    with open_db(idx.db_path) as conn:
        arts_156 = read_artifacts(conn, threeds2_id)
    assert any(a.kind == "js_state" and a.locator == "window.hydrateClient" for a in arts_156)


def test_real_corpus_warm_body_html_zero_mitmproxy_import_and_fast(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)
    payment_html_id = _find_flow_by_file_seq(idx.db_path, 113)
    threeds2_id = _find_flow_by_file_seq(idx.db_path, 156)
    js_redirect_id = _find_flow_by_file_seq(idx.db_path, 186)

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
            f"m1, o1 = run_timed(['body', {str(REAL_CORPUS_PATH)!r}, '#{payment_html_id}', '--html', '--cache-dir', {str(cache_dir)!r}])",
            f"m2, o2 = run_timed(['body', {str(REAL_CORPUS_PATH)!r}, '#{threeds2_id}', '--html', '--cache-dir', {str(cache_dir)!r}])",
            f"m3, o3 = run_timed(['body', {str(REAL_CORPUS_PATH)!r}, '#{js_redirect_id}', '--html', '--cache-dir', {str(cache_dir)!r}])",
            "loaded = [m for m in sys.modules if m == 'mitmproxy' or m.startswith('mitmproxy.')]",
            "assert not loaded, f'mitmproxy imported on warm body --html: {loaded}'",
            "assert '$appSettings' in o1 and 'hydrateClient' in o2 and 'redirectResult' in o3",
            "print(f'{m1:.2f},{m2:.2f},{m3:.2f}')",
        ]
    )
    subprocess.run([sys.executable, "-c", check_code], capture_output=True, text=True, check=True)
    proc = subprocess.run([sys.executable, "-c", check_code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    m1, m2, m3 = (float(x) for x in proc.stdout.strip().split(","))
    assert m1 < 50.0, f"Warm body --html #113 took {m1:.2f} ms"
    assert m2 < 50.0, f"Warm body --html #156 took {m2:.2f} ms"
    assert m3 < 50.0, f"Warm body --html #186 took {m3:.2f} ms"
