"""Real-corpus acceptance & warm performance tests for Ticket 07 (`mitm-inspect trace`)."""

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


def _seq_to_flow_id(db_path: Path) -> dict[int, int]:
    with open_db(db_path) as conn:
        rows = conn.execute("SELECT file_seq, id FROM flows").fetchall()
    return {int(r["file_seq"]): int(r["id"]) for r in rows}


def test_real_corpus_trace_air_arabia_and_vaultwarden_acceptance(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)
    seq = _seq_to_flow_id(idx.db_path)

    bestoffers_id = seq[7]
    flightsearch_id = seq[24]
    service_bundle_id = seq[33]
    reserve_create_id = seq[154]
    checkout_redir_id = seq[155]
    threeds2_id = seq[156]
    vw_token_id = seq[174]
    vw_ws_id = seq[175]
    vw_api_id = seq[176]
    sunrate_id = seq[177]
    adyen_fp_res_id = seq[179]
    adyen_ret_id = seq[186]
    callback_id = seq[193]
    select_flight_id = seq[223]
    static_js_id = seq[236]

    # 1. aa-transactionId: JSON -> JS-written cookie + JSON consumers
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            f"#{service_bundle_id}",
            "--cookie",
            "aa-transactionId",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    tx_data = json.loads(capsys.readouterr().out)
    assert tx_data["origin"]["status"] == "signal"
    assert tx_data["origin"]["occurrence"]["flow_id"] == flightsearch_id
    assert tx_data["origin"]["occurrence"]["channel"] == "resp.json"
    assert tx_data["origin"]["occurrence"]["field_path"] == ".data.transactionId"
    tx_channels = {c["channel"] for c in tx_data["consumers"]}
    assert "req.cookie" in tx_channels
    assert "req.json" in tx_channels

    # 2. 6-char BOOKING_INFO_PNR (6VAP26): ReservationCreate JSON leaf without HTML prose false positives
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(select_flight_id),
            "--cookie",
            "BOOKING_INFO_PNR",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    pnr_data = json.loads(capsys.readouterr().out)
    assert pnr_data["query"]["value"] == "6VAP26"
    assert pnr_data["origin"]["status"] == "signal"
    assert pnr_data["origin"]["occurrence"]["flow_id"] == reserve_create_id
    assert pnr_data["origin"]["occurrence"]["channel"] == "resp.json"
    assert pnr_data["origin"]["occurrence"]["field_path"] == ".data.Pnr"
    assert pnr_data["hidden_noise_consumers"] > 0
    assert all(not c["is_noise"] for c in pnr_data["consumers"])

    # Also verify raw 6-char value lookup yields identical origin
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            "6VAP26",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    pnr_raw = json.loads(capsys.readouterr().out)
    assert pnr_raw["origin"]["occurrence"]["flow_id"] == reserve_create_id
    assert pnr_raw["origin"]["occurrence"]["field_path"] == ".data.Pnr"

    # 3. api-key: automatic fallback to 3 MB static JS Noise flow (#237 / file_seq 236)
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(bestoffers_id),
            "--header",
            "api-key",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    ak_data = json.loads(capsys.readouterr().out)
    assert ak_data["origin"]["status"] == "noise_fallback"
    assert ak_data["origin"]["occurrence"]["flow_id"] == static_js_id
    assert ak_data["origin"]["provenance_tag"] == f"[from static JS #{static_js_id} (after #{bestoffers_id})]"
    assert sum(c["count"] for c in ak_data["consumers"]) >= 40

    # 4. threeDSServerTransID: Base64 fingerprintToken (#156) -> unpadded Base64url threeDSMethodData (#177)
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(sunrate_id),
            "--field",
            "threeDSMethodData",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    td_unpack = json.loads(capsys.readouterr().out)
    assert td_unpack["query"]["value_encoding_tag"] == "[b64url→json]"
    sub_map = {st["sub_path"]: st["trace"] for st in td_unpack["sub_traces"]}
    assert ".threeDSServerTransID" in sub_map
    td_sub = sub_map[".threeDSServerTransID"]
    assert td_sub["origin"]["status"] == "signal"
    assert td_sub["origin"]["occurrence"]["flow_id"] == threeds2_id
    assert "fingerprintToken" in td_sub["origin"]["occurrence"]["field_path"]
    assert td_sub["origin"]["occurrence"]["encoding_tag"] == "[b64→json]"
    assert any(
        c["channel"] == "req.form" and sunrate_id in c["flow_ids"] and c["encoding_tag"] == "[b64url→json]"
        for c in td_sub["consumers"]
    )
    assert len(td_sub["hops"]) >= 2

    # Direct nested drilling through Base64url blob
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(sunrate_id),
            "--field",
            "threeDSMethodData.threeDSServerTransID",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    td_drill = json.loads(capsys.readouterr().out)
    assert td_drill["origin"]["occurrence"]["flow_id"] == threeds2_id
    assert td_drill["origin"]["occurrence"]["encoding_tag"] == "[b64→json]"

    # 5. Vaultwarden #174 .access_token -> #175 ws.upgrade.query access_token & #176 Authorization Bearer
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(vw_token_id),
            "--field",
            ".access_token",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    vw_data = json.loads(capsys.readouterr().out)
    assert vw_data["origin"]["status"] == "signal"
    assert vw_data["origin"]["occurrence"]["flow_id"] == vw_token_id
    assert vw_data["origin"]["occurrence"]["field_path"] == ".access_token"
    assert vw_data["query"]["value_encoding_tag"] == "[jwt]"
    vw_cons = {(c["channel"], c["flow_ids"][0]): c for c in vw_data["consumers"]}
    assert ("ws.upgrade.query", vw_ws_id) in vw_cons
    assert vw_cons[("ws.upgrade.query", vw_ws_id)]["field_path"] == "access_token"
    assert ("req.header", vw_api_id) in vw_cons

    # Reverse direction from WS upgrade query param
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(vw_ws_id),
            "--query",
            "access_token",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    vw_ws_data = json.loads(capsys.readouterr().out)
    assert vw_ws_data["origin"]["occurrence"]["flow_id"] == vw_token_id
    assert vw_ws_data["query"]["target_locator"] == f"#{vw_ws_id} ws.upgrade.query access_token"

    # 6. redirectResult: JS redirect -> URL-encoded callback query param, hiding telemetry Noise by default
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(callback_id),
            "--query",
            "redirectResult",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    rr_data = json.loads(capsys.readouterr().out)
    assert rr_data["origin"]["status"] == "signal"
    assert rr_data["origin"]["occurrence"]["flow_id"] == adyen_ret_id
    assert rr_data["origin"]["occurrence"]["field_path"] == "window.location.href?redirectResult"
    assert rr_data["consumers"][0]["channel"] == "req.query"
    assert rr_data["consumers"][0]["field_path"] == "redirectResult"
    assert rr_data["consumers"][0]["count"] == 3
    assert rr_data["hidden_noise_consumers"] >= 4

    # --all reveals telemetry analytics.editcookie.com consumer
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(callback_id),
            "--query",
            "redirectResult",
            "--all",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    rr_all = json.loads(capsys.readouterr().out)
    assert any(c["is_noise"] and c["host"] == "analytics.editcookie.com" for c in rr_all["consumers"])

    # 7. Multi-KB PaReq 4-hop chain (#154 html-in-json -> #155 form -> #156 js -> #179 json)
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(adyen_fp_res_id),
            "--field",
            ".paReq",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    pareq_data = json.loads(capsys.readouterr().out)
    assert pareq_data["query"]["value_bytes"] > 5000
    assert pareq_data["origin"]["occurrence"]["flow_id"] == reserve_create_id
    assert pareq_data["origin"]["occurrence"]["channel"] == "resp.html.form"
    hop_ids = [h["flow_id"] for h in pareq_data["hops"]]
    assert reserve_create_id in hop_ids
    assert checkout_redir_id in hop_ids
    assert threeds2_id in hop_ids
    assert adyen_fp_res_id in hop_ids

    # 8. __Secure-AAID Set-Cookie 26x refreshes deduplicated to Flightsearch
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(service_bundle_id),
            "--cookie",
            "__Secure-AAID",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    aaid_data = json.loads(capsys.readouterr().out)
    assert aaid_data["origin"]["occurrence"]["flow_id"] == flightsearch_id
    assert aaid_data["origin"]["occurrence"]["channel"] == "resp.set_cookie"
    assert aaid_data["origin"]["duplicate_set_cookie_count"] == 26

    # 9. Pre-existing WAF JWT cookie afd_azwaf_jsclearance reports unproduced cleanly
    rc = main(
        [
            "trace",
            str(REAL_CORPUS_PATH),
            str(bestoffers_id),
            "--cookie",
            "afd_azwaf_jsclearance",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    waf_txt = capsys.readouterr().out
    assert "[jwt]" in waf_txt
    assert "No server origin in capture (pre-existing browser state or client-generated)" in waf_txt


def test_real_corpus_warm_trace_zero_mitmproxy_import_and_fast(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)
    seq = _seq_to_flow_id(idx.db_path)

    bestoffers_id = seq[7]
    sunrate_id = seq[177]
    vw_ws_id = seq[175]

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
            f"m_pnr, o_pnr = run_timed(['trace', {str(REAL_CORPUS_PATH)!r}, '6VAP26', '--cache-dir', {str(cache_dir)!r}])",
            f"m_3ds, o_3ds = run_timed(['trace', {str(REAL_CORPUS_PATH)!r}, {str(sunrate_id)!r}, '--field', 'threeDSMethodData', '--cache-dir', {str(cache_dir)!r}])",
            f"m_vw, o_vw = run_timed(['trace', {str(REAL_CORPUS_PATH)!r}, {str(vw_ws_id)!r}, '--query', 'access_token', '--cache-dir', {str(cache_dir)!r}])",
            f"m_ak, o_ak = run_timed(['trace', {str(REAL_CORPUS_PATH)!r}, {str(bestoffers_id)!r}, '--header', 'api-key', '--cache-dir', {str(cache_dir)!r}])",
            "loaded = [m for m in sys.modules if m == 'mitmproxy' or m.startswith('mitmproxy.')]",
            "assert not loaded, f'mitmproxy imported on warm trace: {loaded}'",
            "assert '.data.Pnr' in o_pnr",
            "assert 'threeDSServerTransID' in o_3ds",
            "assert 'ws.upgrade.query' in o_vw",
            "assert 'from static JS' in o_ak",
            "print(f'{m_pnr:.2f},{m_3ds:.2f},{m_vw:.2f},{m_ak:.2f}')",
        ]
    )
    # Prime OS page cache, then measure warm subprocess timings
    subprocess.run([sys.executable, "-c", check_code], capture_output=True, text=True, check=True)
    proc = subprocess.run([sys.executable, "-c", check_code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    m_pnr, m_3ds, m_vw, m_ak = (float(x) for x in proc.stdout.strip().split(","))
    assert m_pnr < 50.0, f"Warm trace PNR took {m_pnr:.2f} ms (>= 50 ms)"
    assert m_3ds < 50.0, f"Warm trace 3DS took {m_3ds:.2f} ms (>= 50 ms)"
    assert m_vw < 50.0, f"Warm trace Vaultwarden took {m_vw:.2f} ms (>= 50 ms)"
    assert m_ak < 50.0, f"Warm trace api-key static JS fallback took {m_ak:.2f} ms (>= 50 ms)"
