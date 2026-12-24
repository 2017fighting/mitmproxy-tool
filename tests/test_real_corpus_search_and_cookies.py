"""Real-corpus acceptance & warm performance tests for Ticket 06 (`search` and `cookies`)."""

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


def _find_flow_by_file_seq(db_path: Path, file_seq: int) -> int:
    with open_db(db_path) as conn:
        row = conn.execute("SELECT id FROM flows WHERE file_seq = ?", (file_seq,)).fetchone()
    assert row is not None, f"Could not find flow with file_seq={file_seq}"
    return int(row["id"])


def test_real_corpus_cookies_air_arabia_acceptance(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)

    flightsearch_id = _find_flow_by_file_seq(idx.db_path, 24)
    reserve_create_id = _find_flow_by_file_seq(idx.db_path, 154)
    checkout_redir_id = _find_flow_by_file_seq(idx.db_path, 155)

    # 1. JSON report for --host www.airarabia.com
    rc = main(
        [
            "cookies",
            str(REAL_CORPUS_PATH),
            "--host",
            "www.airarabia.com",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert [h["host"] for h in data["hosts"]] == ["www.airarabia.com"]

    aa = data["hosts"][0]
    assert aa["summary"]["set_cookie"] == 6
    by_name = {c["name"]: c for c in aa["cookies"]}

    # __Secure-AAID: 26x Set-Cookie refreshes deduplicated to Flightsearch (#25 / file_seq 24)
    aaid = by_name["__Secure-AAID"]
    assert aaid["category"] == "set_cookie"
    assert aaid["first_set_flow_id"] == flightsearch_id
    assert aaid["set_count"] == 26
    assert aaid["refresh_count"] == 25
    assert len(aaid["value_history"]) == 1
    assert aaid["value_history"][0]["flow_id"] == flightsearch_id
    assert aaid["value_history"][0]["count"] == 26

    # JS-written BOOKING_INFO_PNR & aa-transactionId
    pnr = by_name["BOOKING_INFO_PNR"]
    assert pnr["category"] == "js_written"
    assert pnr["origin"]["flow_id"] == reserve_create_id
    assert pnr["origin"]["field_path"] == ".data.Pnr"

    tx = by_name["aa-transactionId"]
    assert tx["category"] == "js_written"
    assert tx["origin"]["flow_id"] == flightsearch_id
    assert tx["origin"]["field_path"] == ".data.transactionId"

    # Pre-existing afd_azwaf_jsclearance annotated with [jwt]
    waf = by_name["afd_azwaf_jsclearance"]
    assert waf["category"] == "pre_existing"
    assert waf["decoded_tag"] == "[jwt]"
    assert waf["origin"] is None

    # 2. Human-readable text output for --host www.airarabia.com
    rc = main(
        [
            "cookies",
            str(REAL_CORPUS_PATH),
            "--host",
            "www.airarabia.com",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    txt = capsys.readouterr().out
    assert "www.airarabia.com" in txt
    assert "__Secure-AAID" in txt
    assert f"#{flightsearch_id}" in txt
    assert "×26" in txt
    assert "BOOKING_INFO_PNR" in txt
    assert "aa-transactionId" in txt
    assert "afd_azwaf_jsclearance [jwt]" in txt

    # 3. Verify Adyen gluepageCookie on checkoutshopper-live.adyen.com
    rc = main(
        [
            "cookies",
            str(REAL_CORPUS_PATH),
            "--host",
            "checkoutshopper-live.adyen.com",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    adyen_data = json.loads(capsys.readouterr().out)
    adyen_cookies = {c["name"]: c for c in adyen_data["hosts"][0]["cookies"]}
    assert adyen_cookies["gluepageCookie"]["category"] == "set_cookie"
    assert adyen_cookies["gluepageCookie"]["first_set_flow_id"] == checkout_redir_id


def test_real_corpus_search_fts_regex_artifacts_ws_and_static_js(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    idx = ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)

    reserve_create_id = _find_flow_by_file_seq(idx.db_path, 154)
    threeds2_id = _find_flow_by_file_seq(idx.db_path, 156)
    method_start_id = _find_flow_by_file_seq(idx.db_path, 177)
    ws_flow_id = _find_flow_by_file_seq(idx.db_path, 175)
    static_js_id = _find_flow_by_file_seq(idx.db_path, 236)

    # 1. Keyword search across decoded extracted_artifacts (threeDSServerTransID inside Base64 / Base64url JSON)
    rc = main(
        [
            "search",
            str(REAL_CORPUS_PATH),
            "threeDSServerTransID",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    td_data = json.loads(capsys.readouterr().out)
    td_flows = {m["flow_id"] for m in td_data["matches"]}
    assert threeds2_id in td_flows
    assert method_start_id in td_flows
    assert all(len(m["snippet"]) <= 200 for m in td_data["matches"])

    # 2. Keyword search for PNR finds ReservationCreate response body cleanly
    rc = main(
        [
            "search",
            str(REAL_CORPUS_PATH),
            "6VAP26",
            "--side",
            "resp",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    pnr_data = json.loads(capsys.readouterr().out)
    assert any(m["flow_id"] == reserve_create_id and m["kind"] == "body" for m in pnr_data["matches"])

    # 3. Search across non-heartbeat WS frame (Vaultwarden SignalR handshake)
    rc = main(
        [
            "search",
            str(REAL_CORPUS_PATH),
            "messagepack",
            "--all",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    ws_data = json.loads(capsys.readouterr().out)
    assert any(
        m["flow_id"] == ws_flow_id and m["kind"] == "ws" and m["locator"] == "ws[0]"
        for m in ws_data["matches"]
    )

    # 4. --all finds api-key inside the 3 MB static JS bundle (#237 / file_seq 236)
    with open_db(idx.db_path) as conn:
        api_key_row = conn.execute(
            "SELECT value FROM headers WHERE side = 'req' AND LOWER(name) = 'api-key' LIMIT 1"
        ).fetchone()
    assert api_key_row is not None
    api_key_val = str(api_key_row["value"])

    rc = main(
        [
            "search",
            str(REAL_CORPUS_PATH),
            api_key_val,
            "--all",
            "--side",
            "resp",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    js_data = json.loads(capsys.readouterr().out)
    assert any(m["flow_id"] == static_js_id and m["kind"] == "body" for m in js_data["matches"])

    # 5. Regex search with --limit
    rc = main(
        [
            "search",
            str(REAL_CORPUS_PATH),
            r"PaRe[qs]",
            "--limit",
            "10",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    re_data = json.loads(capsys.readouterr().out)
    assert re_data["query"]["mode"] == "regex"
    assert len(re_data["matches"]) <= 10
    assert re_data["pagination"]["total"] >= 2


def test_real_corpus_warm_search_and_cookies_zero_mitmproxy_import_and_fast(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    ensure_index(REAL_CORPUS_PATH, cache_dir=cache_dir)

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
            f"m_search, o_search = run_timed(['search', {str(REAL_CORPUS_PATH)!r}, 'threeDSServerTransID', '--cache-dir', {str(cache_dir)!r}])",
            f"m_cookies, o_cookies = run_timed(['cookies', {str(REAL_CORPUS_PATH)!r}, '--host', 'www.airarabia.com', '--cache-dir', {str(cache_dir)!r}])",
            "loaded = [m for m in sys.modules if m == 'mitmproxy' or m.startswith('mitmproxy.')]",
            "assert not loaded, f'mitmproxy imported on warm search/cookies: {loaded}'",
            "assert 'threeDSServerTransID' in o_search",
            "assert '__Secure-AAID' in o_cookies and 'BOOKING_INFO_PNR' in o_cookies",
            "print(f'{m_search:.2f},{m_cookies:.2f}')",
        ]
    )
    subprocess.run([sys.executable, "-c", check_code], capture_output=True, text=True, check=True)
    proc = subprocess.run([sys.executable, "-c", check_code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    m_search, m_cookies = (float(x) for x in proc.stdout.strip().split(","))
    assert m_search < 50.0, f"Warm search took {m_search:.2f} ms (>= 50 ms)"
    assert m_cookies < 50.0, f"Warm cookies took {m_cookies:.2f} ms (>= 50 ms)"
