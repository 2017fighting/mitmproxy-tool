"""CLI seam tests for repeat detection in `overview` and `overview --json`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import make_http_flow, write_capture
from mitm_inspect.cli import main


def _run_cli(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_overview_collapses_repeated_request_body_flows_and_exposes_duplicate_of(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    same_req = b'{"flight":"F1","pax":2}'
    flows = [
        make_http_flow(
            method="POST",
            pretty_host="api.airline.test",
            path="/api/extras/AncillariesSet",
            req_headers={"content-type": "application/json"},
            req_content=same_req,
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"version":1}',
            ts_start=1.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="api.airline.test",
            path="/api/extras/AncillariesSet",
            req_headers={"content-type": "application/json"},
            req_content=same_req,
            resp_headers={"content-type": "application/json"},
            # Different response payload still counts as the same request repeat.
            resp_content=b'{"version":2,"serverTime":999}',
            ts_start=2.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="api.airline.test",
            path="/api/extras/AncillariesSet",
            req_headers={"content-type": "application/json"},
            req_content=b'{"flight":"F1","pax":3}',
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"version":3}',
            ts_start=3.0,
        ),
        make_http_flow(
            method="POST",
            pretty_host="api.airline.test",
            path="/api/extras/AncillariesSet",
            req_headers={"content-type": "application/json"},
            req_content=same_req,
            resp_headers={"content-type": "application/json"},
            resp_content=b'{"version":4}',
            ts_start=4.0,
        ),
    ]
    cap = write_capture(tmp_path / "dupes.mitm", flows)

    code, out_json, err = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert "Indexed" in err
    data = json.loads(out_json)
    timeline = data["timeline"]
    assert len(timeline) == 2

    dup = timeline[0]
    assert dup["id"] == 1
    assert dup["count"] == 3
    assert dup["flow_ids"] == [1, 2, 4]
    assert dup["collapsed_kind"] == "duplicate"
    assert dup["duplicate_of"] == 1
    assert "repeat" in dup["feature_tags"]

    distinct = timeline[1]
    assert distinct["id"] == 3
    assert distinct["count"] == 1
    assert distinct["duplicate_of"] is None
    assert "repeat" not in distinct["feature_tags"]

    # Text mode renders collapse form plus [repeat] tag.
    code, out_txt, _ = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "×3 [#1..#4]" in out_txt
    assert "repeat" in out_txt

    # --all keeps rows separate but annotates duplicate_of and [repeat of #a].
    code, out_all, _ = _run_cli(
        ["overview", str(cap), "--cache-dir", str(cache_dir), "--all", "--json"], capsys
    )
    assert code == 0
    all_entries = json.loads(out_all)["timeline"]
    assert [e["id"] for e in all_entries] == [1, 2, 3, 4]
    assert all_entries[0]["duplicate_of"] is None
    assert all_entries[1]["duplicate_of"] == 1
    assert "repeat of #1" in all_entries[1]["feature_tags"]
    assert all_entries[2]["duplicate_of"] is None
    assert all_entries[3]["duplicate_of"] == 1
    assert "repeat of #1" in all_entries[3]["feature_tags"]
