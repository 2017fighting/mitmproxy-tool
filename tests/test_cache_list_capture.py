"""CLI seam tests for `cache list [CAPTURE]` filtering."""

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


def test_cache_list_accepts_optional_capture_positional_and_file_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    cap1 = write_capture(tmp_path / "one.mitm", [make_http_flow(path="/1", ts_start=1.0)])
    cap2 = write_capture(
        tmp_path / "two.mitm",
        [make_http_flow(path="/2a", ts_start=1.0), make_http_flow(path="/2b", ts_start=2.0)],
    )
    assert _run_cli(["overview", str(cap1), "--cache-dir", str(cache_dir)], capsys)[0] == 0
    assert _run_cli(["overview", str(cap2), "--cache-dir", str(cache_dir)], capsys)[0] == 0

    # Positional CAPTURE filters entries to only that Capture.
    code, out, err = _run_cli(
        ["cache", "list", str(cap1), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert err == ""
    payload = json.loads(out)
    assert len(payload["entries"]) == 1
    assert payload["entries"][0]["source_path"] == str(cap1.resolve())
    assert payload["entries"][0]["total_flows"] == 1

    # Text mode also only mentions the requested Capture.
    code, out_txt, _ = _run_cli(
        ["cache", "list", str(cap1), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "one.mitm" in out_txt
    assert "two.mitm" not in out_txt

    # -f/--file works as the Capture selector too.
    code, out_f, _ = _run_cli(
        ["cache", "list", "-f", str(cap2), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    entries = json.loads(out_f)["entries"]
    assert len(entries) == 1
    assert entries[0]["source_path"] == str(cap2.resolve())
    assert entries[0]["total_flows"] == 2

    # Omitted CAPTURE falls back to listing all indexes, even when MITM_FILE is set.
    monkeypatch.setenv("MITM_FILE", str(cap1))
    code, out_all, _ = _run_cli(
        ["cache", "list", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert len(json.loads(out_all)["entries"]) == 2

    # Unknown / uncached Capture yields an empty entry list, not an argparse error.
    missing = tmp_path / "missing.mitm"
    code, out_missing, err_missing = _run_cli(
        ["cache", "list", str(missing), "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0
    assert err_missing == ""
    assert json.loads(out_missing)["entries"] == []

    code, out_txt_missing, _ = _run_cli(
        ["cache", "list", str(missing), "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "no cached Index" in out_txt_missing
