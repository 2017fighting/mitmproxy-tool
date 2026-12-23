"""CLI seam tests for `trace --field` container and missing-path diagnostics."""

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


def _capture(tmp_path: Path) -> Path:
    req_doc = {
        "dataModel": {
            "pnr": "6VAP26",
            "passengers": [
                {"firstName": "Ada", "lastName": "Lovelace"},
                {"firstName": "Grace", "lastName": "Hopper"},
            ],
            "contact": {"email": "ada@example.test"},
        },
        "meta": {"version": 1},
    }
    return write_capture(
        tmp_path / "trace_errors.mitm",
        [
            make_http_flow(
                method="POST",
                pretty_host="api.example.com",
                path="/api/booking/create",
                req_headers={"content-type": "application/json"},
                req_content=json.dumps(req_doc).encode("utf-8"),
                resp_headers={"content-type": "application/json"},
                resp_content=b'{"ok":true}',
                ts_start=10.0,
            )
        ],
    )


def test_trace_field_on_container_lists_child_paths_and_body_keys_hint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = _capture(tmp_path)

    # Object container: must not claim the field is missing.
    code, out, err = _run_cli(
        [
            "trace",
            str(cap),
            "#1",
            "--field",
            "dataModel",
            "--side",
            "req",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 2
    assert out == ""
    assert "not found" not in err.lower()
    assert "container" in err
    assert "object" in err
    assert ".dataModel.pnr" in err
    assert ".dataModel.passengers" in err
    assert "--keys" in err
    assert "body" in err
    assert "--path .dataModel" in err

    # Array container lists indexed child paths.
    code, out, err = _run_cli(
        [
            "trace",
            str(cap),
            "#1",
            "--field",
            ".dataModel.passengers",
            "--side",
            "req",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 2
    assert out == ""
    assert "container" in err
    assert "array" in err
    assert ".dataModel.passengers[0]" in err
    assert ".dataModel.passengers[1]" in err
    assert "not found" not in err.lower()

    # Truly missing path still says not found, plus top-level key hint.
    code, out, err = _run_cli(
        [
            "trace",
            str(cap),
            "#1",
            "--field",
            ".dataModel.doesNotExist",
            "--side",
            "req",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 2
    assert out == ""
    assert "not found" in err
    assert "Available top-level" in err
    assert "dataModel" in err
    assert "meta" in err
    assert "--keys" in err
