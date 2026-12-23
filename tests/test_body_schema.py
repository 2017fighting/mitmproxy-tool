"""CLI seam tests for `mitm-inspect body --schema` typed schema view."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import make_http_flow, write_capture
from mitm_inspect.cli import main


def _run_cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _schema_payload() -> dict:
    return {
        "data": {
            "ancillaries": [
                {
                    "ancillaryType": "BAGGAGE",
                    "items": [
                        {
                            "code": "BG20",
                            "price": 50.0,
                            "currency": "USD",
                            "note": None,
                        },
                        {
                            "code": "BG30",
                            "price": 60.0,
                            "currency": "USD",
                            "note": "extra bag",
                        },
                    ],
                    "count": 2,
                },
                {
                    "ancillaryType": "BAGGAGE",
                    "items": [
                        {
                            "code": "BG40",
                            "price": 70.0,
                            "currency": "USD",
                            "note": None,
                        },
                        {
                            "code": "BG50",
                            "price": 80.0,
                            "currency": "USD",
                            "note": None,
                        },
                    ],
                },
                {
                    "ancillaryType": "SEAT",
                    "items": [],
                    "available": True,
                    "row": 12,
                    "price": 10.0,
                    "currency": "USD",
                },
            ],
            "nullableField": None,
            "mixed": [1, "two", None],
            "longStr": "z" * 200,
            "ratio": 0.25,
        }
    }


def test_body_schema_json_has_types_variants_nullability_enums_and_samples(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    payload = _schema_payload()
    cap = write_capture(
        tmp_path / "schema.mitm",
        [
            make_http_flow(
                method="POST",
                path="/api/schema",
                req_headers={"content-type": "application/json"},
                req_content=b'{"reqField": 7}',
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps(payload).encode("utf-8"),
            )
        ],
    )

    code, out, err = _run_cli(
        ["body", str(cap), "#1", "--schema", "--cache-dir", str(cache_dir), "--json"], capsys
    )
    assert code == 0, err
    data = json.loads(out)
    assert data["mode"] == "schema"
    assert data["downgraded"] is False
    schema = data["schema"]
    assert schema["types"] == ["object"]
    data_props = schema["properties"]["data"]["properties"]
    assert data_props["nullableField"]["types"] == ["null"]
    assert data_props["ratio"]["types"] == ["float"]
    assert data_props["ratio"]["sample"] == 0.25
    assert data_props["longStr"]["types"] == ["str"]
    assert data_props["longStr"]["sample"].endswith("...")
    assert len(data_props["longStr"]["sample"]) <= 63

    mixed = data_props["mixed"]
    assert mixed["types"] == ["array"]
    assert set(mixed["items"]["types"]) == {"int", "str", "null"}

    ancillaries = data_props["ancillaries"]
    assert ancillaries["types"] == ["array"]
    assert ancillaries["length"] == {"min": 3, "max": 3}
    variants = ancillaries["variants"]
    assert [v["discriminator"]["value"] for v in variants] == ["BAGGAGE", "SEAT"]
    baggage, seat = variants
    assert baggage["count"] == 2
    assert baggage["discriminator"] == {"key": "ancillaryType", "value": "BAGGAGE"}
    # count appears in only one of the two BAGGAGE objects -> optional
    assert "count" in baggage["optional"]
    assert "ancillaryType" in baggage["required"]
    assert "items" in baggage["required"]

    baggage_items = baggage["schema"]["properties"]["items"]
    item_variants = baggage_items["variants"]
    assert len(item_variants) == 1
    assert item_variants[0]["count"] == 4
    item_props = item_variants[0]["schema"]["properties"]
    assert item_props["price"]["types"] == ["float"]
    assert item_props["note"]["types"] == ["null", "str"]
    assert item_props["currency"]["enum"] == ["USD"]

    seat_props = seat["schema"]["properties"]
    assert seat_props["available"]["types"] == ["bool"]
    assert seat_props["available"]["sample"] is True
    assert seat_props["row"]["types"] == ["int"]
    assert seat_props["row"]["sample"] == 12

    # Text view carries the same key facts
    code, text, _ = _run_cli(
        ["body", str(cap), "#1", "--schema", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "[schema]" in text
    assert "ancillaryType=BAGGAGE" in text
    assert "required=[" in text and "optional=[" in text
    assert "enum=[\"USD\"]" in text
    assert "float" in text and "| null" in text
    assert "longStr" in text


def test_body_schema_path_scopes_tree_and_request_side(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "schema_path.mitm",
        [
            make_http_flow(
                method="POST",
                path="/api/schema",
                req_headers={"content-type": "application/json"},
                req_content=json.dumps({"reqField": 7, "nested": {"ok": True}}).encode(),
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps(_schema_payload()).encode(),
            )
        ],
    )

    code, out, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--side",
            "resp",
            "--path",
            ".data.ancillaries",
            "--schema",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    data = json.loads(out)
    assert data["path"] == ".data.ancillaries"
    assert data["schema"]["types"] == ["array"]
    assert len(data["schema"]["variants"]) == 2

    code, req_out, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--side",
            "req",
            "--schema",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    req_data = json.loads(req_out)
    req_props = req_data["schema"]["properties"]
    assert req_props["reqField"]["types"] == ["int"]
    assert req_props["nested"]["properties"]["ok"]["types"] == ["bool"]


def test_body_schema_downgrades_under_budget_with_hints(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    wide = {
        "data": {
            f"section_{i}": [
                {
                    "kind": f"K{i}",
                    "label": "x" * 80,
                    "nested": {"a": i, "b": [1, 2, 3], "c": {"deep": "y" * 80}},
                }
                for _ in range(6)
            ]
            for i in range(24)
        },
        "tail": "final-value",
    }
    cap = write_capture(
        tmp_path / "big_schema.mitm",
        [
            make_http_flow(
                path="/api/wide",
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps(wide).encode(),
            )
        ],
    )

    code, out, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--schema",
            "--max-bytes",
            "600",
            "--cache-dir",
            str(cache_dir),
        ],
        capsys,
    )
    assert code == 0
    assert len(out.encode("utf-8")) <= 600
    assert "[schema]" in out
    assert "Downgraded to compact schema" in out
    assert "NEXT:" in out
    assert "--max-bytes" in out or "--raw" in out
    assert "tail" in out  # budget downgrade must not tail-truncate keys

    code, out_json, _ = _run_cli(
        [
            "body",
            str(cap),
            "1",
            "--schema",
            "--max-bytes",
            "600",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        capsys,
    )
    assert code == 0
    payload = json.loads(out_json)
    assert payload["mode"] == "schema"
    assert payload["downgraded"] is True
    assert payload["hints"]


def test_body_schema_rejects_non_json_and_conflicting_modes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cap = write_capture(
        tmp_path / "schema_errors.mitm",
        [
            make_http_flow(
                path="/text",
                resp_headers={"content-type": "text/plain"},
                resp_content=b"plain text body",
            ),
            make_http_flow(
                path="/json",
                resp_headers={"content-type": "application/json"},
                resp_content=b'{"ok": true}',
            ),
        ],
    )

    code, out, err = _run_cli(
        ["body", str(cap), "1", "--schema", "--cache-dir", str(cache_dir)], capsys
    )
    assert code != 0
    assert out == ""
    assert "--schema" in err

    for extra in (["--keys"], ["--raw"], ["--html"]):
        code, out, err = _run_cli(
            ["body", str(cap), "2", "--schema", *extra, "--cache-dir", str(cache_dir)], capsys
        )
        assert code != 0
        assert out == ""
        assert "cannot be combined" in err


def test_body_schema_counts_all_variants_beyond_64_element_sample_window(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    items = []
    for idx in range(100):
        if idx == 71:
            items.append({"kind": "rare", "rareField": idx})
        else:
            items.append({"kind": "common", "value": idx})
    cap = write_capture(
        tmp_path / "long_array.mitm",
        [
            make_http_flow(
                path="/api/long",
                resp_headers={"content-type": "application/json"},
                resp_content=json.dumps({"items": items}).encode("utf-8"),
            )
        ],
    )

    code, out, err = _run_cli(
        ["body", str(cap), "1", "--schema", "--cache-dir", str(cache_dir), "--json"],
        capsys,
    )
    assert code == 0, err
    data = json.loads(out)
    arr = data["schema"]["properties"]["items"]
    assert arr["length"] == {"min": 100, "max": 100}
    variants = arr["variants"]
    assert sum(v["count"] for v in variants) == 100
    by_kind = {v["discriminator"]["value"]: v for v in variants}
    assert set(by_kind) == {"common", "rare"}
    assert by_kind["common"]["count"] == 99
    assert by_kind["rare"]["count"] == 1
    assert "rareField" in by_kind["rare"]["schema"]["properties"]

    code, text, _ = _run_cli(
        ["body", str(cap), "1", "--schema", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "kind=rare" in text
    assert "×99" in text and "×1" in text
