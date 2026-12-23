"""Seam tests for dot/bracket/slice JSON path drilling (`path_drill.py`)."""

from __future__ import annotations

import pytest

from mitm_inspect.errors import PathResolutionError
from mitm_inspect.path_drill import parse_path, resolve_path


SAMPLE_DOC = {
    "data": {
        "sessionId": "sess-123",
        "ancillaries": [
            {"ancillaryType": "BAGGAGE", "items": [{"code": "BG20"}, {"code": "BG30"}]},
            {"ancillaryType": "INSURANCE", "items": []},
            {"ancillaryType": "MEAL", "items": [{"code": "ML01"}]},
            {"ancillaryType": "SEAT", "items": [{"code": "12A"}]},
        ],
        "carriers": {
            "3O": [{"rate": 1.1}],
            "key.with.dot": {"nested-key": 42},
        },
    }
}


def test_resolve_root_dot_and_chained_dot_bracket() -> None:
    assert resolve_path(SAMPLE_DOC, ".") == SAMPLE_DOC
    assert resolve_path(SAMPLE_DOC, ".data.sessionId") == "sess-123"
    assert resolve_path(SAMPLE_DOC, "data.sessionId") == "sess-123"
    assert resolve_path(SAMPLE_DOC, ".data.ancillaries[0].ancillaryType") == "BAGGAGE"
    assert resolve_path(SAMPLE_DOC, ".data.ancillaries[-1].ancillaryType") == "SEAT"
    assert resolve_path(SAMPLE_DOC, ".data.ancillaries[0].items[1].code") == "BG30"


def test_resolve_slices_and_root_list() -> None:
    sliced = resolve_path(SAMPLE_DOC, ".data.ancillaries[0:3]")
    assert [x["ancillaryType"] for x in sliced] == ["BAGGAGE", "INSURANCE", "MEAL"]

    tail = resolve_path(SAMPLE_DOC, ".data.ancillaries[-2:]")
    assert [x["ancillaryType"] for x in tail] == ["MEAL", "SEAT"]

    stepped = resolve_path(SAMPLE_DOC, ".data.ancillaries[0:4:2]")
    assert [x["ancillaryType"] for x in stepped] == ["BAGGAGE", "MEAL"]

    root_list = ["a", "b", "c", "d"]
    assert resolve_path(root_list, "[0:3]") == ["a", "b", "c"]
    assert resolve_path(root_list, "[:2]") == ["a", "b"]
    assert resolve_path(root_list, "[2:]") == ["c", "d"]
    assert resolve_path(root_list, "[1]") == "b"


def test_resolve_quoted_bracket_keys() -> None:
    assert resolve_path(SAMPLE_DOC, '.data.carriers["3O"][0].rate') == 1.1
    assert resolve_path(SAMPLE_DOC, ".data.carriers['key.with.dot'][\"nested-key\"]") == 42


def test_resolve_path_errors_include_actionable_diagnostics() -> None:
    with pytest.raises(PathResolutionError, match="missingKey"):
        resolve_path(SAMPLE_DOC, ".data.missingKey")

    with pytest.raises(PathResolutionError, match="out of range"):
        resolve_path(SAMPLE_DOC, ".data.ancillaries[99]")

    with pytest.raises(PathResolutionError, match="not a list|dict"):
        resolve_path(SAMPLE_DOC, ".data[0]")

    with pytest.raises(PathResolutionError, match="not a dict|object"):
        resolve_path(SAMPLE_DOC, ".data.ancillaries.foo")

    with pytest.raises(PathResolutionError):
        parse_path(".data.ancillaries[")

    with pytest.raises(PathResolutionError):
        parse_path(".data.ancillaries[]")
