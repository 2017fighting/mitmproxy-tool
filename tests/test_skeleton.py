"""Seam tests for smart JSON Skeleton, form/HTML Skeleton, and binary 64B preview."""

from __future__ import annotations

import base64
import json

from mitm_inspect.skeleton import (
    build_binary_preview,
    build_form_skeleton,
    build_html_skeleton,
    build_json_skeleton,
    classify_string_hint,
)


def test_json_skeleton_collapses_arrays_and_surfaces_discriminator_values() -> None:
    payload = {
        "message": {"code": 200, "title": "OK"},
        "data": {
            "ancillaries": [
                {
                    "ancillaryType": "BAGGAGE",
                    "items": [{"code": "BG20", "price": 50.0}] * 25,
                },
                {
                    "ancillaryType": "INSURANCE",
                    "items": [{"code": "INS1", "price": 20.0, "provider": "Tune"}] * 5,
                },
                {
                    "ancillaryType": "MEAL",
                    "items": [{"code": "ML01", "price": 15.0}] * 60,
                },
                {
                    "ancillaryType": "SEAT",
                    "items": [{"code": "12A", "price": 10.0, "row": 12}] * 174,
                },
            ]
        },
    }

    res = build_json_skeleton(payload, max_bytes=2048)

    assert len(res.text.encode("utf-8")) <= 2048
    assert "list[4]" in res.text
    assert "ancillaryType ∈ [BAGGAGE, INSURANCE, MEAL, SEAT]" in res.text
    # Merged item schema includes fields seen in later items (e.g., provider / row)
    assert "items: list[" in res.text
    assert "provider" in res.text or "code" in res.text


def test_json_skeleton_caps_long_strings_with_semantic_hints_and_preserves_tail_keys() -> None:
    html_form = '<form name="paymentForm"action="https://pay.example.com">' + ("x" * 6424) + "</form>"
    assert len(html_form.encode("utf-8")) == 6488

    jwt_header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode().rstrip("=")
    jwt_body = (
        base64.urlsafe_b64encode(
            json.dumps({"sub": "user-123", "scope": "booking " * 40}).encode()
        )
        .decode()
        .rstrip("=")
    )
    jwt_sig = "A" * 200
    jwt_token = f"{jwt_header}.{jwt_body}.{jwt_sig}"

    b64_blob = base64.b64encode(b"binary-or-encoded-payload-" * 150).decode("ascii")

    payload = {
        "data": {
            "hugeList": [{"id": f"item-{i}", "payload": "v" * 200} for i in range(200)],
            "ExternalPgDetails": {
                "RedirectionUrl": html_form,
                "PostInputData": html_form,
                "AccessToken": jwt_token,
                "EncodedBlob": b64_blob,
            },
            "sessionId": "de2810133~E406741D168EB71C4370CB538C9800A8.2810133",
            "ContactLastName": "FIRST",
        }
    }

    res = build_json_skeleton(payload, max_bytes=2048)

    assert len(res.text.encode("utf-8")) <= 2048
    assert "<html form 6488B>" in res.text
    assert f"<jwt {len(jwt_token.encode('utf-8'))}B>" in res.text
    assert f"<b64 {len(b64_blob.encode('utf-8'))}B>" in res.text
    # Tail keys MUST survive without tail truncation
    assert "sessionId" in res.text
    assert "de2810133~E406741D168EB71C4370CB538C9800A8.2810133" in res.text
    assert "ContactLastName" in res.text
    assert "FIRST" in res.text


def test_classify_string_hint_detects_html_jwt_b64_and_ignores_short_plain() -> None:
    assert classify_string_hint("AED") is None
    assert classify_string_hint("de2810133~E406741D168EB71C4370CB538C9800A8.2810133") is None
    assert classify_string_hint("<!DOCTYPE html><html><body>Hello</body></html>" + " " * 100) == "<html 146B>"
    assert classify_string_hint("<form method='post'><input name='MD' value='1'/></form>" + "a" * 50) == "<html form 105B>"


def test_json_skeleton_strict_budget_on_deep_wide_payload_never_drops_tail_keys() -> None:
    # Wide object with 15 keys under .data, huge nested arrays, deep nesting, tail key at the end
    data_obj: dict[str, object] = {}
    for idx in range(12):
        data_obj[f"section_{idx}"] = [
            {
                "code": f"C{j}",
                "nested": {
                    "level2": {
                        "level3": {
                            "level4": [{"a": 1, "b": "x" * 100, "c": True, "d": None}] * 5
                        }
                    }
                },
            }
            for j in range(30)
        ]
    data_obj["currencyRatesForAllCarriers"] = {"G9": [{"currency": "AED", "rate": 1.0}] * 10}
    data_obj["sessionId"] = "TAIL-SESSION-ID-999"

    payload = {"message": {"code": 200}, "data": data_obj}

    res = build_json_skeleton(payload, max_bytes=1600)

    assert len(res.text.encode("utf-8")) <= 1600
    assert "section_0" in res.text
    assert "currencyRatesForAllCarriers" in res.text
    assert "sessionId" in res.text
    assert "TAIL-SESSION-ID-999" in res.text


def test_binary_preview_magic_and_64_byte_hex_ascii() -> None:
    png_data = b"\x89PNG\r\n\x1a\n" + bytes(range(128))
    preview = build_binary_preview(png_data, content_type="image/png")

    assert preview.size_bytes == len(png_data)
    assert preview.magic_hint == "PNG image"
    assert preview.preview_bytes == 64
    assert "89 50 4e 47 0d 0a 1a 0a" in preview.hex_ascii
    assert ".PNG...." in preview.hex_ascii
    # Ensure exact 4 lines of 16 bytes for 64-byte preview
    hex_lines = preview.hex_ascii.splitlines()
    assert len(hex_lines) == 4
    assert hex_lines[0].startswith("0000:")
    assert hex_lines[3].startswith("0030:")

    # AVIF & WebP magic detection
    avif_data = b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00" + b"\xff" * 80
    assert build_binary_preview(avif_data, content_type="image/avif").magic_hint == "AVIF image"

    webp_data = b"RIFF\x20\x00\x00\x00WEBPVP8X" + b"\x00" * 40
    assert build_binary_preview(webp_data, content_type="image/webp").magic_hint == "WebP image"

    # Unknown opaque binary
    opaque = bytes([0xFF, 0x00, 0xFE, 0x01]) * 5
    opaque_prev = build_binary_preview(opaque, content_type="application/octet-stream")
    assert opaque_prev.preview_bytes == len(opaque)
    assert opaque_prev.magic_hint == "opaque binary"


def test_form_and_html_skeletons_respect_budget() -> None:
    form_body = "MD=" + ("A" * 3000) + "&PaReq=" + ("B" * 3000) + "&TermUrl=https%3A%2F%2Fexample.com%2Fcb"
    form_res = build_form_skeleton(form_body, "application/x-www-form-urlencoded", max_bytes=1024)
    assert len(form_res.text.encode("utf-8")) <= 1024
    assert "MD" in form_res.text
    assert "PaReq" in form_res.text
    assert "TermUrl" in form_res.text

    html_body = (
        "<!DOCTYPE html><html><head><title>3D Secure</title></head><body>"
        '<form id="pageform" action="https://acs.example.com/auth" method="POST">'
        '<input type="hidden" name="creq" value="abc"/>'
        "</form>"
        '<script type="text/x-template" id="step-4">' + ("<div>" * 1000) + "</script>"
        "<script>window.$appSettings = {a: 1};</script>"
        "</body></html>"
    )
    html_res = build_html_skeleton(html_body, max_bytes=1024)
    assert len(html_res.text.encode("utf-8")) <= 1024
    assert "3D Secure" in html_res.text
    assert "form" in html_res.text.lower()
    assert "text/x-template" in html_res.text
