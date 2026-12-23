"""Unit tests for non-destructive auto-decoding and encoding provenance tags."""

from __future__ import annotations

import base64
import gzip
import json
from urllib.parse import quote

from mitm_inspect.auto_decode import (
    DecodedBlob,
    decode_form_urlencoded,
    decode_multipart_bytes,
    decode_multipart_items,
    decode_url_components,
    decode_value,
    format_decoded_tag,
)


def _make_jwt(header: dict, payload: dict, sig: bytes = b"0123456789abcdef0123456789abcdef") -> str:
    def _b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    h = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    s = _b64u(sig)
    return f"{h}.{p}.{s}"


def test_decode_jwt_preserves_header_payload_signature_len_and_raw_bytes() -> None:
    token = _make_jwt(
        {"alg": "RS256", "typ": "JWT"},
        {"sub": "user-42", "exp": 1900000000},
        sig=b"\xaa" * 32,
    )
    blob = decode_value(token)
    assert isinstance(blob, DecodedBlob)
    assert blob.tag == "[jwt]"
    assert blob.kind == "jwt"
    assert blob.raw_bytes == len(token.encode("utf-8"))
    assert blob.signature_bytes == 32
    assert blob.decoded["header"] == {"alg": "RS256", "typ": "JWT"}
    assert blob.decoded["payload"] == {"sub": "user-42", "exp": 1900000000}
    assert blob.decoded["signature_bytes"] == 32
    assert format_decoded_tag(blob) == f"[jwt {blob.raw_bytes}B]"


def test_decode_standard_base64_json_and_unpadded_base64url_json() -> None:
    inner = {
        "threeDSMethodUrl": "https://3ds.example.com/method",
        "threeDSServerTransID": "a7480c25-9deb-451f-8828-7c32b3d9508b",
    }
    raw_json = json.dumps(inner, separators=(",", ":")).encode("utf-8")

    # Standard Base64 (padded)
    std_b64 = base64.b64encode(raw_json).decode("ascii")
    blob_std = decode_value(std_b64)
    assert blob_std is not None
    assert blob_std.tag == "[b64→json]"
    assert blob_std.kind == "json"
    assert blob_std.raw_bytes == len(std_b64)
    assert blob_std.decoded == inner

    # Unpadded Base64url (like Adyen threeDSMethodData)
    b64url_unpadded = base64.urlsafe_b64encode(raw_json).rstrip(b"=").decode("ascii")
    # Ensure unpadded length is not a multiple of 4 (adjust inner if needed)
    if len(b64url_unpadded) % 4 == 0:
        inner_pad = {**inner, "x": "1"}
        raw_json2 = json.dumps(inner_pad, separators=(",", ":")).encode("utf-8")
        b64url_unpadded = base64.urlsafe_b64encode(raw_json2).rstrip(b"=").decode("ascii")
        expected = inner_pad
    else:
        expected = inner
    assert len(b64url_unpadded) % 4 != 0

    blob_url = decode_value(b64url_unpadded)
    assert blob_url is not None
    assert blob_url.tag == "[b64url→json]"
    assert blob_url.kind == "json"
    assert blob_url.raw_bytes == len(b64url_unpadded)
    assert blob_url.decoded == expected


def test_decode_base64url_gzip_query_and_json() -> None:
    qs = "integration=api_auth&issuerUrl=https%3A%2F%2Fadyen.example%2F3ds&pspReference=GSZZZQD9Q3CKTJP9"
    gz = gzip.compress(qs.encode("utf-8"))
    b64u_gz = base64.urlsafe_b64encode(gz).rstrip(b"=").decode("ascii")
    assert b64u_gz.startswith("H4sI")

    blob_q = decode_value(b64u_gz)
    assert blob_q is not None
    assert blob_q.tag == "[b64url+gzip→query]"
    assert blob_q.kind == "query"
    assert blob_q.raw_bytes == len(b64u_gz)
    assert blob_q.decoded["integration"] == "api_auth"
    assert blob_q.decoded["pspReference"] == "GSZZZQD9Q3CKTJP9"

    js = json.dumps({"state": "ok", "step": 3}).encode("utf-8")
    b64u_gz_json = base64.urlsafe_b64encode(gzip.compress(js)).rstrip(b"=").decode("ascii")
    blob_j = decode_value(b64u_gz_json)
    assert blob_j is not None
    assert blob_j.tag == "[b64url+gzip→json]"
    assert blob_j.kind == "json"
    assert blob_j.decoded == {"state": "ok", "step": 3}


def test_decode_url_encoded_json_html_and_html_in_json_strings() -> None:
    # URL-encoded JSON
    enc_json = quote('{"redirect":true,"code":"OK"}', safe="")
    blob_uj = decode_value(enc_json)
    assert blob_uj is not None
    assert blob_uj.tag == "[url→json]"
    assert blob_uj.decoded == {"redirect": True, "code": "OK"}

    # HTML fragment string inside JSON field
    html_frag = '<form name="paymentForm"action="https://pay.example/3ds"method="POST"><input type="hidden"name="MD"value="abc"></form>'
    blob_html = decode_value(html_frag, in_json=True)
    assert blob_html is not None
    assert blob_html.tag == "[html-in-json]"
    assert blob_html.kind == "html"
    assert blob_html.raw_bytes == len(html_frag.encode("utf-8"))

    # Plain non-encoded strings must NOT falsely decode
    assert decode_value("hello world") is None
    assert decode_value("202612073") is None
    assert decode_value("a7480c25-9deb-451f-8828-7c32b3d9508b") is None
    assert decode_value("https://www.airarabia.com/en/booking/payment") is None


def test_decode_form_urlencoded_with_nested_b64url_json() -> None:
    inner = {"threeDSServerTransID": "1111-2222", "url": "https://example.com/notify"}
    tok = base64.urlsafe_b64encode(json.dumps(inner).encode("utf-8")).rstrip(b"=").decode("ascii")
    body = f"MD=GPB0806&threeDSMethodData={tok}"

    fields = decode_form_urlencoded(body)
    assert len(fields) == 2
    assert fields[0].name == "MD"
    assert fields[0].value == "GPB0806"
    assert fields[0].decoded is None

    assert fields[1].name == "threeDSMethodData"
    assert fields[1].decoded is not None
    assert fields[1].decoded.tag == "[b64url→json]"
    assert fields[1].decoded.decoded == inner


def test_decode_multipart_bytes_and_items_with_nested_json_part() -> None:
    boundary = "----WebKitFormBoundaryABC"
    raw = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="pspReference"\r\n\r\n'
        "GSZZZQD9Q3CKTJP9\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="data"\r\n\r\n'
        '{"type":"INFO","message":"PaRes received"}\r\n'
        f"--{boundary}--\r\n"
    ).encode("utf-8")
    ct = f"multipart/form-data; boundary={boundary}"

    parts = decode_multipart_bytes(raw, ct)
    assert [p.name for p in parts] == ["pspReference", "data"]
    assert parts[0].value == "GSZZZQD9Q3CKTJP9"
    assert parts[0].decoded is None
    assert parts[1].decoded is not None
    assert parts[1].decoded.kind == "json"
    assert parts[1].decoded.tag == "[multipart→json]"
    assert parts[1].decoded.decoded == {"type": "INFO", "message": "PaRes received"}

    # Also verify direct mitmproxy MultiDictView[bytes, bytes] compatibility
    items_bytes = [
        (b"pspReference", b"GSZZZQD9Q3CKTJP9"),
        (b"data", b'{"type":"INFO","ok":true}'),
    ]
    parts_from_mitm = decode_multipart_items(items_bytes)
    assert len(parts_from_mitm) == 2
    assert parts_from_mitm[0].name == "pspReference"
    assert parts_from_mitm[1].decoded is not None
    assert parts_from_mitm[1].decoded.decoded == {"type": "INFO", "ok": True}


def test_decode_url_components_decodes_gzip_path_segment_and_jwt_query() -> None:
    gz_seg = base64.urlsafe_b64encode(
        gzip.compress(b"integration=api_auth&pspReference=ABC123")
    ).rstrip(b"=").decode("ascii")
    jwt_tok = _make_jwt({"alg": "RS256"}, {"sub": "vault"})

    decoded = decode_url_components(
        path=f"/checkoutshopper/threeDS/checkoutRedirect/{gz_seg}",
        query=f"access_token={jwt_tok}&plain=1",
    )
    by_loc = {loc: blob for loc, blob in decoded}
    assert "url.path[3]" in by_loc
    assert by_loc["url.path[3]"].tag == "[b64url+gzip→query]"
    assert by_loc["url.path[3]"].decoded["pspReference"] == "ABC123"
    assert "url.query.access_token" in by_loc
    assert by_loc["url.query.access_token"].tag == "[jwt]"
    assert "url.query.plain" not in by_loc
