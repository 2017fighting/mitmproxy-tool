"""Integration tests for persisting extracted_artifacts during Index build."""

from __future__ import annotations

import base64
import gzip
import json
from pathlib import Path

from conftest import make_http_flow, write_capture
from mitm_inspect.cache import ensure_index
from mitm_inspect.schema import SCHEMA_VERSION, open_db, read_artifacts


def _make_jwt(header: dict, payload: dict) -> str:
    def _b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    h = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    s = _b64u(b"signature-bytes-1234567890")
    return f"{h}.{p}.{s}"


def test_schema_version_bumped_and_artifacts_persisted_on_index_build(tmp_path: Path) -> None:
    assert SCHEMA_VERSION >= 2

    jwt_cookie = _make_jwt({"alg": "RS256"}, {"waf": "ok"})
    jwt_access = _make_jwt({"alg": "RS256"}, {"sub": "user-1"})
    gz_seg = base64.urlsafe_b64encode(
        gzip.compress(b"integration=api_auth&pspReference=PSP999")
    ).rstrip(b"=").decode("ascii")
    td_data = base64.urlsafe_b64encode(
        json.dumps({"threeDSServerTransID": "tx-999"}).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    fp_tok = base64.b64encode(
        json.dumps({"threeDSServerTransID": "tx-999", "threeDSMethodUrl": "https://acs.example/m"}).encode("utf-8")
    ).decode("ascii")

    # Flow 1: HTML page with Vue x-template, form, global state, hydration call, and JS redirect + JWT cookie
    html_page = (
        "<!DOCTYPE html><html><head><title>3DS Page</title></head><body>"
        '<script type="text/x-template" id="step-1"><div>' + ("x" * 2000) + "</div></script>"
        '<form id="pageform" method="post" action="https://acs.example/step2">'
        '<input type="hidden" name="MD" value="MD123">'
        "</form>"
        "<script>"
        'window.$appSettings = { apiVersion: "202612073" };\n'
        f'window.hydrateClient({{ component: "start", fingerprintToken: "{fp_tok}" }});\n'
        "window.onload = function() { window.location.href = 'https://cb.example/done?redirectResult=R123&amp;ok=1'; };"
        "</script></body></html>"
    ).encode("utf-8")

    f1 = make_http_flow(
        method="POST",
        pretty_host="checkout.example.com",
        path=f"/threeDS/checkoutRedirect/{gz_seg}?token={jwt_access}",
        req_headers={
            "content-type": "application/x-www-form-urlencoded",
            "cookie": f"waf_clearance={jwt_cookie}",
            "authorization": f"Bearer {jwt_access}",
        },
        req_content=f"threeDSMethodData={td_data}".encode("utf-8"),
        resp_headers={"content-type": "text/html; charset=utf-8"},
        resp_content=html_page,
        ts_start=100.0,
    )

    # Flow 2: JSON response with HTML-in-JSON form AND multipart/form-data request with nested JSON part
    boundary = "----TestBoundary123"
    mp_body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="pspReference"\r\n\r\n'
        "PSP999\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="data"\r\n\r\n'
        '{"type":"INFO","message":"PaRes received"}\r\n'
        f"--{boundary}--\r\n"
    ).encode("utf-8")
    resp_json = json.dumps(
        {
            "data": {
                "ExternalPgDetails": {
                    "RedirectionUrl": '<form name="paymentForm"action="https://adyen.example/go"method="POST"><input type="hidden"name="PaReq"value="PQ1"></form>'
                },
                "access_token": jwt_access,
            }
        }
    ).encode("utf-8")

    f2 = make_http_flow(
        method="POST",
        pretty_host="api.example.com",
        path="/api/payment/ReservationCreate",
        req_headers={"content-type": f"multipart/form-data; boundary={boundary}"},
        req_content=mp_body,
        resp_headers={"content-type": "application/json; charset=utf-8"},
        resp_content=resp_json,
        ts_start=101.0,
    )

    cap = write_capture(tmp_path / "artifacts.mitm", [f1, f2])
    idx = ensure_index(cap, cache_dir=tmp_path / "cache")

    with open_db(idx.db_path) as conn:
        a1 = read_artifacts(conn, 1)
        a1_by_key = {(a.side, a.kind, a.locator): json.loads(a.decoded_text) for a in a1}

        assert ("req", "decoded_blob", "url.path[2]") in a1_by_key
        assert a1_by_key[("req", "decoded_blob", "url.path[2]")]["tag"] == "[b64url+gzip→query]"

        assert ("req", "decoded_blob", "url.query.token") in a1_by_key
        assert a1_by_key[("req", "decoded_blob", "url.query.token")]["tag"] == "[jwt]"

        assert ("req", "decoded_blob", "cookie.waf_clearance") in a1_by_key
        assert a1_by_key[("req", "decoded_blob", "cookie.waf_clearance")]["tag"] == "[jwt]"

        assert ("req", "decoded_blob", "header.authorization") in a1_by_key
        assert a1_by_key[("req", "decoded_blob", "header.authorization")]["tag"] == "[jwt]"

        assert ("req", "decoded_blob", "form.threeDSMethodData") in a1_by_key
        assert a1_by_key[("req", "decoded_blob", "form.threeDSMethodData")]["tag"] == "[b64url→json]"

        assert ("resp", "html_form", "form[0]") in a1_by_key
        assert a1_by_key[("resp", "html_form", "form[0]")]["id"] == "pageform"

        assert ("resp", "js_state", "window.$appSettings") in a1_by_key
        assert ("resp", "js_state", "window.hydrateClient") in a1_by_key
        hyd = a1_by_key[("resp", "js_state", "window.hydrateClient")]
        assert hyd["decoded_fields"]["fingerprintToken"]["tag"] == "[b64→json]"

        assert ("resp", "js_redirect", "window.location.href") in a1_by_key
        assert a1_by_key[("resp", "js_redirect", "window.location.href")]["query_params"]["redirectResult"] == "R123"

        assert ("resp", "html_meta", "document") in a1_by_key
        assert a1_by_key[("resp", "html_meta", "document")]["skipped_templates"]["count"] == 1

        a2 = read_artifacts(conn, 2)
        a2_by_key = {(a.side, a.kind, a.locator): json.loads(a.decoded_text) for a in a2}
        assert ("req", "decoded_blob", "multipart.data") in a2_by_key
        assert a2_by_key[("req", "decoded_blob", "multipart.data")]["tag"] == "[multipart→json]"

        assert ("resp", "html_form", "json:.data.ExternalPgDetails.RedirectionUrl#form[0]") in a2_by_key
        form_in_json = a2_by_key[("resp", "html_form", "json:.data.ExternalPgDetails.RedirectionUrl#form[0]")]
        assert form_in_json["provenance_tag"] == "[html-in-json]"
        assert form_in_json["inputs"][0]["name"] == "PaReq"

        assert ("resp", "decoded_blob", "json:.data.access_token") in a2_by_key
        assert a2_by_key[("resp", "decoded_blob", "json:.data.access_token")]["tag"] == "[jwt]"
