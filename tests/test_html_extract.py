"""Unit tests for structured HTML and 4-pattern <script> extraction."""

from __future__ import annotations

import base64
import json

from mitm_inspect.html_extract import (
    extract_html,
    extract_html_from_json,
)


def test_extracts_forms_missing_whitespace_empty_action_auto_submit_and_hidden_decoding() -> None:
    inner_fp = {"threeDSServerTransID": "tx-123", "threeDSMethodUrl": "https://acs.example/m"}
    b64_tok = base64.b64encode(json.dumps(inner_fp).encode("utf-8")).decode("ascii")
    html = (
        '<html><body>'
        '<form name="paymentForm"action="https://adyen.example/redirect"method="POST">'
        '<input type="hidden"name="MD"value="ABC123">'
        f'<input type="hidden"name="payload"value="{b64_tok}">'
        '</form>'
        '<form id="pageform" method="post" action="">'
        '<input type="hidden" name="PaRes" value="XYZ">'
        '</form>'
        '<script>window.onload = function() { document.getElementById("pageform").submit(); };</script>'
        '</body></html>'
    )

    res = extract_html(html)
    assert len(res.forms) == 2

    f0 = res.forms[0]
    assert f0.name == "paymentForm"
    assert f0.action == "https://adyen.example/redirect"
    assert f0.method == "POST"
    assert f0.is_self_post is False
    assert [i.name for i in f0.inputs] == ["MD", "payload"]
    assert all(i.is_hidden for i in f0.inputs)
    assert f0.inputs[1].decoded is not None
    assert f0.inputs[1].decoded.tag == "[b64→json]"
    assert f0.inputs[1].decoded.decoded == inner_fp

    f1 = res.forms[1]
    assert f1.id == "pageform"
    assert f1.action == ""
    assert f1.is_self_post is True
    assert f1.auto_submit is True
    assert f1.inputs[0].name == "PaRes"


def test_skips_vue_x_template_and_extracts_global_and_json_script_states() -> None:
    vue_tpl = "<div>" + ("<custom-input :label='x'></custom-input>" * 500) + "</div>"
    big_countries = [{"code": f"C{i:03d}", "name": f"Country {i}"} for i in range(400)]
    html = (
        "<!DOCTYPE html><html><head><title>Booking Payment</title></head><body>"
        f'<script type="text/x-template" id="step-4">{vue_tpl}</script>'
        '<script id="__NEXT_DATA__" type="application/json">{"page":"/pay","buildId":"b1"}</script>'
        "<script>"
        'window.$appSettings = { apiVersion: "202612073" };\n'
        'window.__INITIAL_STATE__ = {"step": 4, "currency": "AED"};\n'
        'window.bookingChannel = "web";\n'
        f"var countriesList = {json.dumps(big_countries)};\n"
        "</script>"
        "</body></html>"
    )

    res = extract_html(html)
    assert res.skipped_templates_count == 1
    assert res.skipped_templates_bytes == len(vue_tpl.encode("utf-8"))
    assert res.skipped_templates_ratio > 0.4

    by_name = {s.name: s for s in res.js_states}
    assert "script#__NEXT_DATA__" in by_name
    assert by_name["script#__NEXT_DATA__"].pattern == "json_script"
    assert by_name["script#__NEXT_DATA__"].value == {"page": "/pay", "buildId": "b1"}

    assert "window.$appSettings" in by_name
    assert by_name["window.$appSettings"].pattern == "global_state"
    assert by_name["window.$appSettings"].value == {"apiVersion": "202612073"}

    assert "window.__INITIAL_STATE__" in by_name
    assert by_name["window.__INITIAL_STATE__"].value == {"step": 4, "currency": "AED"}

    assert "window.bookingChannel" in by_name
    assert by_name["window.bookingChannel"].value == "web"

    # Oversized JS object/array converts to JSON Skeleton instead of raw dump
    assert "countriesList" in by_name
    assert by_name["countriesList"].oversized is True
    assert by_name["countriesList"].skeleton_text is not None
    assert "list[400]" in by_name["countriesList"].skeleton_text


def test_extracts_hydration_call_with_nested_b64_and_ignores_fetch_beacons() -> None:
    fp_obj = {
        "threeDSMethodNotificationURL": "https://adyen.example/notify",
        "threeDSMethodUrl": "https://3ds.sunrate.com/3ds-method-start?org=EPS",
        "threeDSServerTransID": "a7480c25-9deb-451f-8828-7c32b3d9508b",
    }
    fp_b64 = base64.b64encode(json.dumps(fp_obj).encode("utf-8")).decode("ascii")
    html = f"""
    <html><body>
    <script>
      fetch("https://palauthentication-live.adyen.com/logs?clientKey=abc", {{
        method: "POST",
        body: JSON.stringify({{ level: "INFO" }})
      }});
      (function(w,d,s,l,i){{w[l]=w[l]||[];w[l].push({{'gtm.start': 123, event:'gtm.js'}});}})();
    </script>
    <script type="module">
      // hydrate app state
      window.hydrateClient({{
        component: "start",
        pspReference: "GSZZZQD9Q3CKTJP9",
        fingerprintToken: "{fp_b64}",
        isCardMatch: false,
        theme: {{ logo: "" }},
        version: "3.4.15"
      }});
    </script>
    </body></html>
    """

    res = extract_html(html)
    names = [s.name for s in res.js_states]
    assert "window.hydrateClient" in names
    assert not any("fetch" in n for n in names)
    assert not any("push" in n for n in names)

    hyd = next(s for s in res.js_states if s.name == "window.hydrateClient")
    assert hyd.pattern == "hydration_call"
    assert hyd.value["component"] == "start"
    assert hyd.value["pspReference"] == "GSZZZQD9Q3CKTJP9"
    assert "fingerprintToken" in hyd.decoded_fields
    fp_blob = hyd.decoded_fields["fingerprintToken"]
    assert fp_blob.tag == "[b64→json]"
    assert fp_blob.decoded == fp_obj


def test_extracts_explicit_js_redirects_and_unescapes_amp() -> None:
    html = """
    <html><body><script type="text/javascript">
      window.onload = function() {
        window.location.href = 'https://callback.example/aeroPayRedirectCallback/abc?redirectResult=Ab02b4c0%21XYZ&amp;step=done'.replace(/&amp;/g, '&');
      };
      function fallback() {
        location.replace("https://fallback.example/next?code=200");
      }
    </script></body></html>
    """

    res = extract_html(html)
    assert len(res.js_redirects) == 2

    r0 = res.js_redirects[0]
    assert r0.expression == "window.location.href"
    assert "&amp;" not in r0.url
    assert "redirectResult=Ab02b4c0%21XYZ&step=done" in r0.url
    assert r0.query_params["redirectResult"] == "Ab02b4c0!XYZ"
    assert r0.query_params["step"] == "done"

    r1 = res.js_redirects[1]
    assert r1.expression == "location.replace"
    assert r1.url == "https://fallback.example/next?code=200"
    assert r1.query_params["code"] == "200"


def test_extract_html_from_json_detects_embedded_form_with_json_path() -> None:
    form_html = (
        '<form name="paymentForm"action="https://checkoutshopper-live.adyen.com/checkoutshopper/threeDS/checkoutRedirect/tok"method="POST">'
        '<input type="hidden"name="MD"value="MDVAL123">'
        '<input type="hidden"name="PaReq"value="PAREQ456">'
        "</form>"
    )
    payload = {
        "data": {
            "Pnr": "ABC123",
            "ExternalPgDetails": {
                "RedirectionUrl": form_html,
                "PostInputData": form_html,
            },
        }
    }

    embedded = extract_html_from_json(payload)
    assert len(embedded) == 2
    assert embedded[0].json_path == ".data.ExternalPgDetails.RedirectionUrl"
    assert embedded[0].provenance_tag == "[html-in-json]"
    assert embedded[0].raw_bytes == len(form_html.encode("utf-8"))
    assert len(embedded[0].extraction.forms) == 1
    form = embedded[0].extraction.forms[0]
    assert form.name == "paymentForm"
    assert form.method == "POST"
    assert [inp.name for inp in form.inputs] == ["MD", "PaReq"]
