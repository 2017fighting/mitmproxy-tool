"""CLI seam tests for `show` auto-decoding summaries and `body --html`."""

from __future__ import annotations

import base64
import gzip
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


def _make_jwt(header: dict, payload: dict) -> str:
    def _b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return (
        f"{_b64u(json.dumps(header, separators=(',', ':')).encode())}."
        f"{_b64u(json.dumps(payload, separators=(',', ':')).encode())}."
        f"{_b64u(b'0123456789abcdef0123456789abcdef')}"
    )


def test_body_html_extracts_forms_js_state_redirects_and_template_skips(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    fp_obj = {
        "threeDSMethodUrl": "https://3ds.sunrate.com/3ds-method-start?org=EPS",
        "threeDSServerTransID": "a7480c25-9deb-451f-8828-7c32b3d9508b",
    }
    fp_b64 = base64.b64encode(json.dumps(fp_obj).encode("utf-8")).decode("ascii")
    vue_tpl = "<div>" + ("<custom-input />" * 400) + "</div>"
    big_list = [{"code": f"C{i}", "label": f"Item {i}"} for i in range(250)]

    html_doc = (
        "<!DOCTYPE html><html><head><title>Payment Step</title></head><body>"
        f'<script type="text/x-template" id="step-4">{vue_tpl}</script>'
        '<form id="pageform" method="post" action="https://acs.example/3ds">'
        '<input type="hidden" name="MD" value="MDVAL99">'
        "</form>"
        "<script>"
        'window.$appSettings = { apiVersion: "202612073" };\n'
        f'window.hydrateClient({{ component: "start", fingerprintToken: "{fp_b64}" }});\n'
        f"var countriesList = {json.dumps(big_list)};\n"
        "window.onload = function() {\n"
        "  document.getElementById('pageform').submit();\n"
        "  window.location.href = 'https://cb.example/ret?redirectResult=ABC%21123&amp;ok=1';\n"
        "};"
        "</script></body></html>"
    ).encode("utf-8")

    flow = make_http_flow(
        method="GET",
        pretty_host="www.airarabia.com",
        path="/en/booking/payment",
        resp_headers={"content-type": "text/html; charset=utf-8"},
        resp_content=html_doc,
    )
    cap = write_capture(tmp_path / "html.mitm", [flow])

    # Text output for `body --html`
    code, out, _ = _run_cli(
        ["body", str(cap), "#1", "--html", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert len(out.encode("utf-8")) <= 4096
    assert "text/x-template" in out
    assert "pageform" in out
    assert "auto-submit" in out
    assert "MD" in out
    assert "window.$appSettings" in out
    assert "202612073" in out
    assert "window.hydrateClient" in out
    assert "[b64→json" in out
    assert "a7480c25-9deb-451f-8828-7c32b3d9508b" in out
    assert "countriesList" in out
    assert "list[250]" in out
    assert "window.location.href" in out
    assert "redirectResult" in out

    # JSON output for `body --html --json`
    code, out_json, err_json = _run_cli(
        ["body", str(cap), "1", "--html", "--json", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert err_json == ""  # warm hit
    data = json.loads(out_json)
    assert data["mode"] == "html"
    ext = data["html_extraction"]
    assert ext["meta"]["skipped_templates"]["count"] == 1
    assert len(ext["forms"]) == 1
    assert ext["forms"][0]["auto_submit"] is True
    assert any(s["name"] == "window.$appSettings" for s in ext["js_states"])
    assert any(s["name"] == "window.hydrateClient" for s in ext["js_states"])
    assert len(ext["js_redirects"]) == 1
    assert ext["js_redirects"][0]["query_params"]["redirectResult"] == "ABC!123"


def test_body_html_and_show_on_html_in_json_and_auto_decoded_forms_multipart_url(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    gz_seg = base64.urlsafe_b64encode(
        gzip.compress(b"integration=api_auth&pspReference=PSP123")
    ).rstrip(b"=").decode("ascii")
    td_tok = base64.urlsafe_b64encode(
        json.dumps({"threeDSServerTransID": "tx-777"}).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    jwt_tok = _make_jwt({"alg": "RS256"}, {"sub": "user-9"})

    # Flow 1: JSON response with embedded HTML form + JWT cookie
    form_html = (
        '<form name="paymentForm"action="https://adyen.example/go"method="POST">'
        '<input type="hidden"name="MD"value="MD999">'
        '<input type="hidden"name="PaReq"value="PQ999">'
        "</form>"
    )
    f1 = make_http_flow(
        method="POST",
        pretty_host="www.airarabia.com",
        path=f"/api/payment/ReservationCreate/{gz_seg}",
        req_headers={
            "content-type": "application/x-www-form-urlencoded",
            "cookie": f"afd_azwaf_jsclearance={jwt_tok}",
        },
        req_content=f"threeDSMethodData={td_tok}".encode("utf-8"),
        resp_headers={"content-type": "application/json; charset=utf-8"},
        resp_content=json.dumps(
            {"data": {"ExternalPgDetails": {"RedirectionUrl": form_html}, "Pnr": "ABC123"}}
        ).encode("utf-8"),
        ts_start=100.0,
    )

    # Flow 2: multipart/form-data request with nested JSON part
    boundary = "----BoundaryXYZ"
    mp_body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="pspReference"\r\n\r\n'
        "PSP123\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="data"\r\n\r\n'
        '{"type":"INFO","message":"PaRes received"}\r\n'
        f"--{boundary}--\r\n"
    ).encode("utf-8")
    f2 = make_http_flow(
        method="POST",
        pretty_host="checkout.example.com",
        path="/threeDS2/log.shtml",
        req_headers={"content-type": f"multipart/form-data; boundary={boundary}"},
        req_content=mp_body,
        resp_headers={"content-type": "text/plain"},
        resp_content=b"ok",
        ts_start=101.0,
    )

    cap = write_capture(tmp_path / "combo.mitm", [f1, f2])

    # `show` on Flow 1 surfaces provenance tags + raw byte lengths + `--html` NEXT hint
    code, out_show1, _ = _run_cli(
        ["show", str(cap), "#1", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert len(out_show1.encode("utf-8")) <= 4096
    assert "[b64url+gzip→query" in out_show1
    assert "[b64url→json" in out_show1
    assert "[jwt" in out_show1
    assert "[html-in-json]" in out_show1
    assert "--html" in out_show1

    # `body --html` on JSON Flow 1 extracts the embedded <form> with MD/PaReq
    code, out_html1, _ = _run_cli(
        ["body", str(cap), "#1", "--html", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "[html-in-json]" in out_html1
    assert ".data.ExternalPgDetails.RedirectionUrl" in out_html1
    assert "paymentForm" in out_html1
    assert "MD" in out_html1
    assert "PaReq" in out_html1

    # `show` on Flow 2 decodes multipart nested JSON part with provenance tag
    code, out_show2, _ = _run_cli(
        ["show", str(cap), "#2", "--cache-dir", str(cache_dir)], capsys
    )
    assert code == 0
    assert "[multipart→json" in out_show2
    assert "PaRes received" in out_show2

    # Conflicting flags `--html` + `--path` rejected cleanly
    code, out_bad, err_bad = _run_cli(
        ["body", str(cap), "#1", "--html", "--path", ".data", "--cache-dir", str(cache_dir)],
        capsys,
    )
    assert code != 0
    assert out_bad == ""
    assert "--html" in err_bad
