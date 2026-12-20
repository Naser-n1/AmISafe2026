"""Pure Python SSRF scanner — no external tools needed.

Uses an interactsh-style OOB server if configured, otherwise checks for
internal IP responses, metadata endpoint responses, and redirect behavior.
"""
import html as _html
import os
import re
import socket
import time
from urllib.parse import parse_qs, quote, quote_plus, urlencode, urlparse, urlunparse

import requests

from ._throttle import (
    BUTTON_FIELDS,
    browser_headers,
    capture_evidence,
    get_scanner_deadline,
    throttle,
    ua,
)
from .payload_tester import load_payloads

requests.packages.urllib3.disable_warnings()

INTERNAL_INDICATORS = [
    "ami-id", "instance-id", "iam/security-credentials",
    "placement/region", "local-hostname", "public-keys/",
    "computeMetadata/v1", "metadata.google.internal",
    "instance/service-accounts", "project/project-id",
    "metadata/instance?api-version",
    "azEnvironment", "subscriptionId",
    "latest/meta-data/instance-id",
]


def _is_internal_ip(ip: str) -> bool:
    try:
        parts = [int(x) for x in ip.split(".")]
        if parts[0] == 10:
            return True
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        if parts[0] == 192 and parts[1] == 168:
            return True
        if parts[0] == 127:
            return True
    except Exception:
        pass
    return False


def scan(url: str, post_data: dict = None, oob_server: str = None,
         cookies: str = None, output_callback=None) -> list[dict]:
    """Test URL GET parameters and optional POST form fields for SSRF."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params and not post_data:
        return [{"info": "No URL parameters to test for SSRF."}]

    payloads = load_payloads("ssrf")
    if oob_server:
        oob_base = oob_server.rstrip("/")
        oob_payloads   = [p.replace("OOBSERVER", oob_base)
                          for p in payloads if "OOBSERVER" in p]
        imds_payloads  = [p for p in payloads if "OOBSERVER" not in p]
        payloads = oob_payloads + imds_payloads
    else:
        payloads = [p for p in payloads if "OOBSERVER" not in p]

    findings = []
    hdrs     = browser_headers()
    if not cookies:
        cookies = os.environ.get("AMISAFE_COOKIE")
    if cookies:
        hdrs["Cookie"] = cookies

    session = requests.Session()
    session.max_redirects = 3

    _deadline = time.time() + get_scanner_deadline()

    _baselines: dict[str, str] = {}
    for param in params:
        try:
            _bp = dict(params)
            _bp[param] = ["http://192.0.2.1/"]
            _bq = urlencode(_bp, doseq=True)
            _br = session.get(urlunparse(parsed._replace(query=_bq)),
                              headers=browser_headers(), timeout=2,
                              verify=False, allow_redirects=True)
            _baselines[param] = _br.text
        except Exception:
            _baselines[param] = ""

    for param in params:
        if time.time() > _deadline:
            break
        _base_body = _baselines.get(param, "")
        for payload in payloads:
            if time.time() > _deadline:
                break
            test_params = dict(params)
            test_params[param] = [payload]
            new_query = urlencode(test_params, doseq=True)
            test_url  = urlunparse(parsed._replace(query=new_query))
            try:
                hdrs["User-Agent"] = ua()
                resp = session.get(test_url, headers=hdrs, timeout=2,
                                   verify=False, allow_redirects=True)
                body    = resp.text
                headers = str(resp.headers)

                if body == _base_body:
                    continue
                throttle()

                if oob_server and oob_server.rstrip("/").split("/")[-1] in payload:
                    continue

                body_stripped = body
                for _variant in {payload, _html.escape(payload), _html.escape(payload, quote=False),  # noqa: F823
                                 quote(payload, safe=""), quote_plus(payload),
                                 payload.replace("/", "\\/")}:
                    body_stripped = body_stripped.replace(_variant, "")
                for indicator in INTERNAL_INDICATORS:
                    pattern = indicator if indicator.startswith(r"\d") else re.escape(indicator)
                    if re.search(pattern, body_stripped, re.I) or re.search(pattern, headers, re.I):
                        finding = {
                            "type":     "SSRF",
                            "param":    param,
                            "payload":  payload,
                            "url":      test_url,
                            "evidence": indicator,
                            **capture_evidence(resp),
                        }
                        findings.append(finding)
                        if output_callback:
                            output_callback(f"[red]SSRF[/red] {param}={payload[:40]} → {indicator}")
                        break
                if findings and findings[-1].get("param") == param and findings[-1].get("payload") == payload:
                    break

                final_url = resp.url
                final_host = urlparse(final_url).hostname or ""
                try:
                    resolved = socket.gethostbyname(final_host)
                    if _is_internal_ip(resolved) and final_host not in (urlparse(url).hostname, ""):
                        findings.append({
                            "type":     "SSRF",
                            "param":    param,
                            "payload":  payload,
                            "url":      test_url,
                            "evidence": f"Redirected to internal IP {resolved}",
                        })
                except Exception:
                    pass

            except Exception:
                continue

    if post_data:
        hdrs2 = browser_headers()
        if cookies:
            hdrs2["Cookie"] = cookies
        session2 = requests.Session()
        session2.max_redirects = 3
        for param in [k for k in post_data if k.lower() not in BUTTON_FIELDS]:
            if time.time() > _deadline:
                break
            for payload in payloads:
                if time.time() > _deadline:
                    break
                data = {**post_data, param: payload}
                try:
                    hdrs2["User-Agent"] = ua()
                    resp = session2.post(url, data=data, headers=hdrs2, timeout=2,
                                        verify=False, allow_redirects=True)
                    throttle()
                    rhdrs = str(resp.headers)
                    import html as _h
                    from urllib.parse import quote, quote_plus
                    body_post = resp.text
                    for _v in {payload, _h.escape(payload), _h.escape(payload, quote=False),
                                quote(payload, safe=""), quote_plus(payload)}:
                        body_post = body_post.replace(_v, "")
                    for indicator in INTERNAL_INDICATORS:
                        pattern = indicator if indicator.startswith(r"\d") else re.escape(indicator)
                        if re.search(pattern, body_post, re.I) or re.search(pattern, rhdrs, re.I):
                            findings.append({
                                "type": "SSRF [POST]", "param": param,
                                "payload": payload, "url": url, "evidence": indicator,
                                **capture_evidence(resp),
                            })
                            break
                except Exception:
                    continue

    return findings
