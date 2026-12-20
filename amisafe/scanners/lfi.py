"""Pure Python LFI/path-traversal scanner — no external tools needed."""
import difflib
import os
import time
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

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

LFI_SIGNATURES = [
    "root:x:0:0",
    "[boot loader]",
    "for 16-bit app support",
    "\\[extensions\\]",
    "mysql:x:",
    "daemon:x:",
    "nobody:x:",
    "www-data:x:",
    "DB_PASSWORD",
    "APP_KEY",
    "SECRET_KEY",
    "[database]",
]
FALSE_POSITIVE_SIGS = ["<!DOCTYPE", "<html", "<HTML"]


def scan(url: str, post_data: dict = None, cookies: str = None,
         output_callback=None) -> list[dict]:
    """Test URL GET parameters and optional POST form fields for LFI/path traversal."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params and not post_data:
        return [{"info": "No URL parameters to test for LFI."}]

    payloads  = load_payloads("lfi")
    findings  = []
    hdrs      = browser_headers()
    if not cookies:
        cookies = os.environ.get("AMISAFE_COOKIE")
    if cookies:
        hdrs["Cookie"] = cookies

    session = requests.Session()
    _deadline = time.time() + get_scanner_deadline()

    try:
        base = session.get(url, headers=hdrs, timeout=2, verify=False)
        base_body = base.text
    except Exception:
        return [{"error": "Could not reach target for LFI scan."}]

    for param in params:
        if time.time() > _deadline:
            break
        for payload in payloads:
            if time.time() > _deadline:
                break
            test_params = dict(params)
            test_params[param] = [payload]
            new_query = urlencode(test_params, doseq=True)
            test_url  = urlunparse(parsed._replace(query=new_query))
            try:
                hdrs["User-Agent"] = ua()
                resp = session.get(test_url, headers=hdrs, timeout=2, verify=False)
                body = resp.text
                if difflib.SequenceMatcher(None, base_body, body).quick_ratio() > 0.99:
                    continue
                throttle()
                for sig in LFI_SIGNATURES:
                    if sig.lower() in body.lower() and sig.lower() not in base_body.lower():
                        finding = {
                            "type":    "LFI",
                            "param":   param,
                            "payload": payload,
                            "url":     test_url,
                            "evidence": sig,
                            **capture_evidence(resp),
                        }
                        findings.append(finding)
                        if output_callback:
                            output_callback(f"[red]LFI[/red] {param}={payload[:40]} → {sig}")
                        break
                if findings and findings[-1].get("param") == param and findings[-1].get("payload") == payload:
                    break
            except Exception:
                continue

    if post_data:
        session2 = requests.Session()
        try:
            hdrs["User-Agent"] = ua()
            base_resp = session2.post(url, data=post_data, headers=hdrs, timeout=2, verify=False)
            post_base = base_resp.text
        except Exception:
            post_base = ""
        for param in [k for k in post_data if k.lower() not in BUTTON_FIELDS]:
            if time.time() > _deadline:
                break
            for payload in payloads:
                if time.time() > _deadline:
                    break
                data = {**post_data, param: payload}
                try:
                    hdrs["User-Agent"] = ua()
                    resp = session2.post(url, data=data, headers=hdrs, timeout=2, verify=False)
                    throttle()
                    body = resp.text
                    if difflib.SequenceMatcher(None, post_base, body).quick_ratio() > 0.99:
                        continue
                    if any(fp.lower() in body[:200].lower() for fp in FALSE_POSITIVE_SIGS):
                        continue
                    for sig in LFI_SIGNATURES:
                        if sig.lower() in body.lower() and sig.lower() not in post_base.lower():
                            findings.append({
                                "type": "LFI [POST]", "param": param,
                                "payload": payload, "url": url, "evidence": sig,
                                **capture_evidence(resp),
                            })
                            break
                except Exception:
                    continue

    return findings
