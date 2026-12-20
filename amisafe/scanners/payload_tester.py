"""
Payload tester — manually test a URL+param with payloads from the library.
No external tools required, just requests.
"""
import os
import time
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import requests

from ._throttle import browser_headers

PAYLOADS_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "payloads")


def load_payloads(vuln_type: str) -> list[str]:
    """Load payloads for a vulnerability type (sqli, xss, ssrf, lfi, ssti, cmdi, rce)."""
    path = os.path.join(PAYLOADS_DIR, f"{vuln_type}.txt")
    if not os.path.isfile(path):
        return []
    with open(path) as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def inject_param(url: str, param: str, payloads: list[str],
                 method: str = "GET", cookies: str = None,
                 headers: dict = None, delay: float = 0.5,
                 output_callback=None) -> list[dict]:
    """
    Inject each payload into `param` of `url`, return responses with anomalies noted.
    """
    parsed  = urlparse(url)
    base_qs = parse_qs(parsed.query, keep_blank_values=True)

    hdrs = browser_headers()
    if headers:
        hdrs.update(headers)
    if cookies:
        hdrs["Cookie"] = cookies

    results = []
    session = requests.Session()

    try:
        baseline = session.get(url, headers=hdrs, timeout=10, verify=False, allow_redirects=True)
        baseline_len = len(baseline.text)
        baseline_time = baseline.elapsed.total_seconds()
    except Exception as e:
        return [{"error": f"Baseline request failed: {e}"}]

    for payload in payloads:
        qs = dict(base_qs)
        qs[param] = [payload]
        new_query = urlencode(qs, doseq=True)
        new_url   = urlunparse(parsed._replace(query=new_query))

        try:
            if method.upper() == "POST":
                resp = session.post(url, data={param: payload}, headers=hdrs,
                                    timeout=10, verify=False, allow_redirects=True)
            else:
                resp = session.get(new_url, headers=hdrs, timeout=10,
                                   verify=False, allow_redirects=True)
        except requests.exceptions.Timeout:
            if output_callback:
                output_callback(f"  TIMEOUT on payload: {payload[:50]}")
            results.append({"payload": payload, "status": "TIMEOUT",
                            "anomaly": "timeout — possible blind injection"})
            time.sleep(delay)
            continue
        except Exception:
            continue

        anomalies = _detect_anomaly(resp, baseline_len, baseline_time, payload)

        if anomalies:
            result = {
                "payload":   payload,
                "url":       new_url,
                "status":    resp.status_code,
                "length":    len(resp.text),
                "anomalies": anomalies,
            }
            results.append(result)
            if output_callback:
                output_callback(f"  [!] ANOMALY on '{payload[:50]}': {anomalies}")

        time.sleep(delay)

    return results


def _detect_anomaly(resp, baseline_len: int, baseline_time: float, payload: str) -> list[str]:
    """Check for signs of successful injection."""
    anomalies = []
    text  = resp.text.lower()
    blen  = baseline_len
    rlen  = len(resp.text)
    rtime = resp.elapsed.total_seconds()

    if rtime > baseline_time + 4:
        anomalies.append(f"time-delay {rtime:.1f}s (baseline {baseline_time:.1f}s)")

    diff = abs(rlen - blen)
    if diff > 500:
        anomalies.append(f"response-length-change +{diff}")

    sql_errors = [
        "you have an error in your sql syntax",
        "warning: mysql",
        "unclosed quotation mark",
        "quoted string not properly terminated",
        "sqlstate",
        "odbc driver",
        "ora-",
        "pg::syntaxerror",
        "unterminated string literal",
        "microsoft jet database",
        "microsoft ole db provider for sql server",
    ]
    for sig in sql_errors:
        if sig in text:
            anomalies.append(f"sql-error:{sig[:30]}")
            break

    if "<script>" in payload.lower() and payload.lower() in text:
        anomalies.append("xss-reflected")

    lfi_markers = ["root:x:0:0", "[boot loader]", "\\[extensions\\]", "etc/passwd"]
    for m in lfi_markers:
        if m in text:
            anomalies.append(f"lfi-marker:{m}")
            break

    if resp.status_code in (500, 503):
        anomalies.append(f"status-{resp.status_code}")

    return anomalies
