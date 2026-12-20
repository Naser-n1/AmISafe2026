"""CORS misconfiguration, open redirect, and Host header injection scanner."""
import os
import time
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import requests

from ._throttle import browser_headers, capture_evidence, throttle, ua

requests.packages.urllib3.disable_warnings()

_EVIL_ORIGIN = "https://evil-researcher.com"


def scan_cors(url: str, cookies: str = None, output_callback=None) -> list[dict]:
    """
    Test for CORS misconfiguration:
    - Origin reflection (wildcard or echo of supplied origin)
    - Null origin accepted
    - Subdomain wildcard accepted (evil.target.com)
    - Credentials with wildcard
    """
    findings = []
    hdrs = browser_headers()
    if not cookies:
        cookies = os.environ.get("AMISAFE_COOKIE")
    if cookies:
        hdrs["Cookie"] = cookies
    session = requests.Session()

    parsed = urlparse(url)
    target_host = parsed.netloc.split(":")[0]

    test_origins = [
        (_EVIL_ORIGIN,                                    "arbitrary origin"),
        ("null",                                          "null origin"),
        (f"https://evil.{target_host}",                  "subdomain wildcard"),
        (f"https://{target_host}.evil-researcher.com",   "prefix bypass"),
    ]

    for origin, label in test_origins:
        try:
            hdrs["User-Agent"] = ua()
            hdrs["Origin"] = origin
            resp = session.get(url, headers=hdrs, timeout=5, verify=False)
            throttle()
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

            if not acao:
                continue
            if acao == "*" and acac == "true":
                findings.append({
                    "type":     "CORS — wildcard with credentials",
                    "url":      url,
                    "evidence": "ACAO: * + ACAC: true (browsers block but misconfigured)",
                    "severity": "HIGH",
                    **capture_evidence(resp),
                })
            elif acao == "*" and acac != "true":
                if output_callback:
                    output_callback(f"[dim]CORS[/dim] {label} → ACAO=* (public wildcard, no creds — INFO only)")
            elif acao == origin:
                severity = "HIGH" if acac == "true" else "MEDIUM"
                findings.append({
                    "type":     f"CORS — {label} reflected",
                    "url":      url,
                    "payload":  origin,
                    "evidence": f"Access-Control-Allow-Origin: {acao}  |  Credentials: {acac or 'false'}",
                    "severity": severity,
                    **capture_evidence(resp),
                })
                if output_callback:
                    output_callback(f"[red]CORS[/red] {label} → ACAO={acao} ACAC={acac}")
        except Exception:
            continue

    return findings


def scan_open_redirect(url: str, cookies: str = None, output_callback=None) -> list[dict]:
    """Test URL parameters for open redirect to an external domain."""
    findings = []
    hdrs = browser_headers()
    if not cookies:
        cookies = os.environ.get("AMISAFE_COOKIE")
    if cookies:
        hdrs["Cookie"] = cookies
    session = requests.Session()
    session.max_redirects = 5

    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)

    redirect_payloads = [
        "https://evil-researcher.com",
        "//evil-researcher.com",
        "////evil-researcher.com",
        "/\\evil-researcher.com",
        "https:evil-researcher.com",
        "%2F%2Fevil-researcher.com",
        "https%3A%2F%2Fevil-researcher.com",
    ]

    _redirect_params = {"url", "redirect", "next", "return", "returnurl", "redirect_uri",
                        "callback", "continue", "dest", "destination", "go", "goto", "uri",
                        "link", "location", "ref", "referrer", "redir", "out", "view", "target"}

    test_params = {p: params[p] for p in params if p.lower() in _redirect_params}
    if not test_params:
        test_params = {p: ["http://test.com"] for p in ["url", "redirect", "next", "return"]}

    deadline = time.time() + 20
    for param in test_params:
        for payload in redirect_payloads:
            if time.time() > deadline:
                break
            q = dict(params)
            q[param] = [payload]
            test_url = urlunparse(parsed._replace(query=urlencode(q, doseq=True)))
            try:
                hdrs["User-Agent"] = ua()
                resp = session.get(test_url, headers=hdrs, timeout=4,
                                   verify=False, allow_redirects=True)
                throttle()
                final = urlparse(resp.url)
                if "evil-researcher" in final.netloc:
                    findings.append({
                        "type":     "Open Redirect",
                        "param":    param,
                        "payload":  payload,
                        "url":      test_url,
                        "evidence": f"Redirected to: {resp.url}",
                        "severity": "MEDIUM",
                        **capture_evidence(resp),
                    })
                    if output_callback:
                        output_callback(f"[red]Open Redirect[/red] {param}={payload}")
                    break
            except Exception:
                continue

    return findings


def scan_host_header(url: str, cookies: str = None, output_callback=None) -> list[dict]:
    """Test for Host header injection — reflected in body or used for redirect."""
    findings = []
    hdrs = browser_headers()
    if not cookies:
        cookies = os.environ.get("AMISAFE_COOKIE")
    if cookies:
        hdrs["Cookie"] = cookies
    session = requests.Session()

    evil_host = "evil-researcher.com"
    test_headers = [
        {"Host": evil_host},
        {"X-Forwarded-Host": evil_host},
        {"X-Host": evil_host},
        {"X-Forwarded-Server": evil_host},
        {"X-HTTP-Host-Override": evil_host},
    ]

    try:
        base_resp = session.get(url, headers=hdrs, timeout=5, verify=False)
        base_body = base_resp.text
    except Exception:
        return []

    for extra in test_headers:
        hdr_name = list(extra.keys())[0]
        h = dict(hdrs)
        h.update(extra)
        try:
            h["User-Agent"] = ua()
            resp = session.get(url, headers=h, timeout=5, verify=False)
            throttle()
            if evil_host in resp.text and evil_host not in base_body:
                findings.append({
                    "type":     f"Host Header Injection via {hdr_name}",
                    "url":      url,
                    "payload":  evil_host,
                    "evidence": f"{hdr_name}: {evil_host} reflected in response",
                    "severity": "MEDIUM",
                    **capture_evidence(resp),
                })
                if output_callback:
                    output_callback(f"[red]Host Header Injection[/red] via {hdr_name}")
                break
        except Exception:
            continue

    return findings
