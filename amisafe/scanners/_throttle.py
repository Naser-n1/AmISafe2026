"""Shared request throttle + User-Agent for all scanners."""
import os
import random
import time


def get_scanner_deadline() -> int:
    """Read profile at call time — not import time — so wizard setting takes effect."""
    return 5 if os.environ.get("AMISAFE_PROFILE") == "stealth" else 60

_UAS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 12_7_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6.1 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_7_8 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.6422.52 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
]

BUTTON_FIELDS = {"submit", "btnsubmit", "button", "btn", "login", "go"}

DELAY = 0.1


def ua() -> str:
    return random.choice(_UAS)


def throttle():
    delay = 0.4 if os.environ.get("AMISAFE_PROFILE") == "stealth" else 0.1
    time.sleep(delay)


def capture_evidence(resp, truncate: int = 2000) -> dict:
    """Extract raw request+response from a requests.Response for bug bounty reports."""
    req = resp.request
    req_line = f"{req.method} {req.path_url} HTTP/1.1"
    req_hdrs = "\n".join(f"{k}: {v}" for k, v in req.headers.items())
    req_body = (req.body[:500] if req.body else "")
    full_req = req_line + "\n" + req_hdrs + ("\n\n" + (req_body if isinstance(req_body, str) else req_body.decode("utf-8", errors="replace")) if req_body else "")

    resp_line = f"HTTP/1.1 {resp.status_code} {resp.reason or ''}"
    resp_hdrs = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    resp_body = resp.text[:truncate]
    full_resp = resp_line + "\n" + resp_hdrs + "\n\n" + resp_body
    return {"_request": full_req, "_response": full_resp, "_status": resp.status_code}


def browser_headers(extra: dict = None) -> dict:
    """Full browser-like headers — reduces scanner fingerprint."""
    h = {
        "User-Agent":      ua(),
        "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": random.choice([
            "en-US,en;q=0.9",
            "en-GB,en;q=0.9",
            "en-US,en;q=0.9,fr;q=0.8",
            "en-AU,en;q=0.9",
        ]),
        "Accept-Encoding": "gzip, deflate, br",
        "Connection":      "keep-alive",
        "Upgrade-Insecure-Requests": "1",
    }
    if extra:
        h.update(extra)
    return h
