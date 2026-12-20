"""Dalfox integration — fast XSS scanner using your existing ~/go/bin/dalfox."""
import json
import os
import shutil
import subprocess

DALFOX_BIN = shutil.which("dalfox") or os.path.expanduser("~/go/bin/dalfox")


def is_available() -> bool:
    return os.path.isfile(DALFOX_BIN) or bool(shutil.which("dalfox"))


def scan_url(url: str, cookies: str = None, headers: dict = None,
             blind_xss_server: str = None, output_callback=None) -> list[dict]:
    """Scan a single URL for XSS with dalfox."""
    if not is_available():
        return [{"error": f"dalfox not found at {DALFOX_BIN}"}]

    cmd = [
        DALFOX_BIN, "url", url,
        "--format", "json",
        "--silence",
        "--timeout", "10",
        "--delay", "100",
    ]

    if cookies:
        cmd.extend(["--cookie", cookies])

    if headers:
        for k, v in headers.items():
            cmd.extend(["--header", f"{k}: {v}"])

    if blind_xss_server:
        cmd.extend(["--blind", blind_xss_server])

    if output_callback:
        output_callback(f"Running dalfox XSS scan on {url}...")

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        output = proc.stdout
    except subprocess.TimeoutExpired:
        return [{"error": "dalfox timed out"}]
    except FileNotFoundError:
        return [{"error": f"dalfox not found: {DALFOX_BIN}"}]

    findings = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except json.JSONDecodeError:
            if "[POC]" in line or "[VULN]" in line:
                findings.append({"type": "xss", "poc": line, "url": url})

    return findings


def scan_pipe(urls: list[str], output_callback=None) -> list[dict]:
    """Scan multiple URLs via dalfox pipe mode."""
    if not is_available():
        return [{"error": "dalfox not found"}]

    urls_input = "\n".join(urls)
    cmd = [
        DALFOX_BIN, "pipe",
        "--format", "json",
        "--silence",
        "--timeout", "10",
        "--delay", "200",
        "--worker", "10",
    ]

    if output_callback:
        output_callback(f"Running dalfox pipe scan on {len(urls)} URLs...")

    try:
        proc = subprocess.run(
            cmd,
            input=urls_input,
            capture_output=True,
            text=True,
            timeout=300,
        )
        output = proc.stdout
    except subprocess.TimeoutExpired:
        return [{"error": "dalfox pipe timed out"}]
    except FileNotFoundError:
        return [{"error": f"dalfox not found: {DALFOX_BIN}"}]

    findings = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except json.JSONDecodeError:
            if "[POC]" in line or "[VULN]" in line:
                findings.append({"type": "xss", "poc": line})

    return findings
