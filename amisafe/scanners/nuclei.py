"""Nuclei scanner — runs CVE templates against target, parses results."""
import json
import os
import shutil
import subprocess

NUCLEI_BIN       = shutil.which("nuclei") or os.path.expanduser("~/go/bin/nuclei")
TEMPLATES_DIR    = os.path.expanduser("~/nuclei-templates")
CVE_2026_DIR     = os.path.join(TEMPLATES_DIR, "http", "cves", "2026")
ALL_CVE_DIR      = os.path.join(TEMPLATES_DIR, "http", "cves")
DAST_DIR         = os.path.join(TEMPLATES_DIR, "dast")


def is_available() -> bool:
    return os.path.isfile(NUCLEI_BIN) or bool(shutil.which("nuclei"))


def templates_exist() -> bool:
    return os.path.isdir(TEMPLATES_DIR)


def count_2026_templates() -> int:
    if not os.path.isdir(CVE_2026_DIR):
        return 0
    return len([f for f in os.listdir(CVE_2026_DIR) if f.endswith(".yaml")])


def run_cve_scan(target: str, year: int = 2026, severity: str = "critical,high",
                 output_callback=None) -> list[dict]:
    """
    Run nuclei CVE templates against target.
    Returns list of findings.
    """
    if not is_available():
        return [{"error": f"nuclei not found at {NUCLEI_BIN}"}]

    cve_dir = CVE_2026_DIR if year == 2026 else ALL_CVE_DIR

    cmd = [
        NUCLEI_BIN,
        "-u", target,
        "-t", cve_dir,
        "-severity", severity,
        "-json",
        "-silent",
        "-rate-limit", "10",
        "-timeout", "10",
        "-retries", "1",
        "-no-color",
    ]

    if output_callback:
        output_callback(f"Running: {' '.join(cmd)}")

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = proc.communicate(timeout=300)
    except subprocess.TimeoutExpired:
        return [{"error": "nuclei scan timed out after 300s"}]
    except FileNotFoundError:
        return [{"error": f"nuclei binary not found: {NUCLEI_BIN}"}]

    findings = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            finding = json.loads(line)
            findings.append(_parse_finding(finding))
        except json.JSONDecodeError:
            pass

    return findings


def run_dast_scan(target: str, vuln_types: list[str] = None, output_callback=None) -> list[dict]:
    """
    Run nuclei DAST templates (SQLi, XSS, SSRF, etc.) against target.
    vuln_types: list of tags like ['sqli', 'xss', 'ssrf', 'lfi', 'ssti']
    """
    if not is_available():
        return [{"error": "nuclei not found"}]

    if not os.path.isdir(DAST_DIR):
        return [{"error": f"DAST templates not found at {DAST_DIR}"}]

    tags = ",".join(vuln_types) if vuln_types else "sqli,xss,ssrf,lfi,ssti,rce,cmdi"

    cmd = [
        NUCLEI_BIN,
        "-u", target,
        "-t", DAST_DIR,
        "-tags", tags,
        "-json", "-silent",
        "-rate-limit", "5",
        "-timeout", "15",
        "-no-color",
    ]

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, _ = proc.communicate(timeout=300)
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return [{"error": str(e)}]

    findings = []
    for line in stdout.splitlines():
        try:
            findings.append(_parse_finding(json.loads(line)))
        except json.JSONDecodeError:
            pass

    return findings


def run_full_scan(target: str, output_callback=None) -> list[dict]:
    """Run nuclei with ALL templates — CVEs + DAST + misconfigs."""
    if not is_available():
        return [{"error": "nuclei not found"}]

    cmd = [
        NUCLEI_BIN,
        "-u", target,
        "-t", TEMPLATES_DIR,
        "-severity", "critical,high,medium",
        "-json", "-silent",
        "-rate-limit", "15",
        "-timeout", "10",
        "-bulk-size", "25",
        "-no-color",
    ]

    if output_callback:
        output_callback(f"Full nuclei scan on {target}...")

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, _ = proc.communicate(timeout=600)
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return [{"error": str(e)}]

    findings = []
    for line in stdout.splitlines():
        try:
            findings.append(_parse_finding(json.loads(line)))
        except json.JSONDecodeError:
            pass

    return findings


def _parse_finding(raw: dict) -> dict:
    info = raw.get("info", {})
    return {
        "template_id":  raw.get("template-id", ""),
        "name":         info.get("name", ""),
        "severity":     info.get("severity", "").upper(),
        "description":  info.get("description", ""),
        "tags":         info.get("tags", []),
        "target":       raw.get("host", raw.get("url", "")),
        "matched_at":   raw.get("matched-at", ""),
        "curl_command": raw.get("curl-command", ""),
        "type":         raw.get("type", ""),
        "timestamp":    raw.get("timestamp", ""),
        "reference":    info.get("reference", []),
    }
