"""SQLMap integration — automated SQL injection detection and exploitation."""
import os
import re
import shutil
import subprocess

SQLMAP_BIN = shutil.which("sqlmap") or "/usr/bin/sqlmap"
GF_BIN     = shutil.which("gf")    or os.path.expanduser("~/go/bin/gf")


def is_available() -> bool:
    return bool(shutil.which("sqlmap")) or os.path.isfile("/usr/bin/sqlmap")


def run(url: str, data: str = None, cookies: str = None, headers: dict = None,
        level: int = 1, risk: int = 1, batch: bool = True,
        dbms: str = None, dump: bool = False,
        output_callback=None) -> dict:
    """
    Run sqlmap against a URL.
    Returns dict with findings and output.
    """
    if not is_available():
        return {"error": "sqlmap not found. Install: sudo apt install sqlmap"}

    cmd = [
        SQLMAP_BIN,
        "-u", url,
        f"--level={level}",
        f"--risk={risk}",
        "--threads=5",
        "--timeout=10",
        "--retries=2",
        "--output-dir=/tmp/sqlmap_output",
        "--random-agent",
    ]

    if batch:
        cmd.append("--batch")

    if data:
        cmd.extend(["--data", data])

    if cookies:
        cmd.extend(["--cookie", cookies])

    if headers:
        for k, v in headers.items():
            cmd.extend(["--header", f"{k}: {v}"])

    if dbms:
        cmd.extend(["--dbms", dbms])

    if dump:
        cmd.extend(["--dump", "--answers=quit=N"])

    if output_callback:
        output_callback(f"Running sqlmap on {url}...")

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        output = proc.stdout + proc.stderr
    except subprocess.TimeoutExpired:
        return {"error": "sqlmap timed out after 180s", "url": url}
    except FileNotFoundError:
        return {"error": f"sqlmap not found at {SQLMAP_BIN}"}

    return _parse_output(output, url)


def run_crawl(url: str, depth: int = 2, cookies: str = None,
              output_callback=None) -> dict:
    """Crawl and test all discovered pages for SQLi."""
    if not is_available():
        return {"error": "sqlmap not found"}

    cmd = [
        SQLMAP_BIN,
        "-u", url,
        f"--crawl={depth}",
        "--batch",
        "--level=2",
        "--risk=1",
        "--threads=5",
        "--random-agent",
        "--output-dir=/tmp/sqlmap_output",
    ]

    if cookies:
        cmd.extend(["--cookie", cookies])

    if output_callback:
        output_callback(f"Running sqlmap crawl (depth={depth}) on {url}...")

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        output = proc.stdout + proc.stderr
    except subprocess.TimeoutExpired:
        return {"error": "sqlmap crawl timed out"}

    return _parse_output(output, url)


def test_param(url: str, param: str, cookies: str = None,
               output_callback=None) -> dict:
    """Test a specific parameter for SQLi."""
    if not is_available():
        return {"error": "sqlmap not found"}

    cmd = [
        SQLMAP_BIN,
        "-u", url,
        "-p", param,
        "--batch",
        "--level=3",
        "--risk=2",
        "--random-agent",
        "--output-dir=/tmp/sqlmap_output",
    ]

    if cookies:
        cmd.extend(["--cookie", cookies])

    if output_callback:
        output_callback(f"Testing param '{param}' on {url}...")

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        output = proc.stdout + proc.stderr
    except subprocess.TimeoutExpired:
        return {"error": "timed out"}

    return _parse_output(output, url)


def _parse_output(output: str, url: str) -> dict:
    result = {
        "url":        url,
        "vulnerable": False,
        "injections": [],
        "dbms":       None,
        "dbs":        [],
        "tables":     [],
        "output":     output[-3000:],
    }

    if "is vulnerable" in output or "sqlmap identified the following injection point" in output:
        result["vulnerable"] = True

    for m in re.finditer(r"Parameter: (.+?) \((.+?)\)", output):
        result["injections"].append({
            "parameter": m.group(1).strip(),
            "type":      m.group(2).strip(),
        })

    dbms_m = re.search(r"back-end DBMS: (.+)", output)
    if dbms_m:
        result["dbms"] = dbms_m.group(1).strip()

    for m in re.finditer(r"\[\*\] (.+)", output):
        line = m.group(1).strip()
        if line and "information_schema" not in line.lower():
            result["dbs"].append(line)

    return result
