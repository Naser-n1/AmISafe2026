"""ffuf integration — fast web fuzzer for directory, endpoint, and parameter discovery."""
import json
import os
import shutil
import subprocess
import tempfile

FFUF_BIN       = shutil.which("ffuf") or os.path.expanduser("~/go/bin/ffuf")
WORDLISTS_DIR  = os.path.expanduser("~/bounty/tools/SecurityTesting/wordlists")
DEFAULT_WORDLIST = os.path.join(WORDLISTS_DIR, "dirlist.txt")
FALLBACK_LIST  = "/usr/share/wordlists/dirb/common.txt"


def is_available() -> bool:
    return os.path.isfile(FFUF_BIN) or bool(shutil.which("ffuf"))


def _get_wordlist(custom: str = None) -> str:
    if custom and os.path.isfile(custom):
        return custom
    if os.path.isfile(DEFAULT_WORDLIST):
        return DEFAULT_WORDLIST
    if os.path.isfile(FALLBACK_LIST):
        return FALLBACK_LIST
    return ""


def dir_fuzz(url: str, wordlist: str = None, extensions: str = "php,asp,aspx,jsp,html,txt,bak,zip",
             threads: int = 50, cookies: str = None, headers: dict = None,
             filter_codes: str = "404", output_callback=None) -> list[dict]:
    """Directory and file discovery on target URL."""
    if not is_available():
        return [{"error": f"ffuf not found at {FFUF_BIN}"}]

    wl = _get_wordlist(wordlist)
    if not wl:
        return [{"error": "No wordlist found. Add one to ~/bounty/tools/SecurityTesting/wordlists/dirlist.txt"}]

    target = url.rstrip("/") + "/FUZZ"
    out_file = tempfile.mktemp(suffix=".json")

    cmd = [
        FFUF_BIN,
        "-u", target,
        "-w", wl,
        "-e", f".{extensions}" if not extensions.startswith(".") else extensions,
        "-t", str(threads),
        "-fc", filter_codes,
        "-o", out_file,
        "-of", "json",
        "-s",
    ]

    if cookies:
        cmd.extend(["-b", cookies])

    if headers:
        for k, v in headers.items():
            cmd.extend(["-H", f"{k}: {v}"])

    if output_callback:
        output_callback(f"ffuf dir fuzz on {url} ({wl})...")

    try:
        subprocess.run(cmd, capture_output=True, timeout=180)
    except subprocess.TimeoutExpired:
        return [{"error": "ffuf timed out"}]
    except FileNotFoundError:
        return [{"error": f"ffuf not found: {FFUF_BIN}"}]

    return _parse_output(out_file)


def param_fuzz(url: str, wordlist: str = None, method: str = "GET",
               threads: int = 30, cookies: str = None, output_callback=None) -> list[dict]:
    """Discover hidden parameters by fuzzing query string."""
    if not is_available():
        return [{"error": "ffuf not found"}]

    param_wl = os.path.join(WORDLISTS_DIR, "params.txt")
    wl = wordlist or (param_wl if os.path.isfile(param_wl) else _get_wordlist())
    if not wl:
        return [{"error": "No wordlist found"}]

    sep = "?" if "?" not in url else "&"
    target = f"{url}{sep}FUZZ=testvalue"
    out_file = tempfile.mktemp(suffix=".json")

    cmd = [
        FFUF_BIN,
        "-u", target,
        "-w", wl,
        "-t", str(threads),
        "-o", out_file,
        "-of", "json",
        "-s",
        "-method", method.upper(),
    ]

    if cookies:
        cmd.extend(["-b", cookies])

    if output_callback:
        output_callback(f"ffuf param fuzz on {url}...")

    try:
        subprocess.run(cmd, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        return [{"error": "ffuf param fuzz timed out"}]

    return _parse_output(out_file)


def vhost_fuzz(base_url: str, domain: str, wordlist: str = None,
               output_callback=None) -> list[dict]:
    """Virtual host / subdomain discovery via Host header fuzzing."""
    if not is_available():
        return [{"error": "ffuf not found"}]

    wl = _get_wordlist(wordlist)
    if not wl:
        return [{"error": "No wordlist found"}]

    out_file = tempfile.mktemp(suffix=".json")
    cmd = [
        FFUF_BIN,
        "-u", base_url,
        "-w", wl,
        "-H", f"Host: FUZZ.{domain}",
        "-t", "50",
        "-o", out_file,
        "-of", "json",
        "-s",
    ]

    if output_callback:
        output_callback(f"ffuf vhost fuzz on {domain}...")

    try:
        subprocess.run(cmd, capture_output=True, timeout=180)
    except subprocess.TimeoutExpired:
        return [{"error": "vhost fuzz timed out"}]

    return _parse_output(out_file)


def _parse_output(out_file: str) -> list[dict]:
    if not os.path.isfile(out_file):
        return []
    try:
        with open(out_file) as f:
            data = json.load(f)
        results = []
        for r in data.get("results", []):
            results.append({
                "url":          r.get("url", ""),
                "status":       r.get("status", 0),
                "length":       r.get("length", 0),
                "words":        r.get("words", 0),
                "lines":        r.get("lines", 0),
                "redirectlocation": r.get("redirectlocation", ""),
                "input":        r.get("input", {}).get("FUZZ", ""),
            })
        os.unlink(out_file)
        return results
    except Exception:
        return []
