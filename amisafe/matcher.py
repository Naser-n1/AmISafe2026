"""Match detected services or keywords to curated CVE database."""
import json
import os
from difflib import SequenceMatcher

DATA_FILE = os.path.join(os.path.dirname(__file__), "data", "cve_2026_curated.json")


def load_curated() -> list[dict]:
    with open(DATA_FILE) as f:
        return json.load(f)

_load_curated = load_curated


def match_by_keywords(text: str) -> list[dict]:
    """Return curated CVEs whose keywords match the input text."""
    text_lower = text.lower()
    db = _load_curated()
    results = []

    for cve in db:
        keywords = cve.get("keywords", [])
        score = 0
        for kw in keywords:
            if kw.lower() in text_lower:
                score += 2
            elif SequenceMatcher(None, kw.lower(), text_lower).ratio() > 0.75:
                score += 1
        if score > 0:
            cve["match_score"] = score
            results.append(cve)

    return sorted(results, key=lambda x: (-x["match_score"], -x["cvss"]))


def match_by_services(services: list[dict]) -> list[dict]:
    """Match nmap-detected services to curated CVEs."""
    all_text = " ".join(
        f"{s.get('service','')} {s.get('product','')} {s.get('version','')} {s.get('banner','')}"
        for s in services
    ).lower()

    open_ports = {s["port"] for s in services}
    db = _load_curated()
    results = []

    for cve in db:
        keywords = cve.get("keywords", [])
        port_hints = cve.get("port_hints", [])

        kw_score = sum(2 for kw in keywords if kw.lower() in all_text)
        port_score = sum(1 for p in port_hints if p in open_ports)

        total = kw_score + port_score
        if total > 0:
            cve["match_score"] = total
            cve["matched_ports"] = [p for p in port_hints if p in open_ports]
            results.append(cve)

    return sorted(results, key=lambda x: (-x["match_score"], -x["cvss"]))


def match_by_port(port: int) -> list[dict]:
    """Return CVEs that have this port in their port_hints."""
    db = _load_curated()
    return [c for c in db if port in c.get("port_hints", [])]


def get_all_exploited() -> list[dict]:
    """Return all curated CVEs that are actively exploited."""
    db = _load_curated()
    return [c for c in db if c.get("exploited")]


def get_all_unpatched() -> list[dict]:
    """Return all curated CVEs without a patch."""
    db = _load_curated()
    return [c for c in db if not c.get("patched")]


def get_by_severity(severity: str) -> list[dict]:
    db = _load_curated()
    return [c for c in db if c.get("severity", "").upper() == severity.upper()]
