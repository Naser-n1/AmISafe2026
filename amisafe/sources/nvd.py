"""NVD API v2 source — queries live CVE data from NIST."""
import time

import requests

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_RATE_LIMIT_DELAY = 6


def _headers(api_key: str | None) -> dict:
    h = {"User-Agent": "amisafe-2026/1.0 (security-research)"}
    if api_key:
        h["apiKey"] = api_key
    return h


def search(
    keyword: str = "",
    year: int = 2026,
    min_cvss: float = 7.0,
    api_key: str | None = None,
    max_results: int = 50,
) -> list[dict]:
    """Search NVD for CVEs matching keyword in given year with min CVSS score."""
    params = {
        "resultsPerPage": min(max_results, 2000),
        "startIndex": 0,
        "pubStartDate": f"{year}-01-01T00:00:00.000",
        "pubEndDate": f"{year}-12-31T23:59:59.999",
        "noRejected": "",
    }
    if keyword:
        params["keywordSearch"] = keyword

    try:
        resp = requests.get(NVD_BASE, params=params, headers=_headers(api_key), timeout=15)
        resp.raise_for_status()
    except requests.RequestException as e:
        return [{"error": str(e)}]

    time.sleep(_RATE_LIMIT_DELAY)

    data = resp.json()
    vulns = data.get("vulnerabilities", [])

    results = []
    for item in vulns:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        desc_list = cve.get("descriptions", [])
        desc = next((d["value"] for d in desc_list if d["lang"] == "en"), "")
        metrics = cve.get("metrics", {})
        cvss_score = _extract_cvss(metrics)

        if cvss_score < min_cvss:
            continue

        results.append({
            "id": cve_id,
            "description": desc[:300],
            "cvss": cvss_score,
            "severity": _cvss_to_severity(cvss_score),
            "published": cve.get("published", "")[:10],
            "modified": cve.get("lastModified", "")[:10],
            "source": "NVD",
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    return results


def lookup(cve_id: str, api_key: str | None = None) -> dict | None:
    """Fetch a single CVE by ID."""
    params = {"cveId": cve_id}
    try:
        resp = requests.get(NVD_BASE, params=params, headers=_headers(api_key), timeout=15)
        resp.raise_for_status()
    except requests.RequestException:
        return None

    time.sleep(_RATE_LIMIT_DELAY)
    data = resp.json()
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None

    cve = vulns[0].get("cve", {})
    desc_list = cve.get("descriptions", [])
    desc = next((d["value"] for d in desc_list if d["lang"] == "en"), "")
    metrics = cve.get("metrics", {})
    cvss_score = _extract_cvss(metrics)

    return {
        "id": cve_id,
        "description": desc,
        "cvss": cvss_score,
        "severity": _cvss_to_severity(cvss_score),
        "published": cve.get("published", "")[:10],
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "source": "NVD",
    }


def _extract_cvss(metrics: dict) -> float:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            return entries[0].get("cvssData", {}).get("baseScore", 0.0)
    return 0.0


def _cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    elif score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    elif score > 0:
        return "LOW"
    return "UNKNOWN"
