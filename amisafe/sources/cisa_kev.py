"""CISA Known Exploited Vulnerabilities catalog source."""
import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch(year: int | None = None) -> list[dict]:
    """Fetch CISA KEV catalog, optionally filtered by year."""
    try:
        resp = requests.get(KEV_URL, timeout=20)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        return [{"error": f"CISA KEV fetch failed: {e}"}]

    vulns = data.get("vulnerabilities", [])
    results = []
    for v in vulns:
        date_added = v.get("dateAdded", "")
        if year and not date_added.startswith(str(year)):
            continue
        results.append({
            "id": v.get("cveID", ""),
            "product": v.get("product", ""),
            "vendor": v.get("vendorProject", ""),
            "description": v.get("shortDescription", ""),
            "date_added": date_added,
            "due_date": v.get("dueDate", ""),
            "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
            "notes": v.get("notes", ""),
            "source": "CISA-KEV",
            "exploited": True,
        })

    return results


def is_in_kev(cve_id: str) -> bool:
    """Quick check if a CVE ID is in the KEV catalog."""
    entries = fetch()
    return any(e.get("id") == cve_id for e in entries if "error" not in e)
