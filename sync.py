#!/usr/bin/env python3
"""
NVD Sync — downloads ALL 2026 CRITICAL CVEs from NIST National Vulnerability Database.
Run once at install, then `python3 sync.py` anytime to refresh.
Saves to cve_hunter/data/cve_2026_full.json (~8000 CVEs).
"""
import json
import os
import time
from datetime import datetime

import requests

NVD_API   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OUT_FILE  = os.path.join(os.path.dirname(__file__), "cve_hunter", "data", "cve_2026_full.json")
META_FILE = os.path.join(os.path.dirname(__file__), "cve_hunter", "data", "db_meta.json")
PAGE_SIZE = 2000
DELAY     = 6  # seconds between requests (no API key = 5 req/30s)

SEVERITIES = ["CRITICAL", "HIGH"]  # change to ["CRITICAL"] to only get 8K critical


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def fetch_kev_ids() -> set:
    """Fetch all CVE IDs currently in CISA KEV."""
    log("Fetching CISA KEV catalog...")
    try:
        r = requests.get(KEV_URL, timeout=20)
        r.raise_for_status()
        data = r.json()
        ids = {v["cveID"] for v in data.get("vulnerabilities", [])}
        log(f"  → {len(ids)} CVEs in CISA KEV")
        return ids
    except Exception as e:
        log(f"  ⚠  KEV fetch failed ({e}) — continuing without KEV data")
        return set()


def fetch_nvd_page(start_index: int, api_key: str | None, month_start: str = None, month_end: str = None) -> dict:
    params = {
        "resultsPerPage": PAGE_SIZE,
        "startIndex": start_index,
        "pubStartDate": month_start or "2026-01-01T00:00:00.000",
        "pubEndDate":   month_end   or "2026-12-31T23:59:59.999",
        "noRejected":   "",
    }
    headers = {"User-Agent": "amisafe-2026/1.0 (security-research)"}
    if api_key:
        headers["apiKey"] = api_key

    r = requests.get(NVD_API, params=params, headers=headers, timeout=30)
    r.raise_for_status()
    return r.json()


def parse_cve(item: dict, kev_ids: set) -> dict:
    cve = item.get("cve", {})
    cve_id = cve.get("id", "")

    descs = cve.get("descriptions", [])
    desc = next((d["value"] for d in descs if d["lang"] == "en"), "")

    metrics = cve.get("metrics", {})
    cvss_score, severity, vector = 0.0, "UNKNOWN", ""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key, [])
        if entries:
            d = entries[0].get("cvssData", {})
            cvss_score = d.get("baseScore", 0.0)
            severity   = d.get("baseSeverity", "UNKNOWN")
            vector     = d.get("vectorString", "")
            break

    refs = [r.get("url", "") for r in cve.get("references", [])[:3]]

    # Extract CPE / affected products
    configs = cve.get("configurations", [])
    products    = []   # full "vendor product version" strings
    cpe_vendors  = []  # just vendor slugs
    cpe_products = []  # just product slugs (for fast matching)
    cpe_versions = []  # version strings where known

    for cfg in configs:
        for node in cfg.get("nodes", []):
            for match in node.get("cpeMatch", []):
                cpe   = match.get("criteria", "")
                parts = cpe.split(":")
                if len(parts) >= 5:
                    vendor_slug  = parts[3]   # e.g. "nginx"
                    product_slug = parts[4]   # e.g. "nginx"
                    ver          = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-", "") else ""
                    products.append(
                        f"{vendor_slug.replace('_',' ')} "
                        f"{product_slug.replace('_',' ')} "
                        f"{ver}".strip()
                    )
                    cpe_vendors.append(vendor_slug.lower())
                    cpe_products.append(product_slug.lower())
                    if ver and ver not in ("*", "-"):
                        cpe_versions.append(ver)

    products     = list(dict.fromkeys(products))[:8]
    cpe_vendors  = list(dict.fromkeys(cpe_vendors))[:8]
    cpe_products = list(dict.fromkeys(cpe_products))[:8]

    # Version ranges from versionStartIncluding / versionEndExcluding
    ver_ranges = []
    for cfg in configs:
        for node in cfg.get("nodes", []):
            for match in node.get("cpeMatch", []):
                vsi = match.get("versionStartIncluding", "")
                vei = match.get("versionEndExcluding",   "")
                vee = match.get("versionEndIncluding",   "")
                prod = match.get("criteria", "").split(":")[4] if ":" in match.get("criteria","") else ""
                if vsi or vei or vee:
                    ver_ranges.append({
                        "product":    prod,
                        "start_incl": vsi,
                        "end_excl":   vei,
                        "end_incl":   vee,
                    })

    return {
        "id":           cve_id,
        "description":  desc[:400],
        "cvss":         cvss_score,
        "severity":     severity,
        "vector":       vector,
        "published":    cve.get("published", "")[:10],
        "modified":     cve.get("lastModified", "")[:10],
        "exploited":    cve_id in kev_ids,
        "products":     products,
        "cpe_vendors":  cpe_vendors,
        "cpe_products": cpe_products,
        "ver_ranges":   ver_ranges[:5],
        "references":   refs,
        "source":       "NVD",
    }


def _write_meta(cves: list, source: str = "nvd"):
    kev_count = sum(1 for c in cves if c.get("exploited"))
    meta = {
        "last_synced":  datetime.now().strftime("%Y-%m-%d"),
        "cve_count":    len(cves),
        "kev_count":    kev_count,
        "source":       source,
    }
    with open(META_FILE, "w") as f:
        json.dump(meta, f, indent=2)


def kev_refresh() -> int:
    """Fast path (~30s): re-fetch CISA KEV and patch exploited flags in existing DB.
    Returns number of flags updated."""
    if not os.path.isfile(OUT_FILE):
        log("No DB found — run full sync first.")
        return 0

    log("KEV-only refresh — fetching CISA catalog...")
    kev_ids = fetch_kev_ids()
    if not kev_ids:
        log("KEV fetch failed — DB unchanged.")
        return 0

    with open(OUT_FILE) as f:
        cves = json.load(f)
    if isinstance(cves, dict):
        cves = cves.get("cves", cves.get("vulnerabilities", []))

    changed = 0
    for c in cves:
        was = c.get("exploited", False)
        now = c["id"] in kev_ids
        if was != now:
            c["exploited"] = now
            changed += 1

    with open(OUT_FILE, "w") as f:
        json.dump(cves, f, separators=(",", ":"))
    _write_meta(cves, source="kev-refresh")

    kev_total = sum(1 for c in cves if c.get("exploited"))
    log(f"✓ KEV refresh complete — {kev_total} CVEs marked exploited ({changed} flag(s) changed)")
    return changed


def run_sync(api_key=None):
    api_key = api_key or os.environ.get("NVD_API_KEY")
    delay   = 1 if api_key else DELAY

    log("=" * 60)
    log("AmISafe 2026 — NVD Sync (CRITICAL CVEs, CVSS >= 9.0)")
    log(f"API key: {'YES (fast mode ~30s)' if api_key else 'NO (rate-limited, ~6-8 min)'}")
    log("=" * 60)

    kev_ids = fetch_kev_ids()
    all_cves = []
    MIN_CVSS = 9.0  # only keep CRITICAL (CVSS >= 9.0)

    # Fetch month-by-month to stay under NVD's 120-day window limit
    months = [
        ("2026-01-01T00:00:00.000", "2026-02-28T23:59:59.999"),
        ("2026-03-01T00:00:00.000", "2026-04-30T23:59:59.999"),
        ("2026-05-01T00:00:00.000", "2026-06-30T23:59:59.999"),
        ("2026-07-01T00:00:00.000", "2026-08-31T23:59:59.999"),
        ("2026-09-01T00:00:00.000", "2026-10-31T23:59:59.999"),
        ("2026-11-01T00:00:00.000", "2026-12-31T23:59:59.999"),
    ]

    for m_start, m_end in months:
        label = m_start[:7]
        log(f"\nFetching {label}...")
        start = 0
        total = None
        retries = 0

        while True:
            log(f"  Page {start // PAGE_SIZE + 1} (offset {start})...")
            try:
                data   = fetch_nvd_page(start, api_key, m_start, m_end)
                total  = data.get("totalResults", 0)
                vulns  = data.get("vulnerabilities", [])
                retries = 0
            except Exception as e:
                retries += 1
                if retries > 5:
                    log(f"  ⚠  Too many failures for {label}, skipping")
                    break
                log(f"  ⚠  Request failed: {e} — retrying in 15s")
                time.sleep(15)
                continue

            if not vulns:
                break

            # Filter to CRITICAL (CVSS >= 9.0) locally
            batch = [parse_cve(v, kev_ids) for v in vulns]
            critical = [c for c in batch if c.get("cvss", 0) >= MIN_CVSS]
            all_cves.extend(critical)
            log(f"  → {len(vulns)} CVEs fetched, {len(critical)} CRITICAL kept (total: {len(all_cves)} / est.{total})")

            start += PAGE_SIZE
            if start >= total:
                break

            time.sleep(delay)

    # Deduplicate by CVE ID
    seen = {}
    for c in all_cves:
        seen[c["id"]] = c
    all_cves = sorted(seen.values(), key=lambda x: x.get("cvss", 0), reverse=True)

    # Save
    os.makedirs(os.path.dirname(OUT_FILE), exist_ok=True)
    with open(OUT_FILE, "w") as f:
        json.dump(all_cves, f, indent=2)

    kev_count = sum(1 for c in all_cves if c["exploited"])
    _write_meta(all_cves, source="nvd")
    log(f"\n{'='*60}")
    log(f"✓ Saved {len(all_cves)} CVEs to {OUT_FILE}")
    log(f"  CRITICAL: {sum(1 for c in all_cves if c['severity']=='CRITICAL')}")
    log(f"  HIGH:     {sum(1 for c in all_cves if c['severity']=='HIGH')}")
    log(f"  In CISA KEV (exploited): {kev_count}")
    log(f"{'='*60}")
    return all_cves


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="Sync 2026 CRITICAL CVEs from NVD")
    p.add_argument("--api-key", help="NVD API key for 10x faster rate limit")
    p.add_argument("--kev-only", action="store_true",
                   help="Fast path: only refresh CISA KEV flags (~30s, no NVD fetch)")
    args = p.parse_args()

    if args.kev_only:
        kev_refresh()
    else:
        run_sync(api_key=args.api_key)
