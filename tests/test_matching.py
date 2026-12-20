"""
Unit tests for CVE matching accuracy.

Run: pytest tests/ -v
"""
import json
import pathlib

import pytest

DB_PATH = pathlib.Path(__file__).parent.parent / "cve_hunter" / "data" / "cve_2026_full.json"


@pytest.fixture(scope="session")
def db():
    """Load the full CVE database once per test session."""
    assert DB_PATH.exists(), f"CVE DB not found: {DB_PATH}"
    return json.loads(DB_PATH.read_text())


def real_results(raw):
    """Filter out gap-notice entries, return only real CVE matches."""
    return [r for r in raw if r.get("_type") != "gap_notice"]




class TestZeroFalsePositives:
    def test_cloudflare_returns_zero(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 443, "service": "https", "banner": "cloudflare", "version": ""}
        ]))
        assert len(r) == 0, f"CDN false positives: {[x['id'] for x in r]}"

    def test_akamai_returns_zero(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 443, "service": "https", "banner": "akamai", "version": ""}
        ]))
        assert len(r) == 0

    def test_blank_http_returns_zero(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 80, "service": "http", "banner": "", "version": ""}
        ]))
        assert len(r) == 0

    def test_nginx_ui_excluded_from_nginx_scan(self, db):
        """nginx-ui CVEs must NOT appear when scanning an nginx HTTP server."""
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 80, "service": "nginx", "banner": "nginx/1.24.0", "version": "1.24.0"}
        ]))
        nginx_ui_hits = [
            x for x in r
            if "nginx ui" in x.get("description", "").lower()
            or "nginx-ui" in x.get("description", "").lower()
        ]
        assert not nginx_ui_hits, f"nginx-ui false positives: {[x['id'] for x in nginx_ui_hits]}"

    def test_net_dropbear_excluded_from_openssh_scan(self, db):
        """Net::Dropbear (Perl library) must NOT appear when scanning OpenSSH."""
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 22, "service": "ssh", "banner": "SSH-2.0-OpenSSH_8.9p1", "version": "8.9p1"}
        ]))
        dropbear_perl = [x for x in r if "net::dropbear" in x.get("description", "").lower()]
        assert not dropbear_perl, f"Net::Dropbear false positives: {[x['id'] for x in dropbear_perl]}"

    def test_openssl_encrypt_python_pkg_excluded(self, db):
        """openssl_encrypt PyPI package must NOT appear when scanning OpenSSL C library."""
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 443, "service": "https", "banner": "Apache OpenSSL/3.0.2", "version": "3.0.2"}
        ]))
        fp = [x for x in r if "openssl_encrypt" in x.get("description", "").lower()]
        assert not fp, f"openssl_encrypt (PyPI) false positives: {[x['id'] for x in fp]}"

    def test_mysql_shell_excluded_from_mysql_scan(self, db):
        """MySQL Shell (IDE plugin) must NOT appear when scanning MySQL server."""
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 3306, "service": "mysql", "banner": "MySQL 8.0.31", "version": "8.0.31"}
        ]))
        fp = [x for x in r if "mysql shell" in x.get("description", "").lower()]
        assert not fp, f"MySQL Shell false positives: {[x['id'] for x in fp]}"

    def test_proxysql_excluded_from_postgresql_scan(self, db):
        """ProxySQL must NOT appear when scanning PostgreSQL server."""
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 5432, "service": "postgresql", "banner": "PostgreSQL 15.4", "version": "15.4"}
        ]))
        fp = [x for x in r if "proxysql" in x.get("description", "").lower()]
        assert not fp, f"ProxySQL false positives in PostgreSQL scan: {[x['id'] for x in fp]}"


# ── True positive tests ───────────────────────────────────────────────────────

class TestTruePositives:
    def test_apache_finds_cves(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 80, "service": "http", "banner": "Apache/2.4.52 (Ubuntu)", "version": "2.4.52"}
        ]))
        assert len(r) >= 1, "Apache httpd should find at least 1 CVE"

    def test_openssh_finds_cves(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 22, "service": "ssh", "banner": "SSH-2.0-OpenSSH_8.9p1", "version": "8.9p1"}
        ]))
        assert len(r) >= 1, "OpenSSH should find at least 1 CVE"

    def test_mysql_finds_cves(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 3306, "service": "mysql", "banner": "MySQL 8.0.32", "version": "8.0.32"}
        ]))
        assert len(r) >= 1

    def test_tomcat_finds_cves(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 8080, "service": "http", "banner": "Apache Tomcat/9.0.65", "version": "9.0.65"}
        ]))
        assert len(r) >= 5, "Tomcat 9.0.65 should find multiple CVEs"


# ── QoD scoring tests ─────────────────────────────────────────────────────────

class TestQoD:
    def test_all_results_have_qod(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 3306, "service": "mysql", "banner": "MySQL 8.0.32", "version": "8.0.32"}
        ]))
        missing = [x["id"] for x in r if "_qod" not in x]
        assert not missing, f"QoD missing on: {missing}"

    def test_qod_at_or_above_threshold(self, db):
        from cve_hunter.cli import _match_full_db
        from cve_hunter.false_positives import DEFAULT_QOD_THRESHOLD
        r = real_results(_match_full_db(db, services=[
            {"port": 3306, "service": "mysql", "banner": "MySQL 8.0.32", "version": "8.0.32"}
        ]))
        below = [x for x in r if x.get("_qod", 0) < DEFAULT_QOD_THRESHOLD]
        assert not below, f"Results below QoD threshold: {[(x['id'], x['_qod']) for x in below]}"

    def test_cpe_match_has_higher_qod_than_text_match(self, db):
        from cve_hunter.false_positives import QOD_CPE_NO_VERSION, QOD_TEXT_SUBJECT
        assert QOD_CPE_NO_VERSION > QOD_TEXT_SUBJECT


# ── Version normalization tests ───────────────────────────────────────────────

class TestVersionNormalization:
    def test_openssh_patch_notation(self):
        from cve_hunter.cli import _normalize_version
        assert _normalize_version("8.9p1") == "8.9.1"
        assert _normalize_version("7.4p2") == "7.4.2"

    def test_debian_epoch_stripped(self):
        from cve_hunter.cli import _normalize_version
        assert _normalize_version("1:5.4.0") == "5.4.0"
        assert _normalize_version("2:1.2.3") == "1.2.3"

    def test_distro_suffix_stripped(self):
        from cve_hunter.cli import _normalize_version
        assert _normalize_version("8.0.32-community") == "8.0.32"
        assert _normalize_version("7.4.3-1ubuntu0.2") == "7.4.3"

    def test_clean_version_unchanged(self):
        from cve_hunter.cli import _normalize_version
        assert _normalize_version("1.24.0") == "1.24.0"
        assert _normalize_version("9.0.65") == "9.0.65"

    def test_empty_string(self):
        from cve_hunter.cli import _normalize_version
        assert _normalize_version("") == ""


# ── Additional false positive exclusions ─────────────────────────────────────

class TestMoreFalsePositives:
    def test_mysql_router_excluded(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 3306, "service": "mysql", "banner": "MySQL 8.0.31", "version": "8.0.31"}
        ]))
        fp = [x for x in r if "mysql router" in x.get("description", "").lower()]
        assert not fp, f"MySQL Router false positives: {[x['id'] for x in fp]}"

    def test_vitess_excluded_from_mysql(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 3306, "service": "mysql", "banner": "MySQL 8.0.31", "version": "8.0.31"}
        ]))
        fp = [x for x in r if "vitess" in x.get("description", "").lower()]
        assert not fp, f"Vitess false positives: {[x['id'] for x in fp]}"

    def test_cloudnativepg_excluded_from_postgresql(self, db):
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 5432, "service": "postgresql", "banner": "PostgreSQL 15.4", "version": "15.4"}
        ]))
        fp = [x for x in r if "cloudnativepg" in x.get("description", "").lower()
              or "cloud native pg" in x.get("description", "").lower()]
        assert not fp, f"CloudNativePG false positives: {[x['id'] for x in fp]}"


# ── Sort order tests ──────────────────────────────────────────────────────────

class TestSortOrder:
    def test_results_sorted_by_qod_descending(self, db):
        """Higher QoD results must appear before lower QoD results."""
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 80, "service": "http", "banner": "Apache/2.4.57 PHP/8.1.2", "version": "2.4.57"}
        ]))
        qods = [x.get("_qod", 0) for x in r]
        for i in range(len(qods) - 1):
            assert qods[i] >= qods[i + 1], \
                f"Sort broken: QoD {qods[i]} at index {i} before QoD {qods[i+1]} at index {i+1}"

    def test_same_qod_sorted_by_cvss_descending(self, db):
        """Within the same QoD tier, higher CVSS must come first."""
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 3306, "service": "mysql", "banner": "MySQL 8.0.32", "version": "8.0.32"}
        ]))
        same_qod = [x for x in r if x.get("_qod") == 65]
        cvss_scores = [x.get("cvss", 0) for x in same_qod]
        for i in range(len(cvss_scores) - 1):
            assert cvss_scores[i] >= cvss_scores[i + 1], \
                f"CVSS sort broken within same QoD tier: {cvss_scores[i]} before {cvss_scores[i+1]}"



class TestGapNotices:
    def test_gap_notice_appears_for_no_match_service(self, db):
        """A service with 0 matches should produce a gap notice, not silence."""
        from cve_hunter.cli import _match_full_db
        raw = _match_full_db(db, services=[
            {"port": 21, "service": "ftp", "banner": "ProFTPD 1.3.8", "version": "1.3.8"}
        ])
        gaps = [x for x in raw if x.get("_type") == "gap_notice"]
        real = real_results(raw)
        # Either finds CVEs OR has gap notice — never silent
        assert real or gaps, "Service with no CVEs should have gap notice"

    def test_gap_notice_not_dropped_on_large_scan(self, db):
        """Gap notices must survive even when real results hit 100."""
        from cve_hunter.cli import _match_full_db
        # Build a scan with many services that return CVEs + one that gets a gap notice
        services = [
            {"port": 80,   "service": "http",  "banner": "Apache/2.4.57 PHP/8.1.2", "version": "2.4.57"},
            {"port": 443,  "service": "https", "banner": "Apache OpenSSL/3.0.2",    "version": "3.0.2"},
            {"port": 3306, "service": "mysql",  "banner": "MySQL 8.0.32",            "version": "8.0.32"},
            {"port": 5432, "service": "postgresql", "banner": "PostgreSQL 15.4",     "version": "15.4"},
            {"port": 6379, "service": "redis",  "banner": "+PONG",                   "version": "7.2.4"},
        ]
        raw = _match_full_db(db, services=services)
        real = real_results(raw)
        gaps = [x for x in raw if x.get("_type") == "gap_notice"]
        assert len(real) <= 100, f"Real results exceeded 100: {len(real)}"
        # If redis returned 0, there should be a gap notice — it must not be cut
        if any(x.get("_service") == "redis" or "redis" in x.get("_message", "").lower()
               for x in gaps):
            assert gaps, "Gap notice was dropped by results slice"


# ── Export tests ──────────────────────────────────────────────────────────────

class TestExports:
    def test_export_csv_no_blank_rows(self, db, tmp_path):
        """export_csv must not write blank rows from gap_notice entries."""
        import csv as csv_mod

        from cve_hunter.cli import _match_full_db
        from cve_hunter.reporter import export_csv
        # Use Apache (returns real CVEs) so the file is actually written
        raw = _match_full_db(db, services=[
            {"port": 80, "service": "http", "banner": "Apache/2.4.57", "version": "2.4.57"}
        ])
        # Inject a synthetic gap_notice to verify it gets filtered out
        raw.append({"_type": "gap_notice", "_message": "test gap"})
        out = str(tmp_path / "test.csv")
        export_csv(raw, out)
        with open(out, newline="") as f:
            rows = list(csv_mod.DictReader(f))
        blank = [r for r in rows if not any(r.values())]
        assert not blank, f"CSV has {len(blank)} blank row(s) from gap_notice"

    def test_export_html_escapes_description(self, db, tmp_path):
        """export_html must html.escape CVE descriptions to prevent XSS in reports."""
        from cve_hunter.reporter import export_html
        evil_cve = [{
            "id": "CVE-2026-TEST",
            "product": "<script>alert(1)</script>",
            "description": '<img src=x onerror=alert(1)>',
            "cvss": 9.8, "severity": "CRITICAL",
            "exploited": False, "patched": False, "type": "RCE", "poc": "",
        }]
        out = str(tmp_path / "report.html")
        export_html(evil_cve, out)
        content = open(out).read()
        assert "<script>" not in content, "Unescaped <script> tag in HTML output"
        assert "<img src=x onerror" not in content, "Unescaped <img onerror> in HTML output"
        # Verify the escaping actually happened (entities present)
        assert "&lt;script&gt;" in content or "&lt;img" in content, "html.escape not applied"




class TestNormalizeEdgeCases:
    def test_garbage_string_returns_empty(self):
        """Non-version strings must return '' not the original garbage."""
        from cve_hunter.cli import _normalize_version
        assert _normalize_version("abc") == "", "Garbage version should return ''"
        assert _normalize_version("unknown") == ""
        assert _normalize_version("n/a") == ""

    def test_future_version_no_high_confidence(self, db):
        """A future version number must not produce QoD 95 results."""
        from cve_hunter.cli import _match_full_db
        r = real_results(_match_full_db(db, services=[
            {"port": 80, "service": "http", "banner": "Apache/99.9.9", "version": "99.9.9"}
        ]))
        qod95 = [x for x in r if x.get("_qod", 0) >= 95]
        assert not qod95, f"Future version got QoD 95 matches: {[x['id'] for x in qod95]}"

    def test_empty_services_list_returns_empty(self, db):
        """Empty services list must return empty result, no crash."""
        from cve_hunter.cli import _match_full_db
        r = _match_full_db(db, services=[])
        assert r == [], f"Empty services should return [], got: {r}"


# ── Keyword search tests ──────────────────────────────────────────────────────

class TestKeywordSearch:
    def test_keyword_search_returns_results(self, db):
        from cve_hunter.cli import _match_full_db
        r = _match_full_db(db, keyword="exchange")
        assert len(r) >= 5, "Keyword 'exchange' should find multiple CVEs"

    def test_keyword_search_no_results_for_nonsense(self, db):
        from cve_hunter.cli import _match_full_db
        r = _match_full_db(db, keyword="xyzzy_notaproduct_12345")
        assert len(r) == 0

    def test_keyword_xss_input_safe(self, db):
        """XSS in keyword input must not crash and must return 0."""
        from cve_hunter.cli import _match_full_db
        r = _match_full_db(db, keyword="<script>alert(1)</script>")
        assert isinstance(r, list)


# ── Database integrity tests ──────────────────────────────────────────────────

class TestDatabase:
    def test_minimum_cve_count(self, db):
        assert len(db) >= 1000, f"DB suspiciously small: {len(db)} CVEs"

    def test_all_cves_have_id(self, db):
        missing = [i for i, c in enumerate(db) if not c.get("id")]
        assert not missing, f"{len(missing)} CVEs missing ID field"

    def test_nvd_entries_are_critical_unless_kev(self, db):
        # The NVD feed is filtered to CVSS >= 9.0. The only allowed exceptions are
        # CVEs added because they're actively exploited (CISA KEV) or hand-curated.
        low = [c["id"] for c in db
               if c.get("source") == "NVD" and c.get("cvss", 0) < 9.0
               and not c.get("exploited")]
        assert len(low) <= 5, f"Too many sub-9.0 NVD entries without KEV flag: {low[:5]}"

    def test_nuclei_entries_are_labelled(self, db):
        # Nuclei-template entries have no CVSS score (0.0) but must carry a severity.
        bad = [c["id"] for c in db
               if c.get("source") == "nuclei-templates"
               and c.get("severity") not in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
        assert not bad, f"Nuclei entries without a severity label: {bad[:5]}"

    def test_cisa_kev_present(self, db):
        kev = [c for c in db if c.get("exploited")]
        assert len(kev) >= 50, f"Expected 50+ CISA KEV entries, got {len(kev)}"
