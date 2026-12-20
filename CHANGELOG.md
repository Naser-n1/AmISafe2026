# Changelog — AmISafe 2026

---

## [Unreleased]

### Added
- Permission prompt before scanning any non-localhost target, and an `--i-have-permission` flag for scripts.
- `SECURITY.md`.
- README install steps for Linux/WSL, macOS and Windows.

### Fixed
- Dropped the "zero-days" wording from the banner, README and package keywords: the tool matches known CVEs and runs standard web checks, it doesn't discover zero-days.
- SSRF scanner could crash with `UnboundLocalError` (a local import shadowed `quote`).
- Clean-scan message no longer says "You are 2026 safe!". It now says what was and wasn't checked.
- DB docs: the bundle is 11,120 NVD + 455 Nuclei-template entries, not all CVSS >= 9.0 NVD.
- `vuln_testbed.py` now binds to 127.0.0.1 instead of 0.0.0.0.
- Stale DB test replaced with ones that match the real data; CI now lints the whole repo and no longer ignores F823.

---

## [1.0.0] — 2026-12-14

### Added
- **11,575 CRITICAL CVEs** pre-bundled (CVSS ≥ 9.0, NVD 2026, offline-capable)
- **156 CISA KEV** entries (confirmed exploited in the wild)
- **QoD (Quality of Detection) scoring** system (95 / 75 / 65) on every result
  - QoD 95: CPE exact match + version confirmed inside NVD affected range
  - QoD 75: CPE exact match, no version available
  - QoD 65: description text match (phrase is the CVE subject line)
- **Product-collision exclusion** (`false_positives.py`):
  - nginx-ui CVEs excluded when scanning nginx HTTP server
  - Net::Dropbear (Perl library) excluded from OpenSSH/SSH results
  - IBM DataStage / Dokploy / Portabase excluded from Redis results
- **Version normalization**:
  - `OpenSSH_8.9p1` → `8.9.1` (OpenSSH patch notation)
  - `1:5.4.0` → `5.4.0` (Debian epoch prefix)
  - `8.0.32-community` → `8.0.32` (distro suffix stripping)
- **Gap disclosure notices**: when NVD has no CRITICAL CVEs for a detected service,
  the tool now explains this clearly rather than returning empty silently
- **Pure Python scanners** (no external tools required):
  - `portscan.py` — TCP port scanner with banner grabbing
  - `sqli.py` — error-based + time-blind SQL injection
  - `xss.py` — reflected + blind XSS with header injection
  - `fuzzer.py` — directory and parameter fuzzer with built-in wordlists
- **Service map** with 50+ service → CPE product mappings
- **CDN/WAF skip list**: Cloudflare, Akamai, Fastly, Imperva return 0 results (not false positives)
- Two-tier CVE matching: CPE exact → description text fallback
- Description text match limited to first 150 characters (CVE subject line only)
- 13 interactive CLI modes
- JSON, CSV, HTML export
- `sync.py` for maintainers to re-fetch CVE data from NVD

### Architecture
- `pyproject.toml` replaces `setup.py` (modern Python packaging standard)
- Entry point: `amisafe` command installed via `pip install -e .`
- GitHub Actions CI: lint (ruff) + 5 smoke tests across Python 3.10/3.11/3.12
- GitHub Actions release: tag-triggered wheel build + GitHub Release creation

### False Positive Prevention (research-driven)
Based on analysis of Grype, Trivy, and OpenVAS architectures:
- NVD CPE coverage gap is ~55% for 2026 CVEs — text search fills gaps but only on CVE subject
- CPE logical operator (AND/OR) awareness prevents over-matching
- Product name collision detection (nginx ≠ nginx-ui, redis ≠ apps-using-redis)
- QoD threshold (default 60) hides low-confidence matches from output

---

## [0.1.0] — 2026-12-13 (internal alpha)

- Initial prototype with 54 curated CVEs
- Basic keyword search and CISA KEV mode
