# Contributing to AmISafe 2026

PRs welcome from authorized security researchers. False positive reports and new service mappings are the most useful contributions.

---

## Most Wanted Contributions

1. **False positive reports** — if the tool returns a CVE that doesn't apply to the detected service
2. **Service mappings** — new entries in `service_map.py` for products we don't cover yet
3. **Product exclusions** — new entries in `false_positives.py` for CPE name collisions
4. **Scanner improvements** — better detection logic in the pure Python scanners
5. **CVE sync improvements** — better coverage of NVD's CPE gaps (OSV.dev integration, etc.)

---

## Quick Start

```bash
git clone https://github.com/Naser-n1/AmISafe2026
cd AmISafe2026
pip install -e ".[dev]"   # installs pytest + ruff + mypy
```

---

## Reporting a False Positive

Open an [Issue](https://github.com/Naser-n1/AmISafe2026/issues) with:

```
Service banner: nginx/1.24.0 on port 80
CVE matched:    CVE-2026-XXXXX
Problem:        This CVE is about nginx-ui (a GUI tool), not nginx HTTP server
Expected:       Should be excluded / return 0 results
NVD link:       https://nvd.nist.gov/vuln/detail/CVE-2026-XXXXX
```

---

## Adding a Service Mapping

Edit `amisafe/service_map.py`:

```python
"haproxy": ["haproxy"],
```

Add the same key in both `BANNER_TO_CPE` and `BANNER_TO_DESC_PHRASE`.

Then test it doesn't produce false positives:

```bash
pytest tests/ -v
```

---

## Code Style

```bash
ruff check amisafe/ --select E,F,W,I --ignore E501,E701,F823
```

No trailing whitespace, no unused imports. Line length is flexible (100 chars soft limit).

---

## Testing

```bash
pytest tests/ -v
```

Before opening a PR:

```bash
pytest tests/ -v
```

---

## Legal

By contributing, you agree your contribution is under the same MIT license as the project.  
You confirm you are only adding functionality for **authorized security research**.
