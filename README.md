# AmISafe 2026

**Built for vibe-coded apps — scan your AI-generated site for exposed zero-days, CVEs, and attack surfaces before attackers do.**

You built something fast with AI and want to know if it's exposed. AmISafe catches the obvious stuff — SQLi, XSS, LFI, SSRF, CVEs in your stack — in under 2 minutes.

> A lightweight scanner. Not a replacement for security expertise — but a solid first check before you go live.

11,575 CVEs pre-bundled (NVD + Nuclei templates). No API keys, no nmap, no sqlmap, no Burp.

---

## Install

**Linux / Mac**
```bash
pip install AmISafe2026
```

If you get an "externally managed" error:
```bash
pipx install AmISafe2026
```

**Windows (PowerShell)**
```powershell
pip install AmISafe2026
```

**From source**
```bash
git clone https://github.com/Naser-n1/AmISafe2026
cd AmISafe2026
pip install .
```

Python 3.10+. Works fully offline after install.

---

## Run it

```bash
amisafe                          # interactive wizard (easiest — arrow keys)

amisafe https://yoursite.com     # direct scan

amisafe https://yoursite.com --cookie "session=abc123"   # authenticated scan

amisafe https://yoursite.com --full -o report.html       # full scan + save report

amisafe https://yoursite.com --oob xyz.oast.fun          # blind SSRF with your OOB domain
```

---

## What it checks

**Zero-day attack surface:**
- SQL injection (error-based + time-blind)
- XSS — reflected, stored, header-injection
- LFI / path traversal
- Server-Side Template Injection (Jinja2, Spring EL, Twig, Freemarker, +6 more)
- SSRF + blind OOB callback
- OS command injection
- CORS misconfig / open redirect / host header injection
- Exposed files: `.env`, `.git`, heapdumps, debug endpoints

**CVE matching against your stack:**
- Fingerprints your server, framework, and tech versions
- Cross-references against 11,575 bundled CVEs: 11,120 from NVD (CVSS ≥ 9.0, plus a few actively exploited ones below that) and 455 from Nuclei templates
- Flags 156 CISA KEV entries — these are actively exploited right now
- Two-tier confidence scoring, modelled on OpenVAS's QoD idea — a CVE is only reported as confirmed if a live probe backs it up

---

## Report

HTML report includes collapsible raw request/response for every finding — ready to share with your dev team or use in a bug report.

```
╭─────────── AmISafe 2026 — VERDICT ───────────╮
│  SQL Injection              2 findings         │
│  XSS                        1 finding          │
│  CVEs matched (CISA KEV)    3 — patch now      │
╰───────────────────────────────────────────────╯
```

---

## Refresh CVE data

```bash
amisafe --sync        # pull latest from NVD (~6 min)
amisafe --sync-kev    # refresh CISA KEV flags only (~30s)
```

---

## Legal

Only scan sites you own or have written permission to test. The CLI asks you to confirm before scanning anything but localhost; in scripts or CI pass `--i-have-permission`.

```
MIT License — Copyright (c) 2026 Naser-n1
```
