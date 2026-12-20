# AmISafe 2026

![AmISafe 2026 banner](assets/banner.png)

**Built for vibe-coded apps — a quick security check for your AI-generated site: known CVEs in your stack, common web vulnerabilities, and exposed files, before attackers find them.**

You built something fast with AI and want to know if it's exposed. AmISafe catches the obvious stuff — SQLi, XSS, LFI, SSRF, CVEs in your stack — in under 2 minutes.

> A lightweight scanner. Not a replacement for security expertise — but a solid first check before you go live.

11,575 CVEs pre-bundled (NVD + Nuclei templates). 

---

## Install

You need Python 3.10 or newer and git. AmISafe isn't on PyPI yet, so install it from source. It's tested on Ubuntu and WSL; the macOS and Windows steps use standard Python tooling.

**Linux / WSL (Ubuntu, Debian)**
```bash
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip
git clone https://github.com/Naser-n1/AmISafe2026
cd AmISafe2026
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

**macOS**
```bash
git clone https://github.com/Naser-n1/AmISafe2026
cd AmISafe2026
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

**Windows (PowerShell)**
```powershell
git clone https://github.com/Naser-n1/AmISafe2026
cd AmISafe2026
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install .
```
If PowerShell refuses to run the activate script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once and try again.

The `.venv` keeps the install self-contained and avoids the "externally managed environment" error on Ubuntu, Debian and recent macOS. Activate it again (the `activate` line) every time you open a new terminal.

Works fully offline after install.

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

**Common web vulnerabilities:**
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

Only scan sites you own or have written permission to test. Before scanning anything but localhost, amisafe asks you to confirm that; in scripts or CI pass `--i-have-permission`.

```
MIT License — Copyright (c) 2026 Naser-n1
```
