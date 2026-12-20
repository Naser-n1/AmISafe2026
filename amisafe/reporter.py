"""Output formatting — rich tables, JSON export, text summaries."""
import csv
import datetime
import html
import json

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

import shutil as _shutil


def _safe_width() -> int:
    try:
        cols = _shutil.get_terminal_size((120, 24)).columns
        return max(80, min(cols, 200))
    except Exception:
        return 120

console = Console(
    highlight=False,
    force_jupyter=False,
    no_color=False,
) if RICH_AVAILABLE else None

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "UNKNOWN": "white",
}

BANNER_LINES = [
    "",
    r"   _   __  __ ___ ____         __      ",
    r"  /_\ |  \/  |_ _/ ___|  __ _ / _| ___ ",
    r" / _ \| |\/| || |\___ \ / _` || |_ / _ \ ",
    r"/ ___ \ |  | || | ___) | (_| ||  _|  __/ ",
    r"/_/   \_\_|  |_|___|____/ \__,_||_|  \___|",
    "  2 0 2 6  —  A quick security check for vibe-coded apps",
    "",
]


def print_banner():
    if RICH_AVAILABLE:
        from rich.text import Text
        for line in BANNER_LINES:
            console.print(Text(line, style="bold green"))
        console.print(
            "  [dim]11,575 CVEs  ·  156 CISA KEV  ·  12 scan phases[/dim]\n"
        )
    else:
        print("\n".join(BANNER_LINES))
        print("  11,575 CVEs · 156 CISA KEV · 12 scan phases\n")


def print_cve_table(cves: list[dict], title: str = "Matching CVEs"):
    notices = [c for c in cves if c.get("_type") == "gap_notice"]
    real    = [c for c in cves if c.get("_type") != "gap_notice"]

    if not real:
        _print("[yellow]No matching CVEs found above QoD threshold.[/yellow]")
        for n in notices:
            _print(f"[dim]ℹ  {n['_message']}[/dim]")
        return

    if RICH_AVAILABLE:
        table = Table(title=title, box=box.SIMPLE_HEAVY, show_lines=False,
                      header_style="bold cyan", expand=True)
        table.add_column("CVE ID",    style="bold white", no_wrap=True, min_width=18)
        table.add_column("CVSS",      justify="center",   no_wrap=True, width=5)
        table.add_column("QoD",       justify="center",   no_wrap=True, width=4)
        table.add_column("KEV",       justify="center",   no_wrap=True, width=4)
        table.add_column("Description", ratio=1)

        for cve in real:
            sev   = cve.get("severity", "UNKNOWN")
            color = SEVERITY_COLORS.get(sev, "white")
            kev   = "🔥" if cve.get("exploited") else "  "
            cvss  = cve.get("cvss", 0.0)
            qod   = cve.get("_qod", 0)
            if qod >= 90:
                qod_str = f"[green]{qod}[/green]"
            elif qod >= 70:
                qod_str = f"[cyan]{qod}[/cyan]"
            else:
                qod_str = f"[yellow]{qod}[/yellow]"
            matched = cve.get("_matched_by", "")
            desc    = cve.get("description", "")[:90]
            label   = f"[dim]{matched}[/dim]\n{desc}"
            table.add_row(
                f"[{color}]{cve.get('id','')}[/{color}]",
                Text(f"{cvss:.1f}", style=color),
                qod_str,
                kev,
                label,
            )

        console.print(table)

        for n in notices:
            console.print(f"\n[dim]ℹ  {n['_message']}[/dim]")
    else:
        print(f"\n{'='*80}")
        print(f"  {title}")
        print(f"{'='*80}")
        print(f"{'CVE ID':<22} {'QoD':<5} {'CVSS':<6} {'Severity':<10} {'KEV':<5}")
        print("-" * 80)
        for cve in real:
            kev = "YES" if cve.get("exploited") else "no"
            print(
                f"{cve.get('id',''):<22} {cve.get('_qod',0):<5} "
                f"{cve.get('cvss',0):<6.1f} {cve.get('severity',''):<10} {kev}"
            )
        for n in notices:
            print(f"\nℹ  {n['_message']}")


def print_cve_detail(cve: dict):
    cve_id = cve.get("id", "")
    if RICH_AVAILABLE:
        sev = cve.get("severity", "UNKNOWN")
        color = SEVERITY_COLORS.get(sev, "white")
        lines = [
            f"[bold cyan]{cve_id}[/bold cyan]",
            f"  Product   : {cve.get('product', '')}",
            f"  Vendor    : {cve.get('vendor', '')}",
            f"  Type      : {cve.get('type', '')}",
            f"  CVSS      : [{color}]{cve.get('cvss', 0):.1f} ({sev})[/{color}]",
            f"  Exploited : {'[bold red]YES — in CISA KEV[/bold red]' if cve.get('exploited') else 'No'}",
            f"  Patched   : {'[green]Yes[/green]' if cve.get('patched') else '[red]NO — UNPATCHED[/red]'}",
            f"  Added KEV : {cve.get('added_kev','N/A')}",
            "",
            f"  Description: {cve.get('description', '')}",
            "",
            f"  Port hints : {cve.get('port_hints', [])}",
            f"  Keywords   : {cve.get('keywords', [])}",
            f"  Reference  : {cve.get('poc', '')}",
        ]
        console.print(Panel("\n".join(lines), title=f"[bold white]{cve_id}[/bold white]", border_style=color))
    else:
        print(f"\n--- {cve_id} ---")
        for k, v in cve.items():
            print(f"  {k}: {v}")


def export_json(cves: list[dict], output_path: str):
    with open(output_path, "w") as f:
        json.dump(cves, f, indent=2)
    _print(f"[green]Exported {len(cves)} CVEs to {output_path}[/green]")


def export_csv(cves: list[dict], output_path: str):
    cve_rows  = [c for c in cves if c.get("id") and c.get("_type") != "gap_notice"]
    vuln_rows = [c for c in cves if c.get("type") and not c.get("id")]
    if not cve_rows and not vuln_rows:
        return
    with open(output_path, "w", newline="") as f:
        writer = csv.writer(f)
        if cve_rows:
            writer.writerow(["CVE ID", "Product", "Vendor", "Type", "CVSS", "Severity", "KEV", "Patched", "Description"])
            for c in cve_rows:
                writer.writerow([
                    c.get("id",""), c.get("product",""), c.get("vendor",""),
                    c.get("type",""), c.get("cvss",0), c.get("severity",""),
                    "YES" if c.get("exploited") else "", "YES" if c.get("patched") else "",
                    c.get("description","")[:200],
                ])
        if vuln_rows:
            if cve_rows:
                writer.writerow([])
            writer.writerow(["Vuln Type", "Method", "Param", "Payload", "URL", "Evidence"])
            for v in vuln_rows:
                writer.writerow([
                    v.get("type",""), v.get("method",""), v.get("param",""),
                    v.get("payload",""), v.get("url",""), v.get("evidence",""),
                ])
    total = len(cve_rows) + len(vuln_rows)
    _print(f"[green]Exported {total} findings to {output_path}[/green]")


def export_html(cves: list[dict], output_path: str, target: str = ""):
    cve_rows  = [c for c in cves if c.get("id") and c.get("_type") != "gap_notice"]
    vuln_rows = [c for c in cves if c.get("type") and not c.get("id")]
    total = len(cve_rows) + len(vuln_rows)

    cve_section = ""
    for cve in cve_rows:
        sev = cve.get("severity", "UNKNOWN")
        color_map = {"CRITICAL": "#ff4444", "HIGH": "#ff8800", "MEDIUM": "#ffcc00", "LOW": "#44ff44"}
        color = color_map.get(sev, "#cccccc")
        kev = "✅ KEV" if cve.get("exploited") else ""
        unpatched = "⚠ UNPATCHED" if not cve.get("patched") else ""
        poc = cve.get("poc", "")
        poc_link = f'<a href="{html.escape(poc)}" target="_blank">Ref</a>' if poc else ""
        cve_section += f"""
        <tr>
            <td><b>{html.escape(cve.get('id',''))}</b></td>
            <td>{html.escape(cve.get('product',''))}</td>
            <td style="color:{color};font-weight:bold">{cve.get('cvss',0):.1f}</td>
            <td style="color:{color};font-weight:bold">{html.escape(sev)}</td>
            <td>{html.escape(cve.get('type',''))}</td>
            <td>{kev}</td>
            <td>{unpatched}</td>
            <td>{html.escape(cve.get('description','')[:200])}</td>
            <td>{poc_link}</td>
        </tr>"""

    vuln_section = ""
    for idx, v in enumerate(vuln_rows):
        sev = v.get("severity", "HIGH")
        color_map = {"CRITICAL": "#ff4444", "HIGH": "#ff8800", "MEDIUM": "#ffcc00", "LOW": "#44ff44"}
        color = color_map.get(sev, "#ff8800")
        req_html = html.escape(v.get("_request", ""))
        resp_html = html.escape(v.get("_response", ""))
        evidence_cell = f"""<code>{html.escape(str(v.get('evidence',''))[:80])}</code>"""
        if req_html:
            evidence_cell += f"""
            <details style="margin-top:4px">
              <summary style="cursor:pointer;color:#88aaff;font-size:0.8em">▶ Show request / response</summary>
              <pre style="background:#111;padding:8px;font-size:0.75em;overflow-x:auto;white-space:pre-wrap"><b>REQUEST</b>\n{req_html}\n\n<b>RESPONSE</b>\n{resp_html}</pre>
            </details>"""
        vuln_section += f"""
        <tr>
            <td style="color:{color};font-weight:bold">{html.escape(v.get('type',''))}</td>
            <td>{html.escape(v.get('method','GET'))}</td>
            <td><code>{html.escape(v.get('param',''))}</code></td>
            <td><code>{html.escape(str(v.get('payload',''))[:80])}</code></td>
            <td style="word-break:break-all;font-size:0.85em">{html.escape(v.get('url',''))}</td>
            <td>{evidence_cell}</td>
        </tr>"""

    generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    cve_table = f"""
<h2>CVE Findings ({len(cve_rows)})</h2>
<table>
<tr><th>CVE ID</th><th>Product</th><th>CVSS</th><th>Severity</th><th>Type</th><th>KEV</th><th>Patch</th><th>Description</th><th>Ref</th></tr>
{cve_section}
</table>""" if cve_rows else ""

    vuln_table = f"""
<h2>Web Vulnerability Findings ({len(vuln_rows)})</h2>
<table>
<tr><th>Type</th><th>Method</th><th>Param</th><th>Payload</th><th>URL</th><th>Evidence</th></tr>
{vuln_section}
</table>""" if vuln_rows else ""

    page = f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8">
<title>AmISafe 2026 — {target or 'Report'}</title>
<style>
body{{font-family:monospace;background:#0d0d0d;color:#e0e0e0;padding:20px}}
h1{{color:#00ffcc}} h2{{color:#88aaff}}
table{{border-collapse:collapse;width:100%;margin-bottom:30px}}
th{{background:#1a1a2e;color:#00ffcc;padding:8px;text-align:left}}
td{{padding:6px 8px;border-bottom:1px solid #333}}
tr:hover{{background:#1a1a1a}}
a{{color:#88aaff}}
code{{background:#1a1a1a;padding:1px 4px;border-radius:3px}}
</style></head>
<body>
<h1>AmISafe 2026</h1>
<h2>Target: {html.escape(target or 'Manual Search')} &nbsp;|&nbsp; Total findings: {total} &nbsp;|&nbsp; Generated: {generated}</h2>
<p style="color:#ff8800">⚠ For authorized security research only. Use only on systems you own or have written permission to test.</p>
{vuln_table}
{cve_table}
</body></html>"""

    with open(output_path, "w") as f:
        f.write(page)
    _print(f"[green]Exported HTML report to {output_path}[/green]")


def _print(msg: str, style: str = ""):
    if RICH_AVAILABLE:
        console.print(msg)
    else:
        import re
        clean = re.sub(r'\[/?[a-z/ ]+\]', '', msg)
        print(clean)
