"""Interactive CLI wizard — AmISafe 2026."""
import datetime
import json
import os
import re
import sys

from . import false_positives as fp
from . import matcher, reporter, service_map
from .scanners import fuzzer, payload_tester, portscan
from .scanners import nuclei as nuclei_scanner
from .scanners import sqli as sqli_scanner
from .scanners import xss as xss_scanner
from .sources import exploitdb

FULL_DB  = os.path.join(os.path.dirname(__file__), "data", "cve_2026_full.json")
META_FILE = os.path.join(os.path.dirname(__file__), "data", "db_meta.json")

DISCLAIMER = """
╔══════════════════════════════════════════════════════════════════════════════╗
║           AUTHORIZED SECURITY RESEARCH USE ONLY — LEGAL DISCLAIMER          ║
║                                                                              ║
║  For authorized security researchers only. Use only on systems you OWN or   ║
║  have WRITTEN PERMISSION to test. Unauthorized use is ILLEGAL.               ║
║  Authors accept NO liability for misuse.                                     ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""


def _ask(prompt: str, default: str = "") -> str:
    if default:
        val = input(f"{prompt} [{default}]: ").strip()
        return val if val else default
    return input(f"{prompt}: ").strip()


def _ask_choice(prompt: str, choices: list[str], default: str = "") -> str:
    opts = "/".join(choices)
    while True:
        val = input(f"{prompt} ({opts}) [{default}]: ").strip().lower()
        if not val and default:
            return default
        if val in [c.lower() for c in choices]:
            return val
        print(f"  → Please choose one of: {opts}")


def _p(msg: str):
    if reporter.RICH_AVAILABLE:
        reporter.console.print(msg)
    else:
        import re
        print(re.sub(r'\[/?[^\[\]]+\]', '', msg))


def _full_db_loaded() -> list[dict]:
    if os.path.isfile(FULL_DB):
        with open(FULL_DB) as f:
            return json.load(f)
    return []


def _load_db_meta() -> dict:
    if os.path.isfile(META_FILE):
        try:
            with open(META_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _db_age_days(meta: dict) -> int | None:
    ls = meta.get("last_synced")
    if not ls:
        return None
    try:
        from datetime import date
        synced = date.fromisoformat(ls)
        return (date.today() - synced).days
    except Exception:
        return None


def _check_db_freshness(meta: dict):
    """Print a warning if the DB is bundled or stale."""
    source = meta.get("source", "bundled")
    age    = _db_age_days(meta)
    cve_count = meta.get("cve_count", "?")

    if source == "bundled":
        _p(f"\n[yellow][!]  DB is using bundled data ({cve_count} CVEs). "
           f"KEV flags may be inaccurate.[/yellow]")
        _p("[yellow]   Run [bold]amisafe --sync-kev[/bold] (30s) to fix KEV flags, "
           "or [bold]amisafe --sync[/bold] (6-8 min) for a full refresh.[/yellow]\n")
    elif age is not None and age > 30:
        _p(f"\n[yellow][!]  CVE DB is {age} days old ({cve_count} CVEs). "
           f"Run [bold]amisafe --sync[/bold] to update.[/yellow]\n")


def _getch():
    """Read one keypress. Returns 'UP', 'DOWN', '\n', ' ', 'EOF', or the char."""
    # Unix path
    try:
        import termios
        import tty
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            ch = sys.stdin.buffer.read(1)
            if not ch:                          return 'EOF'
            if ch == b'\x1b':
                rest = sys.stdin.buffer.read(2)
                if rest == b'[A': return 'UP'
                if rest == b'[B': return 'DOWN'
                return 'ESC'
            if ch == b'\x03': raise KeyboardInterrupt
            if ch == b'\x04': raise EOFError
            if ch in (b'\r', b'\n'): return '\n'
            return ch.decode('utf-8', errors='replace')
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    except (AttributeError, ImportError):
        pass
    except Exception:
        pass

    # Windows path
    try:
        import msvcrt
        ch = msvcrt.getwch()
        if ch in ('\r', '\n'):  return '\n'
        if ch == ' ':           return ' '
        if ch == '\x03':        raise KeyboardInterrupt
        if ch in ('\x00', '\xe0'):          # special key prefix
            ch2 = msvcrt.getwch()
            if ch2 == 'H':  return 'UP'     # up arrow
            if ch2 == 'P':  return 'DOWN'   # down arrow
            return 'ESC'
        return ch
    except KeyboardInterrupt:
        raise
    except ImportError:
        pass

    # Last resort: line-based (no arrow support)
    line = sys.stdin.readline()
    if line == '': return 'EOF'
    return line.strip()[0] if line.strip() else '\n'


def _wizard() -> dict:
    """Arrow-key wizard: ↑↓ move · Space/Enter toggle · Enter on START to launch."""
    _OPTIONS = [
        ("1", "Web target",  "URL or domain",             "e.g. https://example.com"),
        ("2", "IP / Range",  "Single host or CIDR block", "e.g. 192.168.1.5  or  10.0.0.0/24"),
    ]
    N = len(_OPTIONS)
    START_IDX = N
    selected = set()
    cursor = 0
    _LINES = N + 5

    def _render(first=False):
        if not first:
            sys.stdout.write(f"\033[{_LINES}A\033[J")
        sys.stdout.write("\n")
        for i, (key, name, desc, ex) in enumerate(_OPTIONS):
            arrow = "▶" if cursor == i else " "
            mark  = "[x]" if key in selected else "[ ]"
            line  = f"  {arrow} {mark}  {name:<18}  {desc:<18}  {ex}"
            if cursor == i:
                sys.stdout.write(f"\033[1;97m{line}\033[0m\n")
            elif key in selected:
                sys.stdout.write(f"\033[32m{line}\033[0m\n")
            else:
                sys.stdout.write(f"\033[2m{line}\033[0m\n")
        sys.stdout.write("  " + "─" * 58 + "\n")
        start_line = "  ▶ [ START SCAN ]" if cursor == START_IDX else "    [ START SCAN ]"
        if cursor == START_IDX:
            sys.stdout.write(f"\033[1;92m{start_line}\033[0m\n")
        else:
            sys.stdout.write(f"{start_line}\n")
        sys.stdout.write("\n  \033[2m↑↓ move   Space/Enter = toggle   Enter on START to launch\033[0m\n")
        sys.stdout.flush()

    _render(first=True)

    while True:
        key = _getch()
        if key in ('EOF', 'ESC'):
            break
        if key == 'UP':
            cursor = (cursor - 1) % (N + 1)
        elif key == 'DOWN':
            cursor = (cursor + 1) % (N + 1)
        elif key in (' ', '\n'):
            if cursor == START_IDX:
                if selected:
                    _render()
                    break
                sys.stdout.write("\033[1A\033[2K  \033[33m[!]  Select at least one option first.\033[0m\n")
                sys.stdout.flush()
                continue
            else:
                opt_key = _OPTIONS[cursor][0]
                if opt_key in selected:
                    selected.discard(opt_key)
                else:
                    selected.add(opt_key)
        _render()

    print()
    targets = []
    if "1" in selected:
        url = _ask("  URL or domain").strip()
        if url:
            targets.append(url)
    if "2" in selected:
        raw = _ask("  IP address or CIDR range").strip()
        if raw:
            if "/" in raw:
                targets.extend(_expand_cidr(raw))
            else:
                targets.append(raw)

    targets = [t for t in targets if t]
    profile = _wizard_profile() if targets else "full"
    return {"mode": "+".join(sorted(selected)), "targets": targets, "profile": profile}


def _wizard_profile() -> str:
    """Arrow-key scan intensity picker. Returns 'full' or 'stealth'."""
    _OPTS = [
        ("full",    "Full",    "All payloads · all phases",   "~100s · may trigger WAF logging"),
        ("stealth", "Stealth", "Core checks · skip fuzzing",  "~40s  · low footprint"),
    ]
    cursor = 0
    _LINES = 9

    def _render(first=False):
        if not first:
            sys.stdout.write(f"\033[{_LINES}A\033[J")
        sys.stdout.write("\n  \033[1;96mScan intensity\033[0m\n\n")
        for i, (val, name, desc, note) in enumerate(_OPTS):
            arrow = "▶" if cursor == i else " "
            line  = f"  {arrow} {'●' if cursor == i else '○'}  {name:<10}  {desc}"
            note_line = f"           \033[2m{note}\033[0m"
            if cursor == i:
                sys.stdout.write(f"\033[1;97m{line}\033[0m\n{note_line}\n")
            else:
                sys.stdout.write(f"\033[2m{line}\033[0m\n{note_line}\n")
        sys.stdout.write("\n  \033[2m↑↓ move   Enter = confirm\033[0m\n")
        sys.stdout.flush()

    _render(first=True)

    while True:
        key = _getch()
        if key in ('EOF', 'ESC'):
            return 'full'
        if key == 'UP':
            cursor = (cursor - 1) % len(_OPTS)
        elif key == 'DOWN':
            cursor = (cursor + 1) % len(_OPTS)
        elif key == '\n':
            choice = _OPTS[cursor][0]
            _render()
            label = "Full scan" if choice == "full" else "Stealth scan"
            color = "\033[32m" if choice == "full" else "\033[33m"
            print(f"\n  {color}{label} selected.\033[0m")
            return choice
        _render()


def _expand_cidr(cidr: str) -> list[str]:
    """Expand a CIDR block to a list of IP strings (max 254 hosts)."""
    import ipaddress
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        hosts = list(net.hosts())
        if len(hosts) > 254:
            _p(f"[yellow]  Range has {len(hosts)} hosts — capping at first 254.[/yellow]")
            hosts = hosts[:254]
        return [str(h) for h in hosts]
    except ValueError:
        _p(f"[red]  Invalid CIDR: {cidr}[/red]")
        return []


def _double_confirm(url: str, finding_type: str, marker: str = None) -> bool:
    """Re-send a finding and check it reproduces; keep the finding when the network fails.

    With a marker and a URL that already carries the payload, the same URL is re-fetched
    (with the session cookie) and must show the finding's own evidence again. Otherwise a
    generic probe for the finding type is sent to the base URL.
    """
    import re
    import ssl
    import time
    import urllib.request
    from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
    time.sleep(0.5)
    if marker and urlparse(url).query:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            hdrs = {"User-Agent": "Mozilla/5.0 (AmISafe-verify)"}
            if os.environ.get("AMISAFE_COOKIE"):
                hdrs["Cookie"] = os.environ["AMISAFE_COOKIE"]
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdrs),
                                        timeout=8, context=ctx) as r:
                body = r.read(262144).decode("utf-8", errors="replace")
            try:
                return marker.lower() in body.lower() or re.search(marker, body, re.I) is not None
            except re.error:
                return marker.lower() in body.lower()
        except Exception:
            return True
    _RECHECK = {
        "sqli":     ({"id": "1'"},                     ["sql", "syntax", "mysql", "ORA-"]),
        "xss":      ({"q": "<b>xsscheck</b>"},         ["<b>xsscheck</b>"]),
        "lfi":      ({"file": "../../etc/passwd"},      ["root:", "daemon:", "/bin/"]),
        "ssrf":     ({"url": "http://169.254.169.254/"}, ["ami-id", "instance-id", "azEnvironment"]),
        "ssti":     ({"template": "{{7777*7777}}"},     ["60481729"]),
        "cmdi":     ({"cmd": "id"},                     ["uid=", "root", "www-data"]),
        "exposure": (None,                              ["APP_KEY", "DB_PASSWORD", "SECRET"]),
    }
    ftype = finding_type.lower().replace("-", "").replace("_", "")
    for key, (params, markers) in _RECHECK.items():
        if key in ftype:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                parsed = urlparse(url)
                if key == "exposure":
                    check_url = url
                else:
                    existing = parse_qs(parsed.query, keep_blank_values=True)
                    existing.update({k: [v] for k, v in params.items()})
                    check_url = urlunparse(parsed._replace(query=urlencode(existing, doseq=True)))
                _hdrs = {"User-Agent": "Mozilla/5.0 (AmISafe-verify)"}
                if os.environ.get("AMISAFE_COOKIE"):
                    _hdrs["Cookie"] = os.environ["AMISAFE_COOKIE"]
                req = urllib.request.Request(check_url, headers=_hdrs)
                with urllib.request.urlopen(req, timeout=5, context=ctx) as r:
                    body = r.read(4096).decode("utf-8", errors="replace")
                return any(m.lower() in body.lower() for m in markers)
            except Exception:
                return True
    return True


def _final_verdict(target: str, confirmed_counts: dict, web_expected: bool = False,
                   web_ran: bool = True):
    """Print the final safety verdict."""
    total = sum(confirmed_counts.values())
    if total == 0 and web_expected and not web_ran:
        msg = (f"\n  [bold yellow]Web checks did not run on {target}.[/bold yellow]\n\n"
               f"  The URL you gave was not reachable on any web port, so SQLi, XSS, LFI, SSRF,\n"
               f"  SSTI and command-injection testing was skipped. This is not a clean result.\n")
        if reporter.RICH_AVAILABLE:
            from rich.panel import Panel
            reporter.console.print(Panel(msg, border_style="yellow", padding=(0, 2),
                                         title="[bold yellow]AmISafe 2026 — NOT TESTED[/bold yellow]"))
        else:
            print(msg)
    elif total == 0:
        if reporter.RICH_AVAILABLE:
            from rich.panel import Panel
            reporter.console.print(
                Panel(
                    f"\n  [bold green]Nothing confirmed on {target}.[/bold green]\n\n"
                    f"  That means these probes found nothing, not that the site is safe.\n"
                    f"  Auth logic, business logic and anything behind a login are not covered\n"
                    f"  unless you passed --cookie or --login.\n",
                    border_style="green",
                    title="[bold green]AmISafe 2026 — VERDICT[/bold green]",
                    padding=(0, 2),
                )
            )
        else:
            print(f"\nNothing confirmed on {target}. That means these probes found nothing, "
                  f"not that the site is safe.\n")
    else:
        word = "Vulnerabilities" if total > 1 else "Vulnerability"
        lines = [f"\n  [bold red]{total} {word} Confirmed[/bold red]\n"]
        labels = {
            "exposures": "Exposed files / misconfigs",
            "sqli":      "SQL Injection",
            "xss":       "Cross-site Scripting (XSS)",
            "lfi":       "LFI / Path Traversal",
            "ssrf":      "SSRF",
            "ssti":      "SSTI",
            "cmdi":      "Command Injection",
            "cors":      "CORS / Open Redirect / Host Header",
            "cves":      "CVEs Confirmed by Live Probe",
        }
        for key, label in labels.items():
            n = confirmed_counts.get(key, 0)
            if n:
                lines.append(f"  [red]->[/red]  {label:<32} [bold red]{n}[/bold red]")
        lines.append(f"\n  [dim]Run: amisafe {target} -o report.html to save full details.[/dim]")
        lines.append("  [dim]Note: findings may include false positives — always verify independently before reporting.[/dim]\n")
        if reporter.RICH_AVAILABLE:
            from rich.panel import Panel
            reporter.console.print(
                Panel(
                    "\n".join(lines),
                    border_style="red",
                    title="[bold red]AmISafe 2026 — VERDICT[/bold red]",
                    padding=(0, 2),
                )
            )
        else:
            import re as _re
            for line in lines:
                print(_re.sub(r'\[/?[^\[\]]+\]', '', line))


def run():
    import argparse

    parser = argparse.ArgumentParser(
        prog="amisafe",
        description="AmISafe 2026 — 11,575 CVEs bundled. No API keys, no nmap.",
        epilog=(
            "examples:\n"
            "  amisafe                        # interactive wizard (easiest)\n"
            "  amisafe 192.168.1.1\n"
            "  amisafe https://example.com -o report.html\n"
            "  amisafe --sync-kev             # refresh CISA KEV (~30s)\n"
            "  amisafe --sync                 # full NVD refresh (~6-8 min)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", nargs="?",
                        help="Target IP, domain, or URL to scan (omit for interactive wizard)")
    parser.add_argument("--version", action="version", version="amisafe 2026 v1.0.0")
    parser.add_argument("--nmap-xml", metavar="FILE", dest="nmap_xml",
                        help="Parse nmap -oX XML output instead of live scanning")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="Save results (auto-detects format: .json / .csv / .html)")
    parser.add_argument("--json", action="store_true",
                        help="Print JSON to stdout — for scripting and pipes")
    parser.add_argument("--timeout", type=float, default=1.5, metavar="SEC",
                        help="Port scan connection timeout per port (default: 1.5)")
    parser.add_argument("--menu", action="store_true",
                        help="Open the full mode menu (keyword search, CVE lookup, etc.)")
    parser.add_argument("--sync", action="store_true",
                        help="Full DB refresh from NVD + CISA KEV (~6-8 min, no API key needed)")
    parser.add_argument("--sync-kev", action="store_true", dest="sync_kev",
                        help="Fast KEV-only refresh: re-fetches CISA catalog and patches exploited flags (~30s)")
    parser.add_argument("--api-key", metavar="KEY", dest="api_key",
                        help="NVD API key for 10x faster --sync (optional)")
    parser.add_argument("--full", action="store_true",
                        help="Force Full profile: all payloads, all phases (skips interactive profile question)")
    parser.add_argument("--stealth", action="store_true",
                        help="Force Stealth profile: core checks, polite throttle, skip fuzzing")
    parser.add_argument("--thorough", action="store_true",
                        help=argparse.SUPPRESS)
    parser.add_argument("--oob", metavar="DOMAIN", dest="oob", default=None,
                        help="Interactsh/OAST domain for blind SSRF detection (e.g. xyz.oast.live). "
                             "Omit to use the built-in LAN callback listener.")
    parser.add_argument("--cookie", metavar="STRING", dest="cookie", default=None,
                        help="Session cookies to inject into every request (e.g. 'PHPSESSID=abc; security=low'). "
                             "Required for authenticated scans (DVWA, internal apps).")
    parser.add_argument("--login", metavar="USER:PASS", dest="login", default=None,
                        help="Auto-login credentials. Scanner detects the login form, submits, and uses the session "
                             "for all phases (e.g. --login admin:password).")
    parser.add_argument("--crawl", action="store_true", dest="crawl", default=False,
                        help="Crawl the target after login: follow links, collect all URLs+params, "
                             "test each one through all attack phases.")

    parser.add_argument("--i-have-permission", action="store_true", dest="permission",
                        help="Confirm you own the target or have written permission to test it "
                             "(required for non-interactive runs; skips the prompt)")
    args = parser.parse_args()

    if getattr(args, "stealth", False):
        os.environ["AMISAFE_PROFILE"] = "stealth"
    elif getattr(args, "full", False) or getattr(args, "thorough", False):
        os.environ["AMISAFE_PROFILE"] = "full"

    try:
        _run_main(args)
    except KeyboardInterrupt:
        print("\n\n[!] Interrupted. Exiting cleanly.")
        sys.exit(0)


_LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _confirm_permission(args) -> None:
    """Make the user say out loud that they're allowed to scan this.

    This tool sends real attack payloads, so a banner alone isn't enough.
    Loopback targets (your own machine, the bundled testbed) skip the prompt.
    """
    if getattr(args, "permission", False):
        return
    if args.target:
        from urllib.parse import urlparse as _u
        t = args.target if "://" in args.target else "//" + args.target
        if (_u(t).hostname or "").lower() in _LOOPBACK:
            return
    if not sys.stdin.isatty():
        print("\n[!] Refusing to scan without confirmation. This tool sends attack payloads.\n"
              "    Re-run with --i-have-permission if you own the target or have written permission.",
              file=sys.stderr)
        sys.exit(2)
    ans = input("  Do you own this target, or have written permission to test it? (yes/no): ")
    if ans.strip().lower() not in ("y", "yes"):
        print("\n  Okay, not scanning. Only test things you're allowed to test.\n")
        sys.exit(0)


def _run_main(args):
    if getattr(args, "sync", False) or getattr(args, "sync_kev", False):
        try:
            import importlib.util
            import pathlib
            candidates = [
                pathlib.Path(__file__).parent.parent / "sync.py",
                pathlib.Path(__file__).parent / "sync.py",
            ]
            sync_mod = None
            for c in candidates:
                if c.exists():
                    spec = importlib.util.spec_from_file_location("_sync", c)
                    sync_mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(sync_mod)
                    break
            if sync_mod is None:
                from cve_hunter import _sync as sync_mod
        except Exception as e:
            print(f"[!] Cannot load sync module: {e}")
            sys.exit(1)

        if getattr(args, "sync_kev", False):
            print("AmISafe 2026 — KEV refresh (CISA Known Exploited Vulnerabilities)")
            sync_mod.kev_refresh()
        else:
            print("AmISafe 2026 — Full NVD sync")
            sync_mod.run_sync(api_key=getattr(args, "api_key", None))
        sys.exit(0)

    reporter.print_banner()

    if not args.json:
        print(DISCLAIMER)

    meta = _load_db_meta()
    if not args.json:
        _check_db_freshness(meta)

    full_db = _full_db_loaded()

    if args.menu:
        _run_menu(full_db)
        return

    _confirm_permission(args)

    _full_attack_url = None
    if args.nmap_xml:
        _p(f"[cyan]Parsing nmap XML: {args.nmap_xml}[/cyan]")
        services = _parse_nmap_xml(args.nmap_xml)
        if not services:
            _p("[red]No open ports found in nmap XML.[/red]")
            sys.exit(1)
        target = services[0].get("_host", args.nmap_xml)
    else:
        if not args.target:
            wizard_result = _wizard()
            wizard_targets = wizard_result.get("targets", [])
            if not wizard_targets:
                _p("[red]  No target entered. Exiting.[/red]")
                sys.exit(0)
            if not os.environ.get("AMISAFE_PROFILE"):
                os.environ["AMISAFE_PROFILE"] = wizard_result.get("profile", "full")
            if len(wizard_targets) > 1:
                for _wt in wizard_targets:
                    _p(f"\n[bold cyan]━━ Scanning {_wt} ━━[/bold cyan]")
                    _run_single(args, full_db, _wt)
                return
            raw_input = wizard_targets[0]
        else:
            if not os.environ.get("AMISAFE_PROFILE"):
                os.environ["AMISAFE_PROFILE"] = "full"
            raw_input = args.target

        from urllib.parse import urlparse as _up
        _parsed = _up(raw_input if "://" in raw_input else "https://" + raw_input)
        target = _parsed.hostname or raw_input
        _full_attack_url = None
        _path = _parsed.path.rstrip("/")
        if _path or _parsed.query or _parsed.port:
            _full_attack_url = (raw_input if "://" in raw_input
                                else f"https://{raw_input}")
        _cookie     = getattr(args, "cookie", None)
        _login_cred = getattr(args, "login", None)
        _do_crawl   = getattr(args, "crawl", False)

        if _login_cred and not _cookie:
            _login_url = (_full_attack_url or
                          f"{'https' if not _parsed.port or _parsed.port in (443,8443) else 'http'}://{target}"
                          + (f":{_parsed.port}" if _parsed.port and _parsed.port not in (80,443) else ""))
            _p(f"\n[bold cyan]Auto-login[/bold cyan]  [dim]submitting credentials to {_login_url}[/dim]")
            _cookie = _auto_login(_login_url, _login_cred)
            if _cookie:
                _p(f"  [green][+] Login succeeded → session: {_cookie[:60]}[/green]")
                _do_crawl = True
            else:
                _p("  [yellow][!] Login failed — scanning without authentication.[/yellow]")

        services = _scan_target(target, timeout=args.timeout,
                               full_attack_url=_full_attack_url,
                               oob_domain=getattr(args, "oob", None),
                               cookie=_cookie,
                               do_crawl=_do_crawl)
        if not services:
            _p(f"\n[yellow]No open ports found on {target}.[/yellow]")
            _p("[dim]Tip: try --menu for keyword search or CVE lookup.[/dim]")
            sys.exit(0)

    web_meta   = next((s for s in services if s.get("_web_scan")), None)
    real_svcs  = [s for s in services if not s.get("_web_scan")]

    if not args.json:
        _p(f"\n[bold cyan]Phase {'11' if web_meta else '2'} — CVE matching[/bold cyan]")

    results   = _match_full_db(full_db, services=real_svcs) if full_db else []
    real_cves = [r for r in results if r.get("_type") != "gap_notice"]
    gaps      = [r for r in results if r.get("_type") == "gap_notice"]

    _EOL_VERSIONS = {
        "apache":         (2, 4),
        "nginx":          (1, 24),
        "lighttpd":       (1, 4),
        "caddy":          (2, 0),
        "haproxy":        (2, 6),
        "varnish":        (7, 0),
        "squid":          (6, 0),
        "php":            (8, 1),
        "python":         (3, 9),
        "ruby":           (3, 0),
        "perl":           (5, 36),
        "node":           (18, 0),
        "java":           (17, 0),
        "openssl":        (3, 0),
        "openssh":        (8, 0),
        "opensmtpd":      (7, 0),
        "postfix":        (3, 7),
        "exim":           (4, 96),
        "sendmail":       (8, 17),
        "dovecot":        (2, 3),
        "proftpd":        (1, 3),
        "vsftpd":         (3, 0),
        "mysql":          (8, 0),
        "mariadb":        (10, 6),
        "postgresql":     (14, 0),
        "mongodb":        (6, 0),
        "redis":          (7, 0),
        "memcached":      (1, 6),
        "couchdb":        (3, 3),
        "cassandra":      (4, 0),
        "elasticsearch":  (8, 0),
        "influxdb":       (2, 0),
        "rabbitmq":       (3, 11),
        "kafka":          (3, 0),
        "tomcat":         (10, 1),
        "jboss":          (7, 4),
        "wildfly":        (27, 0),
        "weblogic":       (14, 1),
        "websphere":      (9, 0),
        "iis":            (10, 0),
        "coldfusion":     (2021, 0),
        "jenkins":        (2, 400),
        "gitlab":         (16, 0),
        "sonarqube":      (10, 0),
        "jira":           (9, 0),
        "confluence":     (8, 0),
        "nexus":          (3, 50),
        "grafana":        (10, 0),
        "wordpress":      (6, 0),
        "drupal":         (10, 0),
        "joomla":         (4, 0),
        "magento":        (2, 4),
        "typo3":          (12, 0),
        "laravel":        (10, 0),
        "symfony":        (6, 0),
        "struts":         (6, 0),
        "spring":         (6, 0),
        "django":         (4, 2),
        "rails":          (7, 0),
        "docker":         (24, 0),
        "kubernetes":     (1, 27),
    }
    import re as _re
    _eol_warnings = []
    for svc in real_svcs:
        banner = f"{svc.get('service','')} {svc.get('product','')} {svc.get('banner','')}".lower()
        raw_ver = svc.get("version", "") or service_map.parse_version_from_banner(banner)
        if not raw_ver:
            continue
        m = _re.match(r"(\d+)\.(\d+)", raw_ver)
        if not m:
            continue
        detected = (int(m.group(1)), int(m.group(2)))
        for keyword, min_ver in _EOL_VERSIONS.items():
            if keyword in banner and detected < min_ver:
                _eol_warnings.append((keyword.capitalize(), raw_ver))
                break
    if _eol_warnings and not args.json:
        _p("\n  [bold yellow][!] EOL / outdated software — update to latest stable:[/bold yellow]")
        for name, ver in _eol_warnings:
            _p(f"  [yellow]    {name} {ver}  — EOL, update now[/yellow]")
        _p("  [dim]    Carries all historical CVEs. Check endoflife.date[/dim]")

    cve_confirmed = []
    if args.json:
        out = {
            "target":    target,
            "cves_confirmed": cve_confirmed,
            "cves_matched":   real_cves,
            "exposures": web_meta.get("exposures", []) if web_meta else [],
            "sqli":      web_meta.get("sqli",      []) if web_meta else [],
            "xss":       web_meta.get("xss",       []) if web_meta else [],
            "lfi":       web_meta.get("lfi",       []) if web_meta else [],
            "ssrf":      web_meta.get("ssrf",      []) if web_meta else [],
            "ssti":      web_meta.get("ssti",      []) if web_meta else [],
            "cmdi":      web_meta.get("cmdi",      []) if web_meta else [],
        }
        print(json.dumps(out, indent=2))
        return

    cve_confirmed  = []
    confirmed_base_url = web_meta.get("_base_url", "") if web_meta else ""
    if real_cves and web_meta and confirmed_base_url:
        from cve_hunter.scanners import cve_prober
        _p(f"\n[bold cyan]Phase 12 — CVE live probes[/bold cyan]  "
           f"[dim]({len(real_cves)} Vulnerable versions detected → probing attack per category)[/dim]")
        probed = cve_prober.probe_cves(real_cves, confirmed_base_url)
        cve_confirmed = []
        for c in probed:
            if c.get("_probe_status") == "CONFIRMED":
                vuln_type = c.get("_probe_type", "cve")
                _p(f"  [yellow]  verifying {c.get('id','')}...[/yellow]")
                if _double_confirm(confirmed_base_url, vuln_type):
                    cve_confirmed.append(c)
                else:
                    _p(f"  [dim]  {c.get('id','')} did not reconfirm — excluded (possible false positive)[/dim]")
        n_total = len(probed)
        n_conf  = len(cve_confirmed)
        _p(f"  [bold red]{n_conf} CONFIRMED[/bold red]  "
           f"[dim]{n_total - n_conf} not confirmed (patched, not reachable, or binary-only vuln)[/dim]")

    if cve_confirmed:
        _p("\n[bold red]══ CVEs CONFIRMED by live probe ══[/bold red]")
        reporter.print_cve_table(cve_confirmed, title=f"CONFIRMED CVEs — {target}")
        for c in cve_confirmed:
            if c.get("_probe_evidence"):
                _p(f"  [dim]  ↳ evidence: {c['_probe_evidence']}[/dim]")

    kev_matches = [r for r in real_cves if r.get("exploited")]
    if kev_matches:
        _p(f"\n  [yellow][!]  {len(kev_matches)} CVE(s) detected with vulnerable version — in CISA KEV "
           f"(actively exploited in the wild)[/yellow]")
        _p("  [yellow]     No exploit was sent — this is a version-range check only. "
           "Patch and verify manually.[/yellow]")
        for k in kev_matches[:5]:
            _p(f"  [dim]  {k.get('id','')}  CVSS {k.get('cvss',0):.1f}  "
               f"{k.get('description','')[:60]}[/dim]")

    for g in gaps:
        _p(f"[dim]  [!] {g['_message']}[/dim]")

    _STATIC_FP_CATS = {"ssrf", "ssti"}
    _MAX_CONFIRM    = 5
    _MAX_CONFIRM_DYN = 3
    if web_meta and confirmed_base_url:
        for category in ("sqli", "xss", "lfi", "ssrf", "ssti", "cmdi"):
            raw_hits = web_meta.get(category, [])
            if category in _STATIC_FP_CATS and len(raw_hits) > _MAX_CONFIRM:
                _p(f"  [dim]  {len(raw_hits)} {category} candidates — too many to verify "
                   f"(likely mass false positive), discarding all.[/dim]")
                web_meta[category] = []
                continue
            raw_hits = raw_hits[:_MAX_CONFIRM_DYN] if category not in _STATIC_FP_CATS else raw_hits
            verified = []
            for hit in raw_hits:
                hit_url = hit.get("url", confirmed_base_url)
                hit_type = hit.get("type", "")
                if "[POST]" in hit_type or hit.get("method") == "POST":
                    verified.append(hit)
                    continue
                if "time-based" in hit_type.lower() or str(hit.get("method", "")).startswith("time-based"):
                    verified.append(hit)
                    continue
                marker = hit.get("payload") if category == "xss" else (hit.get("evidence") or hit.get("error"))
                _p(f"  [yellow]  verifying {category} on {hit_url[:60]}...[/yellow]")
                if _double_confirm(hit_url, category, marker=marker):
                    verified.append(hit)
                else:
                    _p(f"  [dim]  {category} on {hit_url[:50]} did not reconfirm — excluded[/dim]")
            web_meta[category] = verified

    exp_count  = len(web_meta.get("exposures", [])) if web_meta else 0
    sqli_count = len(web_meta.get("sqli",      [])) if web_meta else 0
    xss_count  = len(web_meta.get("xss",       [])) if web_meta else 0
    lfi_count  = len(web_meta.get("lfi",       [])) if web_meta else 0
    ssrf_count = len(web_meta.get("ssrf",      [])) if web_meta else 0
    ssti_count = len(web_meta.get("ssti",      [])) if web_meta else 0
    cmdi_count = len(web_meta.get("cmdi",      [])) if web_meta else 0
    cors_count = len(web_meta.get("cors",      [])) if web_meta else 0
    dir_count  = len(web_meta.get("dir_hits",  [])) if web_meta else 0

    confirmed_counts = {
        "exposures": exp_count,
        "sqli":      sqli_count,
        "xss":       xss_count,
        "lfi":       lfi_count,
        "ssrf":      ssrf_count,
        "ssti":      ssti_count,
        "cmdi":      cmdi_count,
        "cors":      cors_count,
        "cves":      len(cve_confirmed),
    }
    if dir_count:
        _p(f"\n  [dim]Dir hits: {dir_count} interesting path(s) found[/dim]")

    _final_verdict(target, confirmed_counts, web_expected=bool(_full_attack_url),
                   web_ran=bool(web_meta))

    has_findings = bool(real_cves) or (web_meta and any(
        web_meta.get(k) for k in ("exposures", "sqli", "xss", "lfi", "ssrf", "ssti", "cmdi", "cors")))
    _all_findings = list(real_cves)
    if web_meta:
        for k in ("exposures", "sqli", "xss", "lfi", "ssrf", "ssti", "cmdi", "cors"):
            _all_findings.extend(web_meta.get(k, []))
    if cve_confirmed:
        for c in cve_confirmed:
            if c not in _all_findings:
                _all_findings.append(c)

    if args.output:
        _auto_export(_all_findings, target, args.output)
    elif has_findings:
        try:
            print()
            _p("[dim]  s = save report  │  d = CVE detail  │  enter = exit[/dim]")
            choice = input("  > ").strip().lower()
            if choice == "s":
                _do_export(_all_findings, target)
            elif choice == "d":
                cve_id = _ask("CVE ID").upper()
                if not cve_id.startswith("CVE-"):
                    cve_id = "CVE-" + cve_id
                match = next((r for r in real_cves if r.get("id") == cve_id), None)
                if match:
                    reporter.print_cve_detail(match)
                else:
                    _p(f"[yellow]{cve_id} not in result set.[/yellow]")
        except EOFError:
            pass


def _run_single(args, full_db: list, raw_input: str):
    """Scan a single target — used by CIDR range mode."""
    from urllib.parse import urlparse as _up
    _parsed = _up(raw_input if "://" in raw_input else "https://" + raw_input)
    target = _parsed.hostname or raw_input
    _full_attack_url = None
    _path = _parsed.path.rstrip("/")
    if _path or _parsed.query or _parsed.port:
        _full_attack_url = raw_input if "://" in raw_input else f"https://{raw_input}"
    services = _scan_target(target, timeout=getattr(args, "timeout", 1.5),
                            full_attack_url=_full_attack_url,
                            oob_domain=getattr(args, "oob", None),
                            cookie=getattr(args, "cookie", None))
    if not services:
        _p(f"[yellow]  No open ports on {target}[/yellow]")
        return
    web_meta   = next((s for s in services if s.get("_web_scan")), None)
    real_svcs  = [s for s in services if not s.get("_web_scan")]
    results    = _match_full_db(full_db, services=real_svcs) if full_db else []
    real_cves  = [r for r in results if r.get("_type") != "gap_notice"]
    cve_conf   = []
    conf_url   = web_meta.get("_base_url", "") if web_meta else ""
    if real_cves and web_meta and conf_url:
        from cve_hunter.scanners import cve_prober
        probed   = cve_prober.probe_cves(real_cves, conf_url)
        cve_conf = [c for c in probed if c.get("_probe_status") == "CONFIRMED"
                    and _double_confirm(conf_url, c.get("_probe_type", "cve"))]
    exp   = len(web_meta.get("exposures", [])) if web_meta else 0
    sqli  = len(web_meta.get("sqli",      [])) if web_meta else 0
    xss   = len(web_meta.get("xss",       [])) if web_meta else 0
    lfi   = len(web_meta.get("lfi",       [])) if web_meta else 0
    ssrf  = len(web_meta.get("ssrf",      [])) if web_meta else 0
    ssti  = len(web_meta.get("ssti",      [])) if web_meta else 0
    cmdi  = len(web_meta.get("cmdi",      [])) if web_meta else 0
    _final_verdict(target, {"exposures": exp, "sqli": sqli, "xss": xss,
                             "lfi": lfi, "ssrf": ssrf, "ssti": ssti,
                             "cmdi": cmdi, "cves": len(cve_conf)},
                   web_expected=bool(_full_attack_url), web_ran=bool(web_meta))


def _auto_login(base_url: str, credentials: str) -> str | None:
    """Detect login form at base_url, submit user:pass, return session cookie string or None."""
    from html.parser import HTMLParser as _HP
    from urllib.parse import urljoin as _uj

    import requests as _req

    try:
        user, _, passwd = credentials.partition(":")
        sess = _req.Session()
        sess.verify = False
        candidates = [base_url, base_url.rstrip("/") + "/login",
                      base_url.rstrip("/") + "/login.php",
                      base_url.rstrip("/") + "/signin",
                      base_url.rstrip("/") + "/account/login"]
        login_url = None
        form_fields: dict = {}

        class _FormParser(_HP):
            def __init__(self):
                super().__init__()
                self.forms: list[dict] = []
                self._cur: dict | None = None
            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if tag == "form":
                    self._cur = {"action": a.get("action",""), "method": a.get("method","post"), "fields": {}}
                    self.forms.append(self._cur)
                elif tag == "input" and self._cur is not None:
                    name  = a.get("name","")
                    itype = a.get("type","text").lower()
                    if name and itype not in ("button","image","reset"):
                        self._cur["fields"][name] = {"value": a.get("value",""), "type": itype}
            def handle_endtag(self, tag):
                if tag == "form":
                    self._cur = None

        for cand in candidates:
            try:
                r = sess.get(cand, timeout=5, allow_redirects=True)
                p = _FormParser()
                p.feed(r.text)
                for form in p.forms:
                    has_pass = any("pass" in k.lower() for k in form["fields"])
                    if has_pass:
                        action = form["action"]
                        login_url = _uj(r.url, action) if action else r.url
                        form_fields = dict(form["fields"])
                        break
                if login_url:
                    break
            except Exception:
                continue

        if not login_url:
            return None

        post_data: dict = {}
        _user_set = False
        _pass_set = False
        for k, meta in form_fields.items():
            itype = meta["type"]
            val = meta["value"]
            if itype in ("hidden", "submit"):
                post_data[k] = val
            elif itype == "password":
                post_data[k] = passwd
                _pass_set = True
            elif itype in ("text","email") and not _user_set:
                post_data[k] = user
                _user_set = True
            else:
                post_data[k] = val

        if not _user_set or not _pass_set:
            return None

        r2 = sess.post(login_url, data=post_data, timeout=5, allow_redirects=True)
        landed = r2.url
        still_on_login = any(x in landed.lower() for x in ("login","signin","auth"))
        if still_on_login:
            return None

        cookie_str = "; ".join(f"{c.name}={c.value}" for c in sess.cookies)
        return cookie_str if cookie_str else None
    except Exception:
        return None


def _crawl_site(start_url: str, max_pages: int = 40) -> list[str]:
    """BFS crawl from start_url. Returns list of unique URLs with query params found."""
    from collections import deque
    from html.parser import HTMLParser as _HP
    from urllib.parse import urljoin as _uj
    from urllib.parse import urlparse as _up

    import requests as _req

    cookie = os.environ.get("AMISAFE_COOKIE", "")
    hdrs = {"Cookie": cookie} if cookie else {}
    base = _up(start_url)
    base_origin = f"{base.scheme}://{base.netloc}"

    visited: set[str] = set()
    with_params: list[str] = []
    queue: deque[str] = deque([start_url])

    class _LinkParser(_HP):
        def __init__(self):
            super().__init__()
            self.links: list[str] = []
        def handle_starttag(self, tag, attrs):
            a = dict(attrs)
            href = a.get("href","") or a.get("action","")
            if href and not href.startswith(("#","javascript","mailto","tel")):
                self.links.append(href)

    sess = _req.Session()
    sess.verify = False

    while queue and len(visited) < max_pages:
        url = queue.popleft()
        u = _up(url)
        clean = u._replace(fragment="").geturl()
        if clean in visited:
            continue
        if not clean.startswith(base_origin):
            continue
        visited.add(clean)

        if u.query:
            with_params.append(clean)

        try:
            r = sess.get(clean, headers=hdrs, timeout=4, allow_redirects=True)
            if "html" not in r.headers.get("content-type",""):
                continue
            p = _LinkParser()
            p.feed(r.text)
            for link in p.links:
                abs_link = _uj(clean, link)
                abs_u = _up(abs_link)
                norm = abs_u._replace(fragment="").geturl()
                if norm not in visited and norm.startswith(base_origin):
                    queue.append(norm)
        except Exception:
            continue

    return with_params


def _scan_target(target: str, timeout: float = 1.5,
                 full_attack_url: str = None,
                 oob_domain: str = None,
                 cookie: str = None,
                 do_crawl: bool = False) -> list[dict]:
    """Port scan + HTTP fingerprint target with live progress output."""
    import time as _t_scan
    _SCAN_START = _t_scan.time()
    from cve_hunter.scanners import webscan

    if cookie:
        os.environ["AMISAFE_COOKIE"] = cookie
    else:
        os.environ.pop("AMISAFE_COOKIE", None)

    _p(f"\n[cyan]Scanning {target}...[/cyan]  [dim](44 ports)[/dim]")

    found = []
    web_ports: list[int] = []

    _WEB_PORTS = {80, 443, 8080, 8384, 8443, 8888, 3000, 4443, 5000,
                  5001, 7000, 8000, 8001, 8008, 8081, 8082, 8090,
                  9000, 9090, 9200, 9443}
    _explicit_port = None
    _user_scheme = None
    if full_attack_url:
        from urllib.parse import urlparse as _up
        _pu = _up(full_attack_url)
        if _pu.port:
            _explicit_port = _pu.port
            _WEB_PORTS.add(_pu.port)
        if _pu.scheme in ("http", "https"):
            _user_scheme = _pu.scheme

    def on_port_found(info: dict):
        ver = info.get("version") or info.get("banner", "")[:60]
        _p(f"  [green][+][/green]  [cyan]{info['port']:<6}[/cyan] {info['service']:<14} {ver}")
        found.append(info)
        if info["port"] in _WEB_PORTS:
            web_ports.append(info["port"])

    _ports = list(portscan.DEFAULT_PORTS)
    if _explicit_port and _explicit_port not in _ports:
        _ports.append(_explicit_port)
    all_ports = portscan.scan(target, ports=_ports, timeout=timeout, grab_banners=True,
                              progress_callback=on_port_found)

    if all_ports and "error" in all_ports[0]:
        _p(f"[red]{all_ports[0]['error']}[/red]")
        return []

    services = [{"port": s["port"], "service": s["service"],
                 "banner": s.get("banner", ""), "version": s.get("version", "")}
                for s in found]

    if web_ports:
        from cve_hunter.scanners import fuzzer, sqli, xss

        scheme   = "https" if (443 in web_ports or 8443 in web_ports) else "http"
        web_port = 443 if 443 in web_ports else (8443 if 8443 in web_ports else web_ports[0])
        if _explicit_port in web_ports:
            web_port = _explicit_port
            scheme = _user_scheme or ("https" if web_port in (443, 8443, 9443, 4443) else "http")
        base_url = (f"{scheme}://{target}" if web_port in (80, 443)
                    else f"{scheme}://{target}:{web_port}")

        _p(f"\n[bold cyan]Phase 2 — HTTP fingerprint[/bold cyan]  [dim]{base_url}[/dim]")
        http_svcs, confirmed_base = webscan.fingerprint(base_url)
        if http_svcs:
            for s in http_svcs:
                ver = s.get("version") or ""
                _p(f"  [green][+][/green]  [cyan]{s['service']:<16}[/cyan] {ver}")
            seen = {s["service"] for s in services}
            for s in http_svcs:
                if s["service"] not in seen:
                    services.append(s)
                else:
                    for existing in services:
                        if existing["service"] == s["service"] and s.get("version") and not existing.get("version"):
                            existing.update({"version": s["version"], "banner": s["banner"]})
        else:
            _p("  [dim]No technology fingerprint from HTTP headers/body.[/dim]")
            confirmed_base = base_url

        if not cookie and not do_crawl and sys.stdin.isatty():
            _login_check_url = full_attack_url or confirmed_base
            try:
                import requests as _rchk
                _rchk.packages.urllib3.disable_warnings()
                _rc = _rchk.get(_login_check_url, timeout=4, allow_redirects=True, verify=False)
                _has_login_form = (
                    'type="password"' in _rc.text or
                    "type='password'" in _rc.text
                )
                if _has_login_form:
                    _p("\n  [yellow][?][/yellow] Login page detected — enter [bold]user:pass[/bold] to scan authenticated pages")
                    _p("  [dim]Press Enter to skip (unauthenticated scan only)[/dim]")
                    try:
                        _cred_input = input("      Credentials: ").strip()
                    except (EOFError, KeyboardInterrupt):
                        _cred_input = ""
                    if _cred_input and ":" in _cred_input:
                        _new_cookie = _auto_login(_login_check_url, _cred_input)
                        if _new_cookie:
                            cookie = _new_cookie
                            os.environ["AMISAFE_COOKIE"] = cookie
                            do_crawl = True
                            _p("  [green][+] Login succeeded — scanning authenticated pages.[/green]")
                        else:
                            _p("  [yellow][!] Login failed — continuing unauthenticated.[/yellow]")
            except Exception:
                pass

        _p("\n[bold cyan]Phase 3 — Exposure probes[/bold cyan]  [dim](20 paths)[/dim]")
        _known_techs = [s["service"] for s in services]
        exposures   = webscan.probe_exposures(confirmed_base, known_techs=_known_techs)

        from cve_hunter.scanners import cors as cors_scanner
        _p("\n[bold cyan]Phase 3b — CORS / Open Redirect / Host Header[/bold cyan]")
        cors_findings     = cors_scanner.scan_cors(confirmed_base, output_callback=_p)
        redirect_findings = cors_scanner.scan_open_redirect(
            full_attack_url or confirmed_base, output_callback=_p)
        hosthdr_findings  = cors_scanner.scan_host_header(confirmed_base, output_callback=_p)
        _extra_findings   = cors_findings + redirect_findings + hosthdr_findings
        if _extra_findings:
            for _ef in _extra_findings:
                _sev = _ef.get("severity", "MEDIUM")
                _c = {"HIGH": "red", "MEDIUM": "yellow"}.get(_sev, "dim")
                _p(f"  [{_c}][!]  {_ef['type']}[/{_c}]  [dim]{_ef.get('evidence','')[:70]}[/dim]")
        else:
            _p("  [green][+] No CORS / open redirect / host header issues found.[/green]")
        real_exp    = [e for e in exposures if e["severity"] not in ("INFO", "")]
        info_exp    = [e for e in exposures if e["severity"] == "INFO"]
        sev_color   = {"P1": "bold red", "P2": "magenta", "P3": "yellow", "P4": "dim"}
        if real_exp:
            for e in real_exp:
                color = sev_color.get(e["severity"], "white")
                _p(f"  [{color}]{e['severity']}[/{color}]  {e['title']}")
                _p(f"       [dim]{e['url']}[/dim]")
        else:
            _p("  [green][+] No exposed files or misconfigs.[/green]")
        for e in info_exp:
            _p(f"  [dim]INFO  {e['url']}[/dim]")

        _stealth = os.environ.get("AMISAFE_PROFILE") == "stealth"
        if _stealth:
            _p("\n[bold cyan]Phase 4 — Directory fuzz[/bold cyan]  [dim]skipped (stealth mode)[/dim]")
            interesting = []
        else:
            _p("\n[bold cyan]Phase 4 — Directory fuzz[/bold cyan]  [dim](built-in wordlist)[/dim]")
            try:
                import concurrent.futures as _cf
                with _cf.ThreadPoolExecutor(max_workers=1) as _fuzz_pool:
                    _fuzz_future = _fuzz_pool.submit(
                        fuzzer.dir_fuzz, confirmed_base,
                        threads=20, filter_codes=[200, 201, 301, 302, 403],
                        output_callback=None)
                    try:
                        fuzz_hits = _fuzz_future.result(timeout=30)
                    except _cf.TimeoutError:
                        _fuzz_future.cancel()
                        fuzz_hits = []
                        _p("  [dim]Dir fuzz timed out (30s) — WAF or slow server.[/dim]")
                interesting = [h for h in fuzz_hits
                               if h.get("status") in (200, 201)
                               and not any(skip in h.get("path","") for skip in
                                           ["js","css","images","img","static","assets","media"])]
                if interesting:
                    _p(f"  [yellow]{len(interesting)} interesting path(s):[/yellow]")
                    for h in interesting[:15]:
                        _p(f"  [cyan]{h.get('status')}[/cyan]  {h.get('url', h.get('path',''))}")
                else:
                    _p("  [green][+] No interesting paths found.[/green]")
            except Exception as e:
                _p(f"  [dim]Dir fuzz skipped: {e}[/dim]")
                interesting = []

        from cve_hunter.scanners import _callback_server as _cb
        from cve_hunter.scanners import cmdi as cmdi_mod
        from cve_hunter.scanners import lfi as lfi_mod
        from cve_hunter.scanners import ssrf as ssrf_mod
        from cve_hunter.scanners import ssti as ssti_mod

        _oob_domain  = oob_domain
        _cb_token    = None
        if not _oob_domain:
            import socket as _sock
            _target_host = confirmed_base.split("//")[-1].split("/")[0].split(":")[0]
            try:
                _tip = _sock.gethostbyname(_target_host)
                _target_is_local = (
                    _tip.startswith("127.") or _tip.startswith("192.168.") or
                    _tip.startswith("10.")  or _tip.startswith("172.") or
                    _tip == "::1"
                )
            except Exception:
                _target_is_local = False
            try:
                _oob_domain, _cb_token = _cb.start(target_is_local=_target_is_local)
            except Exception:
                _oob_domain, _cb_token = None, None
            finally:
                try:
                    import subprocess as _sp
                    _sp.run(["stty", "sane"], capture_output=True)
                except Exception:
                    pass

        def _run_attack(label: str, phase: int, fn, targets: list[str],
                        param_suffix: str) -> list[dict]:
            import time as _time
            _p(f"\n[bold cyan]Phase {phase} — {label}[/bold cyan]")
            hits = []
            _phase_cap = 5 if os.environ.get("AMISAFE_PROFILE") == "stealth" else 60
            _phase_deadline = _time.time() + _phase_cap
            for t in targets:
                if _time.time() > _phase_deadline:
                    _p(f"  [dim]Time cap reached — stopping {label} phase.[/dim]")
                    break
                url_to_test = t if "?" in t else t + param_suffix
                _p(f"  [dim]Testing {url_to_test[:80]}[/dim]")
                try:
                    results_raw = fn(url_to_test, output_callback=None)
                    hits.extend([h for h in results_raw
                                  if not (len(h) == 1 and ("info" in h or "error" in h))])
                except Exception:
                    pass
            if hits:
                _p(f"  [bold red][!]  {len(hits)} finding(s)![/bold red]")
                for f in hits[:5]:
                    _p(f"  [red]•[/red]  "
                       f"{f.get('param','?')} → "
                       f"{str(f.get('evidence') or f.get('error') or f.get('payload',''))[:60]}  "
                       f"[dim]{f.get('url','')[:70]}[/dim]")
            else:
                _p("  [green][+] Nothing found.[/green]")
            return hits

        _crawled_urls: list[str] = []
        if do_crawl:
            _crawl_base = full_attack_url or confirmed_base
            _p(f"\n[bold cyan]Phase 4b — Crawler[/bold cyan]  [dim]following links from {_crawl_base}[/dim]")
            try:
                _crawled_urls = _crawl_site(_crawl_base, max_pages=50)
                if _crawled_urls:
                    _p(f"  [green][+] Found {len(_crawled_urls)} URL(s) with parameters:[/green]")
                    for _cu in _crawled_urls[:10]:
                        _p(f"  [dim]{_cu[:90]}[/dim]")
                    if len(_crawled_urls) > 10:
                        _p(f"  [dim]... and {len(_crawled_urls)-10} more[/dim]")
                else:
                    _p("  [dim]No parameterised URLs found during crawl.[/dim]")
            except Exception as _ce:
                _p(f"  [dim]Crawl error: {_ce}[/dim]")

        def _targets(suffix: str) -> list[str]:
            urls = []
            if _crawled_urls:
                urls.extend(_crawled_urls)
            if full_attack_url:
                primary = full_attack_url if "?" in full_attack_url else full_attack_url + suffix
                if primary not in urls:
                    urls.insert(0, primary)
            elif not _crawled_urls:
                urls.append(confirmed_base + suffix)
            for h in interesting[:5]:
                p = h.get("url", h.get("path", ""))
                if p and "?" not in p:
                    candidate = p + suffix
                    if candidate not in urls:
                        urls.append(candidate)
            return urls

        sqli_findings  = _run_attack("SQL injection",        5, sqli.scan,    _targets("?id=1"),     "?id=1")
        xss_findings   = _run_attack("XSS",                  6, xss.scan,     _targets("?q=test"),   "?q=test")
        lfi_findings   = _run_attack("LFI / path traversal", 7, lfi_mod.scan, _targets("?file=test"),"?file=test")
        _p("\n[bold cyan]Phase 8 — SSRF[/bold cyan]")
        if not _oob_domain:
            from cve_hunter.scanners._callback_server import _fail_reasons, _find_interactsh
            _p("  [yellow]OOB unavailable — blind SSRF not tested.[/yellow]")
            for _reason in _fail_reasons:
                _p(f"  [dim]  • {_reason}[/dim]")
            _has_interactsh = bool(_find_interactsh())
            if not _has_interactsh:
                _p("  [dim]  Tip: go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest[/dim]")
            else:
                _p("  [dim]  Tip: pass --oob <your-domain> to use your own OOB server.[/dim]")
            _p("  [dim]  Direct SSRF checks (IMDS, internal URLs) still run.[/dim]")
        elif oob_domain:
            _p(f"  [dim]Blind payloads point at {oob_domain}; check that server for callbacks.[/dim]")
        elif _cb._strategy == "lan" and not _target_is_local:
            _p(f"  [dim]Auto OOB via local server → {_oob_domain[:60]}[/dim]")
            _p("  [yellow]  [!] LAN fallback — blind callbacks only work if target can reach this machine's IP.[/yellow]")
            if _cb._fail_reasons:
                for _reason in _cb._fail_reasons:
                    _p(f"  [dim]  • {_reason}[/dim]")
        else:
            _p(f"  [dim]Auto OOB via {_cb._strategy} → {_oob_domain[:60]}[/dim]")
        import time as _ssrf_timer
        ssrf_findings = []
        _ssrf_deadline = _ssrf_timer.time() + (5 if _stealth else 60)
        for _t_url in _targets("?url=http://test.com"):
            if _ssrf_timer.time() > _ssrf_deadline:
                break
            try:
                _h = ssrf_mod.scan(_t_url, oob_server=_oob_domain)
                ssrf_findings.extend(h for h in _h if h)
            except Exception:
                pass
        _oob_wait = 3.0 if _stealth else 8.0
        if _cb_token and _cb.received(_cb_token, wait=_oob_wait):
            _first_ssrf_url = (_targets("?url=http://test.com") or [confirmed_base])[0]
            ssrf_findings.append({
                "type":     "SSRF (blind — OOB confirmed)",
                "payload":  _oob_domain,
                "url":      _first_ssrf_url,
                "evidence": f"Callback received via {_cb._strategy} at {_oob_domain}",
            })
        if ssrf_findings:
            _p(f"  [red][!]  {len(ssrf_findings)} finding(s)![/red]")
        elif not _oob_domain:
            _p("  [green][+] No direct SSRF found.[/green] [dim]Blind SSRF was not tested.[/dim]")
        else:
            _p("  [green][+] Nothing found.[/green]")
        ssti_findings  = _run_attack("SSTI",                 9, ssti_mod.scan,_targets("?name=test"), "?name=test")
        cmdi_findings  = _run_attack("Command injection",   10, cmdi_mod.scan,_targets("?cmd=id"),    "?cmd=id")

        import time as _t12
        if _stealth:
            _p("\n[bold cyan]Phase 12 — HTML form discovery + POST testing[/bold cyan]  [dim]skipped (stealth mode)[/dim]")
            post_forms = []
        else:
            _p("\n[bold cyan]Phase 12 — HTML form discovery + POST testing[/bold cyan]")
            try:
                forms = webscan.extract_forms(confirmed_base)
                if full_attack_url and full_attack_url.rstrip("/") != confirmed_base.rstrip("/"):
                    from urllib.parse import urlparse as _fup
                    _fp = _fup(full_attack_url)
                    _path_url = f"{_fp.scheme}://{_fp.netloc}{_fp.path}"
                    if _path_url.rstrip("/") != confirmed_base.rstrip("/"):
                        forms += webscan.extract_forms(_path_url)
            except Exception:
                forms = []
            post_forms = [f for f in forms if f["method"] == "POST"]
        if post_forms:
            _p(f"  Found [cyan]{len(post_forms)}[/cyan] POST form(s) — testing all fields...")
            _p12_deadline = _t12.time() + 180
            for form in post_forms:
                if _t12.time() > _p12_deadline:
                    _p("  [dim]Time cap reached — skipping remaining forms.[/dim]")
                    break
                action = form["action"]
                fields = form["fields"]
                field_names = ", ".join(fields.keys())
                _p(f"  [dim]Form: {action}  fields: {field_names}[/dim]")
                for scanner, label in [
                    (cmdi_mod.scan, "CMDi"),
                    (lfi_mod.scan,  "LFI"),
                    (ssrf_mod.scan, "SSRF"),
                    (ssti_mod.scan, "SSTI"),
                    (xss.scan,      "XSS"),
                    (sqli.scan,     "SQLi"),
                ]:
                    if _t12.time() > _p12_deadline:
                        break
                    try:
                        results = scanner(action, post_data=fields, output_callback=None)
                        hits = [h for h in results if not (len(h) == 1 and ("info" in h or "error" in h))]
                        if hits:
                            _p(f"  [bold red]  {label} [POST] {len(hits)} hit(s) in {action}[/bold red]")
                            for h in hits[:3]:
                                evidence = h.get('evidence','') or h.get('error','') or h.get('payload','')
                                _p(f"  [red]->[/red]  {h.get('param','?')} → {evidence[:60]}")
                            if   label == "SQLi": sqli_findings.extend(hits)
                            elif label == "XSS":  xss_findings.extend(hits)
                            elif label == "LFI":  lfi_findings.extend(hits)
                            elif label == "SSRF": ssrf_findings.extend(hits)
                            elif label == "SSTI": ssti_findings.extend(hits)
                            elif label == "CMDi": cmdi_findings.extend(hits)
                    except Exception:
                        pass
        else:
            _p(f"  [dim]No POST forms found on {confirmed_base}[/dim]")

        services.append({
            "_web_scan":  True,
            "_base_url":  confirmed_base,
            "exposures":  real_exp,
            "sqli":       sqli_findings,
            "xss":        xss_findings,
            "lfi":        lfi_findings,
            "ssrf":       ssrf_findings,
            "ssti":       ssti_findings,
            "cmdi":       cmdi_findings,
            "cors":       _extra_findings if '_extra_findings' in dir() else [],
            "dir_hits":   interesting,
        })

    if not [s for s in services if not s.get("_web_scan")]:
        return []

    tcp_count  = len(found)
    http_count = len([s for s in services if s.get("_source") == "http_fingerprint"])
    elapsed = _t_scan.time() - _SCAN_START
    _p(f"\n[dim]  {tcp_count} TCP port(s)  +  {http_count} HTTP-detected tech(s)"
       f"  |  scan completed in {elapsed:.0f}s[/dim]")
    return services


def _parse_nmap_xml(filepath: str) -> list[dict]:
    """Parse nmap -oX output into the services format _match_full_db expects."""
    import xml.etree.ElementTree as ET
    try:
        tree = ET.parse(filepath)
    except Exception as e:
        _p(f"[red]Cannot parse nmap XML: {e}[/red]")
        return []

    services = []
    for host in tree.findall(".//host"):
        addr_el = host.find("address[@addrtype='ipv4']")
        host_ip = addr_el.get("addr", "unknown") if addr_el is not None else "unknown"
        hostname_el = host.find(".//hostname")
        host_label  = hostname_el.get("name", host_ip) if hostname_el is not None else host_ip

        for port_el in host.findall(".//port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            portnum = int(port_el.get("portid", 0))
            svc_el  = port_el.find("service")
            if svc_el is None:
                continue
            svc_name = svc_el.get("name", "unknown")
            product  = svc_el.get("product", "")
            version  = svc_el.get("version", "")
            banner   = f"{product} {version}".strip()
            _p(f"  [green][+][/green]  [cyan]{portnum:<6}[/cyan] {svc_name:<14} {banner[:60]}")
            services.append({
                "port":    portnum,
                "service": svc_name,
                "banner":  banner,
                "version": version,
                "_host":   host_label,
            })
    return services


def _auto_export(results: list[dict], label: str, output_path: str):
    """Export to a file, auto-detecting format from extension."""
    ext = output_path.rsplit(".", 1)[-1].lower() if "." in output_path else "json"
    if ext == "csv":
        reporter.export_csv(results, output_path)
    elif ext == "html":
        reporter.export_html(results, output_path, target=label)
    else:
        reporter.export_json(results, output_path)
    _p(f"[green][+] Saved: {output_path}[/green]")


def _run_menu(full_db: list[dict]):
    """Full mode menu — for power users who want keyword search, CVE lookup, etc."""
    db_label = f"[green]{len(full_db):,} CVEs[/green]" if full_db else "[yellow]128 curated[/yellow]"
    print()
    _p(f"[bold cyan]══ Menu  ({db_label}) ══════════════════════════════[/bold cyan]")
    print("  1.  Scan target              7.  Nuclei CVE scan")
    print("  2.  Keyword search           8.  SQLi scanner")
    print("  3.  CISA KEV (exploited)     9.  XSS scanner")
    print("  4.  Zero-days (no patch)    10.  Directory fuzzer")
    print("  5.  CVE lookup + PoC        11.  Payload lab (live injector)")
    print("  6.  Browse by severity      12.  Full auto-recon")
    print("                              13.  Payload browser")
    print()

    mode = _ask("Select mode (1-13)", "1")

    dispatch = {
        "1":  _mode_cve_scan,
        "2":  _mode_keyword_search,
        "3":  _mode_exploited,
        "4":  _mode_unpatched,
        "5":  _mode_cve_lookup,
        "6":  _mode_full_dump,
        "7":  _mode_nuclei_cve,
        "8":  _mode_sqli,
        "9":  _mode_xss,
        "10": _mode_ffuf,
        "11": _mode_payload_lab,
        "12": _mode_full_recon,
        "13": _mode_payloads,
    }

    fn = dispatch.get(mode)
    if fn:
        fn(full_db)
    else:
        _p("[yellow]Invalid choice.[/yellow]")



def _mode_cve_scan(full_db):
    _p("\n[bold cyan][ TARGET CVE SCAN ][/bold cyan]")
    target = _ask("Target IP, domain, or hostname")
    if not target:
        return

    _p(f"[yellow][~] Scanning open ports on {target}...[/yellow]")
    open_ports = portscan.scan(target, timeout=1.5, grab_banners=True)

    if not open_ports or "error" in open_ports[0]:
        _p("[yellow][!]  No open ports found — switching to keyword search mode.[/yellow]")
        keyword = _ask("Product / software name", "")
        results = matcher.match_by_keywords(keyword) if keyword else matcher.get_all_exploited()
    else:
        _p(f"[green][+] {len(open_ports)} open ports found:[/green]")
        services = []
        for s in open_ports:
            _p(f"  Port [cyan]{s['port']}[/cyan]: {s['service']} — {s.get('version','') or s.get('banner','')[:60]}")
            services.append({"port": s["port"], "service": s["service"],
                              "banner": s.get("banner", ""), "version": s.get("version", "")})

        db = full_db or None
        if db:
            results = _match_full_db(db, services=services)
        else:
            results = matcher.match_by_services(services)

    if not results:
        _p("[green][+] No vulnerable versions detected for running services.[/green]")
    else:
        _p(f"\n[bold red][!]  {len(results)} vulnerable version(s) detected:[/bold red]")
        reporter.print_cve_table(results[:50], title=f"CVEs for {target}")

    _offer_detail_and_export(results, target)


def _mode_keyword_search(full_db):
    _p("\n[bold cyan][ KEYWORD SEARCH ][/bold cyan]")
    print("\n  Examples: exchange, jenkins, vmware, citrix, openssh, drupal, teamcity\n")
    keyword = _ask("Product / keyword")
    if not keyword:
        return

    db = full_db or None
    if db:
        results = _match_full_db(db, keyword=keyword)
        _p(f"\n[bold]Full DB:[/bold] {len(results)} CVEs for '{keyword}'")
    else:
        results = matcher.match_by_keywords(keyword)
        _p(f"\n[bold]Curated DB:[/bold] {len(results)} CVEs for '{keyword}'")

    if not results:
        _p("[yellow]No matches. Try a broader keyword.[/yellow]")
    else:
        reporter.print_cve_table(results[:50], title=f"2026 CVEs — {keyword}")

    _offer_detail_and_export(results[:50], keyword)


def _mode_exploited(full_db):
    _p("\n[bold cyan][ CISA KEV — CONFIRMED EXPLOITED IN WILD ][/bold cyan]")
    _p("[dim]Source: CISA Known Exploited Vulnerabilities catalog — bundled at sync time (offline)[/dim]\n")

    kev = [c for c in full_db if c.get("exploited")]
    kev.sort(key=lambda x: -x.get("cvss", 0))

    _p(f"[bold red][!]  {len(kev)} CVEs confirmed exploited in the wild (CVSS ≥ 9.0)[/bold red]\n")
    reporter.print_cve_table(kev, title=f"CISA KEV — {len(kev)} Exploited-in-Wild 2026 CVEs")
    _offer_export(kev, "exploited_2026")


def _mode_unpatched(full_db):
    _p("\n[bold cyan][ HIGH-RISK UNMITIGATED CVEs ][/bold cyan]")
    _p("[dim]Exploited in wild (CISA KEV) with CVSS ≥ 9.8 — highest attacker priority, no time to patch slowly.[/dim]\n")

    critical_exploited = [c for c in full_db if c.get("exploited") and c.get("cvss", 0) >= 9.8]
    critical_exploited.sort(key=lambda x: (-x.get("cvss", 0), x.get("published", "")))

    import datetime
    cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=60)).strftime("%Y-%m-%d")
    recent_critical = [c for c in full_db
                       if not c.get("exploited")
                       and c.get("published", "") >= cutoff
                       and c.get("cvss", 0) >= 9.8]
    recent_critical.sort(key=lambda x: (-x.get("cvss", 0), x.get("published", "")))

    if critical_exploited:
        _p(f"[bold red][!]  {len(critical_exploited)} CVEs: EXPLOITED + CVSS ≥ 9.8 (patch immediately)[/bold red]")
        reporter.print_cve_table(critical_exploited[:30], title="Exploited in Wild + CVSS ≥ 9.8")

    if recent_critical:
        _p(f"\n[yellow][!]  {len(recent_critical)} CVEs published in last 60 days with CVSS ≥ 9.8 (patch window still open)[/yellow]")
        reporter.print_cve_table(recent_critical[:20], title="Recently Published CVSS ≥ 9.8 (last 60 days)")

    combined = critical_exploited + recent_critical
    if combined:
        _offer_export(combined, "high_risk")
    else:
        _p("[green][+] No CVSS ≥ 9.8 exploited CVEs found in bundled database.[/green]")


def _mode_cve_lookup(full_db):
    _p("\n[bold cyan][ CVE LOOKUP + POC FINDER ][/bold cyan]")
    cve_id = _ask("CVE ID (e.g. CVE-2026-97229)").upper()
    if not cve_id.startswith("CVE-"):
        cve_id = "CVE-" + cve_id

    result = None
    if full_db:
        result = next((c for c in full_db if c.get("id") == cve_id), None)
    if not result:
        curated = matcher.match_by_keywords(cve_id)
        result  = next((c for c in curated if c.get("id") == cve_id), None)

    if result:
        reporter.print_cve_detail(result)
    else:
        _p(f"[yellow]{cve_id} not in local database.[/yellow]")
        _p(f"  → Check online: https://nvd.nist.gov/vuln/detail/{cve_id}")
        return

    want_pocs = _ask_choice("\nSearch for public PoCs (ExploitDB + GitHub)?", ["yes", "no"], "yes")
    if want_pocs == "yes":
        _p(f"\n[yellow]Searching PoCs for {cve_id}...[/yellow]")
        edb  = exploitdb.search_exploitdb(cve_id)
        pocs = exploitdb.find_github_pocs(cve_id)
        advisories = exploitdb.search_github_advisories(cve_id)
        if edb:
            _p("\n[bold cyan]ExploitDB:[/bold cyan]")
            for e in edb:
                _p(f"  {e['title']} → {e['url']}")
        if pocs:
            _p("\n[bold cyan]GitHub PoC repos:[/bold cyan]")
            for p in pocs:
                _p(f"  {p}")
        if advisories:
            _p("\n[bold cyan]GitHub Advisories:[/bold cyan]")
            for a in advisories:
                _p(f"  {a['id']} — {a['summary'][:100]}")
        if not edb and not pocs and not advisories:
            _p("[yellow]No public PoCs found.[/yellow]")


def _mode_full_dump(full_db):
    _p("\n[bold cyan][ FULL 2026 DATABASE ][/bold cyan]")
    sev = _ask_choice("Severity filter", ["all", "critical", "high", "medium"], "critical")

    if full_db:
        if sev == "all":
            results = full_db
        else:
            results = [c for c in full_db if c.get("severity", "").upper() == sev.upper()]
        _p(f"[green]Full NVD DB: {len(results):,} {sev.upper()} CVEs[/green]")
        reporter.print_cve_table(results[:100], title=f"2026 {sev.upper()} CVEs (top 100)")
    else:
        results = matcher.get_by_severity(sev.upper()) if sev != "all" else matcher._load_curated()
        reporter.print_cve_table(results, title=f"2026 {sev.upper()} CVEs (curated)")

    _offer_export(results, f"all_{sev}")



def _mode_nuclei_cve(full_db):
    _p("\n[bold cyan][ NUCLEI CVE SCAN ][/bold cyan]")

    if not nuclei_scanner.is_available():
        _p("[red]nuclei not found. Install: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest[/red]")
        return

    n2026 = nuclei_scanner.count_2026_templates()
    _p(f"[green][+] {n2026} 2026 nuclei CVE templates available[/green]")

    target = _ask("Target URL or IP (e.g. https://target.com or 192.168.1.1)")
    if not target:
        return

    year_str = _ask_choice("Template year", ["2026", "all"], "2026")
    sev = _ask("Severity (critical/high/medium/low/all)", "critical,high")

    _p(f"\n[yellow][~] Running nuclei CVE scan on {target}...[/yellow]")
    _p("[dim]This may take a few minutes...[/dim]")

    year = 2026 if year_str == "2026" else None
    findings = nuclei_scanner.run_cve_scan(target, year=year, severity=sev,
                                            output_callback=_p)

    if not findings:
        _p("[green][+] No CVEs detected by nuclei.[/green]")
        return

    if "error" in findings[0]:
        _p(f"[red]Error: {findings[0]['error']}[/red]")
        return

    _p(f"\n[bold red][!]  {len(findings)} finding(s):[/bold red]")
    for f in findings:
        sev_color = {"CRITICAL":"bold red","HIGH":"red","MEDIUM":"yellow"}.get(f.get("severity",""),"white")
        _p(f"  [{sev_color}]{f['severity']:<10}[/{sev_color}] {f['template_id']:<35} {f['matched_at']}")
        if f.get("curl_command"):
            _p(f"    [dim]PoC: {f['curl_command'][:120]}[/dim]")

    _offer_export(findings, f"nuclei_{target.replace('https://','').replace('http://','')}")


def _mode_sqli(full_db):
    _p("\n[bold cyan][ SQL INJECTION SCANNER — no sqlmap needed ][/bold cyan]")
    _p("[dim]Detects: error-based, time-based blind, timeout-based SQLi[/dim]\n")

    target = _ask("Target URL with parameters (e.g. https://target.com/page?id=1)")
    if not target:
        return

    cookies = _ask("Session cookies (optional, e.g. session=abc123)", "") or None

    _p(f"\n[yellow][~] Running SQLi scan on {target}...[/yellow]")
    findings = sqli_scanner.scan(target, cookies=cookies, output_callback=_p)

    if not findings:
        _p("[green][+] No SQL injection detected.[/green]")
        return

    if "info" in findings[0]:
        _p(f"[yellow]{findings[0]['info']}[/yellow]")
        return

    _p(f"\n[bold red][!]  {len(findings)} SQLi finding(s)![/bold red]")
    for f in findings:
        sev_color = "bold red" if f.get("severity") == "CRITICAL" else "red"
        _p(f"  [{sev_color}]{f.get('severity','?'):<10}[/{sev_color}] "
           f"[cyan]{f.get('type','?'):<35}[/cyan]")
        _p(f"    param:   {f.get('param','?')}")
        _p(f"    payload: [yellow]{f.get('payload','')[:80]}[/yellow]")
        if f.get("delay"):
            _p(f"    delay:   {f['delay']}")
        if f.get("error"):
            _p(f"    error:   [dim]{f['error'][:60]}[/dim]")
        print()

    _offer_export(findings, f"sqli_{target[:40]}")


def _mode_xss(full_db):
    _p("\n[bold cyan][ XSS SCANNER — no dalfox needed ][/bold cyan]")
    _p("[dim]Detects: reflected XSS in params, event handlers, header injection[/dim]\n")

    target = _ask("Target URL with params (e.g. https://target.com/search?q=test)")
    if not target:
        return

    cookies = _ask("Session cookies (optional)", "") or None
    blind   = _ask("Blind XSS callback domain (optional, e.g. yourserver.oast.live)", "") or None

    _p(f"\n[yellow][~] Running XSS scan on {target}...[/yellow]")
    findings = xss_scanner.scan(target, cookies=cookies,
                                 blind_server=blind, output_callback=_p)

    if not findings:
        _p("[green][+] No XSS detected.[/green]")
        return

    if "info" in findings[0]:
        _p(f"[yellow]{findings[0]['info']}[/yellow]")
        return

    _p(f"\n[bold red][!]  {len(findings)} XSS finding(s)![/bold red]")
    for f in findings:
        _p(f"  [bold red]XSS FOUND[/bold red]  {f.get('type','?')}")
        _p(f"    param:   {f.get('param') or f.get('header','?')}")
        _p(f"    payload: [yellow]{f.get('payload','')[:80]}[/yellow]")
        _p(f"    context: [dim]{f.get('context','')[:60]}[/dim]")
        print()

    _offer_export(findings, f"xss_{target[:40]}")


def _mode_ffuf(full_db):
    _p("\n[bold cyan][ DIRECTORY / ENDPOINT FUZZER — no ffuf needed ][/bold cyan]")
    _p("[dim]Discovers hidden dirs, files, and parameters using built-in wordlists[/dim]\n")

    print("  1. Directory / file discovery")
    print("  2. Parameter fuzzing")
    print()
    sub = _ask("Choose (1-2)", "1")

    target = _ask("Target URL (e.g. https://target.com)")
    if not target:
        return

    cookies = _ask("Session cookies (optional)", "") or None

    if sub == "1":
        wordlist = _ask("Custom wordlist path (leave blank for built-in)", "") or None
        exts_raw = _ask("Extensions to test (comma-sep)", "php,asp,aspx,jsp,html,txt,bak")
        exts = [""] + [f".{e.strip()}" for e in exts_raw.split(",") if e.strip()]
        _p(f"\n[yellow][~] Directory fuzzing {target}...[/yellow]")
        results = fuzzer.dir_fuzz(target, wordlist_path=wordlist, extensions=exts,
                                   cookies=cookies, output_callback=_p)
    else:
        wordlist = _ask("Custom param wordlist path (leave blank for built-in)", "") or None
        _p(f"\n[yellow][~] Parameter fuzzing {target}...[/yellow]")
        results = fuzzer.param_fuzz(target, wordlist_path=wordlist,
                                    cookies=cookies, output_callback=_p)

    if not results:
        _p("[green][+] Nothing discovered.[/green]")
        return
    if results and "error" in results[0]:
        _p(f"[red]{results[0]['error']}[/red]")
        return

    _p(f"\n[green][+] {len(results)} result(s) found:[/green]")
    for r in results[:100]:
        _p(f"  [cyan]{r.get('status',0)}[/cyan]  {r.get('url','') or r.get('param','')}  "
           f"[dim](len:{r.get('length',0)})[/dim]")

    _offer_export(results, f"fuzz_{target.replace('https://','').replace('http://','')}")


def _mode_payload_lab(full_db):
    _mode_payload_lab_type(full_db, vuln_type=None)


def _mode_payload_lab_type(full_db, vuln_type=None):
    _p("\n[bold cyan][ PAYLOAD LAB — MANUAL INJECTION TESTER ][/bold cyan]")

    types = ["sqli", "xss", "ssrf", "lfi", "ssti", "cmdi", "rce"]
    if not vuln_type:
        print(f"\n  Types: {', '.join(types)}")
        vuln_type = _ask("Vulnerability type", "sqli")

    payloads = payload_tester.load_payloads(vuln_type)
    if not payloads:
        _p(f"[red]No payloads found for type '{vuln_type}'[/red]")
        return

    _p(f"[green][+] {len(payloads)} {vuln_type.upper()} payloads loaded[/green]")

    target = _ask("Target URL")
    if not target:
        return

    param   = _ask("Parameter to inject (e.g. id, q, search, name)")
    method  = _ask_choice("HTTP method", ["GET", "POST"], "GET")
    cookies = _ask("Cookies (optional)", "") or None
    delay   = float(_ask("Delay between requests (seconds)", "0.3"))

    _p(f"\n[yellow][~] Injecting {len(payloads)} {vuln_type.upper()} payloads into '{param}'...[/yellow]")

    findings = payload_tester.inject_param(
        target, param, payloads,
        method=method, cookies=cookies, delay=delay,
        output_callback=_p
    )

    if not findings:
        _p(f"[green][+] No anomalies detected for {vuln_type.upper()}.[/green]")
    else:
        _p(f"\n[bold red][!]  {len(findings)} anomaly(ies) detected:[/bold red]")
        for f in findings:
            _p(f"  Payload: [yellow]{f['payload'][:60]}[/yellow]")
            _p(f"  Anomaly: [red]{f.get('anomalies', f.get('status',''))}[/red]")
            if f.get('url'):
                _p(f"  URL:     {f['url']}")
            print()

    _offer_export(findings, f"payload_{vuln_type}")


def _mode_full_recon(full_db):
    _p("\n[bold cyan][ FULL AUTO-RECON ][/bold cyan]")
    _p("[dim]Runs: nmap → CVE match → nuclei CVE scan → sqlmap → dalfox. Takes 5-15 minutes.[/dim]\n")

    target = _ask("Target URL or IP")
    if not target:
        return

    cookies = _ask("Session cookies (optional)", "") or None
    all_findings = {}

    scan_url = target if target.startswith("http") else f"https://{target}"

    _p("\n[bold]Step 1/4 — Service detection[/bold]")
    open_ports = portscan.scan(target, timeout=1.5)
    services = [{"port": s["port"], "service": s["service"],
                 "banner": s.get("banner",""), "version": s.get("version","")}
                for s in open_ports if "error" not in s]
    all_findings["services"] = services
    if services:
        for s in services:
            _p(f"  Port [cyan]{s['port']}[/cyan]: {s['service']} {s.get('version','')[:40]}")
        cve_results = _match_full_db(full_db, services=services) if full_db else matcher.match_by_services(services)
        all_findings["cves"] = cve_results
        if cve_results:
            _p(f"[bold red][!]  {len(cve_results)} vulnerable versions detected — patch required![/bold red]")
            reporter.print_cve_table(cve_results[:20], "Vulnerable Versions Detected")
    else:
        _p("[yellow]No open ports found[/yellow]")
        all_findings["cves"] = []

    _p("\n[bold]Step 2/4 — Nuclei CVE scan (optional)[/bold]")
    if nuclei_scanner.is_available():
        findings = nuclei_scanner.run_cve_scan(scan_url, year=2026,
                                                severity="critical,high", output_callback=_p)
        all_findings["nuclei"] = findings
        valid = [f for f in findings if "error" not in f]
        _p(f"[{'red' if valid else 'green'}]Nuclei: {len(valid)} finding(s)[/{'red' if valid else 'green'}]")
    else:
        _p("[yellow]nuclei not installed — skipping (optional)[/yellow]")
        all_findings["nuclei"] = []

    _p("\n[bold]Step 3/4 — SQL injection scan[/bold]")
    sqli_url = scan_url + "?id=1" if "?" not in scan_url else scan_url
    sqli_findings = sqli_scanner.scan(sqli_url, cookies=cookies, output_callback=_p)
    sqli_hits = [f for f in sqli_findings if "info" not in f]
    all_findings["sqli"] = sqli_hits
    if sqli_hits:
        _p(f"[bold red][!]  {len(sqli_hits)} SQLi finding(s)![/bold red]")
    else:
        _p("[green]No SQLi detected[/green]")

    _p("\n[bold]Step 4/4 — XSS scan[/bold]")
    xss_url = scan_url + "?q=test" if "?" not in scan_url else scan_url
    xss_findings = xss_scanner.scan(xss_url, cookies=cookies, output_callback=_p)
    xss_hits = [f for f in xss_findings if "info" not in f]
    all_findings["xss"] = xss_hits
    if xss_hits:
        _p(f"[bold red][!]  {len(xss_hits)} XSS finding(s)![/bold red]")
    else:
        _p("[green]No XSS detected[/green]")

    _p("\n[bold cyan]══════════ RECON SUMMARY ══════════[/bold cyan]")
    _p(f"  Target:   {target}")
    _p(f"  Ports:    {len(services)} open")
    _p(f"  CVEs:     {len(all_findings.get('cves',[]))}")
    _p(f"  Nuclei:   {len([f for f in all_findings.get('nuclei',[]) if 'error' not in f])}")
    _p(f"  SQLi:     {len(sqli_hits)} finding(s)")
    _p(f"  XSS:      {len(xss_hits)} finding(s)")

    want_export = _ask_choice("\nExport full report?", ["yes", "no"], "yes")
    if want_export == "yes":
        fmt = _ask_choice("Format", ["json", "html"], "html")
        ts  = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out = _ask("Output file", f"recon_{target.replace('https://','').replace('http://','').replace('/','_')}_{ts}.{fmt}")
        if fmt == "json":
            reporter.export_json(all_findings.get("cves", []), out)
        else:
            reporter.export_html(all_findings.get("cves", []), out, target=target)


def _mode_payloads(full_db):
    _p("\n[bold cyan][ PAYLOAD LIBRARY ][/bold cyan]")
    types = ["sqli", "xss", "ssrf", "lfi", "ssti", "cmdi", "rce"]
    for t in types:
        payloads = payload_tester.load_payloads(t)
        _p(f"  [cyan]{t.upper():<8}[/cyan] {len(payloads)} payloads")

    print()
    vuln_type = _ask(f"Show payloads for type ({'/'.join(types)})", "sqli")
    payloads  = payload_tester.load_payloads(vuln_type)
    if not payloads:
        _p("[red]Not found.[/red]")
        return

    _p(f"\n[bold]{vuln_type.upper()} payloads ({len(payloads)} total):[/bold]")
    for i, p in enumerate(payloads, 1):
        _p(f"  [dim]{i:>3}.[/dim] {p}")

    want_save = _ask_choice("\nExport to file?", ["yes", "no"], "no")
    if want_save == "yes":
        out = _ask("Output path", f"payloads_{vuln_type}.txt")
        with open(out, "w") as f:
            f.write("\n".join(payloads))
        _p(f"[green][+] Saved to {out}[/green]")



def _normalize_version(version: str) -> str:
    """
    Normalize messy banner version strings to something packaging.version can parse.

    Examples:
      "8.9p1"   → "8.9.1"      (OpenSSH pN patch notation)
      "1:5.4.0" → "5.4.0"      (epoch-prefixed Debian versions)
      "8.0.32-" → "8.0.32"     (trailing punctuation)
      "7.4.3-community" → "7.4.3"
    """
    if not version:
        return version
    version = re.sub(r'^\d+:', '', version)
    version = re.sub(r'p(\d+)$', r'.\1', version, flags=re.IGNORECASE)
    version = re.sub(r'[-~+][a-zA-Z].*$', '', version)
    m = re.match(r'^[\d.]+', version)
    return m.group(0).rstrip('.') if m else ""


def _match_full_db(db: list[dict], keyword: str = None, services: list[dict] = None) -> list[dict]:
    """
    Search full NVD DB.

    - keyword: free text search against description + CPE products
    - services: port-scan results — CPE + QoD-scored matching

    QoD (Quality of Detection) thresholds:
      95 — CPE exact match + version confirmed inside NVD affected range
      75 — CPE exact match, no version to confirm
      65 — description text match (phrase in first 150 chars = CVE subject)
      25 — description text match (phrase anywhere in description)
      10 — CPE match but version is outside the reported range

    Default filter: QoD >= 60 (hides text-anywhere matches and version-outside)
    """
    if not db:
        return []

    results = []

    if keyword:
        kw = keyword.lower()
        for cve in db:
            search_text = (
                cve.get("description", "") + " " +
                " ".join(cve.get("cpe_products", [])) + " " +
                " ".join(cve.get("cpe_vendors",  [])) + " " +
                " ".join(cve.get("products",     []))
            ).lower()
            if kw in search_text:
                results.append(cve)

    elif services:
        cpe_index: dict[str, list] = {}
        for cve in db:
            for slug in cve.get("cpe_products", []):
                cpe_index.setdefault(slug, []).append(cve)

        seen_ids: set[str] = set()
        gap_services: list[str] = []

        for svc in services:
            svc_name    = svc.get("service", "")
            banner      = svc.get("banner",  "")
            raw_ver     = svc.get("version", "") or service_map.parse_version_from_banner(banner)
            version_str = _normalize_version(raw_ver)

            cpe_slugs, text_phrases, confidence = service_map.banner_to_products(
                svc_name, banner, version_str
            )

            if confidence == "SKIP":
                continue

            svc_start_count = len(results)

            for slug in cpe_slugs:
                for cve in cpe_index.get(slug, []):
                    if cve["id"] in seen_ids:
                        continue
                    if fp.should_exclude(cve, slug):
                        continue
                    if version_str and cve.get("ver_ranges"):
                        in_range = _version_in_range(version_str, cve["ver_ranges"], slug)
                        qod  = fp.QOD_CPE_VERSION_CONFIRMED if in_range else fp.QOD_CPE_VERSION_OUTSIDE
                        conf = "HIGH" if in_range else "LOW"
                    else:
                        qod  = fp.QOD_CPE_NO_VERSION
                        conf = "MEDIUM"

                    if qod < fp.DEFAULT_QOD_THRESHOLD:
                        continue

                    seen_ids.add(cve["id"])
                    results.append({**cve,
                                    "_confidence": conf,
                                    "_qod":        qod,
                                    "_matched_by": f"cpe:{slug}",
                                    "_service":    f"{svc_name}:{svc.get('port','')}",
                                   })

            cpe_found_for_service = len(results) > svc_start_count

            if not cpe_found_for_service:
                for phrase in text_phrases:
                    phrase_l = phrase.lower()
                    for cve in db:
                        if cve["id"] in seen_ids:
                            continue
                        if any(fp.should_exclude(cve, slug) for slug in cpe_slugs):
                            continue
                        desc = cve.get("description", "")
                        desc_lead = desc[:150].lower()
                        if phrase_l in desc_lead:
                            seen_ids.add(cve["id"])
                            results.append({**cve,
                                            "_confidence": "MEDIUM",
                                            "_qod":        fp.QOD_TEXT_SUBJECT,
                                            "_matched_by": f"desc:{phrase}",
                                            "_service":    f"{svc_name}:{svc.get('port','')}",
                                           })

            if len(results) == svc_start_count and confidence != "SKIP":
                gap_services.append(svc_name)

        if gap_services:
            results.append({
                "_type":    "gap_notice",
                "_message": (
                    f"No vulnerable versions detected for: {', '.join(set(gap_services))}. "
                    f"NVD CPE data covers ~45% of CVEs — the remaining 55% have no structured version ranges "
                    f"so the scanner cannot compare versions for them. These services may still be vulnerable. "
                    f"Check OSV.dev or vendor advisories manually."
                ),
            })

        results.sort(key=lambda x: (-x.get("_qod", 0), -x.get("cvss", 0))
                     if x.get("_type") != "gap_notice" else (999, 0))

    real = [r for r in results if r.get("_type") != "gap_notice"]
    gaps = [r for r in results if r.get("_type") == "gap_notice"]
    return real[:100] + gaps


def _version_in_range(version: str, ranges: list[dict], product_slug: str) -> bool:
    """Return True if detected version is within a CVE's affected range."""
    try:
        from packaging.version import Version
        v = Version(version)
    except Exception:
        return True

    for r in ranges:
        if product_slug and r.get("product") and product_slug not in r.get("product", ""):
            continue
        try:
            from packaging.version import Version
            start = Version(r["start_incl"]) if r.get("start_incl") else None
            end_e = Version(r["end_excl"])   if r.get("end_excl")   else None
            end_i = Version(r["end_incl"])   if r.get("end_incl")   else None
            if start and v < start:
                continue
            if end_e and v >= end_e:
                continue
            if end_i and v > end_i:
                continue
            return True
        except Exception:
            return True
    return False


def _offer_detail_and_export(results, label):
    if not results:
        return
    want_detail = _ask_choice("\nView detail for a CVE?", ["yes", "no"], "no")
    if want_detail == "yes":
        cve_id = _ask("CVE ID").upper()
        if not cve_id.startswith("CVE-"):
            cve_id = "CVE-" + cve_id
        match = next((r for r in results if r.get("id") == cve_id), None)
        if match:
            reporter.print_cve_detail(match)
        else:
            _p(f"[yellow]{cve_id} not in result set.[/yellow]")
    _offer_export(results, label)


def _offer_export(results, label):
    if not results:
        return
    want = _ask_choice("\nExport results?", ["yes", "no"], "no")
    if want == "yes":
        _do_export(results, label)


def _do_export(results, label):
    fmt = _ask_choice("Format", ["json", "csv", "html"], "json")
    ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = str(label).replace(" ", "_").replace("/", "_").replace(":", "")
    out  = _ask("Output path", f"amisafe_{safe}_{ts}.{fmt}")
    if fmt == "json":
        reporter.export_json(results if isinstance(results[0], dict) else [{"data": results}], out)
    elif fmt == "csv":
        reporter.export_csv(results if isinstance(results[0], dict) else [], out)
    elif fmt == "html":
        reporter.export_html(results if isinstance(results[0], dict) else [], out, target=label)
    _p(f"[green][+] Saved: {out}[/green]")
