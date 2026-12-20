"""
HTTP web fingerprinter and exposure scanner.

Does two things:
  1. fingerprint() — makes real HTTP requests to detect tech stack from headers/body
  2. probe_exposures() — checks for common exposed files/endpoints (confirms real findings)
"""
import gzip
import os
import re
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

TIMEOUT = 8


def _fetch(url: str, timeout: int = TIMEOUT,
           extra_headers: dict = None) -> tuple[int, dict, str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    import random
    _UAS = [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
    ]
    hdrs = {
        "User-Agent":      random.choice(_UAS),
        "Accept":          "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    _env_cookie = os.environ.get("AMISAFE_COOKIE")
    if _env_cookie and "Cookie" not in hdrs:
        hdrs["Cookie"] = _env_cookie
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            raw     = r.read(131072)
            enc     = r.headers.get("Content-Encoding", "")
            if "gzip" in enc:
                try:
                    raw = gzip.decompress(raw)
                except Exception:
                    pass
            elif "deflate" in enc:
                try:
                    import zlib
                    raw = zlib.decompress(raw)
                except Exception:
                    pass
            body    = raw.decode("utf-8", errors="ignore")
            headers = {k.lower(): v for k, v in r.headers.items()}
            return r.status, headers, body
    except urllib.error.HTTPError as e:
        body    = e.read(4096).decode("utf-8", errors="ignore") if e.fp else ""
        headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return e.code, headers, body
    except Exception:
        return 0, {}, ""


def _base_url(target: str) -> tuple[str, int, dict, str]:
    """Try HTTPS then HTTP. Return (base_url, status, headers, body)."""
    if target.startswith("http"):
        parsed = urlparse(target)
        host   = parsed.netloc or parsed.path.split("/")[0]
        candidates = [f"https://{host}", f"http://{host}"]
    else:
        candidates = [f"https://{target}", f"http://{target}"]

    for url in candidates:
        s, h, b = _fetch(url)
        if s > 0:
            return url, s, h, b
    return "", 0, {}, ""



_HEADER_PATTERNS: list[tuple[str, str, str, int | None]] = [
    ("server",                      r"Apache/([\d.]+)",          "apache",      1),
    ("server",                      r"nginx/([\d.]+)",            "nginx",       1),
    ("server",                      r"Microsoft-IIS/([\d.]+)",    "iis",         1),
    ("server",                      r"Microsoft-IIS",             "iis",         None),
    ("server",                      r"Tomcat/([\d.]+)",           "tomcat",      1),
    ("server",                      r"LiteSpeed",                 "litespeed",   None),
    ("server",                      r"OpenResty/([\d.]+)",        "openresty",   1),
    ("server",                      r"Jetty/([\d.]+)",            "jetty",       1),
    ("server",                      r"AkamaiGHost",               "akamai-cdn",  None),
    ("x-powered-by",                r"PHP/([\d.]+)",              "php",         1),
    ("x-powered-by",                r"ASP\.NET",                  "asp.net",     None),
    ("x-powered-by",                r"Express",                   "express",     None),
    ("x-powered-by",                r"Next\.js",                  "next.js",     None),
    ("x-aspnet-version",            r"([\d.]+)",                  "asp.net",     1),
    ("x-generator",                 r"Drupal\s*([\d.]*)",         "drupal",      1),
    ("x-drupal-cache",              r"",                          "drupal",      None),
    ("x-ms-gateway-requestid",      r"",                          "azure",       None),
    ("x-azure-ref",                 r"",                          "azure",       None),
    ("x-ms-request-id",             r"",                          "azure",       None),
    ("x-edgeconnect-midmile-rtt",   r"",                          "akamai-cdn",  None),
    ("cf-ray",                      r"",                          "cloudflare",  None),
    ("x-amz-cf-id",                 r"",                          "cloudfront",  None),
    ("x-cache",                     r"cloudfront",                "cloudfront",  None),
    ("x-confluence-request-time",   r"",                          "confluence",  None),
    ("x-jira-request-id",           r"",                          "jira",        None),
    ("x-github-request-id",         r"",                          "github",      None),
]

_BODY_PATTERNS: list[tuple[str, str, int | None]] = [
    (r'<meta[^>]+generator[^>]+WordPress\s*([\d.]+)', "wordpress",   1),
    (r'<meta[^>]+generator[^>]+Drupal\s*([\d.]+)',    "drupal",      1),
    (r'<meta[^>]+generator[^>]+Joomla',               "joomla",      None),
    (r'wp-content/themes/',                           "wordpress",   None),
    (r'wp-json/',                                     "wordpress",   None),
    (r'"status"\s*:\s*"UP"',                          "spring-boot", None),
    (r'<title>Apache Tomcat',                         "tomcat",      None),
    (r'Powered by <a href="https?://www\.drupal\.org">', "drupal",   None),
    (r'<meta[^>]+generator[^>]+Magento',              "magento",     None),
    (r'<script[^>]+/bundles/jquery',                  "asp.net",     None),
    (r'laravel',                                      "laravel",     None),
    (r'django',                                       "django",      None),
    (r'<meta name="generator" content="Ghost',        "ghost",       None),
    (r'confluence',                                   "confluence",  None),
    (r'var ATL_TOKEN',                                "jira",        None),
    (r'<title>Jenkins',                               "jenkins",     None),
    (r'<title>GitLab',                                "gitlab",      None),
    (r'<title>Grafana',                               "grafana",     None),
    (r'The resource you are looking for has been removed', "iis",    None),
    (r'iisstart\.png',                                "iis",         None),
]

_COOKIE_HINTS: list[tuple[str, str]] = [
    ("laravel_session",  "laravel"),
    ("PHPSESSID",        "php"),
    ("ASP.NET_SessionId","asp.net"),
    (".ASPXAUTH",        "asp.net"),
    ("csrftoken",        "django"),
    ("wp-settings",      "wordpress"),
    ("JSESSIONID",       "java"),
]


def fingerprint(target: str) -> tuple[list[dict], str]:
    """
    HTTP fingerprint a web target.
    Returns (services_list, base_url).
    services_list is compatible with _match_full_db(services=...).
    """
    base_url, status, headers, body = _base_url(target)
    if not base_url:
        return [], ""

    detected: dict[str, str] = {}

    for hdr, pattern, tech, vg in _HEADER_PATTERNS:
        val = headers.get(hdr, "")
        if not val:
            continue
        if not pattern:
            detected.setdefault(tech, "")
            continue
        m = re.search(pattern, val, re.I)
        if m:
            ver = m.group(vg) if vg and m.lastindex and m.lastindex >= vg else ""
            detected.setdefault(tech, ver)

    cookies = headers.get("set-cookie", "")
    for cookie_name, tech in _COOKIE_HINTS:
        if cookie_name.lower() in cookies.lower():
            detected.setdefault(tech, "")

    for pattern, tech, vg in _BODY_PATTERNS:
        m = re.search(pattern, body, re.I)
        if m:
            ver = ""
            if vg:
                try:
                    ver = m.group(vg)
                except IndexError:
                    ver = ""
            detected.setdefault(tech, ver)

    if "wordpress" in detected and not detected["wordpress"]:
        m = re.search(r"ver=([\d.]+)", body)
        if m:
            detected["wordpress"] = m.group(1)

    port = 443 if base_url.startswith("https") else 80
    services = [
        {
            "port":    port,
            "service": tech,
            "banner":  f"{tech}/{ver}" if ver else tech,
            "version": ver,
            "_source": "http_fingerprint",
        }
        for tech, ver in detected.items()
    ]
    return services, base_url



_PROBES: list[tuple[str, object, str, str, str]] = [
    ("/.git/config",        "[core]",
     ".git/config exposed — full source code recoverable",          "P2", "CWE-538"),
    ("/.env",               ["APP_KEY=", "DB_PASSWORD=", "DB_HOST=", "SECRET_KEY=", "AWS_SECRET"],
     ".env file exposed — credentials in plaintext",                "P1", "CWE-312"),
    ("/phpinfo.php",        "phpinfo()",
     "phpinfo() exposed — full server config visible",              "P3", "CWE-200"),
    ("/info.php",           "phpinfo()",
     "phpinfo() exposed — full server config visible",              "P3", "CWE-200"),
    ("/server-status",      "Apache Status",
     "Apache server-status open — live request data visible",       "P3", "CWE-200"),
    ("/server-info",        "Server Information",
     "Apache server-info open — module config visible",             "P3", "CWE-200"),
    ("/actuator/env",       ["spring", "password", "secret", "DB_", "database"],
     "Spring Boot /actuator/env exposed — env vars visible",        "P2", "CWE-200"),
    ("/actuator/heapdump",  None,
     "Spring Boot heapdump exposed — memory dump downloadable",     "P1", "CWE-200"),
    ("/actuator/mappings",  "requestMappings",
     "Spring Boot /actuator/mappings exposed — full route list",    "P3", "CWE-200"),
    ("/.htpasswd",          ["$apr1$", "$2y$", "$1$", "{SHA}", ":{PLAIN}"],
     ".htpasswd exposed — password hashes visible",                 "P2", "CWE-312"),
    ("/web.config",         "<configuration>",
     "web.config exposed — ASP.NET config visible",                 "P2", "CWE-538"),
    ("/wp-config.php.bak",  "DB_PASSWORD",
     "WordPress config backup exposed",                             "P1", "CWE-312"),
    ("/backup.sql",         ["CREATE TABLE", "INSERT INTO"],
     "SQL backup exposed",                                          "P1", "CWE-312"),
    ("/dump.sql",           ["CREATE TABLE", "INSERT INTO"],
     "SQL dump exposed",                                            "P1", "CWE-312"),
    ("/.DS_Store",          None,
     ".DS_Store exposed — directory listing reconstructable",       "P3", "CWE-538"),
    ("/crossdomain.xml",    'allow-access-from domain="*"',
     "Flash crossdomain wildcard — CSRF on Flash content",          "P3", "CWE-183"),
    ("/adminer.php",        "Adminer",
     "Adminer DB admin panel exposed",                              "P2", "CWE-284"),
    ("/phpmyadmin/",        ["phpMyAdmin", "pma_"],
     "phpMyAdmin exposed",                                          "P2", "CWE-284"),
    ("/wp-json/wp/v2/users", '"id"',
     "WordPress user enumeration via REST API",                     "P4", "CWE-200"),
    ("/.well-known/security.txt", None,
     "security.txt present — check for contact/scope info",        "INFO", ""),
    ("/robots.txt",         "Disallow:",
     "robots.txt present — check for hidden paths",                "INFO", ""),
]


def extract_forms(base_url: str) -> list[dict]:
    """
    Parse HTML page for <form> elements.
    Returns list of {action, method, fields: {name: default_value}}.
    """
    status, _, body = _fetch(base_url, timeout=8)
    if not body:
        return []
    parsed_base = urlparse(base_url)
    forms = []
    for fm in re.finditer(r'<form([^>]*)>(.*?)</form>', body, re.I | re.S):
        attrs, content = fm.group(1), fm.group(2)
        action_m = re.search(r'action=["\']([^"\']*)["\']', attrs, re.I)
        method_m = re.search(r'method=["\']([^"\']+)["\']', attrs, re.I)
        raw_action = action_m.group(1) if action_m else ""
        method     = (method_m.group(1).upper() if method_m else "GET")
        if not raw_action or raw_action.startswith("#"):
            action = base_url
        elif raw_action.startswith("http"):
            action = raw_action
        elif raw_action.startswith("/"):
            action = f"{parsed_base.scheme}://{parsed_base.netloc}{raw_action}"
        else:
            action = base_url.rstrip("/") + "/" + raw_action
        fields: dict[str, str] = {}
        for inp in re.finditer(r'<input([^>]*)/?>', content, re.I):
            ia = inp.group(1)
            n = re.search(r'\bname=["\']([^"\']+)["\']', ia, re.I)
            v = re.search(r'\bvalue=["\']([^"\']*)["\']', ia, re.I)
            t = re.search(r'\btype=["\']([^"\']+)["\']', ia, re.I)
            field_type = t.group(1).lower() if t else "text"
            if n and field_type not in ("image", "reset", "hidden"):
                if field_type in ("submit", "button"):
                    fields[n.group(1)] = v.group(1) if v else "submit"
                else:
                    fields[n.group(1)] = v.group(1) if v else "test"
        for ta in re.finditer(r'<textarea([^>]*)>', content, re.I):
            n = re.search(r'\bname=["\']([^"\']+)["\']', ta.group(1), re.I)
            if n:
                fields[n.group(1)] = "test"
        if fields:
            forms.append({"action": action, "method": method, "fields": fields})
    return forms


def _try_403_bypass(original_url: str, path: str, base: str, indicator: str | None) -> dict | None:
    """Try common 403 bypass techniques — returns first success or None.
    A bypass is only confirmed if the response body contains the file's indicator string.
    Status-code-only matches are ignored (CDN catch-all pages return 200 for anything).
    """
    def _body_confirms(body: str) -> bool:
        if not indicator:
            return body and "<!DOCTYPE" not in body[:200] and "<html" not in body[:200].lower()
        body_lower = body.lower()
        if isinstance(indicator, list):
            return any(ind.lower() in body_lower for ind in indicator)
        return indicator.lower() in body_lower

    bypass_headers = [
        {"X-Original-URL": path},
        {"X-Rewrite-URL": path},
        {"X-Forwarded-For": "127.0.0.1"},
        {"X-Custom-IP-Authorization": "127.0.0.1"},
        {"X-Real-IP": "127.0.0.1"},
        {"Referer": original_url},
    ]
    path_variants = [
        (base + path.rstrip("/") + ".", "trailing dot"),
        (base + "/" + path.lstrip("/"), "double slash"),
        (base + path.upper(), "uppercase"),
        (base + path + "%20", "URL-encoded space"),
        (base + path + "..;/", "semicolon bypass"),
    ]
    for extra_hdr in bypass_headers:
        s, _, body = _fetch(original_url, timeout=5, extra_headers=extra_hdr)
        if s == 200 and _body_confirms(body):
            return {"url": original_url, "technique": f"header {list(extra_hdr.keys())[0]}"}
    for variant_url, technique in path_variants:
        s, _, body = _fetch(variant_url, timeout=5)
        if s == 200 and _body_confirms(body):
            return {"url": variant_url, "technique": technique}
    return None


def probe_exposures(base_url: str, known_techs: list[str] = None) -> list[dict]:
    """
    Probe for common exposed files and misconfigurations.
    Returns list of confirmed findings.

    known_techs: list of fingerprinted tech strings from Phase 2 (e.g. ["spring-boot", "nginx"]).
    Used for Nuclei-style layered matching: only probe Spring Boot actuator endpoints when
    the site is confirmed to run Spring Boot — prevents false positives on non-Spring sites.
    """
    import os as _os
    import time as _t
    _stealth = _os.environ.get("AMISAFE_PROFILE") == "stealth"
    _deadline = _t.time() + (20 if _stealth else 40)

    _is_spring = any("spring" in (t or "").lower() for t in (known_techs or []))
    _SPRING_PATHS = {"/actuator/heapdump", "/actuator/env", "/actuator/mappings",
                     "/actuator/beans", "/actuator/trace", "/actuator/metrics",
                     "/actuator/health", "/actuator"}

    findings = []
    base = base_url.rstrip("/")

    for path, indicator, title, severity, cwe in _PROBES:
        if _t.time() > _deadline:
            break
        if path in _SPRING_PATHS and not _is_spring:
            continue

        url    = base + path
        status, resp_hdrs, body = _fetch(url, timeout=3)

        if status == 0:
            continue

        if status == 403 and path == "/.git/config":
            findings.append({
                "path": path, "status": 403,
                "title": ".git/config blocked (403) — may exist, verify manually",
                "severity": "INFO", "cwe": cwe, "url": url, "evidence": "",
            })
            continue

        if status == 403 and not _stealth:
            bypass = _try_403_bypass(url, path, base, indicator)
            if bypass:
                findings.append({
                    "path":     path,
                    "status":   200,
                    "title":    title + " (403 bypassed!)",
                    "severity": severity,
                    "cwe":      cwe,
                    "url":      bypass["url"],
                    "evidence": f"Bypass via {bypass['technique']}",
                })
            continue

        if status != 200:
            continue

        if indicator is None:
            ct = resp_hdrs.get("content-type", "") if isinstance(resp_hdrs, dict) else ""
            is_html = "html" in ct.lower() or body.lstrip().startswith("<")
            is_tiny = len(body) < 10_000
            if path == "/actuator/heapdump":
                matched = not is_html and not is_tiny
            elif path == "/.DS_Store":
                matched = b"Bud1" in body[:16].encode("latin-1", errors="replace")
            else:
                matched = True
        elif isinstance(indicator, list):
            matched = any(i.lower() in body.lower() for i in indicator)
        else:
            matched = indicator.lower() in body.lower()

        if matched:
            evidence = body[:150].replace("\n", " ").strip()
            findings.append({
                "path":     path,
                "status":   status,
                "title":    title,
                "severity": severity,
                "cwe":      cwe,
                "url":      url,
                "evidence": evidence,
            })

    return findings
