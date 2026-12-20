"""
Pure Python directory / endpoint / parameter fuzzer — no ffuf needed.
Uses requests + threading for speed, bundled wordlists.
"""
import threading
from concurrent.futures import ThreadPoolExecutor

import requests

from ._throttle import ua

requests.packages.urllib3.disable_warnings()

BUILTIN_DIRS = [
    "admin", "administrator", "login", "dashboard", "api", "api/v1", "api/v2",
    "api/v3", "auth", "oauth", "oauth2", "token", "graphql", "rest", "swagger",
    "swagger-ui", "swagger-ui.html", "api-docs", "openapi.json", "openapi.yaml",
    "docs", "debug", "test", "dev", "staging", "config", "configuration",
    "setup", "install", "setup.php", "install.php", "phpinfo.php",
    "wp-admin", "wp-login.php", "wp-config.php", "xmlrpc.php",
    ".env", ".env.backup", ".git", ".git/config", ".git/HEAD",
    ".htaccess", ".htpasswd", "web.config", "robots.txt", "sitemap.xml",
    "crossdomain.xml", "security.txt", ".well-known/security.txt",
    "backup", "backup.zip", "backup.tar.gz", "dump.sql", "database.sql",
    "console", "actuator", "actuator/health", "actuator/env", "actuator/mappings",
    "actuator/beans", "actuator/trace", "metrics", "health", "healthz",
    "status", "info", "version", "changelog", "CHANGELOG", "README",
    "server-status", "server-info", "phpMyAdmin", "phpmyadmin", "pma",
    "jmx-console", "web-console", "invoker/JMXInvokerServlet",
    "manager/html", "host-manager/html", "struts/webconsole.html",
    "cgi-bin/", "cgi-bin/printenv", "cgi-bin/test-cgi",
    "shell", "shell.php", "cmd.php", "cmd.aspx", "webshell.php",
    "uploads", "upload", "files", "file", "static", "assets",
    "js", "css", "images", "img", "media", "data",
    "api/admin", "api/users", "api/user", "api/accounts", "api/account",
    "api/debug", "api/config", "api/settings", "api/internal",
    "internal", "private", "secret", "secrets", "keys",
    "v1", "v2", "v3", "v4",
    "user", "users", "account", "accounts", "profile", "profiles",
    "password", "forgot-password", "reset-password", "register",
    "search", "export", "import", "download", "upload",
    "report", "reports", "logs", "log", "audit",
]

BUILTIN_PARAMS = [
    "id", "user", "username", "email", "password", "token", "key", "api_key",
    "search", "q", "query", "keyword", "s", "term", "filter", "type",
    "file", "path", "url", "redirect", "next", "return", "callback",
    "action", "cmd", "command", "exec", "run", "page", "p", "limit",
    "offset", "sort", "order", "dir", "direction", "format", "output",
    "lang", "locale", "language", "debug", "test", "dev", "admin",
    "ref", "source", "dest", "destination", "target", "host",
    "name", "title", "description", "content", "data", "body",
    "code", "hash", "sig", "signature", "nonce", "state", "scope",
    "grant_type", "client_id", "client_secret", "access_token", "refresh_token",
    "image", "photo", "avatar", "thumb", "preview", "attachment",
    "cat", "category", "tag", "label", "group", "role", "permission",
    "mode", "view", "template", "theme", "layout", "style",
]


def dir_fuzz(url: str, wordlist_path: str = None, extensions: list[str] = None,
             threads: int = 30, cookies: str = None, headers: dict = None,
             filter_codes: list[int] = None, output_callback=None) -> list[dict]:
    """
    Fuzz directories and files on target URL.
    Returns list of discovered paths with status codes.
    """
    base_url = url.rstrip("/")
    words = _load_wordlist(wordlist_path) or BUILTIN_DIRS
    exts  = extensions or ["", ".php", ".asp", ".aspx", ".jsp", ".html", ".txt", ".bak", ".zip", ".sql"]
    if filter_codes is None:
        filter_codes = [404]

    hdrs = {"User-Agent": ua()}
    if headers:
        hdrs.update(headers)
    if cookies:
        hdrs["Cookie"] = cookies

    paths = []
    for word in words:
        for ext in exts:
            if ext and "." in word:
                paths.append(word)
                break
            else:
                paths.append(word + ext)

    results = []
    lock = threading.Lock()
    session = requests.Session()

    def check(path):
        target = f"{base_url}/{path}"
        try:
            resp = session.get(target, headers=hdrs, timeout=5,
                               verify=False, allow_redirects=False)
            if resp.status_code not in filter_codes:
                with lock:
                    results.append({
                        "url":      target,
                        "status":   resp.status_code,
                        "length":   len(resp.content),
                        "redirect": resp.headers.get("Location", ""),
                    })
                    if output_callback:
                        output_callback(f"  [{resp.status_code}] {target} ({len(resp.content)}b)")
        except Exception:
            pass

    if output_callback:
        output_callback(f"Fuzzing {len(paths)} paths on {base_url}...")

    with ThreadPoolExecutor(max_workers=threads) as ex:
        ex.map(check, paths)

    return sorted(results, key=lambda x: x["status"])


def param_fuzz(url: str, wordlist_path: str = None, method: str = "GET",
               cookies: str = None, headers: dict = None,
               threads: int = 20, output_callback=None) -> list[dict]:
    """
    Discover hidden query parameters by fuzzing.
    """
    base_url = url.rstrip("?")
    words = _load_wordlist(wordlist_path) or BUILTIN_PARAMS

    hdrs = {"User-Agent": ua()}
    if headers:
        hdrs.update(headers)
    if cookies:
        hdrs["Cookie"] = cookies

    try:
        session = requests.Session()
        base = session.get(base_url, headers=hdrs, timeout=8, verify=False)
        base_len = len(base.content)
    except Exception as e:
        return [{"error": str(e)}]

    results = []
    lock = threading.Lock()

    def check(param):
        test_url = f"{base_url}?{param}=1"
        try:
            resp = session.get(test_url, headers=hdrs, timeout=5, verify=False)
            diff = abs(len(resp.content) - base_len)
            if diff > 50 or resp.status_code != base.status_code:
                with lock:
                    results.append({
                        "param":  param,
                        "url":    test_url,
                        "status": resp.status_code,
                        "length": len(resp.content),
                        "diff":   diff,
                    })
        except Exception:
            pass

    if output_callback:
        output_callback(f"Fuzzing {len(words)} parameters on {base_url}...")

    with ThreadPoolExecutor(max_workers=threads) as ex:
        ex.map(check, words)

    return sorted(results, key=lambda x: -x["diff"])


def _load_wordlist(path: str = None) -> list[str] | None:
    """Load a custom wordlist file if provided."""
    if not path:
        return None
    try:
        with open(path) as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    except Exception:
        return None
