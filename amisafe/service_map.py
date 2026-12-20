"""
Service banner → CPE product name mapping.

Rules:
- CDN/WAF layers (Cloudflare, Akamai, Fastly) → SKIP: we can't see the backend
- Generic protocols (http, https, tcp) → SKIP: too broad, all CVEs match
- Specific products → map to their exact CPE product slugs
- Version strings parsed separately for version-aware filtering

Confidence levels:
  HIGH   — exact CPE product + version match
  MEDIUM — exact CPE product match (no version)
  LOW    — description text match (fallback)
  SKIP   — service tells us nothing useful about the backend stack
"""

CDN_AND_GENERIC = {
    "http", "https", "http-alt", "https-alt",
    "cloudflare", "akamai", "fastly", "imperva",
    "unknown", "ssl", "tls", "tcp",
}

BANNER_TO_CPE = {
    "nginx":        ["nginx"],
    "apache":       ["http_server", "httpd", "apache"],
    "iis":          ["iis", "internet_information_services"],
    "lighttpd":     ["lighttpd"],
    "tomcat":       ["tomcat"],
    "jetty":        ["jetty"],
    "caddy":        ["caddy"],
    "openresty":    ["openresty", "nginx"],

    "openssh":      ["openssh"],
    "ssh":          ["openssh", "dropbear_ssh"],

    "postfix":      ["postfix"],
    "exim":         ["exim"],
    "sendmail":     ["sendmail"],
    "dovecot":      ["dovecot"],
    "exchange":     ["exchange_server"],
    "zimbra":       ["zimbra"],

    "mysql":        ["mysql", "mariadb"],
    "mariadb":      ["mariadb"],
    "postgresql":   ["postgresql"],
    "redis":        ["redis"],
    "mongodb":      ["mongodb"],
    "mssql":        ["sql_server"],
    "oracle":       ["database_server"],
    "elasticsearch":["elasticsearch"],
    "opensearch":   ["opensearch"],

    "palo alto":    ["pan-os", "globalprotect"],
    "fortinet":     ["fortios", "fortigate"],
    "cisco":        ["ios", "ios_xe", "asa"],
    "juniper":      ["junos"],
    "checkpoint":   ["gaia_os"],
    "ivanti":       ["connect_secure", "policy_secure"],
    "pulse":        ["pulse_connect_secure"],
    "citrix":       ["netscaler_gateway", "citrix_gateway"],
    "f5":           ["big-ip"],
    "sonicwall":    ["sonicos"],
    "pfsense":      ["pfsense"],

    "node":         ["node.js"],
    "nodejs":       ["node.js"],
    "php":          ["php"],
    "python":       ["python"],
    "django":       ["django"],
    "flask":        ["flask"],
    "spring":       ["spring_framework", "spring_boot"],
    "rails":        ["ruby_on_rails"],
    "wordpress":    ["wordpress"],
    "drupal":       ["drupal"],
    "joomla":       ["joomla!"],
    "magento":      ["magento"],

    "kubernetes":   ["kubernetes"],
    "docker":       ["docker"],
    "jenkins":      ["jenkins"],
    "gitlab":       ["gitlab"],
    "github":       ["github_enterprise_server"],
    "jira":         ["jira"],
    "confluence":   ["confluence"],
    "grafana":      ["grafana"],
    "prometheus":   ["prometheus"],

    "vsftpd":       ["vsftpd"],
    "proftpd":      ["proftpd"],
    "opensssl":     ["openssl"],
    "openssl":      ["openssl"],
    "smb":          ["windows", "samba"],
    "samba":        ["samba"],
    "rdp":          ["remote_desktop_services"],
    "vnc":          ["realvnc", "tightvnc", "libvncserver"],
}



BANNER_TO_DESC_PHRASE: dict[str, list[str]] = {
    "nginx":        ["nginx 1.", "nginx 0."],
    "apache":       ["apache http server"],
    "openssh":      ["openssh"],
    "ssh":          ["openssh", "dropbear ssh daemon"],
    "mysql":        ["mysql server", "mariadb server", "in mysql cluster",
                     "mysql before ", "mariadb before ", "mariadb through ",
                     "mysql through ", "vulnerability in the mysql"],
    "postgresql":   ["postgresql server", "in postgresql before", "postgresql before ",
                     "postgresql through ", "vulnerability in postgresql"],
    "redis":        [],
    "mongodb":      ["mongodb"],
    "mssql":        ["sql server", "mssql"],
    "oracle":       ["oracle database"],
    "elasticsearch":["elasticsearch"],
    "tomcat":       ["apache tomcat", "tomcat"],
    "iis":          ["internet information services", "microsoft iis"],
    "postfix":      ["postfix"],
    "exim":         ["exim"],
    "dovecot":      ["dovecot"],
    "exchange":     ["microsoft exchange"],
    "zimbra":       ["zimbra"],
    "vsftpd":       ["vsftpd"],
    "proftpd":      ["proftpd"],
    "samba":        ["samba"],
    "rdp":          ["remote desktop"],
    "vnc":          ["realvnc", "tightvnc", "libvncserver"],
    "kubernetes":   ["kubernetes"],
    "docker":       ["docker"],
    "jenkins":      ["jenkins"],
    "gitlab":       ["gitlab"],
    "wordpress":    ["wordpress"],
    "drupal":       ["drupal"],
    "php":          ["in php version", "php before 8.", "php 8."],
    "openssl":      ["openssl"],
    "palo alto":    ["pan-os", "palo alto"],
    "fortinet":     ["fortios", "fortigate"],
    "cisco":        ["cisco ios", "cisco asa"],
    "ivanti":       ["ivanti"],
    "citrix":       ["citrix", "netscaler"],
    "f5":           ["big-ip"],
    "sonicwall":    ["sonicwall", "sonicos"],
    "spring":       ["spring framework", "spring boot"],
    "node":         ["node.js", "nodejs"],
    "nodejs":       ["node.js", "nodejs"],
    "grafana":      ["grafana"],
    "prometheus":   ["prometheus"],
    "jira":         ["atlassian jira"],
    "confluence":   ["atlassian confluence"],
}


def banner_to_products(service: str, banner: str, version: str = "") -> tuple[list[str], list[str], str]:
    """
    Map a detected service/banner to (cpe_slugs, text_phrases, confidence).

    SKIP logic: only skip when the ENTIRE signal is CDN/generic with nothing specific.
    If the banner reveals a real product (e.g. "Apache/2.4.52" on http), use it.
    """
    text = f"{service} {banner} {version}".lower()

    cpe_slugs    = []
    text_phrases = []

    for keyword, slugs in BANNER_TO_CPE.items():
        if keyword in text:
            cpe_slugs.extend(slugs)

    for keyword, phrases in BANNER_TO_DESC_PHRASE.items():
        if keyword in text:
            text_phrases.extend(phrases)

    if not cpe_slugs and not text_phrases:
        return [], [], "SKIP"

    service_tokens = set(service.lower().split("-"))
    pure_cdn = all(tok in CDN_AND_GENERIC for tok in service_tokens)
    banner_has_product = bool(cpe_slugs or text_phrases)
    if pure_cdn and not banner_has_product:
        return [], [], "SKIP"

    conf = "HIGH" if version and version not in ("*", "-") else "MEDIUM"
    return list(dict.fromkeys(cpe_slugs)), list(dict.fromkeys(text_phrases)), conf


def parse_version_from_banner(banner: str) -> str:
    """Extract a version string from a service banner."""
    import re
    patterns = [
        r'[\w-]+[/_\s](\d+\.\d+[\.\w-]*)',
        r'version\s+(\d+\.\d+[\.\w-]*)',
        r'v(\d+\.\d+[\.\w-]*)',
    ]
    for pat in patterns:
        m = re.search(pat, banner, re.IGNORECASE)
        if m:
            return m.group(1)
    return ""
