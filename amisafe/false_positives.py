"""
Product-collision false positive suppression.

Problem: NVD assigns the same CPE product slug to multiple distinct products.
Example: "nginx" CPE matches nginx-ui (a GUI tool), not nginx HTTP server.
         "mysql" CPE matches mysql-connector-python, MySQL Shell, etc.

Each entry in PRODUCT_EXCLUSIONS defines:
  cpe_slug → list of description phrases that indicate a DIFFERENT product
  sharing that CPE slug but not the one we detected.

Applied in _match_full_db after CPE lookup:
  if any exclusion phrase is in the CVE description → drop the result.
"""

PRODUCT_EXCLUSIONS: dict[str, list[str]] = {
    "nginx": [
        "nginx ui",
        "nginx-ui",
        "nginxui",
        "nginx proxy manager",
    ],

    "openssh": [
        "net::dropbear",
        "dropbear for",
    ],
    "dropbear_ssh": [
        "net::dropbear",
    ],

    "redis": [
        "dokploy",
        "ibm datastage",
        "portabase",
        "spring-ai-redis",
        "spring ai redis",
        "predis",
        "swoole",
    ],

    "mysql": [
        "mysql.ts",
        "mysql shell",
        "mysql router",
        "mysql ndb",
        "mysql mcp",
        "proxysql",
        "vitess",
        "mariadb",
    ],

    "openssl": [
        "openssl_encrypt",
    ],

    "postgresql": [
        "proxysql",
        "cloudnativepg",
        "cloud native pg",
        "pg_partman",
        "pgx",
        "marten",
        "azure database for postgresql",
        "amazon rds for postgresql",
        "google cloud sql for postgresql",
        "dokploy",
    ],

    "http_server": [],
    "httpd": [],
}


def should_exclude(cve: dict, cpe_slug: str) -> bool:
    """
    Return True if this CVE is a known false positive for the given CPE slug.
    Checks whether the CVE description contains any exclusion phrase.
    """
    exclusions = PRODUCT_EXCLUSIONS.get(cpe_slug, [])
    if not exclusions:
        return False
    desc = cve.get("description", "").lower()
    return any(phrase in desc for phrase in exclusions)



QOD_CPE_VERSION_CONFIRMED  = 95
QOD_CPE_NO_VERSION         = 75
QOD_TEXT_SUBJECT           = 65
QOD_TEXT_MENTION           = 25
QOD_CPE_VERSION_OUTSIDE    = 10

DEFAULT_QOD_THRESHOLD = 60
