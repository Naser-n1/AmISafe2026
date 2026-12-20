"""
Pure Python TCP port scanner — no nmap needed.
Uses threading for speed, banner grabbing for service detection.
"""
import re
import socket
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 587: "smtp-submission", 636: "ldaps",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    2222: "ssh-alt", 3000: "nodejs", 3306: "mysql", 3389: "rdp",
    4000: "litellm", 4443: "https-alt", 5000: "flask", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 7071: "zimbra-admin", 8080: "http-alt",
    8111: "teamcity", 8384: "proxy", 8443: "https-alt", 8888: "jupyter", 9200: "elasticsearch",
    9090: "prometheus", 9443: "https-alt", 9876: "acronis",
    10150: "gpustack", 27017: "mongodb", 32400: "plex", 50000: "jenkins",
}

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445,
    465, 587, 636, 993, 995, 1433, 1521, 2222, 3000, 3306, 3389,
    4000, 4443, 5000, 5432, 5900, 6379, 7071, 8080, 8111, 8384,
    8443, 8888, 9090, 9200, 9443, 9876, 10150, 27017, 32400, 50000,
]


def scan(target: str, ports: list[int] = None, timeout: float = 1.5,
         max_workers: int = 100, grab_banners: bool = True,
         progress_callback=None) -> list[dict]:
    """
    Scan target for open TCP ports. Returns list of open services.
    No external tools needed — pure Python sockets.
    progress_callback(info): called immediately when each open port is found.
    """
    if ports is None:
        ports = DEFAULT_PORTS

    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        return [{"error": f"Cannot resolve host: {target}"}]

    open_ports = []
    lock = threading.Lock()

    def check_port(port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            s.close()
            if result == 0:
                banner = _grab_banner(ip, port, timeout) if grab_banners else ""
                svc    = _identify_service(port, banner)
                info   = {
                    "port":    port,
                    "service": PORT_SERVICES.get(port, svc or "unknown"),
                    "product": svc,
                    "banner":  banner[:200] if banner else "",
                    "version": _extract_version(banner),
                }
                with lock:
                    open_ports.append(info)
                    if progress_callback:
                        try:
                            progress_callback(info)
                        except Exception:
                            pass
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = [ex.submit(check_port, p) for p in ports]
        for f in as_completed(futures):
            try:
                f.result()
            except Exception:
                pass

    return sorted(open_ports, key=lambda x: x["port"])


def _grab_banner(ip: str, port: int, timeout: float) -> str:
    """Try to grab a service banner."""
    banner = ""
    try:
        if port in (443, 8443, 4443, 9443):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(socket.socket(), server_hostname=ip) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
                banner = s.recv(512).decode("utf-8", errors="ignore")
        elif port in (80, 8080, 8888, 3000, 5000, 9090, 9200):
            with socket.socket() as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
                banner = s.recv(512).decode("utf-8", errors="ignore")
        elif port in (3306, 3307):
            with socket.socket() as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                raw = s.recv(256)
            if len(raw) > 5 and raw[4] == 10:
                null_pos = raw.find(b"\x00", 5)
                if null_pos > 5:
                    banner = raw[5:null_pos].decode("utf-8", errors="ignore")
            if not banner:
                import re as _re
                m = _re.search(rb"(\d+\.\d+\.\d+[^\x00]*)", raw)
                if m:
                    banner = m.group(1).decode("utf-8", errors="ignore")
        else:
            with socket.socket() as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                banner = s.recv(256).decode("utf-8", errors="ignore")
    except Exception:
        pass
    if not banner:
        return ""
    lines = banner.splitlines()
    clean_lines = []
    for line in lines:
        line = "".join(c for c in line if c.isprintable() and ord(c) < 128)
        if line.strip():
            clean_lines.append(line.strip())
    return " ".join(clean_lines[:2]).strip()


def _identify_service(port: int, banner: str) -> str:
    banner_lower = banner.lower()
    checks = [
        ("ssh",        ["ssh-"]),
        ("ftp",        ["ftp", "220 "]),
        ("smtp",       ["220 ", "esmtp", "postfix", "sendmail", "exchange"]),
        ("http",       ["server:", "http/", "nginx", "apache", "iis", "tomcat"]),
        ("mysql",      ["mysql", "mariadb"]),
        ("postgresql", ["postgresql"]),
        ("redis",      ["+pong", "-noauth", "redis"]),
        ("mongodb",    ["mongodb"]),
        ("elasticsearch", ["elasticsearch", "\"cluster_name\""]),
        ("rdp",        ["\x03\x00"]),
        ("smb",        ["\xffSMB"]),
    ]
    for name, sigs in checks:
        if any(sig in banner_lower for sig in sigs):
            return name
    return PORT_SERVICES.get(port, "")


def _extract_version(banner: str) -> str:
    if not banner:
        return ""
    m = re.search(r"Server:\s*(.+?)[\r\n]", banner, re.IGNORECASE)
    if m:
        return m.group(1).strip()[:80]
    m = re.search(r"SSH-[\d.]+-(.+)", banner)
    if m:
        return m.group(1).strip()[:60]
    return ""
