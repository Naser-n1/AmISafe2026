"""OOB callback detection for blind SSRF — no external tools required.

Strategy (tried in order, first success wins):
  1. webhook.site      — free public API, pure HTTP, works anywhere
  2. localhost.run     — SSH tunnel, SSH is pre-installed on every Linux/Mac/WSL
  3. interactsh-client — auto-detected from ~/go/bin, fallback when 1+2 blocked
  4. Built-in LAN server — zero deps, works when target is on the same network

Pass the returned `oob_url` as the SSRF payload.
After the scan call `received(token)` to check if any callback arrived.
"""
import os
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests

_callbacks: set[str] = set()
_server:    HTTPServer | None = None
_wh_uuid:   str = ""
_tunnel_proc = None
_interactsh_proc = None
_interactsh_lines: list[str] = []



def _start_webhook_site() -> tuple[str, str] | None:
    """Register a webhook.site token.  Returns (oob_url, token) or None."""
    try:
        r = requests.post(
            "https://webhook.site/token",
            json={"default_status": 200, "default_content": "ok",
                  "default_content_type": "text/plain"},
            timeout=5,
        )
        if r.status_code == 201:
            token = r.json()["uuid"]
            return f"https://webhook.site/{token}", token
    except Exception:
        pass
    return None


def _check_webhook_site(token: str) -> bool:
    """Return True if any request arrived at the webhook.site token."""
    try:
        r = requests.get(
            f"https://webhook.site/token/{token}/requests",
            params={"sorting": "newest", "per_page": 1},
            timeout=5,
        )
        if r.status_code == 200:
            return r.json().get("total", 0) > 0
    except Exception:
        pass
    return False



def _start_tunnel(local_port: int) -> str | None:
    """Open an ssh tunnel via localhost.run.  Returns public URL or None."""
    global _tunnel_proc
    _result: list[str | None] = [None]

    def _reader():
        import shutil as _sh
        import sys as _sys
        ssh = _sh.which("ssh") or (_sh.which("ssh.exe") if _sys.platform == "win32" else None)
        if not ssh:
            return
        try:
            _tunnel_proc = subprocess.Popen(
                [ssh, "-T",
                 "-o", "StrictHostKeyChecking=no",
                 "-o", "ConnectTimeout=8",
                 "-o", "BatchMode=yes",
                 "-o", "ServerAliveInterval=10",
                 "-R", f"80:localhost:{local_port}",
                 "nokey@localhost.run"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
            )
            globals()["_tunnel_proc"] = _tunnel_proc
            for line in _tunnel_proc.stdout:
                if "tunneled with tls termination" in line.lower():
                    for word in line.split():
                        if word.startswith("https://") and ".lhr.life" in word:
                            _result[0] = word.strip()
                            return
        except Exception:
            pass

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    t.join(timeout=12)
    return _result[0]



def _find_interactsh() -> str | None:
    """Return path to interactsh-client binary, or None. Works on Linux/WSL/Windows."""
    import shutil
    import sys
    found = shutil.which("interactsh-client")
    if found:
        return found
    if sys.platform == "win32":
        candidates = [
            os.path.expandvars(r"%USERPROFILE%\go\bin\interactsh-client.exe"),
            os.path.expandvars(r"%GOPATH%\bin\interactsh-client.exe"),
            r"C:\Program Files\interactsh-client\interactsh-client.exe",
        ]
    else:
        candidates = [
            os.path.expanduser("~/go/bin/interactsh-client"),
            "/usr/local/bin/interactsh-client",
            "/usr/bin/interactsh-client",
        ]
    for p in candidates:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def _start_interactsh() -> tuple[str, str] | None:
    """Start interactsh-client and return (oob_url, token) or None."""
    global _interactsh_proc, _interactsh_lines
    binary = _find_interactsh()
    if not binary:
        return None

    if _interactsh_proc and _interactsh_proc.poll() is None:
        _interactsh_proc.terminate()
        try:
            _interactsh_proc.wait(timeout=3)
        except Exception:
            _interactsh_proc.kill()

    _interactsh_lines = []
    _url_found: list[str] = [None]

    def _reader():
        try:
            _interactsh_proc = subprocess.Popen(
                [binary],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
            )
            globals()["_interactsh_proc"] = _interactsh_proc
            for line in _interactsh_proc.stdout:
                line = line.strip()
                _interactsh_lines.append(line)
                for part in line.split():
                    part = part.lstrip("[").rstrip("]").strip(",")
                    if (part.endswith(".oast.fun") or part.endswith(".oast.me")
                            or part.endswith(".oast.site") or part.endswith(".interactsh.com")):
                        if _url_found[0] is None:
                            _url_found[0] = part
        except Exception:
            pass

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    t.join(timeout=10)

    if _url_found[0]:
        token = uuid.uuid4().hex[:12]
        oob_url = f"http://{token}.{_url_found[0]}"
        return oob_url, token
    return None


def _check_interactsh(token: str) -> bool:
    """Return True if any interactsh callback arrived containing our token."""
    return any(token in line for line in _interactsh_lines)



class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        _callbacks.add(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_):
        pass


def _start_lan_server() -> tuple[str, str]:
    """Start a local HTTP server.  Returns (base_url, token)."""
    global _server
    token = uuid.uuid4().hex[:12]
    _server = HTTPServer(("0.0.0.0", 0), _Handler)
    actual_port = _server.server_address[1]
    threading.Thread(target=_server.serve_forever, daemon=True).start()

    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        except Exception:
            ip = "127.0.0.1"

    return f"http://{ip}:{actual_port}", token



_strategy: str = ""
_active_token: str = ""
_fail_reasons: list[str] = []


def start(target_is_local: bool = False) -> tuple[str, str]:
    global _strategy, _active_token, _wh_uuid, _callbacks, _fail_reasons
    _callbacks = set()
    _fail_reasons = []

    if not target_is_local:
        result = _start_webhook_site()
        if result:
            oob_url, token = result
            _wh_uuid = token
            _active_token = token
            _strategy = "webhook.site"
            return oob_url, token
        _fail_reasons.append("webhook.site → 403/blocked")

        base_url, token = _start_lan_server()
        port = int(base_url.split(":")[-1])
        public_url = _start_tunnel(port)
        if public_url:
            _active_token = token
            _strategy = "tunnel"
            return f"{public_url}/{token}", token
        _fail_reasons.append("localhost.run → no tunnel URL in 12s (SSH blocked or slow)")

        result = _start_interactsh()
        if result:
            oob_url, token = result
            _active_token = token
            _strategy = "interactsh"
            return oob_url, token
        binary = _find_interactsh()
        _fail_reasons.append(
            "interactsh → not installed (go install …/interactsh-client@latest)"
            if not binary else
            "interactsh → started but no OOB domain received in 10s"
        )

        _active_token = token
        _strategy = "lan"
        return f"{base_url}/{token}", token

    base_url, token = _start_lan_server()
    _active_token = token
    _strategy = "lan"
    return f"{base_url}/{token}", token


def received(token: str, wait: float = 1.0) -> bool:
    """Return True if any OOB callback arrived for this token."""
    time.sleep(wait)
    if _strategy == "webhook.site":
        return _check_webhook_site(token)
    if _strategy == "interactsh":
        return _check_interactsh(token)
    return f"/{token}" in _callbacks


def stop():
    global _server, _tunnel_proc, _interactsh_proc
    if _server:
        _server.shutdown()
        _server = None
    if _tunnel_proc:
        _tunnel_proc.terminate()
        _tunnel_proc = None
    if _interactsh_proc:
        _interactsh_proc.terminate()
        _interactsh_proc = None
