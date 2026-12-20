"""
Deliberately vulnerable Flask app for testing AmISafe 2026 scanners — full coverage.
Run: python3 vuln_testbed.py
"""
import os
import sqlite3
import subprocess
import time
import urllib.request

from flask import Flask, redirect, render_template_string, request

app = Flask(__name__)

conn = sqlite3.connect(":memory:", check_same_thread=False)
conn.execute("CREATE TABLE users (id INTEGER, name TEXT, email TEXT)")
conn.execute("INSERT INTO users VALUES (1,'Alice','alice@example.com')")
conn.execute("INSERT INTO users VALUES (2,'Bob','bob@example.com')")
conn.execute("CREATE TABLE comments (id INTEGER, body TEXT)")
conn.execute("INSERT INTO comments VALUES (1,'Hello world')")
conn.commit()

HOME = """
<h1>AmISafe 2026 — Vulnerable Testbed</h1>
<h3>GET endpoints</h3>
<ul>
  <li><a href="/sqli?id=1">/sqli?id=1</a> — error-based SQLi</li>
  <li><a href="/sqli_blind?id=1">/sqli_blind?id=1</a> — time-based blind SQLi</li>
  <li><a href="/xss?q=hello">/xss?q=hello</a> — reflected XSS</li>
  <li><a href="/lfi?file=readme.txt">/lfi?file=readme.txt</a> — LFI / path traversal</li>
  <li><a href="/ssti?name=world">/ssti?name=world</a> — SSTI (Jinja2)</li>
  <li><a href="/ssrf?url=http://example.com">/ssrf?url=http://example.com</a> — SSRF (server fetches URL)</li>
  <li><a href="/cmdi?cmd=localhost">/cmdi?cmd=localhost</a> — CMDi (ping injection)</li>
  <li><a href="/open_redirect?next=http://example.com">/open_redirect</a> — open redirect</li>
</ul>
<h3>POST endpoints (Phase 12)</h3>
<ul>
  <li><a href="/forms">/forms</a> — login form (SQLi + XSS via POST)</li>
  <li><a href="/search_form">/search_form</a> — search form (XSS via POST)</li>
</ul>
<h3>Control (safe)</h3>
<ul>
  <li><a href="/safe?id=1">/safe?id=1</a> — parameterized SQL, escaped output</li>
</ul>
"""

# ── GET: Error-based SQLi ─────────────────────────────────────────────────────
@app.route("/sqli")
def sqli():
    uid = request.args.get("id", "1")
    try:
        cur = conn.execute(f"SELECT id, name, email FROM users WHERE id = {uid}")
        rows = cur.fetchall()
        result = "<br>".join(str(r) for r in rows) or "No results."
    except Exception as e:
        result = f"You have an error in your SQL syntax: {e}"
    return f"<pre>Query: SELECT * FROM users WHERE id = {uid}\n\n{result}</pre>"


# ── GET: Time-based blind SQLi ────────────────────────────────────────────────
@app.route("/sqli_blind")
def sqli_blind():
    uid = request.args.get("id", "1")
    # Simulate: if payload contains SLEEP(N), actually sleep N seconds
    import re
    m = re.search(r'SLEEP\((\d+)\)', uid, re.I)
    if m:
        time.sleep(min(int(m.group(1)), 10))
    try:
        cur = conn.execute(f"SELECT id FROM users WHERE id = {uid.split('--')[0].split('#')[0]}")
        rows = cur.fetchall()
        result = "1 row" if rows else "0 rows"
    except Exception:
        result = "0 rows"
    return f"<p>Result: {result}</p>"


# ── GET: Reflected XSS ────────────────────────────────────────────────────────
@app.route("/xss")
def xss():
    q = request.args.get("q", "")
    return f"<h2>Search: {q}</h2><p>No results.</p>"


# ── GET: LFI / path traversal ────────────────────────────────────────────────
@app.route("/lfi")
def lfi():
    fname = request.args.get("file", "readme.txt")
    try:
        with open(fname, "r") as f:
            content = f.read(2000)
    except FileNotFoundError:
        content = f"File not found: {fname}"
    except PermissionError:
        content = f"Permission denied: {fname}"
    except Exception as e:
        content = str(e)
    return f"<pre>{content}</pre>"


# ── GET: SSTI ─────────────────────────────────────────────────────────────────
@app.route("/ssti")
def ssti():
    name = request.args.get("name", "world")
    return render_template_string(f"<h2>Hello, {name}!</h2>")


# ── GET: SSRF (server actually fetches the URL) ───────────────────────────────
@app.route("/ssrf")
def ssrf():
    url = request.args.get("url", "")
    if not url:
        return "Provide ?url=http://..."
    try:
        with urllib.request.urlopen(url, timeout=4) as r:
            body = r.read(1024).decode("utf-8", errors="ignore")
        return f"<pre>Fetched {url}:\n\n{body}</pre>"
    except Exception as e:
        return f"<pre>Error: {e}</pre>"


# ── GET: CMDi ────────────────────────────────────────────────────────────────
@app.route("/cmdi")
def cmdi():
    host = request.args.get("cmd", "localhost")
    full_cmd = f"ping -c1 {host}"
    try:
        out = subprocess.check_output(full_cmd, shell=True,
                                      stderr=subprocess.STDOUT, timeout=5).decode()
    except subprocess.CalledProcessError as e:
        out = e.output.decode() if e.output else str(e)
    except Exception as e:
        out = str(e)
    return f"<pre>$ {full_cmd}\n{out}</pre>"


@app.route("/cmdi_form", methods=["GET", "POST"])
def cmdi_form():
    out = ""
    if request.method == "POST":
        host = request.form.get("host", "localhost")
        full_cmd = f"ping -c1 {host}"
        try:
            out = subprocess.check_output(full_cmd, shell=True,
                                          stderr=subprocess.STDOUT, timeout=5).decode()
        except subprocess.CalledProcessError as e:
            out = e.output.decode() if e.output else str(e)
        except Exception as e:
            out = str(e)
    return f"""
    <h2>Ping a host</h2>
    <form method="POST">
      <input name="host" placeholder="hostname" value="localhost"><br>
      <input type="submit" name="Submit" value="Submit">
    </form>
    <pre>{out}</pre>
    """


# ── GET: Open redirect ───────────────────────────────────────────────────────
@app.route("/open_redirect")
def open_redirect():
    dest = request.args.get("next", "/")
    return redirect(dest)


# ── POST: Login form (SQLi + XSS) ────────────────────────────────────────────
@app.route("/forms", methods=["GET", "POST"])
def forms():
    result = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        try:
            cur = conn.execute(
                f"SELECT id, name FROM users WHERE name = '{username}' AND email = '{password}'"
            )
            rows = cur.fetchall()
            result = f"<p>Login result: {rows or 'No match'}</p>"
        except Exception as e:
            result = f"<p>SQL error: You have an error in your SQL syntax: {e}</p>"
    return f"""
    <h2>Login</h2>
    <form method="POST">
      <input name="username" placeholder="Username" value=""><br>
      <input name="password" placeholder="Password" type="text"><br>
      <button type="submit">Login</button>
    </form>
    {result}
    """


# ── POST: Search form (XSS) ───────────────────────────────────────────────────
@app.route("/search_form", methods=["GET", "POST"])
def search_form():
    result = ""
    if request.method == "POST":
        q = request.form.get("q", "")
        result = f"<p>Results for: {q}</p>"
    return f"""
    <h2>Search</h2>
    <form method="POST">
      <input name="q" placeholder="Search..."><br>
      <button type="submit">Search</button>
    </form>
    {result}
    """


# ── GET: Safe control ─────────────────────────────────────────────────────────
@app.route("/safe")
def safe():
    import html
    uid = request.args.get("id", "1")
    try:
        cur = conn.execute("SELECT id, name FROM users WHERE id = ?", (uid,))
        rows = cur.fetchall()
        result = html.escape(str(rows))
    except Exception as e:
        result = html.escape(str(e))
    return f"<pre>{result}</pre>"


# ── Mock IMDS (for SSRF detection testing) ───────────────────────────────────
@app.route("/mock_imds/latest/meta-data/instance-id")
@app.route("/mock_imds/latest/meta-data/iam/security-credentials")
@app.route("/mock_imds/<path:p>")
def mock_imds(p=""):
    return "ami-id: ami-0abc1234\ninstance-id: i-deadbeef\niam/security-credentials: MyRole"


# ── SSRF that can reach mock IMDS ─────────────────────────────────────────────
@app.route("/ssrf_internal")
def ssrf_internal():
    url = request.args.get("url", "")
    if not url:
        return "Provide ?url=http://..."
    # Replace real IMDS host with our mock so it's testable in WSL
    url_test = url.replace("169.254.169.254", "127.0.0.1:5000/mock_imds") \
                   .replace("metadata.google.internal", "127.0.0.1:5000/mock_imds")
    try:
        with urllib.request.urlopen(url_test, timeout=3) as r:
            body = r.read(512).decode("utf-8", errors="ignore")
        return f"<pre>{body}</pre>"
    except Exception as e:
        return f"<pre>Error: {e}</pre>"


# ── Echo-only endpoint (NOT vulnerable to SSRF — just reflects the URL) ──────
# Used to verify the scanner does NOT false-positive on response-change alone.
@app.route("/echo_url")
def echo_url():
    url = request.args.get("url", "")
    return f"<pre>You requested: {url}</pre>"  # reflects URL but never fetches it


if __name__ == "__main__":
    print("\n  Vulnerable testbed: http://localhost:5000")
    print("  Endpoints: /sqli /sqli_blind /xss /lfi /ssti /ssrf /cmdi /forms /search_form /safe\n")
    # This app has a real command-injection hole on purpose. Never expose it to a network.
    # Loopback only by default; set TESTBED_HOST yourself if you really need otherwise.
    app.run(host=os.environ.get("TESTBED_HOST", "127.0.0.1"), port=5000, debug=False)
