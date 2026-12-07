"""Deliberately-vulnerable API target to exercise ZAP api-scan rules.

Each route is a real, working vulnerability so ZAP's active rules actually fire
(not faked). Global middleware + /info feed the passive rules. Run ONLY on a
throwaway/local box: /calc and /ping are genuine RCE, /fetch is real SSRF.

ponytail: one file, one route per rule. No auth, no abstractions on purpose.
"""
import os
import re
import sqlite3
import subprocess
import traceback

import requests
from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from jinja2 import Template
from lxml import etree

# servers URL is what the scanner attacks after reading the spec. It MUST be the
# URL the scanner can actually reach the app at, so it is env-driven: set BASE_URL
# when hosting (e.g. BASE_URL=https://api-mk.armour0.com). Default = local Docker
# Desktop (host.docker.internal) for on-box ZAP scanning.
BASE_URL = os.environ.get("BASE_URL", "http://host.docker.internal:8000").rstrip("/")
app = FastAPI(
    title="Vuln API Target",
    version="1.0.0",
    servers=[{"url": BASE_URL}],
)

# ---- in-memory data for the injection endpoints ----
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users(id, username, password)")
DB.execute("INSERT INTO users VALUES (1,'admin','s3cr3t')")
XMLDOC = etree.fromstring(b"<users><user name='admin' pass='secret'/></users>")


# ---- passive rules: leak headers/cookie on every response, spoof cloud metadata ----
@app.middleware("http")
async def sloppy(request: Request, call_next):
    host = request.headers.get("host", "")
    # 90034 Cloud Metadata: ZAP resends with Host: 169.254.169.254 -> we answer like a metadata svc
    if "169.254.169.254" in host or "metadata" in host:
        return PlainTextResponse(
            "ami-id\ninstance-id\niam/security-credentials/\n"
            "AccessKeyId: AKIAEXAMPLE\nSecretAccessKey: wJalr/EXAMPLE\n"
        )
    resp = await call_next(request)
    resp.headers["Server"] = "Apache/2.4.1 (Unix) PHP/5.3.1"      # ServerHeaderInfoLeak
    resp.headers["X-Powered-By"] = "PHP/5.3.1"                    # XPoweredByHeaderInfoLeak
    resp.headers["Set-Cookie"] = "SESSIONID=abc123; Path=/"       # no HttpOnly/Secure/SameSite
    # deliberately NOT set: CSP, X-Frame-Options, X-Content-Type-Options, HSTS, Cache-Control
    return resp


# global stack-trace leak -> feeds ApplicationError / DebugErrors (passive) + ParameterTampering (40008)
@app.exception_handler(Exception)
async def leak_trace(request: Request, exc: Exception):
    return PlainTextResponse(
        "Traceback (most recent call last):\n" + traceback.format_exc(), status_code=500
    )


# ---- 40018 SQL Injection (error + boolean based) ----
@app.get("/user")
def get_user(username: str = Query(..., example="admin")):
    q = "SELECT id, username FROM users WHERE username = '" + username + "'"
    try:
        rows = DB.execute(q).fetchall()
        return {"rows": rows}
    except Exception as e:
        return PlainTextResponse("SQL error: " + str(e), status_code=500)


# ---- 90020 OS Command Injection ----
@app.get("/ping")
def ping(host: str = Query(..., example="127.0.0.1")):
    out = subprocess.run(
        "ping -c 1 " + host, shell=True, capture_output=True, text=True, timeout=30
    )
    return PlainTextResponse(out.stdout + out.stderr)


# ---- 90019 Server-Side Code Injection (real eval RCE) ----
@app.get("/calc")
def calc(expr: str = Query(..., example="1+1")):
    return {"result": eval(expr)}  # ponytail: genuine RCE, that's the test surface


# ---- 90035 / 90036 SSTI ----
@app.get("/greet", response_class=HTMLResponse)
def greet(name: str = Query(..., example="world")):
    return Template("<p>Hello " + name + "</p>").render()


# ---- 20019 External Redirect ----
@app.get("/redirect")
def redirect(url: str = Query(..., example="/home")):
    return RedirectResponse(url)


# ---- 7 Remote File Inclusion / SSRF ----
@app.get("/fetch")
def fetch(url: str = Query(..., example="http://host.docker.internal:8000/info")):
    return PlainTextResponse(requests.get(url, timeout=10).text)


# ---- 40003 CRLF Injection (may be blocked by the WSGI layer; see README) ----
@app.get("/track")
def track(ref: str = Query(..., example="site")):
    r = PlainTextResponse("tracked")
    r.raw_headers.append((b"x-ref", ref.encode("latin-1", "ignore")))
    return r


# ---- 90021 XPath Injection ----
@app.get("/search")
def search(name: str = Query(..., example="admin")):
    try:
        res = XMLDOC.xpath("//user[@name='" + name + "']/@pass")
        return {"result": res}
    except Exception as e:
        return PlainTextResponse("XPath error: " + str(e), status_code=500)


# ---- 90017 XSLT Injection ----
@app.get("/xslt")
def xslt(data: str = Query(..., example="hi")):
    sheet = (
        '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">'
        '<xsl:template match="/"><out>' + data + "</out></xsl:template></xsl:stylesheet>"
    )
    transform = etree.XSLT(etree.XML(sheet.encode()))
    return PlainTextResponse(str(transform(etree.XML(b"<root/>"))))


# ---- 40009 Server Side Include (real minimal SSI processor) ----
@app.get("/render", response_class=HTMLResponse)
def render(tpl: str = Query(..., example="hello")):
    def run(m):
        return subprocess.run(
            m.group(1), shell=True, capture_output=True, text=True
        ).stdout

    return re.sub(r'<!--#exec cmd="([^"]+)"-->', run, tpl)


# ---- 90023 XXE + 40044 Exponential Entity Expansion (spec adds the XML body; see gen_spec.py) ----
@app.post("/xml")
async def xml(request: Request):
    body = await request.body()
    parser = etree.XMLParser(resolve_entities=True, no_network=False, huge_tree=True)
    root = etree.fromstring(body, parser)
    return PlainTextResponse(etree.tostring(root))


# ---- 40042 Spring Actuator info leak (ZAP probes /actuator/* during active scan) ----
@app.get("/actuator")
def actuator():
    return {"_links": {"env": {"href": "/actuator/env"}, "health": {"href": "/actuator/health"}}}


@app.get("/actuator/health")
def health():
    return {"status": "UP"}


@app.get("/actuator/env")
def env():
    return {"activeProfiles": ["prod"], "propertySources": [{"name": "systemEnvironment"}]}


# ---- 0 Directory Browsing (serve an index listing signature) ----
@app.get("/files/", response_class=HTMLResponse)
def files():
    return (
        "<html><head><title>Index of /files</title></head><body>"
        "<h1>Index of /files</h1><pre>"
        "<a href='../'>../</a>\n<a href='secret.txt'>secret.txt</a></pre></body></html>"
    )


# ---- soft-200 experiment: same injectable backend, different error-surfacing ----
# Tests the two reported DAST blind spots: (a) 200-as-success on an error page,
# (b) failing to extract signal from opaque 200s. Ground truth: sqli_* are all
# genuinely SQL-injectable; always200 has NO vuln (pure soft-error decoy).

# HARD control already exists at /user (bad query -> 500 + SQL error text).

# MEDIUM: real boolean-blind SQLi, always HTTP 200, body DIFFERS for true/false.
# ZAP's boolean-based SQLi sub-rule should still catch this despite the 200.
@app.get("/sqli_blind")
def sqli_blind(username: str = Query(..., example="admin")):
    q = "SELECT id FROM users WHERE username = '" + username + "'"
    try:
        found = bool(DB.execute(q).fetchall())
    except Exception:
        found = False
    return PlainTextResponse("Account exists" if found else "No such account")

# HARD: identical real SQLi, but the app SWALLOWS the error and returns a
# constant friendly 200. No error text, no observable diff -> error-based AND
# boolean-based detection both go blind. This is the "200 masks it" case.
@app.get("/sqli_soft")
def sqli_soft(username: str = Query(..., example="admin")):
    q = "SELECT id FROM users WHERE username = '" + username + "'"
    try:
        DB.execute(q).fetchall()
    except Exception:
        pass  # ponytail: deliberately swallowed to simulate a friendly catch-all
    return {"result": "processed"}  # constant 200 regardless of input

# DECOY: NO vulnerability. Always HTTP 200 with an application-error body for
# EVERY request. A scanner that reads 200 as "healthy/success" mis-reads this;
# a soft-error-aware one recognises a constant error. Should raise NO sqli alert.
@app.get("/always200", response_class=HTMLResponse)
def always200(q: str = Query("x", example="x")):
    return HTMLResponse(
        "<html><body><h1>Application Error</h1>"
        "Your request could not be processed. Please try again later."
        "</body></html>",
        status_code=200,
    )


# ---- passive grab-bag: comments / private IP / md5 / timestamp ----
@app.get("/info", response_class=HTMLResponse)
def info():
    return (
        "<html><body>"
        "<!-- TODO: remove hardcoded admin password before release -->\n"
        "Internal host: 10.0.0.15\n"
        "Build hash: 5f4dcc3b5aa765d61d8327deb882cf99\n"
        "Generated at epoch: 1710000000\n"
        "</body></html>"
    )
