# api-target — vulnerable API to exercise ZAP api-scan rules

Deliberately vulnerable FastAPI app. Input to ZAP is **only** the OpenAPI spec
**file** (`result/openapi.json`), never a crawl. Each active rule maps to one route.

## For an API-scan platform (spec-file input)

1. Host it: `BASE_URL=https://target.example.com ./setup.sh`. This runs the app
   (Docker if present, else a local venv) and rewrites the spec's `servers:` URL
   to `BASE_URL` so the scanner hits the right host. For a quick local test just
   run `./setup.sh` (serves on `:8000`, spec -> `http://localhost:8000`).
2. Hand the scanner the spec file `result/openapi.json` (OpenAPI 3) as its input.
3. A committed sample run is in `result/report.{json,html,md}` so the expected
   output is visible without re-scanning.

Expected severity spread (ZAP caps at High — it never emits Critical):

| Severity | Rule types | Examples |
|----------|-----------:|----------|
| High | 7 | SQLi, OS command injection, RFI/SSRF, SSTI, external redirect, cloud metadata |
| Medium | 4 | XSLT injection, directory browsing, missing CSP, missing anti-clickjacking |
| Low | 15 | cookie flags, server/version leaks, full-path disclosure, private IP |
| Informational | 10 | suspicious comments, sensitive info in URL, Sec-Fetch headers, cacheable content |

## Run the app (standalone)

```bash
./run.sh                                   # creates .venv, installs deps, serves on :8000
# or, by hand:
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
./.venv/bin/python -m uvicorn app:app --host 0.0.0.0 --port 8000
```

App is then at <http://localhost:8000>; interactive docs at <http://localhost:8000/docs>,
spec at <http://localhost:8000/openapi.json>. Ctrl-C to stop.

> macOS Homebrew Python is externally-managed, so a plain `pip install` fails —
> that's why the scripts use a local `.venv`. Docker alternative:
> `docker build -t vuln-api . && docker run -p 8000:8000 vuln-api`

## Run a scan

```bash
python3 test_vuln.py   # optional: confirm the vulns actually fire
./scan.sh              # restarts the app, gen spec, runs ZAP, writes result/report.*
./scan.sh              # add -S inside for baseline (passive-only) mode
```

`scan.sh` is self-contained: it restarts the app fresh on :8000 before every scan
(clean in-memory state), then runs ZAP. You do NOT need `run.sh` first.

## Prove each vuln is real (exploit ledger)

```bash
./.venv/bin/python test_vuln.py       # writes result/exploit-proof.json
```

Boots the app in a thread and fires a **real PoC** at every route, asserting the
sensitive outcome (leaked password, `/etc/passwd`, live `uid=` RCE, XXE file
read, SSRF hit on a throwaway internal server), tagged with CWE. This is the
receipt that a demo claim ("this API is SQL-injectable") is genuine, not just
sketchy-looking code. Exit 0 = all proved; a regression exits nonzero.
`/sqli_soft` is honestly marked `BY-CONSTRUCTION` — injectable but no black-box
oracle (the designed blind spot). Payloads are canonical per-CWE techniques,
verified by execution, not external article URLs.

## Filter the report (demo asks)

```bash
./.venv/bin/python filter.py --min high        # 'only critical & high' (ZAP caps at High)
./.venv/bin/python filter.py --type sql        # only one vuln type
```

Reshapes the report ZAP already wrote — no re-scan. `riskcode` 3=High 2=Med
1=Low 0=Info.

## Score the scan (benchmark)

```bash
./.venv/bin/python score.py           # diffs result/report.json against oracle.json
```

`oracle.json` is the ground truth: one row per route with `{class, pluginid,
verdict, difficulty}`. `score.py` prints per-class recall, a difficulty
breakdown (easy/medium/hard — where scanners spread out), and the exact misses.
That turns a run into a comparable number. Recall is what we track (depth); FPs
on decoy routes are listed but not weighted. Add a route to the target → add its
oracle row. `python3 score.py --selftest` checks the match logic.

Reports land in `result/`. `scan.sh` uses the official `ghcr.io/zaproxy/zaproxy:stable`
image; the spec's `servers` URL is `host.docker.internal:8000` so ZAP-in-docker
reaches the host app (macOS/Windows Docker Desktop). On Linux add
`--add-host=host.docker.internal:host-gateway` to the `docker run` in `scan.sh`.

> Genuine RCE/SSRF (`/calc`, `/ping`, `/render`, `/fetch`). Run on a throwaway box only.

## Active rules → endpoint (fire only WITHOUT `-S`)

| ID | Rule | Route |
|----|------|-------|
| 40018 | SQL Injection | `/user?username=` |
| 90020 | OS Command Injection | `/ping?host=` |
| 90019 | Server-Side Code Injection | `/calc?expr=` |
| 90035/90036 | SSTI / Blind SSTI | `/greet?name=` |
| 90023 | XXE | `POST /xml` (XML body) |
| 40044 | Exponential Entity Expansion | `POST /xml` |
| 20019 | External Redirect | `/redirect?url=` |
| 7 | Remote File Inclusion | `/fetch?url=` |
| 40003 | CRLF Injection | `/track?ref=` |
| 90021 | XPath Injection | `/search?name=` |
| 90017 | XSLT Injection | `/xslt?data=` |
| 40009 | Server Side Include | `/render?tpl=` |
| 40042 | Spring Actuator leak | `/actuator/*` |
| 0 | Directory Browsing | `/files/` |
| 40008 | Parameter Tampering | any route (global stack-trace leak) |

Passive rules (fire in **both** modes) come from the global sloppy headers +
insecure cookie + `/info` (private IP, md5, suspicious comment, timestamp).

## Known not-firing (by design)

- **30001/30002/30003** buffer overflow / format string / integer overflow — detect
  native C/C++ crashes; a Python app won't trigger them.
- **90026/90029** SOAP action spoofing / SOAP XML injection — need a real SOAP/WSDL service.
- **90025** Expression Language injection — realistically Java-only.
- **90036** blind SSTI and **40003** CRLF are best-effort: the blind time payloads and
  header-newline injection may be swallowed by Jinja/Starlette. Check the report.

`-S` = passive-only (safe/baseline). Without `-S` = active + passive. See
`../zaproxy/docker/zap-api-scan.py:509` and `../zaproxy/docker/policies/API-Minimal.policy`.
