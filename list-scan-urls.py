#!/usr/bin/env python3
# Consume an OpenAPI spec and output the URLs that ZAP would scan.
# Single input: the spec file. Run AFTER domain verification, as the pre-scan gate.
#   python list-scan-urls.py result/openapi.json
# Self-check:  python list-scan-urls.py --selftest
import sys, json


def base_url(spec):
    """Absolute base URL from the spec, or '' if the host isn't in the spec
    (FastAPI omits it -> host comes from the verified domain at scan time)."""
    if spec.get("servers"):
        u = spec["servers"][0].get("url", "").rstrip("/")
        if u.startswith("http"):
            return u
    if spec.get("host"):  # Swagger 2.0
        scheme = (spec.get("schemes") or ["https"])[0]
        return f"{scheme}://{spec['host']}" + spec.get("basePath", "").rstrip("/")
    return ""


def scan_urls(spec):
    b = base_url(spec)
    return [b + p for p in spec.get("paths", {})]


def selftest():
    assert base_url({"servers": [{"url": "https://api.x.com/v1/"}]}) == "https://api.x.com/v1"
    assert base_url({"host": "x.com", "basePath": "/api", "schemes": ["http"]}) == "http://x.com/api"
    assert base_url({"servers": [{"url": "/"}]}) == ""  # relative -> host unknown
    assert scan_urls({"servers": [{"url": "https://x.com"}], "paths": {"/a": {}, "/b": {}}}) \
        == ["https://x.com/a", "https://x.com/b"]
    print("selftest ok")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--selftest"]:
        selftest(); sys.exit()
    spec = json.load(open(sys.argv[1]))
    urls = scan_urls(spec)
    print(f"{len(urls)} URLs to be scanned:")
    for u in urls:
        print(" ", u)
    if not base_url(spec):
        print("\nnote: spec has no host; the verified domain supplies it at scan time.")
