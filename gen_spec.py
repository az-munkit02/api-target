"""Dump the FastAPI OpenAPI spec to result/openapi.json — the ONLY input ZAP uses.

FastAPI auto-generates every query param; we only hand-patch the /xml requestBody
because it's a raw XML body FastAPI can't express, and ZAP needs to see an
application/xml body to inject XXE / entity-expansion payloads.
"""
import json
import os

from app import app

spec = app.openapi()

spec["paths"]["/xml"]["post"]["requestBody"] = {
    "required": True,
    "content": {
        "application/xml": {
            "schema": {"type": "string"},
            "example": "<?xml version='1.0'?><root>test</root>",
        }
    },
}

out = os.path.join(os.path.dirname(__file__), "result", "openapi.json")
with open(out, "w") as f:
    json.dump(spec, f, indent=2)
print("wrote", out, "-", len(spec["paths"]), "paths")
