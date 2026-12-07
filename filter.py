"""Reshape a ZAP report for the common demo asks: 'only high+ severity',
'only these vuln types'. Reads the report ZAP already wrote; no re-scan.

    ./.venv/bin/python filter.py --min high              # High only (ZAP caps at High)
    ./.venv/bin/python filter.py --min medium            # Medium and above
    ./.venv/bin/python filter.py --type sql              # name/pluginid contains 'sql'
    ./.venv/bin/python filter.py --min high --type inj   # combine

jq equivalent for --min high:
    jq '.site[].alerts[] | select(.riskcode|tonumber>=3) | .alert' result/report.json
"""
import argparse
import json
import os
import sys

RISK = {"info": 0, "low": 1, "medium": 2, "high": 3}
NAME = {0: "Info", 1: "Low", 2: "Medium", 3: "High"}

ap = argparse.ArgumentParser()
ap.add_argument("--min", choices=RISK, default="info", help="minimum severity")
ap.add_argument("--type", default="", help="substring match on alert name or pluginid")
ap.add_argument("report", nargs="?", default=os.path.join(sys.path[0] or ".", "result", "report.json"))
a = ap.parse_args()

floor = RISK[a.min]
want = a.type.lower()
report = json.load(open(a.report))

rows = []
for site in report.get("site", []):
    for al in site.get("alerts", []):
        risk = int(al.get("riskcode", 0))
        if risk < floor:
            continue
        if want and want not in al.get("alert", "").lower() and want not in str(al.get("pluginid", "")):
            continue
        rows.append((risk, al))

rows.sort(key=lambda x: -x[0])
for risk, al in rows:
    urls = {inst.get("uri", "") for inst in al.get("instances", [])}
    print(f"[{NAME[risk]:6}] {al.get('alert')} (rule {al.get('pluginid')}) x{len(urls)}")
    for u in sorted(urls):
        print(f"          {u}")

print(f"\n{len(rows)} alert type(s) at >= {a.min}" + (f" matching '{a.type}'" if a.type else ""))
