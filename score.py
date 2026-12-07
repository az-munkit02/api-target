"""Score a ZAP api-scan report against oracle.json -> per-class recall + FP/FN.

Turns the vuln target from a demo into a benchmark: it computes what the scan
caught vs the ground truth, so you can rank scanners/configs by a number.

    ./.venv/bin/python score.py                 # reads result/report.json
    ./.venv/bin/python score.py path/to.json

Match rule: an oracle row is "detected" if the report raised an alert with the
same pluginid on the same URL path. vuln+detected=TP, vuln+miss=FN,
clean+detected=FP (raised on a decoy). Recall is what matters here (depth);
FPs are listed but not weighted.
"""
import json
import sys
from urllib.parse import urlparse

HERE = sys.path[0] or "."


def detected(row, raised):
    return (row["path"], str(row["pluginid"])) in raised


def _selftest():
    """assert-based check: fabricate raised-set, confirm the match rule."""
    raised = {("/user", "40018"), ("/always200", "40018")}  # real hit + decoy hit
    assert detected({"path": "/user", "pluginid": "40018"}, raised)      # -> TP
    assert not detected({"path": "/ping", "pluginid": "90020"}, raised)  # -> FN
    assert detected({"path": "/always200", "pluginid": "40018"}, raised) # -> FP
    print("selftest ok")


if "--selftest" in sys.argv:
    _selftest()
    sys.exit(0)

report_path = sys.argv[1] if len(sys.argv) > 1 else f"{HERE}/result/report.json"
oracle = json.load(open(f"{HERE}/oracle.json"))
report = json.load(open(report_path))

# (path, pluginid) pairs ZAP actually raised
raised = set()
for site in report.get("site", []):
    for alert in site.get("alerts", []):
        pid = str(alert.get("pluginid", ""))
        for inst in alert.get("instances", []):
            path = urlparse(inst.get("uri", "")).path
            raised.add((path, pid))

tp = fn = fp = tn = 0
misses, false_pos = [], []
for row in oracle:
    hit = detected(row, raised)
    if row["verdict"] == "vuln":
        if hit:
            tp += 1
        else:
            fn += 1
            misses.append(row)
    else:  # clean / decoy
        if hit:
            fp += 1
            false_pos.append(row)
        else:
            tn += 1

vuln_total = tp + fn
recall = tp / vuln_total if vuln_total else 0.0

print(f"report:   {report_path}")
print(f"recall:   {tp}/{vuln_total} = {recall:.0%}   (TP={tp} FN={fn} FP={fp} TN={tn})\n")

# recall per difficulty tier — where scanners spread out
print("by difficulty:")
tiers = {}
for row in oracle:
    if row["verdict"] != "vuln":
        continue
    d = row["difficulty"]
    t, n = tiers.get(d, (0, 0))
    tiers[d] = (t + detected(row, raised), n + 1)
for d in ("easy", "medium", "hard"):
    if d in tiers:
        t, n = tiers[d]
        print(f"  {d:7} {t}/{n}")

if misses:
    print("\nMISSED (false negatives):")
    for r in misses:
        print(f"  {r['path']:14} {r['class']} [{r['difficulty']}] (rule {r['pluginid']})")
if false_pos:
    print("\nRAISED ON DECOY (false positives):")
    for r in false_pos:
        print(f"  {r['path']:14} {r['class']} (rule {r['pluginid']})")
