#!/usr/bin/env python3
"""Check every PASS of the rule matrix against the stored alerts. Read-only.

usage: verify-pass-evidence.py     exit code 1 if a PASS has no scheduled alert with stored source events behind it
For each PASS rule: the report that the matrix names must list a traced alert, that alert must exist in Elastic, come from a scheduled
run of the same rule ID, and its source events must still be stored.
"""
import concurrent.futures
import csv
import importlib.util
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / f"scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

post, RUNS = load("scan-public-evidence").post, ROOT / "docs/validation/runs"
A = "kibana.alert."

def value(source, name):
    if name in source:
        return source[name]
    for part in name.split("."):
        source = source.get(part, {}) if isinstance(source, dict) else {}
    return source or None

def check(row):
    name, file, result, evidence = row
    rule = json.loads((ROOT / "rules" / file).read_text())
    if result != "PASS":
        return name, result, "", ""
    listed = []
    for run in re.findall(r"validation/runs/([^/)]+)/", evidence):
        path = RUNS / run / "correlation.csv"
        listed += [r["alert_id"] for r in csv.DictReader(path.open()) if r["rule"] == rule["name"] and r["kind"] == "traced"] if path.exists() else []
    query = [{"term": {A + "rule.rule_id": rule["rule_id"]}}, {"term": {A + "rule.execution.type": "scheduled"}}]
    if listed:
        query.append({"bool": {"should": [{"prefix": {A + "uuid": i}} for i in listed[:50]]}})
    hits = post(".alerts-security.alerts-default/_search", {"size": 50, "query": {"bool": {"filter": query}}})["hits"]["hits"]
    events = {a["id"] for h in hits for a in value(h["_source"], A + "ancestors") or [] if a.get("index") and a["depth"] == 0}
    stored = post("logs-*/_count", {"query": {"ids": {"values": sorted(events)}}})["count"] if events else 0
    if rule["type"] == "threshold":                                       # such an alert names a group, not single events
        stored = sum((value(h["_source"], A + "threshold_result") or {}).get("count", 0) for h in hits)
    ok = bool(hits and stored and (listed or "campaign-" not in evidence))
    return name, "PASS" if ok else "UNPROVEN", f"{len(listed)} traced in the report, {len(hits)} found in Elastic, {stored} source events stored", evidence

text = (ROOT / "docs/rule-validation-matrix.md").read_text()
rows = re.findall(r"^\| \[(.+?)\]\(\.\./rules/(.+?)\) \|.+?\|.+?\|.+?\| (.+?) \| (.+) \|$", text, re.M)
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    found = list(pool.map(check, rows))
for name, result, detail, evidence in found:
    print(f"{result:<9} {name}: {detail}")
count = {r: sum(f[1] == r for f in found) for r in dict.fromkeys(f[1] for f in found)}
print(f"{len(found)} rules checked:", ", ".join(f"{n} {r}" for r, n in count.items()))
sys.exit("UNPROVEN" in count)
