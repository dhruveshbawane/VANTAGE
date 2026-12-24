#!/usr/bin/env python3
"""Compare the detection rules in Kibana with the files, and their fields with the stored mappings. Read-only.

usage: audit-live-rules.py     exit code 1 if a rule differs, does not run on schedule, or uses a field that has a wrong type
Fields of a source that has not sent anything yet (IIS, network IDS) are listed, not failed.
"""
import datetime
import importlib.util
import json
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / f"scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

kibana, post = load("deploy-detection-rules").kibana, load("scan-public-evidence").post
info = yaml.safe_load((ROOT / "ops/campaign/scenarios.yaml").read_text())["rules"]
live = {r["rule_id"]: r for r in kibana("GET", "/api/detection_engine/rules/_find?per_page=500")["data"]}
files = {p: json.loads(p.read_text()) for f in ("elastic", "exploitation", "ids") for p in sorted((ROOT / "rules" / f).glob("*.json"))}
retired = {json.loads(p.read_text())["rule_id"]: p.stem for p in (ROOT / "rules/retired").glob("*.json")}
names = {f.strip() for i in info.values() for f in i["fields"].split(",")}
for rule in files.values():
    names |= set(re.findall(r"\b([a-z_]+(?:\.[A-Za-z_]+)+)\s*(?::|==|in\b|!=|like)", rule["query"])) | {t for t in rule.get("threshold", {}).get("field", [])}
caps = post("logs-*/_field_caps?ignore_unavailable=true&include_empty_fields=false&fields=" + ",".join(sorted(names)), {"index_filter": {"range": {"@timestamp": {"gte": "2026-12-20"}}}})["fields"]
now, bad, waiting = datetime.datetime.now(datetime.timezone.utc), 0, {}
squeeze = lambda q: re.sub(r"\s+", " ", q or "").strip()
for path, rule in files.items():
    found, wrong = live.get(rule["rule_id"]), []
    if not found:
        print(f"FAIL {path.stem}: not in Kibana")
        bad += 1
        continue
    for key in ("name", "severity", "type", "interval", "from", "language", "index"):
        if rule.get(key) != found.get(key):
            wrong.append(f"{key} is {found.get(key)}, file says {rule.get(key)}")
    if squeeze(rule["query"]) != squeeze(found["query"]):
        wrong.append("the query differs")
    if rule.get("threshold") and {k: rule["threshold"].get(k) for k in ("field", "value")} != {k: found["threshold"].get(k) for k in ("field", "value")}:
        wrong.append("the threshold differs")
    if not found["enabled"]:
        wrong.append("switched off")
    last = (found.get("execution_summary") or {}).get("last_execution") or {}
    age = (now - datetime.datetime.fromisoformat(last["date"].replace("Z", "+00:00"))).total_seconds() if last.get("date") else 10**9
    if last.get("status") != "succeeded" or age > 660:
        wrong.append(f"last run {age / 60:.0f} minutes ago: {last.get('status')}")
    used = set(re.findall(r"\b([a-z_]+(?:\.[A-Za-z_]+)+)\s*(?::|==|in\b|!=|like)", rule["query"])) | set(rule.get("threshold", {}).get("field", [])) | {f.strip() for f in info[path.stem]["fields"].split(",")}
    for field in sorted(used):
        if field not in caps:
            waiting.setdefault(field, []).append(path.stem)
        elif not all(c["searchable"] for c in caps[field].values()) or (field in rule.get("threshold", {}).get("field", []) and not all(c["aggregatable"] for c in caps[field].values())):
            wrong.append(f"field {field} cannot be searched or grouped: {list(caps[field])}")
    if wrong:
        bad += 1
        print(f"FAIL {path.stem}: " + "; ".join(wrong))
for rule_id, stem in retired.items():
    if live.get(rule_id, {}).get("enabled"):
        bad += 1
        print(f"FAIL {stem}: retired, but still switched on")
extra = [r["name"] for i, r in live.items() if i not in {f["rule_id"] for f in files.values()} and i not in retired]
for field, stems in sorted(waiting.items()):
    print(f"no data yet: {field} ({len(stems)} rules: {', '.join(stems[:3])}{', ...' if len(stems) > 3 else ''})")
print(f"live rules checked: {len(files) - bad} of {len(files)} equal their file, are switched on and ran on schedule; other rules in Kibana: {len(extra)}; retired and switched off: {sum(i in live and not live[i]["enabled"] for i in retired)}")
sys.exit(1 if bad else 0)
