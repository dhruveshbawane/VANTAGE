#!/usr/bin/env python3
"""Measure what is stored for every rule: matching events, hosts, scheduled alerts, and how late events arrive. Read-only on the SIEM.

usage: measure-rule-telemetry.py [--write]     --write saves rules/telemetry-snapshot.json (counts and aliases only)
A match is a stored event that the rule's own query finds. It says nothing about the reason for the event.
"""
import concurrent.futures
import datetime
import importlib.util
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import kql

SINCE = "2026-12-20T00:00:00Z"                                          # every host name has an alias since then
ALIAS = re.compile(r"^(ENDPOINT|AD-SERVER|FLEET-SERVER|SIEM)-\d+$")
spec = importlib.util.spec_from_file_location("scanner", ROOT / "scripts/scan-public-evidence.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)
post, since = scanner.post, {"range": {"@timestamp": {"gte": SINCE}}}

def measure(path):
    rule = json.loads(path.read_text())
    if rule["type"] == "eql":
        hits = post("logs-*/_eql/search?ignore_unavailable=true", {"query": rule["query"], "size": 1000, "filter": since})["hits"]
        events = [e["_source"] for e in hits.get("events") or [e for s in hits.get("sequences", []) for e in s["events"]]]
        count, hosts = len(events), {kql.get(e, "host.name") for e in events}
    else:
        reply = post("logs-*/_search", {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [since, kql.to_dsl(kql.parse(rule["query"]))]}}, "aggs": {"h": {"terms": {"field": "host.name", "size": 20}}}})
        count, hosts = reply["hits"]["total"]["value"], {b["key"] for b in reply["aggregations"]["h"]["buckets"]}
    alerts = post(".alerts-security.alerts-default/_search", {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [{"term": {"kibana.alert.rule.rule_id": rule["rule_id"]}}, {"term": {"kibana.alert.rule.execution.type": "scheduled"}}, {"range": {"kibana.alert.original_time": {"gte": SINCE}}}]}}})["hits"]["total"]["value"]
    return path.stem, {"events": count, "hosts": sorted(h for h in hosts if h and ALIAS.match(h)), "scheduled_alerts": alerts}

def delays():
    """Seconds from the event to its arrival, last hour (a longer time would include the backlog of machines that were off). A rule looks back 6 minutes every 5 minutes, so an event may be 60 seconds late."""
    reply = post("logs-*/_search", {"size": 0, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-1h"}}}, {"exists": {"field": "event.ingested"}}]}},
        "runtime_mappings": {"late": {"type": "double", "script": "if (doc['event.ingested'].size() > 0) emit((doc['event.ingested'].value.toInstant().toEpochMilli() - doc['@timestamp'].value.toInstant().toEpochMilli()) / 1000.0)"}},
        "aggs": {"d": {"terms": {"field": "data_stream.dataset", "size": 40}, "aggs": {"p": {"percentiles": {"field": "late", "percents": [50, 95, 99]}}, "slow": {"filter": {"range": {"late": {"gt": 60}}}}}}}})
    return {b["key"]: {"events": b["doc_count"], **{f"p{int(float(k))}": round(v or 0, 1) for k, v in b["p"]["values"].items()}, "over_60_seconds": b["slow"]["doc_count"]}
            for b in reply["aggregations"]["d"]["buckets"] if not b["key"].startswith(("elastic_agent", "fleet_server"))}

files = [p for f in ("elastic", "exploitation", "ids") for p in sorted((ROOT / "rules" / f).glob("*.json"))]
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    late, rules = pool.submit(delays), dict(pool.map(measure, files))
    snapshot = {"measured": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "since": SINCE, "rules": rules, "arrival_delay_seconds_last_hour": late.result()}
for name, r in rules.items():
    print(f"{r['events']:>7} events {r['scheduled_alerts']:>4} alerts  {name}  {', '.join(r['hosts'])}")
print(json.dumps(snapshot["arrival_delay_seconds_last_hour"], indent=0).replace("\n", " ").replace("}, ", "}\n"))
if "--write" in sys.argv[1:]:
    (ROOT / "rules/telemetry-snapshot.json").write_text(json.dumps(snapshot, indent=1) + "\n")
    print("saved rules/telemetry-snapshot.json")
