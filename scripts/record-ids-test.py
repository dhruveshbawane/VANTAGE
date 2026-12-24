#!/usr/bin/env python3
"""Check the network IDS after a live test: what the sensor sees, and which alerts it caused. Read-only on the SIEM.

usage: record-ids-test.py --since TIME [--scanner ALIAS] [--siem ALIAS] [--write]
  --scanner   alias of the test machine; default 203.0.113.254, the alias of every address that is not registered
  --siem      alias of the machine that runs Suricata; default 192.0.2.10
PASS       a scheduled alert, visible through Kibana, names the scanner and a target, and its events are stored
FAIL       the test was recorded, but the alert is missing
PARTIAL    no live test event has arrived; tested with invented packets only
"""
import argparse
import collections
import datetime
import importlib.util
import ipaddress
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import kql

def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / f"scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

get, validator = kql.get, load("validate-detections")
EVENTS, DELAY = "logs-suricata.eve-*", datetime.timedelta(minutes=11)

def third_party(pairs, siem):
    """Pairs of two single machines, neither of them the sensor. Multicast and broadcast reach every machine and prove nothing."""
    def single(address):
        ip = ipaddress.ip_address(address)
        return not (ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local or address.endswith(".255"))
    return {p: n for p, n in pairs.items() if siem not in p and all(single(a) for a in p)}

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--since", required=True)
    parser.add_argument("--scanner", default="203.0.113.254")
    parser.add_argument("--siem", default="192.0.2.10")
    parser.add_argument("--write", action="store_true")
    options = parser.parse_args()
    validator.when(options.since)
    post, kibana = load("scan-public-evidence").post, load("deploy-detection-rules").kibana
    now = datetime.datetime.now(datetime.timezone.utc)
    since = {"range": {"@timestamp": {"gte": options.since}}}
    flow = {"term": {"suricata.eve.event_type": "flow"}}
    totals = post(f"{EVENTS}/_search", {"size": 0, "track_total_hits": True, "query": since, "aggs": {"t": {"terms": {"field": "suricata.eve.event_type"}},
        "last": {"max": {"field": "@timestamp"}}}})
    kinds = {b["key"]: b["doc_count"] for b in totals.get("aggregations", {}).get("t", {}).get("buckets", [])}   # empty while no index exists
    reply = post(f"{EVENTS}/_search", {"size": 0, "query": {"bool": {"filter": [since, flow]}}, "aggs": {"s": {"terms": {"field": "source.ip", "size": 50},
        "aggs": {"d": {"terms": {"field": "destination.ip", "size": 50}}, "back": {"filter": {"range": {"destination.packets": {"gt": 0}}}}}}}})
    pairs = collections.Counter()
    for s in reply.get("aggregations", {}).get("s", {}).get("buckets", []):
        for d in s["d"]["buckets"]:
            pairs[(s["key"], d["key"])] += d["doc_count"]
    others = third_party(pairs, options.siem)
    if not kinds:
        visibility = "NOT TESTED: the sensor has stored no event"
    elif others:
        visibility = f"The sensor sees traffic between other machines: {len(others)} pairs that do not include the SIEM"
    else:
        visibility = "LIMITED: only traffic to or from the SIEM was recorded so far"
    rows = []
    for path in sorted((ROOT / "rules/ids").glob("*.json")):
        name, rule = path.stem, json.loads(path.read_text())
        found = dict(validator.search(post, EVENTS, [since, kql.to_dsl(kql.parse(rule["query"]))]))
        # Web requests are sent from the SIEM itself, everything else from the scanner. The endpoints are never the tester.
        testers = {options.scanner, options.siem}
        tests = [e for e in found.values() if get(e, "source.ip") in testers]
        alerts = [(i, a) for i, a in validator.search(post, validator.ALERTS, [{"range": {"kibana.alert.original_time": {"gte": options.since}}}, {"term": {"kibana.alert.rule.rule_id": rule["rule_id"]}}])
                  if get(a, "kibana.alert.rule.execution.type") == "scheduled"]
        mine, keys = [], []
        for alert_id, alert in alerts:
            terms = {t["field"]: t["value"] for t in get(alert, "kibana.alert.threshold_result")["terms"]}
            if terms.get("source.ip") in testers and any(all(str(get(e, f)) == str(v) for f, v in terms.items()) for e in tests):
                mine.append(alert_id)
                targets = sorted({str(get(e, "destination.ip")) for e in tests if get(e, "source.ip") == terms["source.ip"]}) if "destination.ip" not in terms else [terms["destination.ip"]]
                keys.append((terms["source.ip"], f"{len(targets)} machines" if len(targets) > 1 else targets[0], str(terms.get("rule.name", ""))))
        visible = kibana("POST", "/api/detection_engine/signals/search", {"size": 0, "track_total_hits": True, "query": {"ids": {"values": mine}}})["hits"]["total"]["value"] if mine else 0
        last = max((validator.when(get(e, "@timestamp")) for e in tests), default=None)
        result = "PASS" if visible else "PARTIAL" if not tests else "FAIL" if now - last > DELAY else "WAITING"
        rows.append({"rule": rule["name"].removeprefix("VANTAGE "), "test_events": len(tests), "alerts": visible, "source_target": sorted({f"{k[0]} to {k[1]}" for k in keys}), "signatures": sorted({k[2] for k in keys} - {""}),
                     "repeated": len(keys) - len(set(keys)), "other_alerts": len(alerts) - len(mine), "result": result})
    lines = [f"Network IDS since {options.since}.", "", f"- Stored events: {', '.join(f'{n} {k}' for k, n in sorted(kinds.items())) or 'none'}", f"- Visibility: {visibility}", "",
             "| Rule | Test events | Alerts of the test | Source and target | Repeated | Other alerts | Result |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {r['rule']} | {r['test_events']} | {r['alerts']} | {'; '.join(r['source_target']) or '-'} | {r['repeated']} | {r['other_alerts']} | {r['result']} |" for r in rows]
    named = sorted({n for r in rows for n in r["signatures"]})
    lines += ["", "Signatures named in the alerts: " + ("; ".join(named) or "none")]
    lines += ["", "A scan does not show that a target is vulnerable. All addresses are aliases. 203.0.113.254 stands for any address without a registration."]
    print("\n".join(lines))
    if options.write:
        target = ROOT / "docs/validation/runs" / now.strftime("ids-%Y%m%dT%H%M%SZ")
        target.mkdir(parents=True)
        (target / "ids-test.md").write_text("# Network IDS test\n\n" + "\n".join(lines) + "\n")
        (target / "ids-test.json").write_text(json.dumps({"since": options.since, "generated": now.strftime("%Y-%m-%dT%H:%MZ"), "events": kinds, "visibility": visibility, "rules": rows}, indent=2) + "\n")
        print("saved", target.relative_to(ROOT))
    return 0 if all(r["result"] == "PASS" for r in rows) and others else 1

if __name__ == "__main__":
    try:
        code = main()
    except Exception as error:
        print(f"recording failed: {error}", file=sys.stderr)
        code = 2
    raise SystemExit(code)
