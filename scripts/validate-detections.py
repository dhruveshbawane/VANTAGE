#!/usr/bin/env python3
"""Work out the validation status of every rule from stored evidence. Read-only on Elasticsearch; runs no rule.

usage: validate-detections.py [--since TIME] [--current] [--write]
  --since TIME   ignore alerts and test events before TIME (UTC, for example 2026-01-31T12:00:00Z)
  --current      count only alerts raised by the logic in rules/elastic; older rule versions prove nothing about it
  --write        save the result in a new folder under docs/validation/runs/ (counts and aliases only);
                 earlier evidence is never overwritten

For each alert from a scheduled run, the tool finds the source events, checks that they match the query the alert
was raised with, and checks that they come from a controlled test described in rules/validation-tests.json.
Alerts from manual runs are never counted as evidence.

VALIDATED      at least one alert traced to a controlled test, and no controlled test event was missed
PARTIAL        traced alerts exist, but some test events raised no alert
NOT ATTRIBUTED alerts exist, but none can be traced to a controlled test
NO ALERTS      nothing to evaluate
Exit 0: all rules validated. 1: some are not. 2: the check failed.
"""
import argparse
import base64
import collections
import datetime
import importlib.util
import json
import pathlib
import re
import statistics
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import kql

ALERTS = ".internal.alerts-security.alerts-default-*"
get = kql.get

def when(text):
    return datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00"))

def search(post, index, filters, size=5000):
    found, after = [], None
    while True:
        body = {"size": size, "query": {"bool": {"filter": filters}}, "sort": [{"@timestamp": "asc"}, {"_doc": "asc"}]}
        if after:
            body["search_after"] = after
        page = post(f"{index}/_search", body)
        if page.get("timed_out") or page["_shards"]["failed"]:
            raise RuntimeError("incomplete search result")
        hits = page["hits"]["hits"]
        found += [(h["_id"], h["_source"]) for h in hits]
        if len(hits) < size:
            return found
        after = hits[-1]["sort"]

def is_test(spec, manifest, event, created):
    """Does this source event come from a controlled test?"""
    kind = spec["attribute"]
    if kind == "account":
        return re.fullmatch(manifest["test_account"], str(get(event, spec["field"]) or "").strip(), re.I) is not None
    if kind == "field":
        return re.fullmatch(spec["pattern"], str(get(event, spec["field"]) or ""), re.I) is not None
    if kind == "encoded_command":
        command = re.search(r"-EncodedCommand\s+([A-Za-z0-9+/=]+)", str(get(event, "process.command_line")), re.I)
        try:
            return bool(command) and re.fullmatch(spec["pattern"], base64.b64decode(command[1], validate=True).decode("utf-16le").strip()) is not None
        except ValueError:
            return False
    if kind == "member_of_new_account":
        # Group events name the member only by SID. The test account's creation event on the same host has the same SID.
        key = (get(event, "host.name"), get(event, "winlog.event_data.MemberSid"))
        return any(abs((when(get(event, "@timestamp")) - t).total_seconds()) <= 300 for t in created.get(key, []))
    if kind == "ports":
        return int(get(event, "destination.port") or 0) in spec["ports"] and str(get(event, "process.name")).lower() == spec["process"]
    raise ValueError(f"unknown attribution {kind}")

def reaches(threshold, events):
    return len(events) >= threshold["value"] and all(len({str(get(e, c["field"])) for e in events}) >= c["value"] for c in threshold.get("cardinality") or [])

def evaluate(rule, spec, manifest, alerts, events_by_id, window, test_events, created):
    """Pure decision logic, tested in tests/test_validation_logic.py."""
    threshold = rule.get("threshold")
    tree = kql.parse(rule["query"])
    result = collections.Counter(alerts=len(alerts))
    hosts, delays, covered, file_ok = collections.Counter(), [], set(), 0
    for alert in alerts:
        query = kql.parse(get(alert, "kibana.alert.rule.parameters.query") or rule["query"])
        if threshold:
            sources = {i: e for i, e in window(alert).items() if kql.matches(query, e)}
        else:
            sources = {a["id"]: events_by_id[a["id"]] for a in get(alert, "kibana.alert.ancestors") or [] if a["id"] in events_by_id}
            sources = {i: e for i, e in sources.items() if kql.matches(query, e)}
        if not sources:
            result["source_missing"] += 1
            continue
        result["source_found"] += 1
        tests = {i: e for i, e in sources.items() if is_test(spec, manifest, e, created)}
        if threshold:
            # One alert must rest on one test: failures of several hosts sharing a loopback address do not count.
            tests = {i: e for i, e in tests.items() if get(e, "source.ip") not in ("127.0.0.1", "::1")}
            used = get(alert, "kibana.alert.rule.parameters.threshold") or threshold
            if not reaches(used, list(tests.values())):
                tests = {}
        if not tests:
            continue
        result["attributed"] += 1
        covered |= set(tests)
        file_ok += all(kql.matches(tree, e) for e in tests.values())
        if str(get(next(iter(tests.values())), "group.id") or "").endswith("-513"):
            result["default_group"] += 1
        hosts[str(get(next(iter(tests.values())), "host.name"))] += 1
        arrived = max(when(get(e, "event.ingested") or get(e, "@timestamp")) for e in tests.values())
        delays.append((when(get(alert, "@timestamp")) - arrived).total_seconds())
    if threshold:
        result["test_events"] = len(covered)  # misses are not measured for threshold rules
    else:
        result["test_events"], result["missed"] = len(test_events), len(set(test_events) - covered)
    status = ("NO ALERTS" if not alerts else "NOT ATTRIBUTED" if not result["attributed"] else "PARTIAL" if result["missed"] else "VALIDATED")
    return {"status": status, "scheduled_alerts": len(alerts), "source_events_found_for": result["source_found"], "attributed_alerts": result["attributed"],
            "controlled_test_events": result["test_events"], "missed_test_events": None if threshold else result["missed"],
            "alerts_on_default_group": result["default_group"], "alerts_the_rule_file_would_also_raise": file_ok,
            "endpoints": dict(sorted(hosts.items())), "median_seconds_from_ingest_to_alert": round(statistics.median(delays)) if delays else None}

def same_logic(alert, rule):
    """Was this alert raised by exactly the query and threshold in the rule file?"""
    def limits(t):
        return t and (t["field"], t["value"], [(c["field"], c["value"]) for c in t.get("cardinality") or []])
    used = get(alert, "kibana.alert.rule.parameters.threshold")
    return get(alert, "kibana.alert.rule.parameters.query") == rule["query"] and limits(used) == limits(rule.get("threshold"))

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--since")
    parser.add_argument("--current", action="store_true")
    parser.add_argument("--write", action="store_true")
    options = parser.parse_args()
    spec = importlib.util.spec_from_file_location("scanner", ROOT / "scripts/scan-public-evidence.py")
    scanner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scanner)
    post = scanner.post
    manifest = json.loads((ROOT / "rules/validation-tests.json").read_text())
    if options.since:
        when(options.since)
        manifest["since"] = options.since
    since = {"range": {"@timestamp": {"gte": manifest["since"]}}}
    created = collections.defaultdict(list)
    for _, event in search(post, "logs-*", [since, {"term": {"event.code": "4720"}}]):
        if re.fullmatch(manifest["test_account"], str(get(event, "user.target.name") or "").strip(), re.I):
            created[(get(event, "host.name"), get(event, "winlog.event_data.TargetSid"))].append(when(get(event, "@timestamp")))
    report = {}
    for name, test in manifest["rules"].items():
        rule = json.loads((ROOT / f"rules/elastic/{name}.json").read_text())
        everything = search(post, ALERTS, [{"range": {"kibana.alert.original_time": {"gte": manifest["since"]}}}, {"term": {"kibana.alert.rule.rule_id": rule["rule_id"]}}])
        alerts = [a for _, a in everything if get(a, "kibana.alert.rule.execution.type") == "scheduled"]
        scheduled = len(alerts)
        if options.current:
            alerts = [a for a in alerts if same_logic(a, rule)]
        ids = [x["id"] for a in alerts for x in get(a, "kibana.alert.ancestors") or []]
        events = dict(search(post, "logs-*", [{"ids": {"values": ids}}])) if ids and not rule.get("threshold") else {}
        tests = {}
        if not rule.get("threshold"):
            newest = get(alerts[-1], "kibana.alert.rule.parameters.query") if alerts else rule["query"]
            tests = {i: e for i, e in search(post, "logs-*", [since, kql.to_dsl(kql.parse(newest))]) if is_test(test, manifest, e, created)}
        def window(alert):
            found = get(alert, "kibana.alert.threshold_result")
            terms = [{"term": {t["field"]: t["value"]}} for t in found["terms"]]
            return dict(search(post, "logs-*", [{"range": {"@timestamp": {"gte": found["from"], "lte": get(alert, "kibana.alert.original_time")}}}, *terms,
                                                kql.to_dsl(kql.parse(get(alert, "kibana.alert.rule.parameters.query")))]))
        entry = evaluate(rule, test, manifest, alerts, events, window, tests, created)
        entry["manual_run_alerts_ignored"] = len(everything) - scheduled
        entry["older_version_alerts_ignored"] = scheduled - len(alerts)
        entry["file_matches_running_rule"] = bool(alerts) and get(alerts[-1], "kibana.alert.rule.parameters.query") == rule["query"]
        report[name] = {"name": rule["name"], **entry}
    order = ("VALIDATED", "PARTIAL", "NOT ATTRIBUTED", "NO ALERTS")
    summary = {"rules": len(report), "alerting": sum(r["scheduled_alerts"] > 0 for r in report.values()),
               **{s.lower().replace(" ", "_"): sum(r["status"] == s for r in report.values()) for s in order}}
    lines = ["| Rule | Status | Scheduled alerts | Traced to a test | Test events | Missed | Endpoints |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {r['name'].removeprefix('VANTAGE ')} | {r['status']} | {r['scheduled_alerts']} | {r['attributed_alerts']} | {r['controlled_test_events']} | {'not measured' if r['missed_test_events'] is None else r['missed_test_events']} | {', '.join(f'{h} ({n})' for h, n in r['endpoints'].items()) or '-'} |" for r in report.values()]
    print("\n".join(lines))
    print(json.dumps(summary))
    if options.write:
        now = datetime.datetime.now(datetime.timezone.utc)
        target = ROOT / "docs/validation/runs" / now.strftime("%Y%m%dT%H%M%SZ")
        target.mkdir(parents=True)  # fails if it exists, so nothing is overwritten
        stamp = now.strftime("%Y-%m-%dT%H:%MZ")
        scope = "only alerts raised by the rule files in this repository" if options.current else "all rule versions"
        (target / "detection-validation.json").write_text(json.dumps({"generated": stamp, "evidence_since": manifest["since"], "scope": scope, "summary": summary, "rules": report}, indent=2) + "\n")
        (target / "detection-validation-table.md").write_text(f"# Detection validation results\n\nGenerated {stamp} by `scripts/validate-detections.py` from scheduled alerts since {manifest['since']}; {scope}.\n\n" + "\n".join(lines) + "\n")
        print("saved", target.relative_to(ROOT))
    return 0 if summary["validated"] == len(report) else 1

if __name__ == "__main__":
    try:
        code = main()
    except Exception as error:
        print(f"validation failed: {error}", file=sys.stderr)
        code = 2
    raise SystemExit(code)
