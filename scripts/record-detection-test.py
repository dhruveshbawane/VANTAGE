#!/usr/bin/env python3
"""Record one test session of the four updated rules: every alert, its source events, and what is missing. Read-only on the SIEM.

usage: record-detection-test.py --since TIME [--write]
  --since TIME   start of the session (UTC, for example 2026-01-31T12:00:00Z)
  --write        save the record in a new folder under docs/validation/runs/ (aliases, event numbers and times only)

A scenario passes only if a scheduled alert, raised by the rule logic in rules/elastic and visible through Kibana,
is linked to the test's own events. Source events alone never pass. Exit 0: every scenario passed. 1: not all. 2: the check failed.
"""
import argparse
import collections
import datetime
import importlib.util
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import kql

def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / f"scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

validator = load("validate-detections")
get, when = kql.get, validator.when
FAILED, BURST, GROUP, PORTS = "windows_failed_logon", "windows_failed_logon_threshold", "windows_privileged_group_change", "network_port_sweep_threshold"
SCENARIOS = [  # text, rule, event code, host alias
    ("One failed local logon", FAILED, "4625", "ENDPOINT-02"),
    ("Failed domain logon seen by the domain controller", FAILED, "4771", "AD-SERVER-01"),
    ("Six failed network logons from one source", BURST, "4625", "ENDPOINT-01"),
    ("Six failed domain logons from one source", BURST, "4771", "AD-SERVER-01"),
    ("Test account added to local Administrators", GROUP, "4732", "ENDPOINT-02"),
    ("Test account added to a domain group", GROUP, "4728", "AD-SERVER-01"),
    ("Connections to 12 ports of one host", PORTS, "3", "ENDPOINT-02"),
]

def analyse(rules, manifest, alerts, events, windows, created):
    """Pure logic. alerts: {rule: {id: alert}}, events: {rule: {id: event}} matching the rule file, windows: {alert id: {id: event}}."""
    rows, used, linked = [], collections.defaultdict(list), collections.defaultdict(set)
    for name, rule in rules.items():
        for alert_id, alert in sorted(alerts[name].items(), key=lambda a: get(a[1], "@timestamp")):
            if rule.get("threshold"):
                sources = windows.get(alert_id, {})
            else:
                sources = {a["id"]: events[name][a["id"]] for a in get(alert, "kibana.alert.ancestors") or [] if a["id"] in events[name]}
            tests = {i: e for i, e in sources.items() if validator.is_test(manifest["rules"][name], manifest, e, created)}
            if rule.get("threshold") and not validator.reaches(rule["threshold"], list(tests.values())):
                tests = {}
            for event_id in tests:
                used[name, event_id].append(alert_id)
            linked[name] |= set(tests)
            shown = tests or sources
            codes = collections.Counter(str(get(e, "event.code")) for e in shown.values())
            times = sorted(str(get(e, "@timestamp")) for e in shown.values())
            rows.append({"alert_time": get(alert, "@timestamp"), "rule": rule["name"], "alert_id": alert_id[:12], "hosts": sorted({str(get(e, "host.name")) for e in shown.values()}),
                         "event_codes": dict(codes), "first_event": times[0] if times else None, "last_event": times[-1] if times else None,
                         "origin": "test" if tests else "other activity" if sources else "source events not found"})
    results = []
    for text, name, code, host in SCENARIOS:
        mine = {i for i, e in events[name].items() if str(get(e, "event.code")) == code and get(e, "host.name") == host and validator.is_test(manifest["rules"][name], manifest, e, created)}
        hit = mine & linked[name]
        found = {a for i in hit for a in used[name, i]}
        # A threshold alert covers its events as a group; for the other rules every single event needs its alert.
        ok = bool(hit) if rules[name].get("threshold") else bool(mine) and hit == mine
        results.append({"scenario": text, "rule": rules[name]["name"], "event_code": code, "host": host, "events": len(mine), "alerts": len(found),
                        "events_without_alert": None if rules[name].get("threshold") else len(mine - hit), "result": "PASS" if ok else "NO EVENTS" if not mine else "FAIL"})
    repeated = [{"rule": rules[name]["name"], "event": i[:12], "alerts": len(a)} for (name, i), a in used.items() if len(set(a)) > 1]
    return rows, results, repeated

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--since", required=True)
    parser.add_argument("--write", action="store_true")
    options = parser.parse_args()
    when(options.since)
    post, kibana = load("scan-public-evidence").post, load("deploy-detection-rules").kibana
    manifest = json.loads((ROOT / "rules/validation-tests.json").read_text())
    since = {"range": {"@timestamp": {"gte": options.since}}}
    created = collections.defaultdict(list)
    for _, event in validator.search(post, "logs-*", [since, {"term": {"event.code": "4720"}}]):
        if re.fullmatch(manifest["test_account"], str(get(event, "user.target.name") or "").strip(), re.I):
            created[(get(event, "host.name"), get(event, "winlog.event_data.TargetSid"))].append(when(get(event, "@timestamp")))
    rules = {n: json.loads((ROOT / f"rules/elastic/{n}.json").read_text()) for n in (FAILED, BURST, GROUP, PORTS)}
    alerts, events, windows, old, hidden = {}, {}, {}, 0, 0
    for name, rule in rules.items():
        events[name] = dict(validator.search(post, "logs-*", [since, kql.to_dsl(kql.parse(rule["query"]))]))
        found = {i: a for i, a in validator.search(post, validator.ALERTS, [{"range": {"kibana.alert.original_time": {"gte": options.since}}}, {"term": {"kibana.alert.rule.rule_id": rule["rule_id"]}}])
                 if get(a, "kibana.alert.rule.execution.type") == "scheduled"}
        current = {i: a for i, a in found.items() if validator.same_logic(a, rule)}
        old += len(found) - len(current)
        if current:  # the same alerts, asked from Kibana
            reply = kibana("POST", "/api/detection_engine/signals/search", {"size": 0, "track_total_hits": True, "query": {"ids": {"values": list(current)}}})
            hidden += len(current) - reply["hits"]["total"]["value"]
        alerts[name] = current
        if rule.get("threshold"):
            for alert_id, alert in current.items():
                result = get(alert, "kibana.alert.threshold_result")
                terms = [{"term": {t["field"]: t["value"]}} for t in result["terms"]]
                windows[alert_id] = dict(validator.search(post, "logs-*", [{"range": {"@timestamp": {"gte": result["from"], "lte": get(alert, "kibana.alert.original_time")}}}, *terms, kql.to_dsl(kql.parse(rule["query"]))]))
    rows, results, repeated = analyse(rules, manifest, alerts, events, windows, created)
    default = validator.search(post, "logs-*", [since, {"term": {"event.code": "4728"}}, {"wildcard": {"group.id": "*-513"}}])
    default_ids = {i for i, _ in default}
    noisy = sum(bool(default_ids & {x["id"] for x in get(a, "kibana.alert.ancestors") or []}) for a in alerts[GROUP].values())
    results.append({"scenario": "Default group of a new local account stays quiet", "rule": rules[GROUP]["name"], "event_code": "4728", "host": "any", "events": len(default), "alerts": noisy,
                    "events_without_alert": None, "result": "NO EVENTS" if not default else "FAIL" if noisy else "PASS"})
    lines = [f"Session since {options.since}. Only scheduled alerts raised by the rule files in this repository.", "",
             "## Scenarios", "", "| Scenario | Rule | Event | Host | Test events | Alerts | Result |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {r['scenario']} | {r['rule'].removeprefix('VANTAGE ')} | {r['event_code']} | {r['host']} | {r['events']} | {r['alerts']} | {r['result']} |" for r in results]
    lines += ["", "## Alerts", "", "| Alert time (UTC) | Rule | Events | Host | First to last event | Origin |", "|---|---|---|---|---|---|"]
    lines += [f"| {r['alert_time']} | {r['rule'].removeprefix('VANTAGE ')} | {', '.join(f'{n} x {c}' for c, n in r['event_codes'].items()) or '-'} | {', '.join(r['hosts']) or '-'} | {r['first_event'] or '-'} to {r['last_event'] or '-'} | {r['origin']} |" for r in rows]
    other = sum(r["origin"] != "test" for r in rows)
    lines += ["", f"- Alerts not caused by the test (review as possible false positives): {other}", f"- Test events used by more than one alert of the same rule: {len(repeated)}",
              f"- Alerts missing in Kibana: {hidden}", f"- Alerts of older rule versions, not counted: {old}"]
    print("\n".join(lines))
    passed = all(r["result"] == "PASS" for r in results) and not hidden
    if options.write:
        now = datetime.datetime.now(datetime.timezone.utc)
        target = ROOT / "docs/validation/runs" / now.strftime("session-%Y%m%dT%H%M%SZ")
        target.mkdir(parents=True)  # fails if it exists, so nothing is overwritten
        (target / "detection-session.md").write_text("# Detection test session\n\n" + "\n".join(lines) + "\n")
        (target / "detection-session.json").write_text(json.dumps({"since": options.since, "generated": now.strftime("%Y-%m-%dT%H:%MZ"), "scenarios": results, "alerts": rows, "repeated": repeated}, indent=2) + "\n")
        print("saved", target.relative_to(ROOT))
    return 0 if passed else 1

if __name__ == "__main__":
    try:
        code = main()
    except Exception as error:
        print(f"recording failed: {error}", file=sys.stderr)
        code = 2
    raise SystemExit(code)
