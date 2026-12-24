#!/usr/bin/env python3
"""Test the decision logic of scripts/validate-detections.py with invented alerts and events."""
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("validator", ROOT / "scripts/validate-detections.py")
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)
MANIFEST = json.loads((ROOT / "rules/validation-tests.json").read_text())
results = []

def check(name, got, want):
    results.append(got == want)
    print(("PASS " if got == want else "FAIL ") + name + ("" if got == want else f"  got {got!r}, wanted {want!r}"))

def rule(name):
    return json.loads((ROOT / f"rules/elastic/{name}.json").read_text())

def alert(event_id, name, **extra):
    return {"@timestamp": "2026-01-01T00:05:00Z", "kibana.alert.ancestors": [{"id": event_id}],
            "kibana.alert.rule.parameters": {"query": rule(name)["query"], "threshold": rule(name).get("threshold")}, **extra}

def logon(user, ip=None, host="HOST-A"):
    return {"@timestamp": "2026-01-01T00:01:00Z", "event": {"code": "4625"}, "winlog": {"channel": "Security"}, "user": {"name": user}, "host": {"name": host}, "source": {"ip": ip}}

def decide(name, alerts, events, tests=None, window=None, created=None):
    found = validator.evaluate(rule(name), MANIFEST["rules"][name], MANIFEST, alerts, events, window, tests if tests is not None else events, created or {})
    return found["status"], found["attributed_alerts"], found["missed_test_events"]

ONE, BURST, GROUP, SWEEP = "windows_failed_logon", "windows_failed_logon_threshold", "windows_privileged_group_change", "network_port_sweep_threshold"
test, other = logon(" LAB-TEST-USER-01"), logon("someone.else")
check("no alerts", decide(ONE, [], {}), ("NO ALERTS", 0, 0))
check("traced alert, name with leading space", decide(ONE, [alert("a", ONE)], {"a": test}), ("VALIDATED", 1, 0))
check("alert for another account is not evidence", decide(ONE, [alert("a", ONE)], {"a": other}, {}), ("NOT ATTRIBUTED", 0, 0))
check("missing source event is not evidence", decide(ONE, [alert("gone", ONE)], {}, {}), ("NOT ATTRIBUTED", 0, 0))
check("test event without an alert lowers the status", decide(ONE, [alert("a", ONE)], {"a": test}, {"a": test, "b": test}), ("PARTIAL", 1, 1))
check("source event that the rule does not match", decide(ONE, [alert("a", ONE)], {"a": dict(test, event={"code": "4624"})}, {}), ("NOT ATTRIBUTED", 0, 0))

window = lambda events: lambda _: {str(i): e for i, e in enumerate(events)}
check("threshold reached by the test", decide(BURST, [alert("x", BURST)], {}, window=window([logon("LAB-TEST-USER-01", "192.0.2.1")] * 5)), ("VALIDATED", 1, None))
check("threshold reached only with other events", decide(BURST, [alert("x", BURST)], {}, window=window([logon("LAB-TEST-USER-01", "192.0.2.1")] * 4 + [logon("x", "192.0.2.1")])), ("NOT ATTRIBUTED", 0, None))
old = alert("x", BURST); old["kibana.alert.rule.parameters"]["query"] = 'event.code: "4625"'
check("loopback failures of two hosts are not a source test", decide(BURST, [old], {}, window=window([logon("LAB-TEST-USER-01", "::1", h) for h in ("HOST-A", "HOST-B") for _ in range(3)])), ("NOT ATTRIBUTED", 0, None))

def group(member, host="HOST-A"):
    return {"@timestamp": "2026-01-01T00:01:05Z", "event": {"code": "4732"}, "host": {"name": host}, "group": {"id": "S-1-5-32-544"}, "winlog": {"channel": "Security", "event_data": {"MemberSid": member}}}
born = {("HOST-A", "SID-1"): [validator.when("2026-01-01T00:01:00Z")]}
check("group member linked to the new test account", decide(GROUP, [alert("g", GROUP)], {"g": group("SID-1")}, created=born), ("VALIDATED", 1, 0))
check("other member is not linked", decide(GROUP, [alert("g", GROUP)], {"g": group("SID-2")}, {}, created=born), ("NOT ATTRIBUTED", 0, 0))
check("same SID on another host is not linked", decide(GROUP, [alert("g", GROUP)], {"g": group("SID-1", "HOST-B")}, {}, created=born), ("NOT ATTRIBUTED", 0, 0))

def connection(port, process):
    return {"@timestamp": "2026-01-01T00:01:00Z", "event": {"category": ["network"], "type": ["connection"]}, "host": {"name": "HOST-A"}, "process": {"name": process}, "source": {"ip": "192.0.2.1"}, "destination": {"ip": "192.0.2.2", "port": port}}
check("port test", decide(SWEEP, [alert("x", SWEEP)], {}, window=window([connection(p, "powershell.exe") for p in range(8081, 8089)])), ("VALIDATED", 1, None))
check("port test with 4 of 12 events lost", decide(SWEEP, [alert("x", SWEEP)], {}, window=window([connection(p, "powershell.exe") for p in range(8085, 8093)])), ("VALIDATED", 1, None))
check("port test with 5 of 12 events lost", decide(SWEEP, [alert("x", SWEEP)], {}, window=window([connection(p, "powershell.exe") for p in range(8086, 8093)])), ("NOT ATTRIBUTED", 0, None))
check("browser traffic is not the port test", decide(SWEEP, [alert("x", SWEEP)], {}, window=window([connection(p, "browser.exe") for p in range(8081, 8089)])), ("NOT ATTRIBUTED", 0, None))
def version(name, **changes):
    a = alert("x", name); a["kibana.alert.rule.parameters"].update(changes); return validator.same_logic(a, rule(name))
check("alert of the file version counts as current", (version(ONE), version(SWEEP)), (True, True))
check("alert of an older query is not current", version(ONE, query='event.code: "4625"'), False)
check("alert of an older threshold is not current", version(SWEEP, threshold={"field": ["source.ip"], "value": 8, "cardinality": []}), False)
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
