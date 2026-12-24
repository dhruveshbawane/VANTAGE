#!/usr/bin/env python3
"""Test the decision logic of scripts/record-detection-test.py with an invented test session."""
import copy
import importlib.util
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("recorder", ROOT / "scripts/record-detection-test.py")
recorder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recorder)
MANIFEST = json.loads((ROOT / "rules/validation-tests.json").read_text())
F, B, G, P = recorder.FAILED, recorder.BURST, recorder.GROUP, recorder.PORTS
RULES = {n: json.loads((ROOT / f"rules/elastic/{n}.json").read_text()) for n in (F, B, G, P)}
T = "2026-01-01T00:01:00Z"
CREATED = {("ENDPOINT-02", "SID-1"): [recorder.when(T)], ("AD-SERVER-01", "SID-2"): [recorder.when(T)]}
results = []

def event(code, host, **more):
    return {"@timestamp": T, "event": {"code": code}, "host": {"name": host}, "user": {"name": "LAB-TEST-USER-09"}, "source": {"ip": "192.0.2.12"}, **more}

def member(code, host, sid):
    return event(code, host, winlog={"event_data": {"MemberSid": sid}})

def session():
    burst = {f"w{i}": event("4625", "ENDPOINT-01") for i in range(6)}
    kerberos = {f"k{i}": event("4771", "AD-SERVER-01") for i in range(6)}
    ports = {f"p{i}": event("3", "ENDPOINT-02", destination={"port": 8081 + i}, process={"name": "powershell.exe"}) for i in range(12)}
    events = {F: {"one": event("4625", "ENDPOINT-02"), **burst, **kerberos}, B: {**burst, **kerberos},
              G: {"g1": member("4732", "ENDPOINT-02", "SID-1"), "g2": member("4728", "AD-SERVER-01", "SID-2")}, P: ports}
    alerts = {n: {f"alert-{i}": {"@timestamp": "2026-01-01T00:05:00Z", "kibana.alert.ancestors": [{"id": i}]} for i in events[n]} for n in (F, G)}
    alerts[B], alerts[P] = {"b1": {"@timestamp": T}, "b2": {"@timestamp": T}}, {"s1": {"@timestamp": T}}
    return alerts, events, {"b1": burst, "b2": kerberos, "s1": ports}

def check(name, change, wanted, repeated=0):
    alerts, events, windows = copy.deepcopy(session())
    change(alerts, events, windows)
    rows, found, twice = recorder.analyse(RULES, MANIFEST, alerts, events, windows, CREATED)
    got = {i: r["result"] for i, r in enumerate(found) if r["result"] != "PASS"}
    ok = got == wanted and len(twice) == repeated
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f": {got}, {len(twice)} repeated"))
    return rows

check("complete session passes", lambda a, e, w: None, {})
check("events without any alert fail", lambda a, e, w: [a[n].clear() for n in a], {i: "FAIL" for i in range(7)})
check("one failed logon without its alert", lambda a, e, w: a[F].pop("alert-k3"), {1: "FAIL"})
check("no events is reported as such", lambda a, e, w: (e[P].clear(), a[P].clear()), {6: "NO EVENTS"})
check("port alert from a browser is not the test", lambda a, e, w: [x["process"].update(name="browser.exe") for x in w["s1"].values()], {6: "NO EVENTS"})
check("burst with only four test events", lambda a, e, w: [w["b1"].pop(f"w{i}") for i in range(2)], {2: "FAIL"})
check("group member that is not the test account", lambda a, e, w: e[G]["g1"]["winlog"]["event_data"].update(MemberSid="SID-9"), {4: "NO EVENTS"})
check("two alerts for one event are reported", lambda a, e, w: a[F].update(again={"@timestamp": T, "kibana.alert.ancestors": [{"id": "one"}]}), {}, repeated=1)
rows = check("an alert for another account is listed as other activity", lambda a, e, w: (e[F].update(x=event("4625", "ENDPOINT-01", user={"name": "someone"})), a[F].update(y={"@timestamp": T, "kibana.alert.ancestors": [{"id": "x"}]})), {})
results.append(sum(r["origin"] == "other activity" for r in rows) == 1)
print(f"{sum(results)}/{len(results)} passed")
raise SystemExit(0 if all(results) else 1)
