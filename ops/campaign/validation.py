"""Turns the evidence of one campaign into one result per rule. A script that ended well never makes a rule pass: only a
scheduled alert that one of the three recorders traced to the test's own stored events does."""
import collections
import json
import re

from alert_collector import summarise
from correlation import combine
from scenarios import RULES, SCENARIOS

PASS, PARTIAL, FAIL, NOT_APPLICABLE, NOT_TESTED = "PASS", "PARTIAL", "FAIL", "NOT APPLICABLE", "NOT TESTED"
SESSION, WEB, SCAN, AUTHORISED = "domain_session", "web_requests", "scan_unauthorised", "scan_authorised"
CORE = {"windows_failed_logon": SESSION, "windows_failed_logon_threshold": SESSION, "windows_privileged_group_change": SESSION, "windows_new_account": SESSION, "network_port_sweep_threshold": SESSION}
HOST_TEST = {"workstation_accounts": {"S01", "S04", "S05"}, "workstation_host": {"S06", "S07", "S08"}}      # S02 and S03 need the domain controller
HOST = {"smb_many_targets", "suspicious_scheduled_task", "defender_exclusion"}
IDS = {"ids_web_attack": WEB, "ids_vulnerability_scanner": WEB, "ids_authorised_scan": AUTHORISED, "ids_attack_signature": None, "ids_many_signatures": None, "ids_host_sweep": None, "ids_smb_probe": None}      # None: only by an own script or by hand
REAL_SCANNER = {"ids_vulnerability_scanner"}   # its claim is the identity of a scanner, so it never passes without a real one
NOT_IN_RUN_SHEET = {"Six failed network logons from one source"}                               # needs Windows 10, which has no test

def kind(folder, stem):
    return "Network IDS" if folder == "ids" else "Endpoint telemetry"

def exercised_by(folder, stem):
    if folder == "elastic":
        return CORE.get(stem)
    if folder == "exploitation":
        return SESSION if stem in HOST else WEB
    return IDS.get(stem, SCAN)

def core_result(stem, session, table):
    """(result, test events, alerts, cause)"""
    if stem == "windows_new_account":
        row = table[stem]
        if row["attributed_alerts"]:
            return (PARTIAL, row["controlled_test_events"], row["attributed_alerts"], f"{row['missed_test_events']} test events raised no alert") if row["missed_test_events"] else (PASS, row["controlled_test_events"], row["attributed_alerts"], "")
        return FAIL, row["controlled_test_events"], 0, "events are stored, but no scheduled alert" if row["controlled_test_events"] else "the test ran, but its events are not in Elastic"
    names = {"windows_failed_logon": "VANTAGE Windows Failed Logon Event", "windows_failed_logon_threshold": "VANTAGE Windows Failed Logons by Source",
             "windows_privileged_group_change": "VANTAGE Windows Security Group Membership Changed", "network_port_sweep_threshold": "VANTAGE Multiple Destination Port Connections"}
    rows = [r for r in session["scenarios"] if r["rule"] == names[stem] and r["scenario"] not in NOT_IN_RUN_SHEET]
    quiet = [r for r in rows if "stays quiet" in r["scenario"]]
    rows = [r for r in rows if r not in quiet]
    good, events, alerts = [r for r in rows if r["result"] == PASS], sum(r["events"] for r in rows), sum(r["alerts"] for r in rows)
    bad = [f"{r['scenario']}: {'events are not in Elastic' if r['result'] == 'NO EVENTS' else 'no matching alert'}" for r in rows if r["result"] != PASS]
    bad += [f"{r['scenario']}: it raised an alert" for r in quiet if r["result"] == FAIL]
    return (PASS if rows and not bad else PARTIAL if good else FAIL), events, alerts, "; ".join(bad)

def recorded_result(row, folder, stem, sees_scan):
    events, alerts = row["test_events"], row["alerts"]
    if row["result"] == PASS:
        return PASS, events, alerts, ""
    if row["result"] == "WAITING":
        return PARTIAL, events, alerts, "validated too early; run validate again"
    if row["result"] == FAIL:
        return FAIL, events, alerts, "test events are stored, but no scheduled alert was traced to them" if events else "the test ran, but the rule found none of its events"
    if folder == "ids" and exercised_by(folder, stem) in (SCAN, AUTHORISED) and not sees_scan:
        return NOT_TESTED, events, alerts, "the sensor recorded nothing of the scan, so there was no valid test"
    return FAIL, events, alerts, "the test ran, but no event for this rule was stored"

def scenarios_of(stem):
    return [n for n, s in SCENARIOS.items() if stem in s["rules"]]

def judge(rules, steps, recorded, sees_scan, traced=None, external=None):
    """Pure logic. rules: {(folder, stem): rule}; steps: {name: status}; recorded: outputs of the recorders.
    traced: {stem: alerts found by the second, independent tracing of the built-in tests}
    external: {stem: [(scenario, result, cause, events, alerts)]} from scenario scripts and tests by hand"""
    traced, external = traced or {}, external or {}
    rows = []
    for (folder, stem), rule in sorted(rules.items()):
        step, events, alerts, cause = exercised_by(folder, stem), 0, 0, ""
        if step is None:
            needed = min(scenarios_of(stem), key=lambda n: SCENARIOS[n]["mode"] == "operator")
            result, cause = NOT_TESTED, f"scenario {needed} was not run: " + ("it needs a scan with a real vulnerability scanner" if SCENARIOS[needed]["mode"] == "operator" else "see the test steps")
        elif steps.get(step) != "done":
            result, cause = NOT_TESTED, f"the test step did not run completely ({step}: {steps.get(step, 'open')})"
        elif folder == "elastic":
            result, events, alerts, cause = core_result(stem, recorded["session"], recorded["table"])
        else:
            row = {r["rule"]: r for r in recorded[folder]["rules"]}[rule["name"].removeprefix("VANTAGE ")]
            if folder == "ids" and step == WEB and steps.get("sensor") != "done":
                result, cause = NOT_TESTED, "the network IDS did not run"
            else:
                result, events, alerts, cause = recorded_result(row, folder, stem, sees_scan)
        if stem in REAL_SCANNER and result in (PASS, FAIL):
            result, cause = PARTIAL, "tested only with a request that carries a scanner's name; no real scanner was used"
        elif result == PASS and traced.get(stem) == 0:
            result, cause = PARTIAL, "the two independent traces disagree; look at correlation.csv"
        more = external.get(stem, [])
        if more:
            parts = [(r, f"{n}: {c}" if c else "") for n, r, c, _, _ in more] + ([(result, cause)] if result != NOT_TESTED and stem not in REAL_SCANNER else [])
            result, cause = combine(parts)
            events, alerts = events + sum(m[3] for m in more), alerts + sum(m[4] for m in more)
        rows.append({"rule": rule["name"], "rule_id": rule["rule_id"], "file": f"rules/{folder}/{stem}.json", "severity": rule["severity"], "type": rule["type"], "category": kind(folder, stem),
                     "scenarios": " ".join(scenarios_of(stem)), "step": step or "", "test_events": events, "alerts": alerts, "result": result, "cause": cause})
    return rows

def missing_runs(rows, live, last_event):
    """Did every tested rule run after the last test event? Otherwise a missing alert says nothing about the rule."""
    for row in rows:
        rule = live.get(row["rule_id"])
        row["last_run"] = rule["last_run"] if rule else None
        if row["result"] == FAIL and (not rule or not rule["enabled"] or not rule["last_run"] or rule["last_run"] < last_event):
            row["cause"] = "the rule is missing, switched off or has not run since the test; " + row["cause"]
    return rows

def only_this_version(rows, live, traces):
    """A test says nothing about a rule that was changed after it. Such a result is not repeated for the new version."""
    for row in rows:
        begins = [t["begin"] for t in traces if t["stem"] == row["file"].rsplit("/", 1)[1].removesuffix(".json")]
        changed = (live.get(row["rule_id"]) or {}).get("updated") or ""
        if row["result"] in (PASS, PARTIAL, FAIL) and begins and changed[:19] > max(begins)[:19]:
            row["cause"] = f"the rule was changed after this test ({changed[:16]}Z); the earlier version: {row['result']}"
            row["result"] = NOT_TESTED
    return rows

def attribute(alerts, rows, steps, links=()):
    """Mark every alert: expected (its rule was exercised in the time of that step), unexpected, or manual (never counted)."""
    step_of = {r["rule_id"]: r["step"] for r in rows}
    linked = {l["alert_id"]: l for l in links}
    out = []
    for alert in map(summarise, alerts):
        link = linked.get(alert["alert_id"])
        alert["scenario"] = link["scenario"] if link else ""
        step = steps.get(step_of.get(alert["rule_id"]) or "", {})
        when = alert["source_event_time"] or ""
        begin, end = step.get("first_started") or "9", step.get("ended") or step.get("updated") or "0"
        alert["class"] = "manual rule run, not counted" if alert["raised_by"] != "scheduled" else ("traced to its test" if link["kind"] == "traced" else "repetition, not counted again") if link else "during its test step" if begin[:19] <= when[:19] <= end[:19] else "unexpected"
        out.append(alert)
    return out

HOST_ALIAS = re.compile(r"^(ENDPOINT|AD-SERVER|FLEET-SERVER|SIEM)-\d+$")
PUBLIC_IP = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$")

def public_alert(alert):
    """Only fixed fields, and only aliases. Anything else is withheld instead of guessed."""
    keep = {k: alert[k] or "" for k in ("time", "source_event_time", "rule", "rule_id", "severity", "raised_by", "scenario", "class")}
    for key, pattern in (("host", HOST_ALIAS), ("source", PUBLIC_IP), ("destination", PUBLIC_IP)):
        value = alert[key][0] if isinstance(alert[key], list) and alert[key] else alert[key] or ""
        keep[key] = value if not value or pattern.match(str(value)) else "withheld"
    return keep

def windows(ctx):
    """[(scenario, begin, end, how it was run)] of every test that really ran to its end."""
    out = []
    for number, item in SCENARIOS.items():
        step = ctx.step(item["step"]) if item.get("step") else {}
        if step.get("status") == "done":
            begin = ctx.step("iis_install").get("started") if number == "S09" else step["started"]
            out.append((number, begin or step["started"], step["ended"], "built in"))
        local = next((ctx.state["steps"].get(s, {}) for s, numbers in HOST_TEST.items() if number in numbers), {})
        if local.get("status") == "done" and number in ctx.state.get("only", [number]):
            out.append((number, local["started"], local["ended"], "without the domain controller"))
        own = ctx.state["steps"].get(f"scenario_{number}", {})
        if own.get("status") == "done":
            out.append((number, own["started"], own["ended"], "script"))
        out += [(number, m[0], m[1], "by hand") for m in ctx.state.get("marks", {}).get(number, []) if len(m) == 2]
    return out

def trace_all(ctx, rules):
    """Second, independent tracing for every rule and test: returns (rows, links)."""
    from correlation import verdict
    tracer, claimed, rows, links = ctx.tracer(), set(), [], []
    by_stem = {stem: (folder, rule) for (folder, stem), rule in rules.items()}
    for number, begin, end, how in windows(ctx):
        settled = ctx.now_seconds() - ctx.seconds(end) >= 600
        for stem in SCENARIOS[number]["rules"]:
            folder, rule = by_stem[stem]
            found = tracer.trace(number, folder, stem, rule, begin, end, claimed)
            links += found.pop("links")
            result, cause = verdict(found, rule, settled)
            rows.append({**found, "stem": stem, "how": how, "begin": begin, "end": end, "result": result, "cause": cause})
    return rows, links

STAGES = ("script_executed", "source_event_received", "alert_generated", "alert_correlated", "cleanup_verified")

def stages(ctx, traces, clean):
    """Five separate questions per scenario and rule. None of them is answered by another one."""
    state_of = {where: state for where, state, _ in clean}
    label = {n: ("Kali" if n == "kali" else m.alias) for n, m in ctx.machines.items()}
    rows, seen = [], set()
    for t in traces:
        item = SCENARIOS[t["scenario"]]
        seen.add(t["scenario"])
        machine = "win11" if t["scenario"] in ("S09", "S10") else item["machine"]
        where = "Scanner authorisations" if t["scenario"] in ("S12", "S28") else label.get(machine)
        own = ctx.state["steps"].get(f"scenario_{t['scenario']}", {}).get("cleaned") if t["how"] == "script" else True
        tidy = "yes" if own and (machine == "siem" or state_of.get(where) == "CLEAN") else "NO" if state_of.get(where) == "LEFTOVER" or not own else "not checked"
        rows.append({"scenario": t["scenario"], "how": t["how"], "rule": t["rule"].removeprefix("VANTAGE "), "script_executed": "noted by the operator" if t["how"] == "by hand" else "yes",
                     "source_event_received": "yes" if t["test_events"] else "NO", "alert_generated": "yes" if t["alerts"] + t["repeated"] + t["other_alerts"] else "NO",
                     "alert_correlated": "yes" if t["alerts"] else "NO", "cleanup_verified": tidy, "test_events": t["test_events"], "alerts": t["alerts"], "repeated_alerts": t["repeated"], "manual_alerts": t["manual"]})
    for number, item in SCENARIOS.items():
        if number not in seen:
            status = (ctx.step(item["step"]) if item.get("step") else ctx.state["steps"].get(f"scenario_{number}", {})).get("status", "not run")
            for stem in item["rules"]:
                rows.append({"scenario": number, "how": item["mode"], "rule": stem, **{s: "-" for s in STAGES}, "script_executed": "FAILED" if status == "failed" else "no", "test_events": 0, "alerts": 0, "repeated_alerts": 0, "manual_alerts": 0})
    return rows

def figures(rows):
    count = collections.Counter(r["result"] for r in rows)
    return {"rules": len(rows), "exercised": sum(r["result"] in (PASS, PARTIAL, FAIL) for r in rows), **{k: count[k] for k in (PASS, PARTIAL, FAIL, NOT_APPLICABLE, NOT_TESTED)}}

def run_recorders(ctx):
    """The three existing recorders and the attribution of the core rules. They save their own evidence and never overwrite any."""
    since, out = ctx.state["started"], {}
    for key, script, more, name in (("session", "record-detection-test.py", [], "detection-session.json"), ("exploitation", "record-exploitation-test.py", [], "exploitation-test.json"),
                                    ("ids", "record-ids-test.py", [], "ids-test.json"), ("table", "validate-detections.py", ["--current"], "detection-validation.json")):
        code, output = ctx.local([ctx.python, str(ctx.root / "scripts" / script), "--since", since, *more, "--write"], f"validate-{key}", 300)
        saved = next((l.split(" ", 1)[1] for l in output.splitlines() if l.startswith("saved ")), None)
        if code not in (0, 1) or not saved:
            raise RuntimeError(f"{script} ended with code {code}: {output[-300:].strip()}")
        out[key] = json.loads((ctx.root / saved / name).read_text())
        out.setdefault("folders", []).append(saved)
    out["table"] = out["table"]["rules"]
    return out
