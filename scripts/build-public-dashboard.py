#!/usr/bin/env python3
"""Write the dataset and the pictures of the dashboard from the evidence files of this repository. Reads files only; needs no lab and no network.

usage: build-public-dashboard.py [--check]     --check: fail if the dataset, the pictures or the built page is out of date

The interface is in dashboard/app; `npm run build` there turns it and this dataset into dashboard/index.html.
Every number is calculated here. The status of a rule comes from docs/rule-validation-matrix.md and is never set by hand;
the texts below only explain the rules that are not PASS, and the build stops if they do not match the matrix.
"""
import csv, hashlib, json, pathlib, re, sys
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS, RUNS, BOARD = ROOT / "docs", ROOT / "docs/validation/runs", ROOT / "dashboard"
DATASET, PICTURES, SHOTS = BOARD / "app/src/dataset/evidence.json", DOCS / "screenshots", BOARD / "screenshots"
FULL = "campaign-c20261224-054432-20261224T082327Z"
GROUPS = {"elastic": "core", "exploitation": "web", "ids": "ids"}

# PARTIAL rule: what exists, what live evidence exists, what is still needed. Empty since 24 December 2026, when the last one passed
OPEN = {}
# Investigations: document, rules it is about, machines, test run that holds its alerts
CASES = [
    ("INV-01", "investigation-example.md", ["windows_failed_logon_threshold"], ["ENDPOINT-01", "SIEM"], None),
    ("INV-02", "investigation-admin-account.md", ["windows_failed_logon", "windows_powershell_encoded_command", "windows_service_installation", "windows_new_account", "windows_privileged_group_change"], ["ENDPOINT-02"], None),
    ("INV-03", "investigation-network-scan.md", ["ids_port_scan", "ids_many_ports", "ids_service_enumeration"], ["SIEM", "ENDPOINT-03"], "campaign-t20261224-052500-20261224T052921Z"),
    ("INV-04", "investigation-vulnerability-scan.md", ["ids_vulnerability_scanner", "ids_attack_signature", "ids_web_attack", "ids_many_signatures", "ids_port_scan", "windows_failed_logon"], ["SIEM", "AD-SERVER-01"], "campaign-t20261224-130132-20261224T130207Z"),
    ("INV-05", "investigation-linux-service.md", ["linux_systemd_service_persistence"], ["ENDPOINT-03", "SIEM"], "campaign-t20261224-141147-20261224T141521Z"),
    ("INV-06", "investigation-unregistered-scan.md", ["ids_port_scan", "ids_many_ports", "ids_unlisted_machine", "ids_service_enumeration", "ids_authorised_scan"], ["ENDPOINT-03"], "campaign-t20261224-170056-20261224T170131Z"),
]
# Adversary simulation. LOCAL: the activity stays on the machine it runs on. The other targets come from the alerts, or from the scenario's own description:
LOCAL = {"S01", "S03", "S04", "S07", "S08", "S09", "S20", "S21", "S31"}
FIXED_TARGETS = {"S11": ["ENDPOINT-03"], "S12": ["ENDPOINT-03"], "S28": ["ENDPOINT-03"], "S25": ["AD-SERVER-01", "ENDPOINT-02", "ENDPOINT-01", "ENDPOINT-03"]}
UNNAMED_TARGETS = {"S06": "three lab machines"}
UNREGISTERED = "203.0.113.254"      # the pipeline gives this one alias to every machine that is not registered
OPERATOR = "VANTAGE-KALI-01"      # Kali. The stored events never name it, so every link to it says what it rests on
WORKSTATION_STEPS = {"workstation_accounts": {"S01", "S04", "S05"}, "workstation_host": {"S06", "S07", "S08"}}
CATEGORY = {"windows.sysmon_operational": "sysmon", "windows.powershell_operational": "powershell", "windows.powershell": "powershell", "system.security": "windows-security",
            "system.system": "windows-system", "system.application": "windows-system", "system.auth": "linux-auth", "system.syslog": "linux-system", "suricata.eve": "network", "iis.access": "iis", "fim.event": "linux-system"}
CORE_CATEGORY = {"linux_ssh_auth_failure": "linux-auth", "linux_systemd_service_persistence": "linux-system", "network_port_sweep_threshold": "sysmon", "windows_powershell_encoded_command": "sysmon", "windows_service_installation": "windows-system"}
# The checked text of a picture leaves out a cell that repeats the one before it. Read from the pictures: item, column.
REPEATED = {"EV-04": "process.name", "EV-07": "winlog.event_data.TargetUserName", "EV-11": "process.name"}

def rows(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))
def read(path):
    return path.read_text(encoding="utf-8")
def load(path):
    return json.loads(read(path))
def need(condition, message):
    if not condition:
        sys.exit(message)
def plain(text):
    """Markdown links become their text; `code` and **bold** stay and are drawn by the interface."""
    return re.sub(r"\[((?:[^\[\]]|\[[^\]]*\])*)\]\([^)]*\)", r"\1", text).strip()
def short(name):
    return name.removeprefix("VANTAGE ")

def blocks(text):
    """The few parts of Markdown that the project documents use. Diagrams and pictures are left out."""
    out, lines, i = [], text.splitlines(), 0
    cells = lambda line: [plain(c.replace("\\|", "|")) for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            end = next(j for j in range(i + 1, len(lines)) if lines[j].startswith("```"))
            if line[3:].strip() != "mermaid":
                out.append({"type": "code", "text": "\n".join(lines[i + 1:end])})
            i = end + 1
        elif line.startswith("|"):
            end = i
            while end < len(lines) and lines[end].startswith("|"):
                end += 1
            out.append({"type": "table", "head": cells(lines[i]), "rows": [cells(l) for l in lines[i + 2:end]]})
            i = end
        elif m := re.match(r"(#{2,4}) (.+)", line):
            out.append({"type": "heading", "text": plain(m[2])}); i += 1
        elif re.match(r"(- |\d+\. )", line):
            items = []
            while i < len(lines) and re.match(r"(- |\d+\. )", lines[i]):
                items.append(plain(re.sub(r"^(- |\d+\. )", "", lines[i]))); i += 1
            out.append({"type": "list", "items": items})
        else:
            if line.strip() and not line.startswith(("# ", "![", "<img", "*")) or line.startswith("**"):
                out.append({"type": "text", "text": plain(line)})
            i += 1
    return out

def sections(name):
    """{title: blocks} of the second-level headings of a document."""
    parts = re.split(r"^## (.+)$", read(DOCS / name), flags=re.M)
    return {parts[i]: blocks(parts[i + 1]) for i in range(1, len(parts), 2)}
def table_of(content):
    return next(b for b in content if b["type"] == "table")

def read_runs():
    """Test runs, and every alert of their reports once, even if two reports list it."""
    runs, alerts = [], {}
    for folder in sorted(RUNS.glob("campaign-*"), key=lambda p: load(p / "campaign.json")["started"]):
        data, listed = load(folder / "campaign.json"), rows(folder / "alerts.csv")
        traces, seen = {}, {}
        for t in rows(folder / "correlation.csv"):
            traces.setdefault((t["alert_time"], t["rule"], t["scenario"]), []).append(t)
        for a in listed:
            need(a["raised_by"] == "scheduled", f"{folder.name}: an alert of a manual run is listed")
            traced = a["class"] == "traced to its test"
            trace = traces[(a["time"], a["rule"], a["scenario"])].pop(0) if traced else None
            key = (a["time"], a["rule_id"], a["host"], a["source"], a["destination"], a["source_event_time"])
            seen[key] = seen.get(key, 0) + 1        # the IDS can raise several alerts at the same moment, one for each signature
            key += (seen[key],)
            entry = alerts.setdefault(key, {"row": a, "runs": [], "traced_in": [], "trace": None, "scenario": None})
            entry["runs"].append(data["id"])
            if traced:
                entry["trace"], entry["scenario"] = trace, a["scenario"]
                entry["traced_in"].append(data["id"])
        need(not any(traces.values()), f"{folder.name}: a traced alert is missing in alerts.csv")
        f = data["figures"]
        runs.append({"id": data["id"], "folder": folder.name, "full": folder.name == FULL, "started": data["started"], "generated": data["generated"],
                     "exercised": f["exercised"], "pass": f["PASS"], "partial": f["PARTIAL"], "fail": f["FAIL"], "alerts": len(listed),
                     "traced": sum(a["class"] == "traced to its test" for a in listed), "report": f"docs/validation/runs/{folder.name}/summary.md"})
    return runs, [alerts[k] for k in sorted(alerts)]

def read_story(runs, rules, executions, endpoints):
    """The parts of docs/adversary-simulation.md that the page shows. Stops if the document and the reports do not agree."""
    parts = sections("adversary-simulation.md")
    clean = lambda row: [c.replace("`", "") for c in row]
    machines = []
    for name, role, tests in map(clean, table_of(parts["Machines"])["rows"]):
        source = UNREGISTERED if name == OPERATOR else name
        need(tests.split() == sorted({x["scenario"] for x in executions if x["source"] == source and x["start"]}), f"adversary-simulation.md: the tests of {name} differ from the reports")
        machines.append({"id": name, "role": role, "tests": tests.split(), "address": UNREGISTERED if name == OPERATOR else next(e["address"] for e in endpoints if e["id"] == name)})
    need({UNREGISTERED if m["id"] == OPERATOR else m["id"] for m in machines} >= {x["source"] for x in executions}, "adversary-simulation.md: a source machine is missing")
    facts = [dict(zip(("fact", "status", "basis"), clean(r))) for r in table_of(parts["Kali: what is known"])["rows"]]
    misses = [dict(zip(("runId", "scenario", "ruleId", "kind", "cause", "correction", "alertedIn"), clean(r))) for r in next(b for b in parts["Incomplete results"] if b["type"] == "table" and b["head"][0] == "Run")["rows"]]
    found = sorted((x["runId"], x["scenario"], o["ruleId"]) for x in executions for o in x["outcomes"] if not o["alerts"])
    need(sorted((m["runId"], m["scenario"], m["ruleId"]) for m in misses) == found, "adversary-simulation.md: the incomplete results differ from the reports")
    for m in misses:
        # the verdict of the campaign report itself. If the rule was corrected afterwards, the report names the verdict on the earlier version
        run = next(r for r in runs if r["id"] == m["runId"])
        name = next(r["name"] for r in rules if r["id"] == m["ruleId"])
        row = next(r for r in load(RUNS / run["folder"] / "campaign.json")["rules"] if short(r["rule"]) == short(name))
        earlier = re.search(r"the earlier version: (\w+)", row["cause"])
        m["reported"] = f"{earlier[1]}, earlier rule version" if earlier else row["result"]
        need(any(x["runId"] == m["alertedIn"] and o["ruleId"] == m["ruleId"] and o["alerts"] for x in executions for o in x["outcomes"]), f"adversary-simulation.md: {m['ruleId']} did not alert in {m['alertedIn']}")
    return {"machines": machines, "operatorFacts": facts, "misses": misses}

def read_simulations(runs, alerts, rules, endpoints, catalogue):
    """Every scenario of every test run: when it ran, from where, against what, and what each rule did. Only from the reports and their traced alerts."""
    by_name, at = {short(r["name"]): r["id"] for r in rules}, {e["address"]: e["id"] for e in endpoints}
    record = DOCS / "validation/kali-session.json"      # what Kali reported about itself, signed and checked by the SIEM
    session = load(record) if record.exists() else {}
    need(not session or session["hostname"] == OPERATOR, "kali-session.json names another machine")
    out = []
    for run in runs:
        folder = RUNS / run["folder"]
        steps, keys = rows(folder / "steps.csv"), list(load(folder / "campaign.json")["steps"])
        need(not keys or len(keys) == len(steps), f"{run['folder']}: the two lists of steps differ")
        step_of = {}
        for key, step in zip(keys or [None] * len(steps), steps):
            names = {s for s, c in catalogue.items() if key and (key == f"scenario_{s}" or key == c.get("step"))} | WORKSTATION_STEPS.get(key, set())
            for s in names or set(re.findall(r"^(S\d\d) by hand", step["step"])):
                step_of[s] = step
        if "iis_install" in keys:       # S09 begins with the setup, which writes the script files of the test site
            step_of["S09"] = {**step_of["S09"], "start": steps[keys.index("iis_install")]["start"], "step": "Step 4: temporary web server and web requests"}
        tested = {}
        for r in rows(folder / "scenarios.csv"):
            if r["script_executed"] != "no":
                tested.setdefault(r["scenario"], []).append(r)
        need(set(tested) <= set(step_of), f"{run['folder']}: a tested scenario has no step")
        changed = {short(r["rule"]) for r in load(folder / "campaign.json")["rules"] if r["cause"].startswith("the rule was changed after this test")}      # the report does not count these
        need(len({r["rule"] for g in tested.values() for r in g} - changed) == run["exercised"], f"{run['folder']}: the number of tested rules differs from its report")
        for s, step in sorted(step_of.items()):
            blocked = step["status"] == "blocked"
            if s not in tested and not blocked:
                continue        # the step ran without this scenario
            need(not (blocked and s in tested), f"{run['folder']}: {s} is blocked and has results")
            own = [a for a in alerts if run["id"] in a["tracedIn"] and a["scenario"] == s]
            outcomes = []
            for r in tested.get(s, []):
                rule, n = by_name[r["rule"]], int(r["alerts"])
                need(n == sum(a["ruleId"] == rule for a in own) and (r["alert_correlated"] == "yes") == (n > 0), f"{run['folder']}: alerts of {s}, {r['rule']} do not match")
                outcomes.append({"ruleId": rule, "eventStored": r["source_event_received"] == "yes", "events": int(r["test_events"]), "alerts": n, "changedLater": r["rule"] in changed})
            need(len(own) == sum(o["alerts"] for o in outcomes), f"{run['folder']}: {s} has alerts of a rule it does not test")
            for a in own:
                need(step["start"][:19] <= a["eventTime"][:19] <= step["end"][:19], f"{run['folder']}: event of {a['id']} ({a['eventTime']}) is outside the step of {s} ({step['start']} to {step['end']})")
            machine = catalogue[s]["machine"]
            hosts, sources, targets = ({a[k] for a in own if a[k]} for k in ("endpointId", "sourceIp", "destinationIp"))
            if s in LOCAL:
                need(len(hosts) == 1 and not sources and not targets, f"{run['folder']}: {s} is not local")
                source, aims, basis = next(iter(hosts)), list(hosts), "alert"
            else:
                need(len(sources) <= 1, f"{run['folder']}: {s} has several sources")
                address = next(iter(sources), None)
                source = at.get(address, address) or (next(iter(hosts)) if s in UNNAMED_TARGETS else {"siem": "SIEM", "kali": UNREGISTERED}[machine])
                need((source == "SIEM") == (machine == "siem") and (source == UNREGISTERED) == (machine == "kali"), f"{run['folder']}: {s} came from an unexpected machine")
                seen = {at[t] for t in targets} or (set() if s in UNNAMED_TARGETS else hosts)
                need(s not in FIXED_TARGETS or seen <= set(FIXED_TARGETS[s]), f"{run['folder']}: {s} reached an unexpected machine")
                need(len(seen) <= 1 and (seen or s in FIXED_TARGETS or s in UNNAMED_TARGETS), f"{run['folder']}: target of {s} is unclear")
                aims, basis = (list(seen), "alert") if seen else (FIXED_TARGETS.get(s, []), "description")
            claim = {"blocked": "planned", "noted by the operator": "note"}.get(step["status"]) if machine == "kali" else None
            if claim == "note" and [step["start"], step["end"]] == session.get(s):
                claim = "verified"
            out.append({"id": f"{run['id']}/{s}", "scenario": s, "runId": run["id"], "status": {"done": "done", "blocked": "blocked", "noted by the operator": "noted"}[step["status"]],
                        "step": step["step"], "sharedWith": sorted(x for x in step_of if step_of[x]["end"] == step["end"] and x != s and x in tested), "start": step["start"] or None, "end": step["end"] or None,
                        "source": source, "operatorMachine": claim, "targets": aims, "targetNote": UNNAMED_TARGETS.get(s), "targetBasis": basis,
                        "cleanup": next((r["cleanup_verified"] for r in tested.get(s, [])), None), "outcomes": outcomes, "alertIds": [a["id"] for a in own]})
    return out

def picture(name):
    head = (PICTURES / name).read_bytes()[:24]
    return {"file": name, "width": int.from_bytes(head[16:20]), "height": int.from_bytes(head[20:24])}

def status_of(item, text):
    """Workflow status in a published alert picture. The test reports do not record it."""
    status = text[text.index("Status") + 1]
    need(status in ("open", "acknowledged", "closed"), f"{item}: unknown alert status {status}")
    return status

def events_of(item, text):
    """Rows of a published event picture, from its checked text."""
    text = text[text.index("Actions") + 1:]
    stamp = re.compile(r"Dec (\d\d), 2026 @ ([\d:.]+)$")
    starts = [i for i, v in enumerate(text) if stamp.match(v)]
    columns = text[:starts[0]]
    for start, end in zip(starts, starts[1:] + [len(text)]):
        values = text[start:end]
        while "[" in values:                        # a cell with several values
            first, last = values.index("["), values.index("]")
            values[first:last + 1] = [", ".join(v for v in values[first + 1:last] if v != ",")]
        if item in REPEATED:
            at = columns.index(REPEATED[item])
            values.insert(at, values[at - 1])
        need(len(values) == len(columns), f"{item}: {len(values)} values for {len(columns)} columns")
        event = dict(zip(columns, values))
        day, clock = stamp.match(event.pop("@timestamp")).groups()
        for port in ("source.port", "destination.port"):      # Kibana writes 8081 as 8,081
            if port in event:
                event[port] = event[port].replace(",", "")
        yield f"2026-12-{day}T{clock}Z", event

def build():
    matrix = read(DOCS / "rule-validation-matrix.md")
    snapshot, register, texts = load(ROOT / "rules/telemetry-snapshot.json"), load(DOCS / "evidence-register.json"), load(DOCS / "evidence-text.json")
    checks = {("all" if d["scope"].startswith("all") else "current"): (d, p.parent.name) for p in sorted(RUNS.glob("20*/detection-validation.json")) for d in [load(p)]}
    every, current = checks["all"][0], checks["current"][0]
    runs, found = read_runs()
    inventory = {pathlib.Path(r["file"]).stem: r for r in rows(RUNS / FULL / "rule-inventory.csv")}
    info = yaml.safe_load(read(ROOT / "ops/campaign/scenarios.yaml"))["rules"]
    ran = {r["rule"] for run in runs for r in rows(RUNS / run["folder"] / "scenarios.csv") if r["script_executed"] in ("yes", "noted by the operator")}      # the second: a test done by hand
    mapping = {m[0]: m[1] for m in re.findall(r"^### (.+?)\n(.*?)(?=^### |\Z)", read(DOCS / "detection-test-mapping.md"), re.M | re.S)}
    field = lambda name, label: plain(re.search(rf"^\| {label} \| (.+) \|$", mapping[name], re.M)[1])
    described = {t: c for t, c in ((m[0], m[1]) for m in re.findall(r"^## (.+?)\n(.*?)(?=^## |\Z)", read(DOCS / "detection-validation-matrix.md"), re.M | re.S))}
    sweep = sum(r["rule"] == "VANTAGE IDS One Source Probes Several Hosts" for r in rows(RUNS / FULL / "alerts.csv"))
    evidence_of = {i["rule"]: i for i in reversed(register["detections"])}      # the first picture of a rule is its main one
    scenarios = {}

    rules, uuid = [], {}
    listed = re.findall(r"^\| \[([^\]]+)\]\(\.\./(rules/[^)]+)\) \| (\w+) \| ([^|]+) \| \w+ \| ([A-Z ]+) \| (.*) \|$", matrix, re.M)
    for name, path, severity, attack, result, evidence in listed:
        rule, stem, group = load(ROOT / path), pathlib.Path(path).stem, GROUPS[path.split("/")[1]]
        need(rule["name"] == "VANTAGE " + name and rule["severity"] == severity.lower(), f"{path} does not match the matrix")
        techniques = []
        for threat in rule["threat"]:
            for t in threat["technique"]:
                techniques += [{"id": x["id"], "name": x["name"], "tactic": threat["tactic"]["name"]} for x in t.get("subtechnique") or [t]]
        need({t["id"] for t in techniques} == set(attack.split(", ")), f"{path}: ATT&CK differs from the matrix")
        uuid[rule["rule_id"]] = stem
        stored, own = snapshot["rules"][stem], [a for a in found if a["row"]["rule_id"] == rule["rule_id"]]
        traced = sum(a["trace"] is not None for a in own)
        basis, checked = "reports", len(own)
        core = every["rules"].get(stem)
        if core:        # stored alerts of the core rules were traced one by one, also those before the first report
            need(core["scheduled_alerts"] == stored["scheduled_alerts"], f"{stem}: the two alert counts differ")
            traced, checked, basis = core["attributed_alerts"], core["scheduled_alerts"], "stored"
        need(traced <= checked <= stored["scheduled_alerts"], f"{stem}: more alerts checked than stored")
        for scenario, title in re.findall(r"(S\d\d) (.+?) \((?:own script|built in|by hand)\)", field(name, "Test")):
            scenarios[scenario] = title
        run = re.search(r"runs/(campaign-[^/]+)/", evidence)
        limits = []
        if group == "core":
            text = next(c for t, c in described.items() if t in name or t == name.removeprefix("Windows "))
            limits.append(plain(re.search(r"\*\*Limitations:\*\* (.+)", text)[1]))
        elif name in evidence_of:
            limits.append(plain(evidence_of[name]["limit"]))
        about = inventory.get(stem) or {"integration": info[stem]["integration"], "condition": info[stem]["condition"], "expected_alert": info[stem]["alert"]}      # a rule newer than the full campaign
        integration = about["integration"]
        rules.append({
            "id": stem, "name": rule["name"], "group": group, "file": path, "severity": rule["severity"], "riskScore": rule["risk_score"], "type": rule["type"],
            "platform": "network" if group == "ids" else "linux" if stem.startswith("linux") else "windows",
            "category": CORE_CATEGORY.get(stem, "windows-security") if group == "core" else "network" if integration.startswith("Suricata") else "iis" if integration == "IIS" else "sysmon",
            "techniques": techniques, "description": rule["description"], "query": rule["query"], "threshold": threshold(rule),
            "source": field(name, "Telemetry"), "condition": about["condition"], "expected": about["expected_alert"], "test": field(name, "Test"),
            "falsePositives": rule["false_positives"], "limitations": limits,
            "result": result, "resultRun": next(r["id"] for r in runs if r["folder"] == run[1]) if run else None, "resultNote": re.sub(r"^Campaign:? ?", "", plain(evidence)),
            "storedEvents": stored["events"], "storedAlerts": stored["scheduled_alerts"], "tracedAlerts": traced, "checkedAlerts": checked, "attributionBasis": basis,
            "currentVersion": {"alerts": current["rules"][stem]["scheduled_alerts"], "traced": current["rules"][stem]["attributed_alerts"]} if core else None,
            "testRan": short(name) in ran, "evidenceId": evidence_of[name]["id"] if name in evidence_of else None, "similarEvidence": register["similar"].get(name),
            "open": dict(zip(("implemented", "live", "needed"), (t.format(sweep=sweep) for t in OPEN[name]))) if name in OPEN else None,
        })
    need(len(rules) == sum(len(list((ROOT / "rules" / g).glob("*.json"))) for g in GROUPS), "the matrix does not list every rule file")
    need(set(OPEN) == {short(r["name"]) for r in rules if r["result"] == "PARTIAL"}, "the explanations of incomplete rules do not match the matrix")
    stated = re.search(r"\*\*(\d+) rules, \d+ enabled: (.+?)\.\*\*", matrix)
    named = {k: int(n) for n, k in re.findall(r"(\d+) ([A-Z ]+)", stated[2])}      # a result that no rule has is not named
    counts = [len(rules)] + [sum(r["result"] == k for r in rules) for k in ("PASS", "PARTIAL", "NOT APPLICABLE")]
    need(counts == [int(stated[1])] + [named.get(k, 0) for k in ("PASS", "PARTIAL", "NOT APPLICABLE")], "the rows of the matrix do not add up to its summary")
    for r in rules:
        need(r["result"] != "PASS" or r["testRan"] and r["tracedAlerts"], f"{r['id']}: PASS without a traced alert")
    by_name = {short(r["name"]): r for r in rules}

    alerts, by_alert = [], {}
    for number, a in enumerate(found, 1):
        row, trace = a["row"], a["trace"]
        entry = {"id": f"A-{number:03}", "ruleId": uuid[row["rule_id"]], "timestamp": row["time"], "eventTime": trace["first_event"] if trace else row["source_event_time"],
                 "traced": trace is not None, "scenario": a["scenario"], "alertRef": trace["alert_id"] if trace else None, "sourceEvents": int(trace["source_events"]) if trace else None,
                 "endpointId": row["host"] or None, "sourceIp": row["source"] or None, "destinationIp": row["destination"] or None, "runs": a["runs"], "tracedIn": a["traced_in"], "evidenceId": None, "status": None}
        alerts.append(entry)
        if trace:
            by_alert[(trace["alert_id"], a["scenario"])] = entry

    events, evidence = [], []
    for i in register["overview"]:
        evidence.append({"id": i["id"], "kind": "overview", "title": i["name"], "captured": i["captured"], "images": [{"label": p["label"], **picture(p["file"])} for p in i.get("pictures") or [{"file": i["picture"], "label": {"EV-02": "Rule list", "EV-31": "Agent health"}.get(i["id"], "Dashboard")}]],
                         "text": plain(i["text"]), "limit": plain(i["limit"]), "validation": plain(i["validation"]), "ruleId": None, "runId": None, "scenario": None, "alertRef": None, "alertId": None})
    for i in register["detections"]:
        rule, base = by_name[i["rule"]], f"{i['id'].lower()}-{i['slug']}"
        need((i["alert"], i["scenario"]) in by_alert, f"{i['id']}: its alert is not in a report")
        alert = by_alert[(i["alert"], i["scenario"])]
        need(alert["ruleId"] == rule["id"] and alert["evidenceId"] is None, f"{i['id']}: wrong or repeated alert")
        alert["evidenceId"] = i["id"]
        alert["status"] = status_of(i["id"], texts[base + "-alert.png"]["text"])
        evidence.append({"id": i["id"], "kind": "detection", "title": i["rule"], "captured": register["captured"], "images": [{"label": "Alert", **picture(base + "-alert.png")}, {"label": "Source event", **picture(base + "-event.png")}],
                         "text": plain(i["text"]), "limit": plain(i["limit"]), "validation": f"Alert traced to test {i['scenario']}", "ruleId": rule["id"],
                         "runId": next(r["id"] for r in runs if r["folder"] == i["run"]), "scenario": i["scenario"], "alertRef": i["alert"], "alertId": alert["id"]})
        captured = list(events_of(i["id"], texts[base + "-event.png"]["text"]))
        need(len(captured) == alert["sourceEvents"], f"{i['id']}: the picture and the trace have different numbers of events")
        for number, (time, values) in enumerate(captured, 1):
            events.append({"id": f"{i['id']}-{number:02}", "basis": "captured", "category": rule["category"], "timestamp": time, "endpointId": values.get("host.name"), "count": 1, "ruleId": rule["id"], "alertId": alert["id"], "evidenceId": i["id"], "fields": values})
    for a in alerts:
        if a["traced"] and not a["evidenceId"]:
            rule = next(r for r in rules if r["id"] == a["ruleId"])
            events.append({"id": f"T-{a['id'][2:]}", "basis": "traced", "category": rule["category"], "timestamp": a["eventTime"], "endpointId": a["endpointId"], "count": a["sourceEvents"], "ruleId": a["ruleId"], "alertId": a["id"], "evidenceId": None,
                           "fields": {k: v for k, v in {"host.name": a["endpointId"], "source.ip": a["sourceIp"], "destination.ip": a["destinationIp"]}.items() if v}})
    records = []
    for r in load(DOCS / "alert-records.json"):      # checked against the reports by extract-alert-records.py --check
        item = next(e for e in evidence if e["id"] == r["evidence"])
        need((item["title"], item["alertRef"], item["runId"], item["scenario"]) == (r["rule"], r["alert"], r["run"], r["scenario"]), f"{r['id']}: does not match its evidence item")
        records.append({"id": r["id"], "evidenceId": r["evidence"], "ruleId": item["ruleId"], "alertId": item["alertId"], "runId": r["run"], "scenario": r["scenario"], "severity": r["severity"], "timestamp": r["alert_time"], "eventTime": r["event_time"],
                        "trigger": r["trigger"], "fields": {**r["fields"], **r["redacted"]}, "shown": len(r["fields"]), "original": r["original_fields"]})
    files = [i["file"] for e in evidence for i in e["images"]]
    need(sorted(files) == sorted(p.name for p in PICTURES.glob("*.png")), "the register and docs/screenshots do not list the same pictures")

    architecture = sections("architecture.md")
    endpoints = []
    for system, role, alias in table_of(architecture["Components"])["rows"]:
        name = re.match(r"`([A-Z0-9-]+)`", system)
        os = system.split(", ")[-1]
        endpoints.append({"id": name[1] if name else "SIEM", "os": os, "role": role, "address": alias.strip("`"), "platform": "windows" if "Windows" in os else "linux"})
    known = {e["id"] for e in endpoints}
    need({x["endpointId"] for x in alerts + events} - {None} <= known, "an alert names an unknown machine")

    cases = []
    for case, name, about, machines, folder in CASES:
        text = read(DOCS / name)
        content = blocks(text.split("\n", 1)[1])
        outcome = plain(re.search(r"## \d\. Conclusion\n\n\*\*(.+?)\*\*", text)[1]) if "Conclusion\n\n" in text else "Expected test activity, closed as benign."
        cases.append({"id": case, "title": re.sub(r"^Investigation(?: example)?: (.)", lambda m: m[1].upper(), text.split("\n", 1)[0][2:]), "document": f"docs/{name}", "outcome": outcome,
                      "ruleIds": about, "endpointIds": machines, "runId": next((r["id"] for r in runs if r["folder"] == folder), None), "runIds": [r["id"] for r in runs if r["folder"] == folder or f"runs/{r['folder']}/" in text], "content": content})
        need(set(machines) <= known and set(about) <= {r["id"] for r in rules}, f"{case} names an unknown rule or machine")

    catalogue = yaml.safe_load(read(ROOT / "ops/campaign/scenarios.yaml"))["scenarios"]
    executions = read_simulations(runs, alerts, rules, endpoints, catalogue)
    need({x["scenario"] for x in executions} == set(catalogue), "a scenario of the catalogue appears in no test run")
    attacks = [{"id": s, "title": c["title"], "activity": c["activity"], "byHand": c["mode"] == "operator" or any(x["scenario"] == s and x["status"] == "noted" for x in executions), "ruleIds": c["rules"], "cleanup": c["cleanup"]} for s, c in catalogue.items()]
    need({r for a in attacks for r in a["ruleIds"]} <= {r["id"] for r in rules}, "the catalogue names an unknown rule")
    traced_rows, traced_all = sum(a["traced"] for a in alerts), sum(r["tracedAlerts"] for r in rules)
    unknown = [a["id"] for a in alerts if not a["traced"] and UNREGISTERED in (a["sourceIp"], a["destinationIp"])]
    nessus = next(r for r in runs if r["id"] == next(x["runId"] for x in executions if x["scenario"] == "S23"))
    never = sorted({x["scenario"] for x in executions} - {x["scenario"] for x in executions if x["start"]})
    by_note = sorted({x["scenario"] for x in executions if x["operatorMachine"] == "note"})
    gaps = [
        *([{"title": f"Test {' and '.join(never)}", "text": "It never ran, so there is no result."}] if never else []),
        {"title": "Which machine is " + UNREGISTERED, "text": f"This alias stands for every machine that is not registered. That {' and '.join(by_note)} came from Kali is a note of the operator; the stored events do not name the machine. Only the tests with a signed report of Kali are tied to it. {len(unknown)} more alerts name the alias ({', '.join(unknown)}) and belong to no documented test."},
        {"title": "Side effects of the Nessus scan", "text": f"{nessus['traced']} of the {nessus['alerts']} alerts in run {nessus['id']} are traced to S23, because their events name the scanner. The other {nessus['alerts'] - nessus['traced']} fall into the same period and are listed as not attributed. INV-04 explains them as a group."},
        {"title": "Tests outside the campaigns", "text": f"A separate check traced {traced_all - traced_rows} more alerts of the core rules to controlled tests. No campaign report ties them to a scenario, so they appear here as a number only. INV-01 and INV-02 describe tests of that kind, from 22 December."},
        {"title": "Targets of S06", "text": "The rule groups connections by source machine. Its alert does not name the three machines that were contacted."},
        {"title": "Single attack signatures", "text": "The published reports link an alert to its rule and its number of source events. They do not list which Suricata signature raised it."},
    ]

    sigma, yara = len(list((ROOT / "rules/sigma").glob("*.yml"))), len(list((ROOT / "rules/yara").glob("*.yar")))
    local = len(re.findall(r"^alert ", read(ROOT / "rules/ids/vantage-local.rules"), re.M))
    ids = [r["result"] for r in rules if r["group"] == "ids"]
    content = [
        {"name": "Elastic Security", "implemented": f"{len(rules)} rules, all switched on in Kibana.", "tested": "Rule logic with invented events; the web and IDS rules also in a temporary Elasticsearch and through real Suricata.",
         "live": f"{counts[1]} PASS, {counts[2]} PARTIAL, {counts[3]} NOT APPLICABLE.", "limits": "Tests were simple and harmless. They do not show that the rules resist evasion."},
        {"name": "Sigma", "implemented": f"{sigma} portable rules with status \"test\", converted with the Sigma CLI.", "tested": "Converted queries ran on stored lab events on 23 December 2026: six rules find every event that the running rules find, the correlation finds three bursts.",
         "live": "Not validated live. They have never run as live alerts.", "limits": "The running rules were written separately and differ in places. There is no Sigma version of the port connection rule."},
        {"name": "YARA", "implemented": f"{yara} demonstration rules.", "tested": "On 13 December 2026 each rule matched its own harmless text file. No rule matched a file of another rule.",
         "live": "Not applicable. YARA is not connected to Elastic and scanned no real files.", "limits": "The rules match invented markers. They are not malware signatures."},
        {"name": "Suricata", "implemented": f"{local} own signatures and about 10,000 public ones on the lab network.", "tested": "51 checks with invented packets, from Suricata to the Elastic rule.",
         "live": f"Through the {len(ids)} IDS rules: {ids.count('PASS')} PASS, {ids.count('PARTIAL')} PARTIAL.", "limits": "Cannot read encrypted traffic. Slow scans can be missed."},
    ]
    volume = [{"dataset": k, "category": CATEGORY[k], "events": v["events"], "p50": v["p50"], "p95": v["p95"], "late": v["over_60_seconds"]} for k, v in sorted(snapshot["arrival_delay_seconds_last_hour"].items(), key=lambda x: -x[1]["events"])]
    data = {
        "meta": {"schemaVersion": 4, "classification": "evidence", "resultsDate": register["results"], "contentHash": "",
                 "alertsSince": snapshot["since"], "alertsUntil": snapshot["measured"].replace("Z", ":00Z"), "coreTracedAt": every["generated"].replace("Z", ":00Z"), "coreCurrentSince": current["evidence_since"]},
        "runs": runs, "scenarios": scenarios, "endpoints": endpoints, "rules": rules, "alerts": alerts, "events": events, "volume": volume,
        "attacks": attacks, "executions": executions, "simulationGaps": gaps, **read_story(runs, rules, executions, endpoints), "investigations": cases, "evidence": evidence, "records": records,
        "detectionContent": content, "retired": [{"name": n, "file": f"rules/retired/{f}", "date": d, "reason": plain(w), "last": plain(l), "replacedBy": pathlib.Path(b).stem} for n, f, d, w, l, b in re.findall(r"^\| \[(.+?)\]\((.+?)\) \| (.+?) \| (.+?) \| (.+?) \| \[.+?\]\((.+?)\) \|$", read(ROOT / "rules/retired/README.md"), re.M)], "trust": table_of(architecture["Trust boundaries"]), "sources": table_of(architecture["Telemetry sources"]),
        "limitations": [{"title": t, "content": [b for b in c if not b.get("text", "").startswith("Details: ")]} for t, c in sections("limitations.md").items()],
    }
    data["meta"]["contentHash"] = "sha256-" + hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    return data

def threshold(rule):
    if "threshold" not in rule:
        return None
    t = rule["threshold"]
    parts = [f"At least {t['value']} per " + ", ".join(t["field"])] + [f"at least {c['value']} different {c['field']}" for c in t.get("cardinality") or []]
    return "; ".join(parts)

def main():
    data = build()
    text = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    pictures = {p.name: p.read_bytes() for p in PICTURES.glob("*.png")}
    if sys.argv[1:] == ["--check"]:
        problems = []
        if not DATASET.exists() or read(DATASET) != text:
            problems.append("dataset")
        if {p.name: p.read_bytes() for p in SHOTS.glob("*")} != pictures:
            problems.append("pictures")
        if not any(data["meta"]["contentHash"] in read(p) for p in BOARD.glob("assets/*.js")):
            problems.append("built page (run npm run build in dashboard/app)")
        print("dashboard checked:", "OUT OF DATE: " + ", ".join(problems) if problems else "up to date")
        raise SystemExit(1 if problems else 0)
    DATASET.parent.mkdir(parents=True, exist_ok=True)
    SHOTS.mkdir(exist_ok=True)
    DATASET.write_text(text, encoding="utf-8", newline="\n")
    for old in SHOTS.glob("*.png"):
        if old.name not in pictures:
            old.unlink()
    for name, content in pictures.items():
        (SHOTS / name).write_bytes(content)
    print(f"written {DATASET.relative_to(ROOT).as_posix()} and {len(pictures)} pictures; now run: npm run build (in dashboard/app)")

if __name__ == "__main__":
    main()
