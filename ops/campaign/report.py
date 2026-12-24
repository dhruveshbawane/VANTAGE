"""Writes the private and the public evidence of a campaign. Every report gets a new folder."""
import csv
import io
import json
import shutil

import validation
from alert_collector import load
from scenarios import RULES, SCENARIOS

RESULTS = (validation.PASS, validation.PARTIAL, validation.FAIL, validation.NOT_APPLICABLE, validation.NOT_TESTED)
DASHBOARD = "vantage-soc-operations"
logic = load("build-rule-matrix").logic

def table(rows):
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(rows[0]) if rows else ["empty"], lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()

def new_folder(ctx):
    folder = ctx.folder / ("report-" + ctx.now_text().replace("-", "").replace(":", ""))
    while folder.exists():
        folder = folder.with_name(folder.name + "b")
    folder.mkdir()
    return folder

def inventory(ctx, rows):
    live = {r["rule_id"]: r for r in ctx.elastic.rules()}
    out = []
    for r in rows:
        info, now = RULES[r["file"].split("/")[-1][:-5]], live.get(r["rule_id"], {})
        out.append({"rule": r["rule"], "rule_id": r["rule_id"], "enabled": now.get("enabled", "not in Kibana"), "severity": r["severity"], "type": r["type"], "category": r["category"], "integration": info["integration"], "fields": info["fields"],
                    "condition": info["condition"], "expected_alert": info["alert"], "scenarios": r["scenarios"], "last_run": now.get("last_run") or "", "last_status": now.get("last_status") or "", "file": r["file"]})
    return out

def steps(ctx):
    rows = [{"step": s.title, "status": ctx.step(s.name).get("status", "open"), "attempts": ctx.step(s.name).get("attempts", 0), "start": ctx.step(s.name).get("first_started", ""), "end": ctx.step(s.name).get("ended", ""),
             "events_in_elastic": "; ".join(f"{k}: {v}" for k, v in ctx.step(s.name).get("telemetry", {}).items())} for s in ctx.steps]
    for number, marks in ctx.state.get("marks", {}).items():
        rows += [{"step": f"{number} by hand: {SCENARIOS[number]['title']}", "status": "noted by the operator" if len(m) == 2 else "no end noted", "attempts": 1, "start": m[0], "end": m[1] if len(m) == 2 else "", "events_in_elastic": ""} for m in marks]
    return rows

def markdown(ctx, found, stages, clean, public):
    rows, alerts = found["rows"], found["alerts"]
    where = f" Workstation tests ran on Windows 10, {ctx.machines['win11'].alias}." if ctx.state.get("workstation") == "win10" else ""
    f, scheduled = validation.figures(rows), [a for a in alerts if a["raised_by"] == "scheduled"]
    complete = all(ctx.step(s.name).get("status") == "done" for s in ctx.steps)
    lines = [f"# Detection campaign {ctx.id}", "", f"Started {ctx.state['started']}, report of {ctx.now_text()}. Controlled, harmless tests in an isolated lab.", "",
             "**" + (f"Small run of {', '.join(ctx.state['only'])} only.{where}" if ctx.state.get("only") else "All test steps ran." if complete else "The campaign is not complete: at least one test step did not run.") + "**", "",
             f"- Rules: {f['rules']}, exercised in this campaign: {f['exercised']}", "- " + ", ".join(f"{f[k]} {k}" for k in RESULTS if f[k]),
             f"- Alerts: {len(scheduled)} scheduled ({sum(a['class'] == 'unexpected' for a in scheduled)} unexpected, {sum(a['class'].startswith('repetition') for a in scheduled)} repetitions), {len(alerts) - len(scheduled)} from manual rule runs, not counted", "",
             "## Test steps", "", "| Step | Status | Start (UTC) | End (UTC) | Events in Elastic |", "|---|---|---|---|---|"]
    lines += [f"| {s['step']} | {s['status']} | {s['start'] or '-'} | {s['end'] or '-'} | {s['events_in_elastic'] or '-'} |" for s in steps(ctx)]
    for category in ("Endpoint telemetry", "Network IDS"):
        lines += ["", f"## Rules on {category.lower().replace('ids', 'IDS')}", "", "| Rule | Severity | Test events | Alerts | Result | Reason |", "|---|---|---|---|---|---|"]
        lines += [f"| {r['rule'].removeprefix('VANTAGE ')} | {r['severity']} | {r['test_events']} | {r['alerts']} | {r['result']} | {r['cause'] or '-'} |" for r in rows if r["category"] == category]
    lines += ["", "## From script to alert", "", "Five separate checks. A later \"yes\" never follows from an earlier one.", "", "| Scenario | Rule | Script ran | Event stored | Alert raised | Alert traced | Cleanup checked |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {s['scenario']} | {s['rule']} | " + " | ".join(s[k] for k in validation.STAGES) + " |" for s in stages]
    lines += ["", "## Cleanup", "", "| Where | State | Detail |", "|---|---|---|"] + [f"| {a} | {b} | {c if not public or b == 'CLEAN' else 'see the private report'} |" for a, b, c in clean]
    lines += ["", "## How to read this", "", "- PASS: a scheduled alert was traced to the stored events of this campaign's test. PARTIAL: only a part was shown. FAIL: the test ran, the expected alert is missing.",
              f"- {validation.NOT_TESTED}: no statement in either direction; earlier results are in the rule validation matrix.",
              "- The tests imitate suspicious activity. No result means that a real attack was detected or that a system is vulnerable.",
              "- An alert belongs to one scenario only. An alert that adds no new test event is a repetition and counts nowhere.",
              f"- Network IDS visibility: {ctx.state.get('visibility', 'not measured')}", "- All hosts and addresses are aliases."]
    return "\n".join(lines) + "\n"

def technical(ctx, found, rules):
    """The longer report: how the lab, the rules and the method work, and what stays open."""
    rows = found["rows"]
    open_rows = [r for r in rows if r["result"] not in (validation.PASS, validation.NOT_APPLICABLE)]
    lines = [f"# Technical report, campaign {ctx.id}", "", "Results are in [summary.md](summary.md). This page explains how they were made.", "",
             "## Lab", "", "One Elastic node with Kibana, Logstash and Fleet Server; a domain controller, two Windows workstations and an Ubuntu endpoint with Elastic Agent; Sysmon on Windows; Suricata as network IDS on the SIEM. The lab network is isolated.", "",
             "## Method", "", "1. A program on the SIEM starts fixed, harmless tests on the machines over SSH. The key can start only listed tests.", "2. The program waits until the events of each test are stored.",
             "3. The rules run by themselves every five minutes and look back six. No rule is started by hand for the result.", "4. Two independent traces connect every scheduled alert with the stored events behind it: time, machine and a marker of the test must fit.",
             "5. Every machine is asked whether anything of the test is left.", "", "## Rules", "", "| Rule | Data | Condition | Expected alert | Scenarios |", "|---|---|---|---|---|"]
    lines += [f"| {r['rule'].removeprefix('VANTAGE ')} | {r['integration']} | {r['condition']} | {r['expected_alert']} | {r['scenarios'] or '-'} |" for r in rules]
    lines += ["", "## Open", ""] + ([f"- **{r['rule'].removeprefix('VANTAGE ')}**, {r['result']}: {r['cause']}" for r in open_rows] or ["- Nothing."])
    lines += ["", "## Files", "", "`rules.csv` results, `rule-inventory.csv` all rules, `scenarios.csv` the five checks, `alerts.csv` all alerts, `correlation.csv` alert to source events, `steps.csv` execution, `cleanup.csv` cleanup, `dashboard.ndjson` the dashboard as built from the source."]
    return "\n".join(lines) + "\n"

def write(ctx, folder, found, clean):
    """Private: everything. Public: aliases only, and only if the publication check accepts the folder."""
    rows, rules, stage_rows = found["rows"], inventory(ctx, found["rows"]), validation.stages(ctx, found["traces"], clean)
    links = [{k: l[k] or "" for k in l} for l in found["links"]]
    stamp = folder.name.removeprefix("report-")
    public = ctx.public / f"campaign-{ctx.id}-{stamp}"
    public.mkdir(parents=True)                                         # fails if it exists, so nothing is overwritten
    for target, is_public in ((folder, False), (public, True)):
        (target / "summary.md").write_text(markdown(ctx, found, stage_rows, clean, is_public))
        (target / "report.md").write_text(technical(ctx, found, rules))
        (target / "rules.csv").write_text(table(rows))
        (target / "rule-inventory.csv").write_text(table(rules))
        (target / "scenarios.csv").write_text(table(stage_rows))
        (target / "correlation.csv").write_text(table(links))
        (target / "steps.csv").write_text(table(steps(ctx)))
        (target / "cleanup.csv").write_text(table([{"where": a, "state": b, "detail": c if not is_public or b == "CLEAN" else "see the private report"} for a, b, c in clean]))
        (target / "alerts.csv").write_text(table([validation.public_alert(a) for a in found["alerts"]] if is_public else found["alerts"]))
    (folder / "alerts-full.json").write_text(json.dumps(found["raw"], indent=1))
    source = ctx.root / f"kibana/exports/{DASHBOARD}.ndjson"
    if source.exists():
        shutil.copy(source, public / "dashboard.ndjson")
    (public / "campaign.json").write_text(json.dumps({"id": ctx.id, "started": ctx.state["started"], "generated": ctx.now_text(), "figures": validation.figures(rows), "visibility": ctx.state.get("visibility"), "workstation": ctx.machines["win11"].alias,
                                                      "steps": {s.name: ctx.step(s.name).get("status", "open") for s in ctx.steps}, "logic": {rule["rule_id"]: logic(rule) for rule in ctx.rule_files().values()}, "rules": rows}, indent=1) + "\n")
    code, output = ctx.local([ctx.python, str(ctx.root / "scripts/check-public-repo.py")], "public-check", 120)
    if code:
        shutil.move(str(public), str(folder / "public-withheld"))
        ctx.log("the publication check found a problem; the public copy was moved to the private folder")
        return folder, None
    return folder, public

def dashboard(ctx, folder, web, ids):
    """Checks the 20 panels, adds the prepared ones only if every one of a section has data, exports the live version and takes a picture."""
    script, flags = str(ctx.root / "scripts/build-operations-dashboard.py"), []
    code, output = ctx.local([ctx.python, script, "--check"], "dashboard-check", 170)
    ctx.log("dashboard: " + (output.strip().splitlines() or ["no answer"])[-1])
    if code:
        return "existing panels without data; dashboard not changed"
    for flag, wanted in (("--web", web), ("--ids", ids)):
        if wanted:
            code, output = ctx.local([ctx.python, script, "--check", flag], f"dashboard-check{flag}", 170)
            if code == 0:
                flags.append(flag)
            else:
                ctx.log(f"dashboard: the {flag[2:]} panels are not added, because at least one has no data")
    ctx.save_dashboard(folder / "dashboard-before.json")
    if flags:
        code, output = ctx.local([ctx.python, script, "--apply", *flags], "dashboard-apply", 120)
        if code:
            return "the new panels could not be saved; the old version is in dashboard-before.json"
        ctx.save_dashboard(folder / "dashboard-after.json")
    code, _ = ctx.local(["bash", str(ctx.root / "scripts/capture-dashboard.sh"), DASHBOARD, str(folder / "dashboard.png"), "2026-12-20T00:00:00Z", "now", "4900" if len(flags) > 1 else "4200" if flags else "2300"], "dashboard-picture", 150)
    return (f"panels added: {', '.join(f[2:] for f in flags)}" if flags else "20 existing panels checked; no panel added") + ("; look at dashboard.png before you publish it" if code == 0 else "; the picture failed")
