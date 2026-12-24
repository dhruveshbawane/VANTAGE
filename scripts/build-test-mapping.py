#!/usr/bin/env python3
"""Write docs/detection-test-mapping.md and docs/event-script-interface.md from the rule files, ops/campaign/scenarios.yaml and rules/telemetry-snapshot.json.

usage: build-test-mapping.py [--check]     --check: fail if a page is out of date
"""
import importlib.util
import json
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOGUE = yaml.safe_load((ROOT / "ops/campaign/scenarios.yaml").read_text())
SCENARIOS, INFO = CATALOGUE["scenarios"], CATALOGUE["rules"]
SNAPSHOT = json.loads((ROOT / "rules/telemetry-snapshot.json").read_text())
MACHINES = {"dc": "Domain controller (AD-SERVER-01)", "win11": "Windows 11 (ENDPOINT-02)", "win10": "Windows 10 (ENDPOINT-01)", "linux": "Ubuntu (ENDPOINT-03)", "kali": "Kali", "siem": "SIEM"}
MODES = {"builtin": "built in", "script": "own script", "operator": "by hand"}
spec = importlib.util.spec_from_file_location("matrix", ROOT / "scripts/build-rule-matrix.py")
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)

def status():
    """{rule name: (result, evidence)} from the generated matrix, so that there is only one source."""
    rows = re.findall(r"^\| \[(.+?)\]\(\.\./rules/.+?\) \|.+?\|.+?\|.+?\| (.+?) \| (.+) \|$", matrix.build(), re.M)
    return {name: (result, evidence) for name, result, evidence in rows}

def rules():
    out = []
    for folder in ("elastic", "exploitation", "ids"):
        for path in sorted((ROOT / "rules" / folder).glob("*.json")):
            rule = json.loads(path.read_text())
            out.append((folder, path.stem, rule, [n for n, s in SCENARIOS.items() if path.stem in s["rules"]]))
    return out

def data_class(folder, stem):
    seen = SNAPSHOT["rules"][stem]
    if seen["scheduled_alerts"]:
        return f"Real events: {seen['events']} matches, {seen['scheduled_alerts']} scheduled alerts"
    if seen["events"]:
        return f"Real events: {seen['events']} matches, no alert"
    return "Invented events only; the source sends nothing yet" if folder == "ids" or INFO[stem]["integration"] == "IIS" else "Invented events only; the source is live"

def mapping():
    state, every = status(), rules()
    groups = {"Real events and alerts exist": [], "Invented events only so far": [], "Tested by an own script or by hand": []}
    lines = []
    for folder, stem, rule, tests in every:
        name = rule["name"].removeprefix("VANTAGE ")
        result, evidence = state[name]
        manual = [n for n in tests if SCENARIOS[n]["mode"] != "builtin"]
        groups["Real events and alerts exist" if SNAPSHOT["rules"][stem]["scheduled_alerts"] else "Invented events only so far"].append(name)
        if manual:
            groups["Tested by an own script or by hand"].append(f"{name} ({', '.join(manual)})")
        machines = list(dict.fromkeys(MACHINES["win11" if n == "S10" else SCENARIOS[n]["machine"]] for n in tests))
        targets = list(dict.fromkeys(MACHINES[h] for n in tests for h in SCENARIOS[n]["hosts"]))
        info = INFO[stem]
        lines += [f"### {name}", "", "| | |", "|---|---|", f"| Rule ID | `{rule['rule_id']}` |", f"| Enabled, severity, type | Yes, {rule['severity']}, {rule['type']} |",
                  f"| Machine | {', '.join(targets) or ('The network IDS on the SIEM' + ('; scans come from ' + ', '.join(machines) if machines else '') if folder == 'ids' else 'None in this lab')} |", f"| Integration | {info['integration']} |",
                  f"| Telemetry | {'; '.join(dict.fromkeys(SCENARIOS[n]['events'] + ' in ' + SCENARIOS[n]['stream'] for n in tests)) or 'Suricata records'} |", f"| Fields | {info['fields']} |",
                  f"| Condition | {info['condition']} |", f"| Test | {'; '.join(f'{n} {SCENARIOS[n]['title']} ({MODES[SCENARIOS[n]['mode']]})' for n in tests) or ('None: only the Ubuntu endpoint may be scanned, and this rule needs other targets' if folder == 'ids' else 'None; do not test it with invented records')} |",
                  f"| Expected alert | {info['alert']}, {rule['severity']} |", f"| Stored since 20 December | {data_class(folder, stem)} |", f"| Status | **{result}**: {evidence} |", ""]
    late = SNAPSHOT["arrival_delay_seconds_last_hour"]
    head = ["# Detection-to-test mapping", "", f"All {len(every)} rules: what each one needs and which test proves it. Built by `scripts/build-test-mapping.py`; counts measured {SNAPSHOT['measured']}. The [interface for event scripts](event-script-interface.md) describes the tests.", "",
            "A count of matches is no validation: normal activity also matches. Only the status line says what was proven.", "", "## Overview", "",
            "| Group | Rules |", "|---|---|"] + [f"| {g}: {len(r)} | {', '.join(r)} |" for g, r in groups.items()]
    head += ["", "A rule in the third group is also in one of the first two.", "", "## How late events arrive", "", "Rules run every 5 minutes and look back 6. An event that arrives more than 60 seconds late can be missed. Last hour before the measurement:", "",
             "| Data | Events | Half within | 95 % within | Over 60 s |", "|---|---|---|---|---|"] + [f"| {k} | {v['events']} | {v['p50']} s | {v['p95']} s | {v['over_60_seconds']} |" for k, v in sorted(late.items())]
    head += ["", "## Rules", ""]
    return "\n".join(head + lines).rstrip() + "\n"

def interface():
    names = {stem: (rule["name"].removeprefix("VANTAGE "), rule["rule_id"], rule["severity"]) for _, stem, rule, _ in rules()}
    needed = [n for n, s in SCENARIOS.items() if s["mode"] == "script"]
    lines = ["# Interface for event scripts", "", "How to add a script that creates real test events. Built by `scripts/build-test-mapping.py` from `ops/campaign/scenarios.yaml`.", "",
             f"**Scripts in place: {', '.join(n + next((ROOT / 'ops/campaign/scenarios').glob(n + '.*')).suffix for n in needed)}.** They are also the best examples for new ones. By hand: {', '.join(n for n, s in SCENARIOS.items() if s['mode'] == 'operator')}. All others are built in.", "",
             "## Rules for every script", "",
             "1. **Real, harmless activity on the machine.** Never write to Elasticsearch or Kibana, never start a detection rule, never write invented lines to a log.",
             "2. **Name:** `ops/campaign/scenarios/S20.ps1` (Windows PowerShell 5.1, plain ASCII) or `S22.sh` / `S22.py`. One file per scenario. Start from `template.ps1` or `template.sh`.",
             "3. **Call:** Windows `-RunId ID [-Targets IP,IP] [-Cleanup]`, Linux `--run-id ID [--targets IP,IP] [--cleanup]`. No questions, no other required values. Limit: 10 minutes on the SIEM, 15 on the machines.",
             "4. **Marker:** use exactly the test names below. Without the marker the campaign does not recognise the event.",
             "5. **Cleanup:** remove everything at the end, also after an error. The cleanup call must work alone, more than once, and if nothing exists.",
             "6. **Check yourself:** read the local log and fail if the expected event is missing.", "7. **Last line**, then exit code 0:", "",
             "```text", 'SCENARIO-RESULT {"scenario":"S20","run":"ID","started":"2026-01-01T10:00:00Z","ended":"2026-01-01T10:00:05Z","actions":3,"cleanup":"done"}', "```", "",
             "## How the campaign recognises success", "", "| Question | Answered by |", "|---|---|", "| Did the script run? | Exit code 0 and a final line with the right scenario and run |", "| Did the event arrive? | A stored event on the right host, in the time of the test, with the marker |",
             "| Was an alert raised? | An alert of the rule from a scheduled run; manual runs never count |", "| Does it belong to this test? | The alert's source events are the test's events. One alert counts for one scenario; a repetition counts nowhere |", "| Is everything removed? | The script's cleanup runs a second time, and the machine is asked for leftovers |", "",
             "Longest expected time from event to alert: 7 minutes (at most 5 until the next run, plus arrival and run time). The campaign waits 15 minutes before it decides.", "",
             "## Add or change a script", "",
             "1. Save it in `ops/campaign/scenarios/`. A new number also needs an entry in `ops/campaign/scenarios.yaml`: machine, marker, hosts and rules. The marker itself is checked by `rules/validation-tests.json` for core rules, by the word `detection-test` for web and endpoint rules, and by the source address for the network IDS.",
             "2. Check and pack it:", "", "```bash", "python3 ops/campaign/campaign.py scenarios          # static check", "python3 ops/campaign/campaign.py prepare --share    # new setup folder, copied to the VMware share", "```", "",
             "3. Only for scripts that run on another machine: replace them there, `setup-windows.cmd -ScenariosOnly` as administrator or `sudo bash setup-linux.sh --scenarios-only`, for Ubuntu also with `ops/campaign/install-linux-scripts.sh` on the SIEM. The SIEM cannot do this, on purpose: its key may start installed tests, but not bring new code. The campaign refuses a file that differs from yours.",
             "4. Run only this script:", "", "```bash", "python3 ops/campaign/campaign.py test S20", "```", "",
             "This starts the script on its machine, waits for its events and for the scheduled rule, checks the cleanup and writes the evidence. It ends as soon as every test event has its alert, at the latest after 15 minutes. `campaign.py run` includes the script later.", "",
             "For a script that you start by hand: `campaign.py mark S20 start`, run it, `campaign.py mark S20 end`, and 15 minutes later `campaign.py validate`.", "", "## Scenarios", ""]
    for number, s in SCENARIOS.items():
        lines += [f"### {number} {s['title']}", "", "| | |", "|---|---|", f"| Kind | {MODES[s['mode']]} |", f"| Machine | {MACHINES[s['machine']]}" + (f"; target: {', '.join(MACHINES[t] for t in s['targets'])}" if s.get("targets") else "") + " |", f"| Privileges | {s['privileges']} |", f"| Activity | {s['activity'].strip().replace('|', chr(92) + '|')} |",
                  f"| Events | {s['events']} |", f"| Data stream | `{s['stream']}` |", f"| Fields | {', '.join(dict.fromkeys(f.strip() for r in s['rules'] for f in INFO[r]['fields'].split(',')))} |", f"| Marker | {s['marker']} |"]
        lines += [f"| Rule | {names[r][0]}, `{names[r][1]}`, {names[r][2]} |" for r in s["rules"]]
        lines += ["| Longest delay | 7 minutes |", f"| Cleanup | {s['cleanup']} |", ""]
    return "\n".join(lines).rstrip() + "\n"

bad = 0
for name, text in (("detection-test-mapping.md", mapping()), ("event-script-interface.md", interface())):
    page = ROOT / "docs" / name
    if sys.argv[1:] == ["--check"]:
        bad += not (page.exists() and page.read_text() == text)
    else:
        page.write_text(text)
print("test mapping checked: " + ("OUT OF DATE" if bad else "up to date"))
sys.exit(1 if bad else 0)
