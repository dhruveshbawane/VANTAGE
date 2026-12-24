"""The scenario catalogue, the check of external scripts, and the steps that run them. A script makes real activity on a lab machine; it never writes to Elastic."""
import hashlib
import json
import pathlib
import re
import sys

import yaml

from machine_manager import JobFailed, Unavailable

HERE = pathlib.Path(__file__).resolve().parent
CATALOGUE = yaml.safe_load((HERE / "scenarios.yaml").read_text())
SCENARIOS, RULES = CATALOGUE["scenarios"], CATALOGUE["rules"]
FOLDER = HERE / "scenarios"
TYPES = {"win11": (".ps1",), "dc": (".ps1",), "linux": (".sh", ".py"), "kali": (".sh", ".py"), "siem": (".sh", ".py")}
RESULT = "SCENARIO-RESULT "
FORBIDDEN = (  # text in a script that has no place there, and why
    (r"\.alerts-security|/api/(detection_engine|alerting|saved_objects|fleet)|_bulk\b|_doc\b|:9200|:5601|:8220|:5044", "it talks to Elastic; a scenario must create real activity on the machine"),
    (r"api[_-]?key\s*=|BEGIN [A-Z ]*PRIVATE KEY", "it contains a credential"),
    (r"Clear-EventLog|wevtutil(\.exe)?\s+(cl|sl)\b|Set-MpPreference|Disable-NetFirewall|Set-NetFirewallProfile|ufw\s+(disable|reset)|auditpol.*(/clear|disable)|Stop-Service.*(Sysmon|Elastic)", "it deletes evidence or weakens the protection of the machine"),
    (r"Invoke-Expression|\biex\b|DownloadString|curl[^\n|]*\|\s*(ba)?sh", "it runs text from outside"))

def script(number, folder=None):
    """The file for a scenario, or None. More than one file is an error."""
    found = [p for p in sorted((folder or FOLDER).glob(f"{number}.*")) if p.suffix in (".ps1", ".sh", ".py")]
    if len(found) > 1:
        raise JobFailed(f"{number}: more than one script: {', '.join(p.name for p in found)}")
    return found[0] if found else None

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def problems(number, path):
    """Static check before a script may run. It finds mistakes; it is no proof that a script is harmless."""
    if number not in SCENARIOS:
        return ["the name must be a scenario of the catalogue, for example S20.ps1"]
    text, out, machine = path.read_text(encoding="utf-8", errors="replace"), [], SCENARIOS[number]["machine"]
    if path.suffix not in TYPES[machine]:
        out.append(f"{machine} needs {' or '.join(TYPES[machine])}")
    if path.suffix == ".ps1":
        if re.search(r"[^\x00-\x7f]", text):
            out.append("only plain ASCII; Windows PowerShell 5.1 reads other characters wrongly")
        for name in ("RunId", "Cleanup"):
            if not re.search(rf"\[(string|switch)\]\s*\${name}\b", text):
                out.append(f"the parameter -{name} is missing")
    else:
        for name in ("--run-id", "--cleanup"):
            if name not in text:
                out.append(f"the option {name} is missing")
    if RESULT.strip() not in text:
        out.append("the final line SCENARIO-RESULT is missing")
    if number not in text:
        out.append(f"the script does not name its own scenario {number}")
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    return out + [why for pattern, why in FORBIDDEN if re.search(pattern, code, re.I)]

def parse(log, number, run):
    """The script's own final statement. It proves only that the script ran."""
    line = next((l for l in reversed(log.splitlines()) if l.startswith(RESULT)), None)
    if line is None:
        raise JobFailed(f"{number}: the final line SCENARIO-RESULT is missing")
    try:
        found = json.loads(line[len(RESULT):])
    except ValueError:
        raise JobFailed(f"{number}: the final line is not valid JSON")
    if found.get("scenario") != number or found.get("run") != run:
        raise JobFailed(f"{number}: the final line belongs to another scenario or run")
    if found.get("cleanup") != "done":
        raise JobFailed(f"{number}: the script reports that its cleanup is not done")
    return found

def execute(ctx, step):
    """Run one external script, then its cleanup again as a check. Which alerts appeared is decided later."""
    number, state = step.removeprefix("scenario_"), ctx.step(step)
    item, path = SCENARIOS[number], script(number, ctx.scenario_folder)
    wrong = problems(number, path)
    if wrong:
        raise JobFailed(f"{path.name}: " + "; ".join(wrong))
    if item.get("sensor") and not ctx.sensor_active():
        raise JobFailed(f"{number} needs the network IDS, and its service vantage-suricata does not run")
    state["sha256"] = digest(path)
    targets = ",".join(ctx.machines[n].address for n in item.get("targets", []))
    run = f"{ctx.id}-{number.lower()}-{state['attempts']}"
    if item["machine"] == "siem":
        shell = [sys.executable] if path.suffix == ".py" else ["bash"]
        def call(name, more):
            code, output = ctx.local([*shell, str(path), "--run-id", name, *(["--targets", targets] if targets else []), *more], step, 600)
            if code:
                raise JobFailed(f"{path.name} ended with code {code}: {output[-300:].strip()}")
            return parse(output, number, name)
        found = call(run, [])
        call(run + "c", ["--cleanup"])
    else:
        machine = ctx.machines[item["machine"]]
        installed = ctx.facts.get(item["machine"], {}).get("scenarios", {}).get(number)
        if installed != state["sha256"]:
            raise JobFailed(f"{number} is {'not installed' if not installed else 'installed in another version'} on this machine; run 'campaign.py prepare' and its setup with the option for scenarios only")
        def call(name, action):
            machine.start(name, action, number=number[1:], **({"targets": targets} if targets else {}))
            try:
                answer = machine.wait(name, 900, ctx.timing["poll"])
            finally:
                ctx.keep_output(item["machine"], name)
            if answer["state"] != "finished" or answer.get("exit") != 0:
                raise JobFailed(f"{number}, {action}: {answer['state']}, exit code {answer.get('exit')}: {answer.get('log', '')[-300:].strip()}")
            return parse(answer["log"], number, name)
        found = call(run, "scenario")
        call(run + "c", "scenario-cleanup")
    state["reported"] = found
    state["cleaned"] = True
    arrived = received(ctx, step, number, max(1, int(found.get("actions") or 1)))
    return f"{path.name} ran, its cleanup was confirmed, " + ("its events are in Elastic" if arrived else "but its EVENTS ARE MISSING in Elastic")

def received(ctx, step, number, wanted):
    """Waits until the script's own events are stored, found by the rule's query and the marker of the scenario. Says nothing about alerts."""
    rules = {stem: (folder, rule) for (folder, stem), rule in ctx.rule_files().items()}
    tracer, end, found = ctx.tracer(), ctx.now_seconds() + ctx.timing["telemetry"], {}
    while True:
        for stem in SCENARIOS[number]["rules"]:
            folder, rule = rules[stem]
            found[stem] = tracer.trace(number, folder, stem, rule, ctx.step(step)["started"], ctx.now_text(), set())["test_events"]
        complete = all(n >= wanted for n in found.values())
        if complete or ctx.now_seconds() > end:
            ctx.step(step)["telemetry"] = {f"events for {k}": v for k, v in found.items()}
            ctx.log(f"telemetry, {number}: " + ", ".join(f"{v} of at least {wanted} events for {k}" for k, v in found.items()))
            return complete
        ctx.sleep(10)

def present(folder=None):
    return [n for n in SCENARIOS if script(n, folder)]

def overview(folder=None):
    """[(scenario, text, ok)] for 'campaign.py scenarios'."""
    rows = []
    for number, item in SCENARIOS.items():
        path = script(number, folder)
        if path:
            wrong = problems(number, path)
            rows.append((number, f"{item['title']}: {path.name}, " + ("; ".join(wrong) if wrong else "static check passed"), not wrong))
        else:
            rows.append((number, f"{item['title']}: " + {"builtin": "built in", "script": "SCRIPT NEEDED", "operator": "by hand, with 'campaign.py mark'"}[item["mode"]], True))
    known = {p.name for n in SCENARIOS for p in [script(n, folder)] if p}
    for path in sorted((folder or FOLDER).glob("*")):
        if path.suffix in (".ps1", ".sh", ".py") and path.name not in known and not path.name.startswith("template"):
            rows.append((path.stem, f"{path.name}: unknown scenario; add it to scenarios.yaml first", False))
    return rows
