"""Read-only checks before a campaign: Elastic, rules, agents, sensor, scripts and machines."""
import shutil
import socket
import subprocess

from machine_manager import SILENT

DC_MINUTES = 35     # an unlicensed Windows Server switches itself off 60 minutes after the start; the domain test needs up to 20
SENSOR_MINUTES = 30

def sensor_active():
    return subprocess.run(["systemctl", "is-active", "-q", "vantage-suricata"]).returncode == 0

def port_open(address, port, seconds=2):
    try:
        with socket.create_connection((address, port), seconds):
            return True
    except OSError:
        return False

def probe(address, port=9):
    """One TCP connection attempt without data. (source port, answered); a refusal is an answer."""
    with socket.socket() as s:
        s.settimeout(3)
        s.bind(("", 0))
        return s.getsockname()[1], s.connect_ex((address, port)) in (0, 111)

def machine_ready(ctx, name):
    """(ready, what is missing). A domain controller that is about to switch itself off is not ready."""
    machine = ctx.machines[name]
    if not machine.address:
        return False, "not configured"
    try:
        found = machine.check(ctx.new_id("check"))
    except Exception as error:
        # A blocked port 22 looks like a machine that is off. Another Windows port tells the two apart.
        if str(error) == SILENT and any(ctx.port_open(machine.address, port) for port in (135, 445)):
            return False, "switched on, but port 22 does not answer: the one-time setup is missing on this machine"
        return False, str(error)
    ctx.facts[name] = found
    if name == "dc" and not found["licence_valid"] and found["uptime_minutes"] > DC_MINUTES:
        return False, f"its Windows licence has expired and it switches itself off in about {max(0, 60 - found['uptime_minutes'])} minutes. Restart it now, or start it again after that"
    if name in ("dc", "win11", "win10") and not found["sysmon"]:
        return False, "Sysmon is not running"
    if name == "kali" and not found.get("nmap"):
        return False, "nmap is missing"
    if name == "kali" and found.get("networks", 1) != 1:
        return False, f"it has {found['networks']} network connections; only the lab network is allowed during the scan"
    return True, ""

def elastic(ctx):
    """[(name, ok, detail)]"""
    rows = []
    try:
        health = ctx.elastic.health()
        rows.append(("Elasticsearch", health in ("green", "yellow"), health))
        rules = ctx.elastic.rules()
        expected = ctx.rule_files()
        running = {r["rule_id"]: r for r in rules}
        missing = [r["name"] for r in expected.values() if r["rule_id"] not in running]
        off = [r["name"] for i, r in running.items() if not r["enabled"]]
        broken = [r["name"] for r in rules if r["enabled"] and r["last_status"] not in ("succeeded", None)]
        rows.append(("Detection rules", not (missing or broken), f"{len(rules)} in Kibana, {sum(r['enabled'] for r in rules)} enabled; missing: {missing or 'none'}; switched off: {off or 'none'}; last run not successful: {broken or 'none'}"))
        agents = ctx.elastic.agents()
        for name, machine in ctx.machines.items():
            if machine.policy:
                rows.append((f"Elastic Agent of {machine.alias}", agents.get(machine.policy) == "online", agents.get(machine.policy, "not enrolled")))
    except Exception as error:
        rows.append(("Elastic", False, str(error)[:300]))
    return rows

def run(ctx, machines=True):
    rows = elastic(ctx)
    missing = [str(p.relative_to(ctx.root)) for p in ctx.required_files() if not p.exists()]
    rows.append(("Project files", not missing, "missing: " + ", ".join(missing) if missing else f"{len(ctx.required_files())} present"))
    for tool in ("ssh", "docker", "python3"):
        if not shutil.which(tool):
            rows.append((tool, False, "missing"))
    active, seen = ctx.sensor_active(), 0
    if active:                                                         # a running service proves nothing; its records must arrive
        try:
            seen = ctx.elastic.count(f"now-{SENSOR_MINUTES}m", [{"term": {"data_stream.dataset": "suricata.eve"}}])
        except Exception:
            pass
    rows.append(("Network IDS (Suricata)", bool(active and seen), (f"running, {seen} records in Elastic in the last {SENSOR_MINUTES} minutes" if seen else f"its service runs, but no record reached Elastic in the last {SENSOR_MINUTES} minutes") if active else "its service vantage-suricata does not run; 'run' in your own terminal sets it up and asks for your sudo password"))
    if machines:
        for name, machine in ctx.machines.items():
            if machine.target_only:
                up = ctx.port_open(machine.address, 445)
                rows.append((f"{machine.alias} (scan and SMB target only)", up, "port 445 answers" if up else "port 445 does not answer"))
                continue
            ok, why = machine_ready(ctx, name)
            label = "Kali" if name == "kali" else machine.alias
            left = ctx.facts.get(name, {}).get("leftovers") if ok else None
            rows.append((label, ok, why or ("ready" + (f"; leftovers: {', '.join(left)}" if left else ""))))
    return rows
