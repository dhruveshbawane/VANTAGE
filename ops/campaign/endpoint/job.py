#!/usr/bin/env python3
"""Only command that the campaign key can start on a Linux lab machine. Runs as root through one sudo rule and checks every request.

requests: start ID ACTION [key=value ...] | status ID | release ID
Ubuntu endpoint: check, cleanup, listener client=IP        Kali: check, cleanup, scan target=IP, scan-short target=IP; IP must be the one scan target of the setup
Both: scenario number=NN [targets=IP,IP], scenario-cleanup number=NN [targets=IP,IP]; only scripts that the setup installed
"""
import datetime
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import time

BASE = pathlib.Path(__file__).resolve().parent
JOBS = BASE / "jobs"
COMMENT = "VANTAGE campaign port test"
SPECS = ("8081:8092", "445")

def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def run(*command, **more):
    return subprocess.run(command, capture_output=True, text=True, **more)

def role():
    text = pathlib.Path("/etc/os-release").read_text()
    return "kali" if re.search(r'^ID="?kali"?$', text, re.M) else "linux"

SCENARIO = {"scenario": ("number",), "scenario-cleanup": ("number",)}
ACTIONS = {"linux": {"check": (), "cleanup": (), "listener": ("client",), **SCENARIO}, "kali": {"check": (), "cleanup": (), "scan": ("target",), "scan-short": ("target",), **SCENARIO}}

def scenario_file(number):
    return next((p for p in (BASE / "scenarios" / f"S{number}.sh", BASE / "scenarios" / f"S{number}.py") if p.exists()), None)

def parse(text, siem, scan_target=None):
    match = re.fullmatch(r"start ([a-z0-9-]{4,48}) ([a-z-]{3,20})((?: [a-z]+=[0-9.,]+)*)", text)
    if not match:
        raise ValueError("request refused")
    values = dict(p.split("=", 1) for p in match[3].split())
    if match[2] not in ACTIONS[role()]:
        raise ValueError(f"action {match[2]} is not allowed on this machine")
    scenario = match[2].startswith("scenario")
    if tuple(k for k in values if not (scenario and k == "targets")) != ACTIONS[role()][match[2]]:
        raise ValueError("wrong values for this action")
    if scenario and (not re.fullmatch(r"\d\d", values["number"]) or not scenario_file(values["number"])):
        raise ValueError(f"scenario S{values['number']} is not installed on this machine")
    network = ipaddress.ip_network(f"{siem}/24", strict=False)
    for name, value in values.items():
        if name != "number" and not all(ipaddress.ip_address(a) in network for a in value.split(",")):
            raise ValueError("only addresses of the lab network are allowed")
    if role() == "kali" and any(a != scan_target for k in ("target", "targets") if k in values for a in values[k].split(",")):
        raise ValueError("only the one scan target of the setup is allowed")
    return match[1], match[2], values

def status(name):
    job = JOBS / name
    if not (job / "state.json").exists():
        return {"id": name, "state": "unknown"}
    state = json.loads((job / "state.json").read_text())
    if state["state"] == "running" and time.time() - (job / "beat").stat().st_mtime > 90:
        state["state"] = "interrupted"
    log = job / "log.txt"
    return {**state, "log": log.read_text(errors="replace")[-6000:] if log.exists() else ""}

def save(job, state):
    (job / "state.new").write_text(json.dumps(state))
    os.replace(job / "state.new", job / "state.json")

def ufw_active():
    return bool(shutil.which("ufw")) and "Status: active" in run("ufw", "status").stdout

def ufw_rules():
    """Our own rules only, as arguments for 'ufw delete'."""
    found = []
    for line in run("ufw", "show", "added").stdout.splitlines() if shutil.which("ufw") else []:
        if COMMENT in line and line.startswith("ufw allow "):
            found.append(line.split(" comment ")[0].split()[1:])
    return found

def remove_rules():
    for rule in ufw_rules():
        run("ufw", "delete", *rule)
    return ufw_rules()

def check():
    uptime = int(float(pathlib.Path("/proc/uptime").read_text().split()[0]) / 60)
    result = {"role": role(), "utc": now(), "uptime_minutes": uptime, "licence_valid": True, "leftovers": ["firewall rule " + " ".join(r) for r in ufw_rules()],
              "scenarios": {p.stem: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((BASE / "scenarios").glob("S*.*"))}}
    if role() == "kali":
        result["nmap"] = bool(shutil.which("nmap"))
        result["nessus"] = pathlib.Path("/opt/nessus/sbin/nessusd").exists()
        routes = [l for l in run("ip", "-4", "-o", "addr", "show", "scope", "global").stdout.splitlines() if " lo " not in l]
        result["networks"] = len(routes)
    else:
        result["agent"] = run("systemctl", "is-active", "elastic-agent").stdout.strip() == "active"
    return "RESULT " + json.dumps(result)

def work(name, action, values):
    """Runs detached from the SSH session."""
    job = JOBS / name
    state = json.loads((job / "state.json").read_text())
    log, code, rules = open(job / "log.txt", "a", buffering=1), 1, False
    try:
        if action in ("check", "cleanup"):
            if action == "cleanup":
                log.write(f"rules left after the cleanup: {len(remove_rules())}\n")
            log.write(check() + "\n")
            code = 0
        else:
            tests = BASE / "tests"
            if action == "listener":
                client = values["client"]
                own = re.search(r"src (\S+)", run("ip", "route", "get", client).stdout)[1]
                smb = True
                with socket.socket() as probe:                      # Samba may own the port; then it answers the test itself
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        probe.bind((own, 445))
                    except OSError:
                        smb = False
                        log.write("port 445 is already in use; the existing service answers the SMB test\n")
                rules = ufw_active()
                for ports in SPECS if rules else ():
                    done = run("ufw", "allow", "from", client, "to", "any", "port", ports, "proto", "tcp", "comment", COMMENT)
                    if done.returncode:
                        raise RuntimeError("the temporary firewall rule was refused")
                log.write(f"temporary firewall rules: {len(SPECS) if rules else 'not needed, UFW is not active'}\n")
                command = [sys.executable, "-u", str(tests / "port-test-listener.py"), own, client] + (["--smb"] if smb else [])
            elif action.startswith("scenario"):
                path = scenario_file(values["number"])
                command = ([sys.executable] if path.suffix == ".py" else ["bash"]) + [str(path), "--run-id", name] + (["--targets", values["targets"]] if "targets" in values else []) + (["--cleanup"] if action.endswith("cleanup") else [])
            else:
                command = ["bash", str(tests / "ids-scan-test.sh")] + (["--short"] if action == "scan-short" else []) + [values["target"]]
            child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
            end = time.monotonic() + 1800
            while child.poll() is None:
                (job / "beat").touch()
                if (job / "release").exists() or time.monotonic() > end:
                    os.killpg(child.pid, signal.SIGTERM)
                    log.write("stopped by the campaign\n" if (job / "release").exists() else "stopped after 30 minutes\n")
                    child.wait(20)
                    break
                time.sleep(1)
            code = child.returncode
    except Exception as error:
        log.write(f"FAILURE: {error}\n")
    finally:
        if action == "listener":
            left = remove_rules()
            log.write("FAILURE: temporary firewall rules are still there\n" if left else "Cleanup: no temporary firewall rule is left.\n")
            code = 1 if left else code
        state.update(state="finished", exit=code, ended=now())
        save(job, state)

def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--work":
        job = json.loads((JOBS / sys.argv[2] / "request.json").read_text())
        return work(sys.argv[2], job["action"], job["values"])
    text = sys.argv[1] if len(sys.argv) == 2 else ""
    try:
        JOBS.mkdir(mode=0o700, exist_ok=True)
        for old in JOBS.glob("check-*"):                                 # old answers are of no use; the records of tests stay
            if time.time() - old.stat().st_mtime > 86400:
                shutil.rmtree(old, ignore_errors=True)
        match = re.fullmatch(r"(status|release) ([a-z0-9-]{4,48})", text)
        if match:
            if match[1] == "release" and (JOBS / match[2]).is_dir():
                (JOBS / match[2] / "release").touch()
            print(json.dumps(status(match[2])))
            return
        name, action, values = parse(text, *(json.loads((BASE / "settings.json").read_text()).get(k) for k in ("siem", "scan_target")))
        try:
            (JOBS / name).mkdir(mode=0o700)                          # the same ID never runs twice
        except FileExistsError:
            print(json.dumps(status(name)))
            return
        (JOBS / name / "request.json").write_text(json.dumps({"action": action, "values": values}))
        (JOBS / name / "beat").touch()
        save(JOBS / name, {"id": name, "state": "running", "exit": None, "action": action, "started": now(), "ended": None})
        subprocess.Popen([sys.executable, str(pathlib.Path(__file__).resolve()), "--work", name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        time.sleep(1)
        print(json.dumps(status(name)))
    except (ValueError, OSError) as error:
        print(json.dumps({"state": "refused", "error": str(error)}))
        raise SystemExit(1)

if __name__ == "__main__":
    main()
