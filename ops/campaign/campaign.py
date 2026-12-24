#!/usr/bin/env python3
"""VANTAGE detection campaign: runs the harmless tests on all lab machines, then checks which alerts really appeared.

usage: campaign.py run              start a campaign, or continue the open one; safe to repeat after any interruption
       campaign.py resume           continue the open campaign and try failed steps again
       campaign.py status [ID]      the full campaign and all targeted tests; with an ID only that one
       campaign.py preflight        read-only check of Elastic, rules, sensor and machines
       campaign.py prepare [--share | --kali ADDRESS]    write the setup folder for the machines; --share also copies it to the VMware share
       campaign.py validate         check the alerts now
       campaign.py report           validate and write the evidence again
       campaign.py finalise         close the campaign as it is, with evidence, even if steps are missing
       campaign.py cleanup-check [--remove]    ask every machine for leftovers; --remove deletes objects with the test names
       campaign.py scenarios                   all scenarios, and a static check of your scripts in ops/campaign/scenarios/
       campaign.py record S29 BEGIN END         a test that was done by hand at a known time (UTC, 2026-01-31T12:00:00Z): trace its alerts, write the evidence
       campaign.py test S20 [S21 ...]          run only your scripts, wait for their alerts and write the evidence; about 2 to 16 minutes
       campaign.py test S09 S10                the web test alone: temporary site on Windows 11, requests, removal; about 25 minutes
       campaign.py test S01 S06                S01, S04, S05 and S06, S07, S08 on Windows 11 without the domain controller; about 10 to 20 minutes
       campaign.py test S20 S21 --on win10     the same tests on Windows 10 instead of Windows 11: S01, S04, S05, S07, S08, S20, S21
       campaign.py mark S20 start|end          note the time of a scenario that you run by hand, for example while you develop its script

exit codes: 0 complete, 1 a step, a rule or the cleanup failed, 2 the program could not work, 3 paused, something is missing
"""
import csv
import datetime
import fcntl
import ipaddress
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import yaml

import cleanup
import execution
import preflight
import report
import scenarios
import validation
from machine_manager import Machine

ROOT = HERE.parents[1]
TIMING = {"poll": 5, "telemetry": 240, "web_window": 1200, "scan_gap": 600, "settle": 900, "machine_wait": 3600, "machine_poll": 150, "restart": 90, "list_delay": 30}

WEB_TEST = {"S09", "S10"}                                              # built in, but they can also run alone: one temporary site serves both
ON_WIN10 = {"S01", "S04", "S05", "S07", "S08", "S20", "S21"}               # S06 needs three machines with an open port 445, S09 and S10 a web server
HOST_TEST = validation.HOST_TEST                                       # built in; two sessions on Windows 11, without the domain controller

def chosen(step, only):
    """Does this step belong to a targeted test of these scenarios?"""
    if step.name in HOST_TEST:
        return bool(HOST_TEST[step.name] & set(only))
    return step.name.removeprefix("scenario_") in only or bool(WEB_TEST & set(only)) and step.name in ("sensor", "iis_install", "web_requests", "iis_remove")

class Context:
    """Everything a step needs. The tests replace the machines, Elastic and the clock."""
    root, python, scenario_folder = ROOT, sys.executable, scenarios.FOLDER

    def __init__(self, config, home, public, elastic=None, machines=None):
        self.config, self.home, self.public, self._elastic = config, pathlib.Path(home), pathlib.Path(public), elastic
        self.timing = {**TIMING, **(config.get("timing") or {})}
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        key, hosts = ROOT / "secrets/campaign/id_ed25519", ROOT / "secrets/campaign/known_hosts"
        self.machines = machines or {n: Machine(n, m, key, hosts) for n, m in config["machines"].items()}
        self.facts, self.state, self.workstation = {}, None, "win11"
        # Your scripts run after the web server test and before the scans. A scenario on the SIEM needs no other machine to be set up.
        own = [execution.Step(f"scenario_{n}", f"Scenario {n}: {scenarios.SCENARIOS[n]['title']}", scenarios.execute, () if scenarios.SCENARIOS[n]["machine"] == "siem" else (scenarios.SCENARIOS[n]["machine"],))
               for n in scenarios.present(self.scenario_folder)]
        place = next(i for i, s in enumerate(execution.STEPS) if s.name == "scan_unauthorised")
        self.steps = execution.STEPS[:place] + own + execution.STEPS[place:]
        pointer = self.home / "current"
        if pointer.exists():
            self.load(pointer.read_text().strip())

    def use(self, name):
        """Run the workstation tests on another machine. Address, alias and policy change together, so every event and alert must come from that machine."""
        self.machines["win11"], self.machines[name], self.workstation = self.machines[name], self.machines["win11"], name

    # state
    def load(self, name):
        self.folder = self.home / name
        self.state = json.loads((self.folder / "state.json").read_text())

    def create(self, only=None):
        """only: a small run of these scenarios. It never becomes the current campaign, so an open one stays as it is."""
        now = datetime.datetime.now(datetime.timezone.utc)
        name = now.strftime("t%Y%m%d-%H%M%S" if only else "c%Y%m%d-%H%M%S")
        self.folder = self.home / name
        (self.folder / "output").mkdir(parents=True)
        self.state = {"id": name, "started": self.now_text(), "status": "open", "steps": {}}
        if only:
            self.state["only"], self.state["workstation"] = only, self.workstation
            self.steps = [s for s in [*execution.WORKSTATION, *self.steps] if chosen(s, only)]
            self.timing["web_window"] = min(self.timing["web_window"], 300)      # the events are stored by then; the alerts are waited for afterwards
            self.timing["machine_wait"] = -1                           # a missing machine is reported at once
        self.save()
        if not only:
            (self.home / "current").write_text(name + "\n")
        self.log(f"campaign {name} created")

    def save(self):
        new = self.folder / "state.new"
        new.write_text(json.dumps(self.state, indent=1))
        os.replace(new, self.folder / "state.json")

    @property
    def id(self):
        return self.state["id"]

    def step(self, name):
        return self.state["steps"].setdefault(name, {})

    # tools
    @property
    def elastic(self):
        if self._elastic is None:
            from alert_collector import Elastic
            self._elastic = Elastic()
        return self._elastic

    now_seconds, sleep = staticmethod(time.time), staticmethod(time.sleep)
    sensor_active, port_open = staticmethod(preflight.sensor_active), staticmethod(preflight.port_open)
    probe = staticmethod(preflight.probe)
    interactive = staticmethod(lambda: sys.stdin.isatty() and sys.stdout.isatty())

    def now_text(self):
        return datetime.datetime.fromtimestamp(self.now_seconds(), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def seconds(self, text):
        return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()

    def tracer(self):
        from correlation import Tracer
        return Tracer(self.elastic, self.machines, ROOT, self.state["started"])

    def new_id(self, word):
        return f"{word}-{time.time_ns() // 10**6}"

    def log(self, text, **more):
        print(f"{self.now_text()[11:19]}  {text}", flush=True)
        if self.state:
            with open(self.folder / "history.jsonl", "a") as file:
                file.write(json.dumps({"time": self.now_text(), "text": text, **more}) + "\n")

    def local(self, command, name, seconds, terminal=False):
        """Run a project script; its output goes to the private folder. terminal: sudo needs the keyboard and the screen."""
        try:
            if terminal:
                return subprocess.run(command, cwd=self.root, timeout=seconds).returncode, ""
            done = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=seconds, stdin=subprocess.DEVNULL)
            code, output = done.returncode, done.stdout + done.stderr
        except subprocess.TimeoutExpired:
            code, output = 124, f"stopped after {seconds} seconds"
        if self.state:
            with open(self.folder / "output" / f"siem-{re.sub(r'[^a-z0-9_-]', '-', name)}.txt", "a") as file:
                file.write(f"--- {self.now_text()} exit code {code}\n{output}\n")
        return code, output

    def keep_output(self, machine, job):
        try:
            answer = self.machines[machine].status(job)
        except Exception as error:
            answer = {"state": f"output not available: {error}"}
        if answer.get("state") != "unknown":
            (self.folder / "output" / f"{machine}-{job}.txt").write_text(answer.pop("log", "") + "\n" + json.dumps(answer) + "\n")

    def wait_from(self, begin, seconds, what):
        """Waits until BEGIN + SECONDS. After an interruption only the rest is waited."""
        rest = self.seconds(begin) + seconds - self.now_seconds()
        if rest > 0:
            self.log(f"waiting {rest / 60:.0f} minutes: {what}")
            self.sleep(rest)

    def ready(self, name):
        """A machine whose agent is offline can run a test, but its events would be missing. So it is not ready."""
        ok, why = preflight.machine_ready(self, name)
        policy = self.machines[name].policy
        if ok and policy and self.elastic.agents().get(policy) != "online":
            return False, "its Elastic Agent is offline"
        return ok, why

    def rule_files(self):
        return {(f, p.stem): json.loads(p.read_text()) for f in ("elastic", "exploitation", "ids") for p in sorted((ROOT / "rules" / f).glob("*.json"))}

    def required_files(self):
        tests = [ROOT / "ops/validation/detection" / n for n in ("Start-VantageDomainTest.ps1", "Start-VantageEndpointTest.ps1", "Test-VantagePortRule.ps1", "Start-VantageHostTest.ps1", "Install-VantageIISLab.ps1",
                                                                "port-test-listener.py", "ids-scan-test.sh", "web-request-test.py")]
        return tests + [ROOT / "scripts" / n for n in ("record-detection-test.py", "record-exploitation-test.py", "record-ids-test.py", "validate-detections.py", "authorised-scanners.py", "build-operations-dashboard.py", "check-public-repo.py")] + [ROOT / "ops/ids/install-suricata.sh"]

    def save_dashboard(self, target):
        """The dashboard as it is in Kibana now. Private: a live object can contain anything that was typed into it."""
        from alert_collector import load
        found = load("deploy-detection-rules").kibana("GET", "/api/saved_objects/dashboard/vantage-soc-operations")
        target.write_text(json.dumps(found) + "\n")

# --- the loop

def can_run(ctx, step):
    """(now, reason, worth waiting for)"""
    for before in step.after:
        if ctx.step(before).get("status") != "done":
            first = ctx.step(before)
            return False, f"waits for: {before}", first.get("status") != "failed" and first.get("worth", True)
    for name in step.machines:
        ok, why = ctx.ready(name)
        if not ok:
            return False, f"{'Kali' if name == 'kali' else ctx.machines[name].alias}: {why}", why != "not configured"
    return True, "", True

def wanted(ctx, step):
    if step.always_if:                                                 # a removal: only if there is something to remove
        before, flag = step.always_if
        return bool(ctx.step(before).get(flag))
    return True

def execute(ctx, step):
    state = ctx.step(step.name)
    state.update(status="running", attempts=state.get("attempts", 0) + 1, started=ctx.now_text())
    state.setdefault("first_started", state["started"])
    state.pop("reason", None)
    state.pop("worth", None)
    ctx.save()
    ctx.log(f"START {step.title}", step=step.name, attempt=state["attempts"])
    try:
        detail = step.run(ctx, step.name)
        state.update(status="done", detail=detail)
    except execution.Blocked as error:
        state.update(status="blocked", reason=str(error))
    except KeyboardInterrupt:
        ctx.save()
        raise
    except Exception as error:
        state.update(status="failed", reason=f"{type(error).__name__}: {error}" if not isinstance(error, (execution.JobFailed, execution.Unavailable)) else str(error))
    state["ended"] = ctx.now_text()
    ctx.save()
    ctx.log(f"{state['status'].upper()} {step.title}: {state.get('detail') or state.get('reason')}", step=step.name)

def test_steps(ctx, retry):
    """One pass after the other until every step is finished or nothing more can be expected."""
    if retry:
        for step in ctx.steps:
            if ctx.step(step.name).get("status") == "failed":
                ctx.step(step.name)["status"] = "open"
    end, told, hopeless = ctx.now_seconds() + ctx.timing["machine_wait"], None, set()
    while True:
        progress, waiting = False, []
        for step in ctx.steps:
            state = ctx.step(step.name)
            if state.get("status") in ("done", "failed") or step.name in hopeless or not wanted(ctx, step):
                continue
            # The web server is removed after the requests, or when they can no longer be sent.
            if step.name == "iis_remove" and ctx.step("iis_install").get("status") == "done" and ctx.step("web_requests").get("status") not in ("done", "failed") and ctx.now_seconds() < end:
                continue
            ok, why, worth = can_run(ctx, step)
            if not ok:
                state.update(status="blocked", reason=why, worth=worth)
                if worth:
                    waiting.append(f"{step.title}: {why}")
                continue
            execute(ctx, step)
            if state["status"] in ("done", "failed"):
                progress, end = True, ctx.now_seconds() + ctx.timing["machine_wait"]
            elif step.name == "sensor":
                state["worth"] = False
                hopeless.add(step.name)                                # needs a person at the keyboard; asking again changes nothing
            else:
                waiting.append(f"{step.title}: {state['reason']}")
        ctx.save()
        if progress:
            continue                                                   # a finished step may allow the next one
        if not waiting or ctx.now_seconds() > end:
            return
        if waiting != told:
            ctx.log("PAUSED, continues by itself as soon as this is solved:")
            for line in waiting:
                print("          -", line, flush=True)
            told = waiting
        ctx.sleep(ctx.timing["machine_poll"])

def tested(ctx):
    """[(name, end)] of all tests that ran, also those by hand."""
    out = [(s.name, ctx.step(s.name)["ended"]) for s in ctx.steps if s.name not in ("sensor", "iis_install", "iis_remove") and ctx.step(s.name).get("status") == "done"]
    return out + [(n, m[1]) for n, marks in ctx.state.get("marks", {}).items() for m in marks if len(m) == 2]

def judge(ctx):
    if ctx.state.get("only") and not WEB_TEST & set(ctx.state["only"]):      # no built-in test ran, so their recorders have nothing to say
        recorded = {"session": {"scenarios": []}, "exploitation": {"rules": []}, "ids": {"rules": [], "visibility": "not measured"}, "table": {}}
    else:
        recorded = validation.run_recorders(ctx)
    ctx.state["visibility"] = recorded["ids"]["visibility"]
    sees = bool(ctx.step("scan_unauthorised").get("telemetry", {}).get("scan seen by the sensor"))
    rules = ctx.rule_files()
    traces, links = validation.trace_all(ctx, rules)
    external, own = {}, {}
    for t in traces:
        if t["how"] == "built in":
            own[t["stem"]] = own.get(t["stem"], 0) + t["alerts"]
        else:
            external.setdefault(t["stem"], []).append((t["scenario"], t["result"], t["cause"], t["test_events"], t["alerts"]))
    rows = validation.judge(rules, {s.name: ctx.step(s.name).get("status", "open") for s in ctx.steps}, recorded, sees, own, external)
    last = max([end for _, end in tested(ctx)] + [""])
    live = {r["rule_id"]: r for r in ctx.elastic.rules()}
    rows = validation.only_this_version(validation.missing_runs(rows, live, last), live, traces)
    raw = ctx.elastic.alerts(ctx.state["started"])
    return {"rows": rows, "alerts": validation.attribute(raw, rows, ctx.state["steps"], links), "raw": raw, "traces": traces, "links": links}

def show(rows, alerts):
    for r in rows:
        print(f"  {r['result']:<28} {r['rule'].removeprefix('VANTAGE ')}" + (f"  ({r['cause']})" if r["cause"] else ""))
    print(f"  {validation.figures(rows)}\n  alerts: {len(alerts)}, unexpected: {sum(a['class'] == 'unexpected' for a in alerts)}, manual rule runs: {sum(a['raised_by'] != 'scheduled' for a in alerts)}")

def wait_for_alerts(ctx):
    """For a small run: looks every 20 seconds, and stops as soon as every test event has its alert. The rules keep their own schedule."""
    end = max(ctx.seconds(e) for _, e in tested(ctx)) + ctx.timing["settle"]
    ctx.log("waiting for the scheduled rules; they run every 5 minutes")
    while ctx.now_seconds() < end:
        traces, _ = validation.trace_all(ctx, ctx.rule_files())
        if traces and all(t["result"] == validation.PASS for t in traces):
            return
        ctx.sleep(20)

def small_run(ctx, numbers):
    """Runs scripts from ops/campaign/scenarios/ and nothing else. 0 every rule passed, 1 not, 3 a script could not run."""
    if WEB_TEST & set(numbers):
        numbers = sorted(WEB_TEST | set(numbers))
    for together in HOST_TEST.values():
        if together & set(numbers):
            numbers = sorted((together if ctx.workstation == "win11" else together & ON_WIN10) | set(numbers))
    missing = [n for n in numbers if n not in WEB_TEST.union(*HOST_TEST.values()) and f"scenario_{n}" not in {s.name for s in ctx.steps}]
    if missing:
        raise SystemExit(f"no script in ops/campaign/scenarios/ for: {', '.join(missing)}")
    ctx.state = None
    needed = {f"Elastic Agent of {ctx.machines[h].alias}" for n in numbers for h in scenarios.SCENARIOS[n]["hosts"]}
    if not show_checks([r for r in preflight.elastic(ctx) if not r[0].startswith("Elastic Agent") or r[0] in needed]):
        print("a part that this test needs is not ready; nothing was started")
        return 3
    ctx.create(sorted(set(numbers)))
    print("          connecting to the machines, then the tests, then up to 15 minutes until their alerts; keep this window open", flush=True)
    test_steps(ctx, False)
    open_steps = outstanding(ctx)
    for step, state in open_steps:
        ctx.log(f"NOT DONE {step.title}: {state.get('reason', 'open')}")
    code = finish(ctx, True)
    return 3 if code is None else 1 if code or open_steps else 0

def record(ctx, number, begin, end):
    """Evidence for one test by hand whose time is known. It runs nothing; the stored events must still carry the marker of the scenario."""
    if scenarios.SCENARIOS[number]["mode"] != "operator" and scenarios.SCENARIOS[number]["machine"] != "kali":
        raise SystemExit(f"{number} is not a test by hand")
    if not begin < end <= ctx.now_text():
        raise SystemExit("BEGIN must be before END, and both must be in the past")
    ctx.state = None
    ctx.create([number])
    ctx.state["started"], ctx.state["marks"] = begin, {number: [[begin, end]]}
    ctx.save()
    ctx.log(f"{number} by hand, {begin} to {end}")
    code = finish(ctx, True)
    return 3 if code is None else code

def finish(ctx, close):
    """Validation, cleanup check, evidence. Can be repeated: every report gets its own folder, and none is overwritten."""
    if not tested(ctx):
        ctx.log("no test step is done yet, so there is nothing to validate")
        return None
    if ctx.state.get("only"):
        wait_for_alerts(ctx)
    else:
        ctx.wait_from(max(end for _, end in tested(ctx)), ctx.timing["settle"], "last alerts of the scheduled rules")
    found = judge(ctx)
    rows, alerts, clean = found["rows"], found["alerts"], cleanup.check(ctx)
    folder = report.new_folder(ctx)
    done = lambda n: ctx.step(n).get("status") == "done"
    if not ctx.state.get("only"):
        ctx.log("dashboard: " + report.dashboard(ctx, folder, done("web_requests"), done("sensor")))
    private, public = report.write(ctx, folder, found, clean)
    show(rows, alerts)
    for what, state, detail in clean:
        ctx.log(f"cleanup {what}: {state}, {detail}")
    ctx.state["cleanup"], ctx.state["figures"] = clean, validation.figures(rows)
    ctx.log(f"private evidence: {private}")
    ctx.log(f"public evidence: {public or 'withheld, see above'}")
    ctx.local([ctx.python, str(ctx.root / "scripts/build-rule-matrix.py")], "rule-matrix", 60)
    ctx.local([ctx.python, str(ctx.root / "scripts/build-test-mapping.py")], "test-mapping", 60)      # shows the results of the matrix
    dirty = any(state in ("LEFTOVER", "UNKNOWN") for _, state, _ in clean)
    if close and not dirty:
        ctx.state["status"] = "closed"
    ctx.save()
    return 1 if dirty or any(r["result"] == validation.FAIL for r in rows) else 0

def outstanding(ctx):
    return [(s, ctx.step(s.name)) for s in ctx.steps if wanted(ctx, s) and ctx.step(s.name).get("status") != "done"]

def outcome(folder):
    """What the newest stored report says about each scenario of a targeted test. Without a report nothing is claimed."""
    reports = sorted(folder.glob("report-*/scenarios.csv"))
    found = {}
    for row in csv.DictReader(open(reports[-1])) if reports else []:
        if row["script_executed"] == "yes":
            bad = [k.replace("_", " ") for k in ("source_event_received", "alert_generated", "alert_correlated", "cleanup_verified") if row[k] != "yes"]
            found[row["scenario"]] = found.get(row["scenario"], []) + bad
    return found

def show_state(ctx, folder, state):
    changed = datetime.datetime.fromtimestamp((folder / "state.json").stat().st_mtime, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    kind = "targeted test" if state.get("only") else "full campaign"
    print(f"{kind} {state['id']}, started {state['started']}, {state['status']}, last change {changed}")
    steps = [s for s in [*execution.WORKSTATION, *ctx.steps] if chosen(s, state["only"])] if state.get("only") else ctx.steps
    for s in steps:
        now = state["steps"].get(s.name, {})
        why = now.get("reason") or now.get("detail")
        print(f"  {now.get('status', 'open'):<8} {s.title}" + (f"  ({why})" if why else ""))
    if any(state["steps"].get(s.name, {}).get("status") == "blocked" for s in steps):
        print("  'blocked' is what was missing at the last change. What is missing now: campaign.py preflight")
    if state.get("figures"):
        print("  last validation:", state["figures"])

def status(ctx, name=None):
    """Reads the stored states only. A targeted test never changes a full campaign, so both are shown."""
    if name:
        if not (ctx.home / name / "state.json").exists():
            print(f"no campaign {name}")
            return 2
        show_state(ctx, ctx.home / name, json.loads((ctx.home / name / "state.json").read_text()))
    elif ctx.state:
        show_state(ctx, ctx.folder, ctx.state)
    else:
        print("no full campaign yet; start with: campaign.py run")
    small = [ctx.home / name] if name else sorted(ctx.home.glob("t*/state.json"), reverse=True)
    small = [p if p.is_dir() else p.parent for p in small if name is None or name.startswith("t")]
    if small:
        print("result:" if name else "targeted tests, newest first; each has its own state and evidence:")
    for folder in small:
        state, found = json.loads((folder / "state.json").read_text()), outcome(folder)
        words = [f"{n} " + (("not passed: no " + ", no ".join(found[n]) if found[n] else "PASS") if n in found else "not run") for n in state["only"]]
        print(f"  {folder.name}  " + "; ".join(words) + ("" if found else "  (no report)"))
    return 0

def show_checks(rows):
    for name, ok, detail in rows:
        print(f"  {'ok     ' if ok else 'MISSING'} {name}: {detail}")
    print(f"{sum(ok for _, ok, _ in rows)} of {len(rows)} checks passed")
    return all(ok for _, ok, _ in rows)

def configuration():
    path = ROOT / "secrets/campaign.yaml"
    if not path.exists():
        raise SystemExit("secrets/campaign.yaml is missing; copy ops/campaign/config.example.yaml and enter the lab addresses")
    return path, yaml.safe_load(path.read_text())

def set_kali(path, config, address):
    ip = ipaddress.ip_address(address)
    if ip not in ipaddress.ip_network(config["siem"]["network"]) or str(ip) in config["known_hosts"]:
        raise SystemExit("the address of Kali must be in the lab network and must not belong to a known machine")
    text, number = re.subn(r'(?m)^(\s*kali:\s*\{address: )("[^"]*"|[0-9.]*)', rf'\g<1>"{ip}"', path.read_text())
    if number != 1:
        raise SystemExit("no kali line found in secrets/campaign.yaml")
    path.write_text(text)
    print("address of Kali stored")

def main(arguments):
    if not arguments or arguments[0] in ("-h", "--help"):
        raise SystemExit(__doc__)
    action, more = arguments[0], arguments[1:]
    allowed = {"run": [[]], "resume": [[]], "status": [[], *([w] for w in arguments[1:2] if re.fullmatch(r"[ct]\d{8}-\d{6}", w))], "preflight": [[]], "validate": [[]], "report": [[]], "finalise": [[]], "cleanup-check": [[], ["--remove"]], "scenarios": [[]], "mark": [[n, w] for n in scenarios.SCENARIOS for w in ("start", "end")]}
    other = action == "test" and more[-2:] == ["--on", "win10"]
    if action == "test":
        more = more[:-2] if other else more
        if not more or any(n not in scenarios.SCENARIOS for n in more):
            raise SystemExit(__doc__)
        if other and set(more) - ON_WIN10:
            raise SystemExit(f"on Windows 10 only: {', '.join(sorted(ON_WIN10))}. S06 needs three machines with an open port 445, S09 and S10 need a web server")
    elif action == "record":
        if len(more) != 3 or more[0] not in scenarios.SCENARIOS or not all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", t) for t in more[1:]):
            raise SystemExit(__doc__)
    elif action != "prepare" and more not in allowed.get(action, []) or action == "prepare" and more and more != ["--share"] and (len(more) != 2 or more[0] != "--kali"):
        raise SystemExit(__doc__)
    if action == "scenarios":
        rows = scenarios.overview()
        for number, text, ok in rows:
            print(f"  {'ok     ' if ok else 'PROBLEM'} {number}  {text}")
        return 0 if all(r[2] for r in rows) else 1
    path, config = configuration()
    if action == "prepare":
        if more and more[0] == "--kali":
            set_kali(path, config, more[1])
            return 0
        import prepare
        code = prepare.build(ROOT, config)
        return code or (prepare.share(ROOT, config) if more else 0)
    ctx = Context(config, ROOT / "evidence/campaign", ROOT / "docs/validation/runs")
    if action == "status":
        return status(ctx, *more)
    lock = open(ctx.home / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another campaign command is running; see: campaign.py status")
    if action == "preflight":
        return 0 if show_checks(preflight.run(ctx)) else 3
    if action == "cleanup-check" and not ctx.state:
        ctx.state = {"id": "none", "steps": {}, "started": ctx.now_text()}      # in memory only: no campaign exists yet
        ctx.log = lambda text, **more: print(text)
        ctx.local = lambda command, name, seconds, terminal=False: (lambda d: (d.returncode, d.stdout + d.stderr))(subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=seconds))
    if action == "test":
        if other:
            ctx.use("win10")
        return small_run(ctx, more)
    if action == "record":
        return record(ctx, *more)
    if action in ("run", "resume"):
        return campaign(ctx, action == "resume")
    if action == "mark" and (not ctx.state or ctx.state["status"] == "closed"):
        if more[1] == "end":
            raise SystemExit(f"first: campaign.py mark {more[0]} start")
        ctx.create()                                                   # only a record; it runs nothing
    if not ctx.state:
        raise SystemExit("no campaign yet; start with: campaign.py run")
    if action == "cleanup-check":
        if more:
            cleanup.remove(ctx)
        rows = cleanup.check(ctx)
        for what, state, detail in rows:
            print(f"  {state:<11} {what}: {detail}")
        return 1 if any(r[1] in ("LEFTOVER", "UNKNOWN") for r in rows) else 0 if all(r[1] == "CLEAN" for r in rows) else 3
    if action == "mark":
        number, word = more
        marks = ctx.state.setdefault("marks", {}).setdefault(number, [])
        if word == "start":
            if marks and len(marks[-1]) == 1:
                marks.pop()                                            # a start without an end counts for nothing
            marks.append([ctx.now_text()])
        elif not marks or len(marks[-1]) != 1:
            raise SystemExit(f"first: campaign.py mark {number} start")
        else:
            marks[-1].append(ctx.now_text())
        ctx.state["status"] = "open"
        ctx.save()
        ctx.log(f"{number} by hand: {word} noted" + ("; about 15 minutes later: campaign.py validate" if word == "end" else ""))
        return 0
    if action == "validate":
        if not tested(ctx):
            raise SystemExit("no test step is done yet")
        found = judge(ctx)
        rows = found["rows"]
        show(rows, found["alerts"])
        ctx.state["figures"] = validation.figures(rows)
        ctx.save()
        return 1 if any(r["result"] == validation.FAIL for r in rows) else 0
    code = finish(ctx, action == "finalise")
    return 3 if code is None else code

def campaign(ctx, retry):
    if retry and not ctx.state:
        raise SystemExit("no campaign yet; start with: campaign.py run")
    if not ctx.state or ctx.state["status"] == "closed" and not retry:
        rows = preflight.elastic(ctx)
        show_checks(rows)
        if not all(ok for name, ok, _ in rows if not name.startswith("Elastic Agent of")):       # a missing machine blocks only its own steps
            print("Elastic must be ready before a campaign starts; nothing was changed")
            return 3
        ctx.create()
    else:
        ctx.log(f"campaign {ctx.id} continues")
        ctx.state["status"] = "open"
    test_steps(ctx, retry)
    code = finish(ctx, False)
    rest = outstanding(ctx)
    if not rest and code is not None:
        if not any(state in ("LEFTOVER", "UNKNOWN") for _, state, _ in ctx.state["cleanup"]):
            ctx.state["status"] = "closed"
        ctx.save()
        ctx.log("campaign complete" if code == 0 else "campaign ran completely, but a rule or the cleanup failed; see the report")
        return code
    ctx.save()
    ctx.log("campaign paused; still open:")
    for step, state in rest:
        print(f"          - {step.title}: {state.get('status', 'open')}, {state.get('reason', '')}")
    print("          Continue any time with: python3 ops/campaign/campaign.py resume")
    return 1 if any(s.get("status") == "failed" for _, s in rest) or code == 1 else 3

if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)          # a stop from outside behaves like Ctrl+C
    try:
        raise SystemExit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        print("\nstopped; nothing is lost. A full campaign continues with: campaign.py resume. A targeted test is not continued: start it again")
        raise SystemExit(3)
