#!/usr/bin/env python3
"""Test ops/campaign with invented machines, an invented Elastic and a fast clock. Sends nothing and needs no lab.
This proves how the program behaves, not that a detection works."""
import contextlib
import io
import json
import pathlib
import re
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ops/campaign"))
import campaign
import cleanup
import correlation
import execution
import machine_manager
import preflight
import report
import scenarios
import validation

results = []
FILES = ("summary.md", "report.md", "rules.csv", "rule-inventory.csv", "scenarios.csv", "correlation.csv", "alerts.csv", "steps.csv", "cleanup.csv")
def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:600]}"))

class Clock:
    now = 1.8e9
    def sleep(self, seconds):
        self.now += seconds
        for hook in list(self.hooks):
            hook()
    hooks = []
    def time(self):
        return self.now
    monotonic = time
clock = Clock()
machine_manager.time = clock

LOGS = {"domain-test": (None, "Test account for Windows 11: X", "PASS: all expected Windows events were written."), "listener": (None, "listening for up to 600 seconds", "ports reached by the client: 13 of 13"),
        "endpoint-test": (30, "", "PASS: local events were written."), "host-test": (10, "", "PASS: all three host tests are done and cleaned up."), "iis-check": (5, "", "All checks passed. Nothing changed."),
        "iis-install": (60, "", "PASS: the test site is ready."), "iis-remove": (60, "", "PASS: test site, IIS and firewall rules are removed."), "scan": (300, "", "PASS: all scans sent."), "scan-short": (20, "", "PASS: all scans sent."),
        "check": (1, "", ""), "cleanup": (1, "", ""), "restart": (1, "", "restart in 20 seconds"), "scenario": (5, "", ""), "scenario-cleanup": (2, "", "")}

class Fake(machine_manager.Machine):
    """Speaks the same requests as the real machines, one level above SSH."""
    def __init__(self, name, address="192.0.2.99", **settings):
        super().__init__(name, {"address": address, "alias": {"dc": "AD-SERVER-01", "win11": "ENDPOINT-02", "linux": "ENDPOINT-03", "win10": "ENDPOINT-01", "kali": "203.0.113.254"}[name], "policy": None if name == "kali" else name, "target_only": name == "win10"}, None, None)
        self.texts_seen = []
        self.jobs, self.ran, self.down, self.fail, self.left, self.texts, self.halfway = {}, [], None, {}, [], {}, False
        self.facts = {"licence_valid": True, "uptime_minutes": 10, "sysmon": True, "allow_restart": True, "nmap": True, "networks": 1, **settings}
    def ask(self, text):
        if not self.address:
            raise machine_manager.Unavailable("not configured")
        if self.down:
            raise machine_manager.Unavailable(self.down)
        word, job, *more = text.split()
        if word == "start": self.texts_seen.append(text)
        if word == "start" and job not in self.jobs:
            self.jobs[job] = {"action": more[0], "begin": clock.now, "released": False, "number": next((m[7:] for m in more if m.startswith("number=")), "")}
            self.ran.append(more[0])
            if more[0] in ("cleanup", "iis-remove"):
                self.left = []
            if more[0] == "iis-install" and self.halfway:
                self.left = ["IIS test site (action iis-remove)"]
        if job not in self.jobs:
            return {"state": "unknown"}
        entry = self.jobs[job]
        if word == "release":
            entry["released"] = True
        seconds, first, last = LOGS[entry["action"]]
        if entry["action"] in self.fail and self.fail[entry["action"]] > 0:
            if not entry.get("counted"):
                self.fail[entry["action"]] -= 1
                entry["counted"] = True
        if entry.get("counted"):
            return {"state": "finished", "exit": 1, "log": "FAILURE: invented"}
        over = entry["released"] or (seconds is not None and clock.now - entry["begin"] >= seconds) or (entry["action"] == "listener" and self.reached())
        if entry["action"] in ("check", "cleanup"):
            last = "RESULT " + json.dumps({**self.facts, "leftovers": self.left})
        if entry["action"].startswith("scenario"):
            last = scenarios.RESULT + json.dumps({"scenario": "S" + entry["number"], "run": job, "cleanup": "done", "actions": 1})
        last = self.texts.get((entry["action"], self.ran.count(entry["action"]))) or last
        return {"state": "finished", "exit": 0, "log": first + "\n" + last} if over else {"state": "running", "exit": None, "log": first}
    reached = staticmethod(lambda: False)

RULES = {(f, p.stem): json.loads(p.read_text()) for f in ("elastic", "exploitation", "ids") for p in (ROOT / "rules" / f).glob("*.json")}

class FakeElastic:
    def __init__(self):
        self.silent, self.extra = set(), []
    def health(self): return "yellow"
    def rules(self): return [{"rule_id": r["rule_id"], "name": r["name"], "enabled": True, "severity": r["severity"], "last_run": "2099-01-01T00:00:00Z", "last_status": "succeeded"} for r in RULES.values()]
    def agents(self): return {n: "online" for n in ("dc", "win11", "linux", "win10")}
    def count(self, since, filters): return 0 if any(s in json.dumps(filters) for s in self.silent) else 7
    def alerts(self, since): return self.extra

class FakeTracer:
    def __init__(self, ctx): self.ctx = ctx
    def trace(self, number, folder, stem, rule, begin, end, claimed):
        none = stem in self.ctx.no_alert or stem in self.ctx.disagree
        return {"scenario": number, "rule": rule["name"], "rule_id": rule["rule_id"], "test_events": 2, "alerts": 0 if none else 2, "repeated": 0, "manual": 0, "other_alerts": 0, "covered": 0 if none else 2, "late": 0, "links": []}

EMPTY = pathlib.Path(tempfile.mkdtemp())
class Fast(campaign.Context):
    scenario_folder = EMPTY
    def __init__(self, home, machines, elastic, **options):
        config = {"siem": {"address": "192.0.2.10", "interface": "eth0", "network": "192.0.2.0/24"}, "known_hosts": ["192.0.2.10"], "machines": {}}
        self.sensor, self.tty, self.calls, self.codes, self.no_alert, self.web_open, self.authorised, self.disagree = True, True, [], {}, set(), False, False, set()
        self.__dict__.update(options)
        super().__init__(config, pathlib.Path(home) / "private", pathlib.Path(home) / "public", elastic, machines)
    now_seconds, sleep = staticmethod(lambda: clock.now), staticmethod(lambda s: clock.sleep(s))
    def sensor_active(self): return self.sensor
    def port_open(self, address, port, seconds=2): return self.web_open if port == 80 else True
    def interactive(self): return self.tty
    def probe(self, address): return 40000, True
    def save_dashboard(self, target): self.calls.append("save dashboard")
    def tracer(self): return FakeTracer(self)
    def local(self, command, name, seconds, terminal=False):
        words = [pathlib.Path(str(c)).name if "/" in str(c) else str(c) for c in command]
        self.calls.append(" ".join(words[1:]))
        for part, answer in self.codes.items():
            if part in self.calls[-1]:
                return answer
        if "install-suricata.sh" in self.calls[-1] and "--install" in words:
            self.sensor = True
        if "authorised-scanners.py" in words:
            self.authorised = "--add" in words or self.authorised and "--remove" not in words
            return 0, ("scanner 1: authorised, until x\n" if self.authorised else "") + "0 scanners in the list; live hook: same"
        since = {"session": "record-detection-test.py", "exploitation": "record-exploitation-test.py", "ids": "record-ids-test.py", "table": "validate-detections.py"}
        for key, script in since.items():
            if script in words:
                file = {"session": "detection-session.json", "exploitation": "exploitation-test.json", "ids": "ids-test.json", "table": "detection-validation.json"}[key]
                folder = self.home / f"rec-{key}"
                folder.mkdir(exist_ok=True)
                (folder / file).write_text(json.dumps(self.recorded(key)))
                return 0, f"saved {folder}"
        return 0, "ok"
    def recorded(self, key):
        def row(stem, rule):
            missing = stem in self.no_alert
            return {"rule": rule["name"].removeprefix("VANTAGE "), "test_events": 5, "alerts": 0 if missing else 1, "result": "FAIL" if missing else "PASS"}
        if key in ("exploitation", "ids"):
            return {"visibility": "invented", "rules": [row(s, r) for (f, s), r in RULES.items() if f == key]}
        names = [("windows_failed_logon", "a"), ("windows_failed_logon", "b"), ("windows_failed_logon_threshold", "Six failed network logons from one source"), ("windows_failed_logon_threshold", "c"),
                 ("windows_privileged_group_change", "d"), ("windows_privileged_group_change", "Default group of a new local account stays quiet"), ("network_port_sweep_threshold", "e")]
        if key == "session":
            return {"scenarios": [{"scenario": t, "rule": RULES["elastic", s]["name"], "events": 0 if t.startswith("Six failed network") else 1, "alerts": 0 if "quiet" in t or s in self.no_alert else 1,
                                   "result": "NO EVENTS" if t.startswith("Six failed network") else "FAIL" if s in self.no_alert else "PASS"} for s, t in names]}
        return {"rules": {"windows_new_account": {"attributed_alerts": 2, "controlled_test_events": 2, "missed_test_events": 0}}}
    def rule_files(self): return RULES

def lab(**kali):
    m = {n: Fake(n, f"192.0.2.{i}") for i, n in enumerate(("dc", "win11", "linux", "win10"), 11)}
    m["kali"] = Fake("kali", kali.get("address", "192.0.2.50"))
    begins = lambda machine, action: [j["begin"] for j in machine.jobs.values() if j["action"] == action] or [0]
    m["linux"].reached = lambda: max(begins(m["win11"], "host-test")) >= max(begins(m["linux"], "listener"))
    return m

def new(machines=None, **options):
    clock.hooks = []
    return Fast(tempfile.mkdtemp(), machines or lab(), FakeElastic(), **options)

def go(ctx, retry=False):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = campaign.campaign(ctx, retry)
    return code, out.getvalue()

def again(ctx, **options):
    """The same campaign after a restart of the program: everything comes from the stored state."""
    fresh = Fast(ctx.home.parent, ctx.machines, ctx.elastic, **{"sensor": ctx.sensor, "no_alert": ctx.no_alert, **options})
    return fresh

def states(ctx): return {s.name: ctx.step(s.name).get("status") for s in ctx.steps}
def rows(ctx):
    import csv
    return {r["file"].split("/")[-1][:-5]: r for r in csv.DictReader(open(sorted(ctx.folder.glob("report-*"))[-1] / "rules.csv"))}

# 1. complete campaign
ctx = new(); code, out = go(ctx); r = rows(ctx)
check("the matrix and then the test mapping are renewed after a campaign", [c for c in ctx.calls if "build-" in c][-2:] == ["build-rule-matrix.py", "build-test-mapping.py"], ctx.calls[-4:])
check("complete campaign ends with 0 and is closed", code == 0 and ctx.state["status"] == "closed" and set(states(ctx).values()) == {"done"}, (code, states(ctx), out[-800:]))
check("a second report never overwrites the first", len(list(ctx.folder.glob("report-*"))) == 1)
stage = open(next(ctx.folder.glob("report-*")) / "scenarios.csv").read()
check("five separate proof stages per scenario", all(s in stage for s in validation.STAGES) and "S20,script" in stage, stage[:300])
order = [a for a in ctx.machines["win11"].ran if a not in ("check", "cleanup")]
check("Windows 11 tests run once and in order", order == ["endpoint-test", "host-test", "iis-check", "iis-install", "iis-remove"], order)
check("Kali scans once without and once with authorisation", [a for a in ctx.machines["kali"].ran if a != "check"] == ["scan", "scan-short"])
adds = [c for c in ctx.calls if "authorised-scanners.py --" in c]
check("authorisation lasts for the short scan only", len(adds) == 2 and "--add" in adds[0] and "--remove" in adds[1] and not ctx.authorised, adds)
check("the scan has one target, the Ubuntu endpoint", [c for c in ctx.machines["kali"].texts_seen if " scan" in c] and all(c.endswith(" target=" + ctx.machines["linux"].address) for c in ctx.machines["kali"].texts_seen if " scan" in c), ctx.machines["kali"].texts_seen)
check("rules of missing network scripts are NOT TESTED with the reason", all(r[s]["result"] == validation.NOT_TESTED and n in r[s]["cause"] for s, n in (("ids_host_sweep", "S25"), ("ids_smb_probe", "S26"), ("ids_many_signatures", "S27"))), [r[s]["cause"] for s in ("ids_host_sweep", "ids_smb_probe", "ids_many_signatures")])
check("web requests are sent once", sum("web-request-test.py" in c for c in ctx.calls) == 1)
check("all 36 rules get one result", len(r) == 36 and all(x["result"] for x in r.values()), len(r))
check("a retired rule gets no result", "exchange_owa_script_request" not in r)
check("rules without a test are NOT TESTED", all(r[n]["result"] == validation.NOT_TESTED for n in ("linux_ssh_auth_failure", "windows_service_installation", "windows_powershell_encoded_command")))
check("no scanner recognition passes without a real scanner", r["ids_vulnerability_scanner"]["result"] == "PARTIAL" and r["ids_attack_signature"]["result"] == r["ids_many_signatures"]["result"] == validation.NOT_TESTED)
check("the Windows 10 scenario outside the run sheet does not count", r["windows_failed_logon_threshold"]["result"] == "PASS", r["windows_failed_logon_threshold"])
check("dashboard panels are added after a backup", ctx.calls.index("save dashboard") < next(i for i, c in enumerate(ctx.calls) if "--apply --web --ids" in c))
check("public and private evidence exist", all((next(ctx.folder.glob("report-*")) / n).exists() for n in FILES + ("alerts-full.json",)) and all((next(ctx.public.glob(f"campaign-{ctx.id}-*")) / n).exists() for n in FILES + ("campaign.json",)))
check("history is kept", len((ctx.folder / "history.jsonl").read_text().splitlines()) > 15)
waited = clock.now
before = dict(ctx.state["steps"]["web_requests"])
code, out = go(again(ctx), True)
check("resume of a complete campaign repeats no test", code == 0 and not [c for c in ctx.machines["win11"].ran[len(order):] if c == "endpoint-test"] and ctx.machines["kali"].ran.count("scan") == 1 and clock.now - waited < 60, out[-300:])

# 2. interruptions
for where, action in (("the domain session", "endpoint-test"), ("the IIS installation", "iis-install"), ("the scan", "scan")):
    ctx = new(); owner = ctx.machines["kali" if action == "scan" else "win11"]
    def stop():
        if action in owner.ran and not getattr(owner, "stopped", False):
            owner.stopped = True
            raise KeyboardInterrupt
    clock.hooks = [stop]
    try:
        go(ctx); hit = False
    except KeyboardInterrupt:
        hit = True
    clock.hooks = []
    fresh = again(ctx); code, out = go(fresh)
    check(f"interrupted in {where}: 'run' continues to the end", hit and code == 0 and fresh.id == ctx.id, (hit, code, states(fresh), out[-400:]))
    if action == "scan":
        check("the interrupted scan is taken over, not repeated", owner.ran.count("scan") == 1, owner.ran)
    if action == "endpoint-test":
        check("the open DC-A test is released before a new session", all(j["released"] for j in fresh.machines["dc"].jobs.values() if j["action"] == "domain-test"))
ctx = new()
def stop_web():
    if ctx.state and ctx.step("web_requests").get("sent"):
        clock.hooks = []
        raise KeyboardInterrupt
clock.hooks = [stop_web]
with contextlib.suppress(KeyboardInterrupt):
    go(ctx)
fresh = again(ctx); code, out = go(fresh)
check("interrupted in the 20-minute window: requests are not sent again", code == 0 and not any("web-request-test.py" in c for c in fresh.calls), fresh.calls)

# 3. failures
ctx = new(); ctx.machines["win11"].fail = {"endpoint-test": 1}; code, _ = go(ctx)
check("one failed session is repeated as a whole", code == 0 and ctx.machines["dc"].ran.count("domain-test") == 2 and ctx.machines["linux"].ran.count("listener") == 2)
ctx = new(); ctx.machines["win11"].fail = {"endpoint-test": 2}; code, out = go(ctx); r = rows(ctx)
check("two failed sessions: step failed, other steps still run", code == 1 and states(ctx)["domain_session"] == "failed" and states(ctx)["scan_authorised"] == "done", states(ctx))
check("its rules are NOT TESTED instead of FAIL or PASS", r["windows_failed_logon"]["result"] == r["smb_many_targets"]["result"] == validation.NOT_TESTED)
code, _ = go(again(ctx)); check("'run' does not retry a failed step", ctx.machines["dc"].ran.count("domain-test") == 2)
fresh = again(ctx); code, _ = go(fresh, True)
check("'resume' retries it and completes the campaign", code == 0 and states(fresh)["domain_session"] == "done" and ctx.machines["kali"].ran.count("scan") == 1, states(fresh))
ctx = new(); ctx.machines["win11"].texts = {("host-test", 1): "no verdict"}; go(ctx)
check("exit code 0 without PASS is not accepted", ctx.machines["win11"].ran.count("host-test") == 2)
ctx = new(); ctx.machines["win11"].fail = {"iis-install": 1}; code, out = go(ctx)
check("failed IIS installation: the removal still runs", states(ctx)["iis_install"] == "failed" and states(ctx)["iis_remove"] == "done", states(ctx))
fresh = again(ctx); go(fresh, True)
check("a repeated installation is removed again", states(fresh)["web_requests"] == "done" and ctx.machines["win11"].ran.count("iis-install") == 2 and "iis-remove" in ctx.machines["win11"].ran[len(ctx.machines["win11"].ran) - ctx.machines["win11"].ran[::-1].index("iis-install"):], ctx.machines["win11"].ran)
ctx = new(codes={"web-request-test.py": (1, "refusing")}); go(ctx)
check("failed web requests: IIS is removed", states(ctx)["web_requests"] == "failed" and states(ctx)["iis_remove"] == "done", states(ctx))
ctx = new(); ctx.machines["kali"].fail = {"scan-short": 1}; go(ctx)
check("failed authorised scan: the authorisation is removed", states(ctx)["scan_authorised"] == "failed" and not ctx.authorised and any("--remove" in c for c in ctx.calls))
ctx = new(web_open=True); code, _ = go(ctx)
check("port 80 still open after the removal: the campaign says so", code == 1 and states(ctx)["iis_remove"] == "failed")

# 4. missing alerts and events
ctx = new(no_alert={"windows_failed_logon", "iis_sql_injection", "ids_port_scan"} & {s for _, s in RULES} | {"windows_failed_logon", "ids_port_scan"}); code, out = go(ctx); r = rows(ctx)
check("missing alerts are FAIL although every script passed", code == 1 and r["windows_failed_logon"]["result"] == r["ids_port_scan"]["result"] == "FAIL" and r["windows_failed_logon"]["cause"], r["windows_failed_logon"])
ctx = new(); ctx.elastic.silent = {"203.0.113.254"}; ctx.no_alert = set(); real = ctx.recorded
ctx.recorded = lambda k: {"visibility": "LIMITED", "rules": [{**x, "test_events": 0, "alerts": 0, "result": "PARTIAL"} for x in real(k)["rules"]]} if k == "ids" else real(k)
code, out = go(ctx); r = rows(ctx)
check("a sensor that sees nothing of the scan gives NOT TESTED, no claim", r["ids_port_scan"]["result"] == validation.NOT_TESTED and "sensor" in r["ids_port_scan"]["cause"], r["ids_port_scan"])

# 5. missing machines
ctx = new(lab(address="")); start = clock.now; code, out = go(ctx)
check("Kali not configured: everything else runs, without a long wait", code == 3 and states(ctx)["iis_remove"] == "done" and states(ctx)["scan_unauthorised"] == "blocked" and clock.now - start < 3500, (code, states(ctx), clock.now - start))
ctx.machines["kali"].address = "192.0.2.50"; fresh = again(ctx); code, _ = go(fresh, True)
check("Kali added later: only the scans run", code == 0 and ctx.machines["win11"].ran.count("endpoint-test") == 1 and states(fresh)["scan_authorised"] == "done", states(fresh))
class AgentOff(FakeElastic):
    def agents(self): return {**super().agents(), "win11": "offline"}
ctx = new(); ctx._elastic = AgentOff(); code, out = go(ctx)
check("an offline agent blocks only the steps of its machine", code == 3 and states(ctx)["scan_authorised"] == "done" and states(ctx)["domain_session"] == states(ctx)["iis_install"] == "blocked" and "agent is offline" in ctx.step("iis_install")["reason"].lower() and not [a for a in ctx.machines["win11"].ran if a != "check"], (code, states(ctx)))
class RulesGone(FakeElastic):
    def rules(self): return super().rules()[1:]
ctx = new(); ctx._elastic = RulesGone(); code, out = go(ctx)
check("missing rules still stop a new campaign", code == 3 and "nothing was changed" in out and not ctx.state, (code, out[-200:]))
m = lab(); m["dc"].down = "switched off"; ctx = new(m); begin = clock.now
def power():
    if clock.now - begin > 2400: m["dc"].down = None
clock.hooks = [power]; code, out = go(ctx)
check("DC-A comes later: the campaign continues by itself", code == 0 and "PAUSED" in out and m["dc"].ran.count("domain-test") == 1, (code, out[-500:]))
m = lab(); m["dc"].facts.update(licence_valid=False, uptime_minutes=50); ctx = new(m)
ok, why = preflight.machine_ready(ctx, "dc") if ctx.state else (ctx.create(), preflight.machine_ready(ctx, "dc"))[1]
check("DC-A shortly before its hourly shutdown is not used", not ok and "10 minutes" in why, why)
m = lab()
for x in m.values(): x.down = "switched off"
ctx = new(m); start = clock.now; code, out = go(ctx)
check("no machine at all: paused after the longest wait, nothing claimed", code == 3 and clock.now - start < 2 * 3600 and not list(ctx.public.glob("*")), (code, clock.now - start))
ctx = new(sensor=False, tty=False); start = clock.now; code, out = go(ctx)
check("scans do not wait for a sensor that cannot come", clock.now - start < 3500 and "PAUSED" not in out, clock.now - start)
check("no sensor and no terminal: the other tests run, scans stay open", code == 3 and states(ctx)["sensor"] == "blocked" and states(ctx)["iis_remove"] == "done" and "scan" not in ctx.machines["kali"].ran, states(ctx))
ctx = new(sensor=False); code, out = go(ctx)
check("no sensor, with terminal: installed with check first", code == 0 and [c for c in ctx.calls if "install-suricata" in c][0].split()[1] == "--check", ctx.calls[:3])
m = lab(); m["win11"].facts["allow_restart"] = False; m["win11"].texts = {("iis-install", 1): "Restart Windows, then run the same command again."}; ctx = new(m); begin = clock.now
def boot():
    m["win11"].facts["uptime_minutes"] = 100 if clock.now - begin < 1500 else 1
clock.hooks = [boot]; boot(); code, out = go(ctx)
check("restart by hand: waits, then finishes the installation", code == 0 and m["win11"].ran.count("iis-install") == 2 and "restart" not in m["win11"].ran, (code, m["win11"].ran, out[-300:]))
m = lab(); m["win11"].texts = {("iis-install", 1): "Restart Windows, then run the same command again."}; ctx = new(m); code, _ = go(ctx)
check("allowed restart: done by the campaign", code == 0 and m["win11"].ran.count("restart") == 1 and m["win11"].ran.count("iis-install") == 2)

# 6. cleanup, alerts, publication
m = lab(); m["dc"].left = ["domain object VANTAGE-TEST-" + "000001"]; ctx = new(m); code, _ = go(ctx)
check("leftovers of an earlier test are removed before the session", code == 0 and m["dc"].ran.count("cleanup") == 1)
ctx = new(); real_judge = campaign.cleanup.check
ctx.machines["win11"].facts["leftovers"] = []
def leave():
    if "iis-remove" in ctx.machines["win11"].ran: ctx.machines["win11"].left = ["scheduled task detection-test"]
clock.hooks = [leave]; code, out = go(ctx)
check("a leftover keeps the campaign open and gives exit code 1", code == 1 and ctx.state["status"] == "open" and "LEFTOVER" in out, (code, ctx.state["status"]))
def alert(when, kind, rule, **more):
    return {"id": "a" * 20, "source": {"@timestamp": when, "kibana.alert.original_time": when, "kibana.alert.rule.execution.type": kind, "kibana.alert.rule.rule_id": rule["rule_id"], "kibana.alert.rule.name": rule["name"], "kibana.alert.severity": "low", **more}}
rule = RULES["elastic", "windows_failed_logon"]
judged = [{"rule_id": rule["rule_id"], "step": "domain_session"}]
time_of = {"domain_session": {"first_started": "2026-01-01T10:00:00Z", "ended": "2026-01-01T10:05:00Z"}}
found = validation.attribute([alert("2026-01-01T10:01:00.000Z", "scheduled", rule), alert("2026-01-01T10:01:00.000Z", "manual", rule), alert("2026-01-01T11:00:00.000Z", "scheduled", rule), alert("2026-01-01T10:01:00.000Z", "scheduled", RULES["elastic", "linux_ssh_auth_failure"])], judged, time_of)
check("alerts: expected, manual, late and foreign ones are told apart", [a["class"] for a in found] == ["during its test step", "manual rule run, not counted", "unexpected", "unexpected"], [a["class"] for a in found])
shown = validation.public_alert(validation.attribute([alert("2026-01-01T10:01:00.000Z", "scheduled", rule, host={"name": "REAL-PC"}, **{"source.ip": "10." + "1.2.3"})], judged, time_of)[0])
check("public alerts withhold every unknown name and address", shown["host"] == shown["source"] == "withheld" and "alert_id" not in shown, shown)
ctx = new(codes={"check-public-repo.py": (1, "problem")}); code, out = go(ctx)
check("a publication problem keeps the public copy private", not list(ctx.public.glob("*")) and list(ctx.folder.glob("report-*/public-withheld")), out[-300:])
ctx = new(codes={"--check --ids": (1, "EMPTY")}); go(ctx)
check("dashboard: panels without data are not added", any(c.endswith("--apply --web") for c in ctx.calls) and not any("--apply" in c and "--ids" in c for c in ctx.calls))
live = {rule["rule_id"]: {"enabled": True, "last_run": "2026-01-01T10:00:00Z"}}
row = validation.missing_runs([{"rule_id": rule["rule_id"], "result": "FAIL", "cause": "x"}], live, "2026-01-01T10:05:00Z")[0]
check("a missing alert of a rule that did not run is explained", "has not run since" in row["cause"])
def versions(updated, begin="2026-01-01T10:00:00Z", result="FAIL"):
    return validation.only_this_version([{"rule_id": "r", "file": "rules/ids/x.json", "result": result, "cause": ""}], {"r": {"updated": updated}}, [{"stem": "x", "begin": begin}])[0]
check("a rule changed after its test is not judged by it", all(versions("2026-01-01T10:30:00.123Z", result=r)["result"] == "NOT TESTED" for r in ("PASS", "PARTIAL", "FAIL")))
check("the earlier result stays visible", "earlier version: FAIL" in versions("2026-01-01T10:30:00.123Z")["cause"])
check("a rule changed before its test keeps its result", versions("2026-01-01T09:59:00.123Z")["result"] == "FAIL" and versions(None)["result"] == "FAIL")
real = validation.judge(RULES, {s.name: "done" for s in execution.STEPS}, {"session": ctx.recorded("session"), "table": ctx.recorded("table")["rules"], "exploitation": ctx.recorded("exploitation"), "ids": ctx.recorded("ids")}, True, None, {s: [("S23", "PASS", "", 3, 3)] for s in validation.REAL_SCANNER})
check("after a real scanner its rule can pass", all(x["result"] == "PASS" for x in real if x["file"].split("/")[-1][:-5] in validation.REAL_SCANNER))

m = lab(); m["dc"].down = "switched off"; ctx = new(m); ctx.create()
found = {r[0]: r[1] for r in cleanup.check(ctx)}
check("cleanup check never calls an unreachable machine clean", found["AD-SERVER-01"] == "NOT CHECKED" and found["ENDPOINT-02"] == "CLEAN", found)
ctx.step("domain_session")["attempts"] = 1
check("an unreachable machine that was used is UNKNOWN", {r[0]: r[1] for r in cleanup.check(ctx)}["AD-SERVER-01"] == "UNKNOWN")

m = lab(); m["win11"].fail = {"iis-install": 99}
ctx = new(m); go(ctx)
check("installation failed before any change: nothing to remove, and Windows was asked", states(ctx)["iis_install"] == "failed" and states(ctx)["iis_remove"] == "done" and "iis-remove" not in m["win11"].ran, states(ctx))
m = lab(); m["win11"].fail = {"iis-install": 99}; m["win11"].halfway = True
ctx = new(m); go(ctx)
check("installation failed halfway: the removal runs", m["win11"].ran.count("iis-remove") == 1 and not m["win11"].left, m["win11"].ran)

# 7. scripts of the operator
def folder(**files):
    f = pathlib.Path(tempfile.mkdtemp())
    for name, text in files.items():
        (f / name.replace("_", ".")).write_text(text)
    return f
PS = "# S20\nparam([string]$RunId, [string[]]$Targets, [switch]$Cleanup)\n'SCENARIO-RESULT'\n"
SH = "# S22 --run-id --cleanup\necho SCENARIO-RESULT\n"
def scripted(files, installed=True, **more):
    m = lab(); own = folder(**files)
    if installed:
        m["win11"].facts["scenarios"] = {"S20": scenarios.digest(own / "S20.ps1")} if (own / "S20.ps1").exists() else {}
    return new(m, scenario_folder=own, **more)
ctx = scripted({"S20_ps1": PS}); code, out = go(ctx); r = rows(ctx)
check("an installed script runs once with its cleanup and its rule can pass", code == 0 and ctx.machines["win11"].ran.count("scenario") == ctx.machines["win11"].ran.count("scenario-cleanup") == 1 and r["windows_powershell_encoded_command"]["result"] == "PASS", (code, r["windows_powershell_encoded_command"], out[-300:]))
check("rules of missing scripts say which script is needed", "S21" in r["windows_service_installation"]["cause"] and r["windows_service_installation"]["result"] == "NOT TESTED", r["windows_service_installation"])
ctx = scripted({"S20_ps1": PS}, no_alert={"windows_powershell_encoded_command"}); code, _ = go(ctx)
check("script succeeds without an alert: FAIL", code == 1 and rows(ctx)["windows_powershell_encoded_command"]["result"] == "FAIL")
ctx = scripted({"S20_ps1": PS}, installed=False); code, out = go(ctx)
check("a script that is not installed is not run and not counted", states(ctx)["scenario_S20"] == "failed" and rows(ctx)["windows_powershell_encoded_command"]["result"] == "NOT TESTED" and "scenario" not in ctx.machines["win11"].ran)
ctx = scripted({"S20_ps1": PS}); ctx.machines["win11"].facts["scenarios"] = {"S20": "0" * 64}; go(ctx)
check("another version on the machine is refused", "another version" in ctx.step("scenario_S20")["reason"])
for text, name in (("SCENARIO-RESULT " + json.dumps({"scenario": "S20", "run": "other", "cleanup": "done"}), "a result of another run"), ("all fine", "exit code 0 without the final line"), ("SCENARIO-RESULT {", "a broken final line")):
    ctx = scripted({"S20_ps1": PS}); ctx.machines["win11"].texts = {("scenario", 1): text}; go(ctx)
    check(f"{name} is refused", states(ctx)["scenario_S20"] == "failed", states(ctx))
class OnSiem(Fast):
    state_of_cleanup = "done"
    def local(self, command, name, seconds, terminal=False):
        if name == "scenario_S22":
            self.calls.append(" ".join(map(str, command[2:])))
            return 0, scenarios.RESULT + json.dumps({"scenario": "S22", "run": command[3], "cleanup": self.state_of_cleanup})
        return super().local(command, name, seconds, terminal)
clock.hooks = []; m = lab(); ctx = OnSiem(tempfile.mkdtemp(), m, FakeElastic(), scenario_folder=folder(S22_sh=SH)); code, _ = go(ctx)
calls = [c for c in ctx.calls if c.startswith("--run-id")]
check("a scenario on the SIEM gets run ID and target, then its cleanup", code == 0 and len(calls) == 2 and m["linux"].address in calls[0] and calls[1].endswith("--cleanup") and rows(ctx)["linux_ssh_auth_failure"]["result"] == "PASS", calls)
ctx = OnSiem(tempfile.mkdtemp(), lab(), FakeElastic(), scenario_folder=folder(S22_sh=SH)); ctx.state_of_cleanup = "open"; go(ctx)
check("a script that leaves something behind is a failed step", states(ctx)["scenario_S22"] == "failed")
ctx = new(); go(ctx); ctx.state["marks"] = {"S20": [["2026-01-01T10:00:00Z", "2026-01-01T10:01:00Z"]], "S21": [["2026-01-01T10:00:00Z"]]}; ctx.save(); go(again(ctx), True); r = rows(ctx)
check("a test by hand counts only with start and end", r["windows_powershell_encoded_command"]["result"] == "PASS" and r["windows_service_installation"]["result"] == "NOT TESTED", r["windows_service_installation"])
check("the earlier report is still there", len(list(ctx.folder.glob("report-*"))) == 2 and len(list(ctx.public.glob("campaign-*"))) == 2)
ctx = new(disagree={"windows_new_account"}); go(ctx)
check("if the two traces disagree, the rule does not pass", rows(ctx)["windows_new_account"]["result"] == "PARTIAL")
check("one success never hides a failure", correlation.combine([("PASS", ""), ("FAIL", "x")]) == ("PARTIAL", "x") and correlation.combine([("PASS", ""), ("PASS", "")])[0] == "PASS")

good = folder(S20_ps1=PS, S22_sh=SH)
check("static check accepts correct scripts", all(ok for _, _, ok in scenarios.overview(good)), [r for r in scenarios.overview(good) if not r[2]])
for name, text, reason in (("S20_ps1", PS + "Invoke-RestMethod https://192.0.2.10:9200/x/_doc", "talks to Elastic"), ("S20_ps1", PS + "wevtutil cl Security", "deletes evidence"), ("S20_ps1", PS + "Set-MpPreference -DisableRealtimeMonitoring 1", "weakens"),
                           ("S20_ps1", PS.replace("$Cleanup", "$X"), "-Cleanup"), ("S20_ps1", PS + chr(8211), "ASCII"), ("S20_sh", SH.replace("S22", "S20"), "needs .ps1"), ("S22_sh", "echo SCENARIO-RESULT S22", "--run-id"), ("S77_sh", SH, "unknown scenario")):
    bad = [t for _, t, ok in scenarios.overview(folder(**{name: text})) if not ok]
    check(f"static check finds: {reason}", bad and reason in bad[0], bad)
try:
    scenarios.script("S22", folder(S22_sh=SH, S22_py=SH)); twice = False
except machine_manager.JobFailed:
    twice = True
check("two scripts for one scenario are refused", twice)
covered = {r for s in scenarios.SCENARIOS.values() for r in s["rules"]}
check("the catalogue covers every rule", covered == {s for _, s in RULES} and set(scenarios.RULES) == {s for _, s in RULES})
check("catalogue and validation name the same step for every rule", all(validation.exercised_by(f, s) in [scenarios.SCENARIOS[n].get("step") for n in validation.scenarios_of(s)] or validation.exercised_by(f, s) is None for f, s in RULES))

# 7b. small runs of single scripts
def small(files=None, numbers=("S20",), **more):
    ctx = scripted(files or {"S20_ps1": PS}, **more); out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = campaign.small_run(ctx, list(numbers))
    return ctx, code, out.getvalue()
begin = clock.now; ctx, code, out = small()
check("small run: only the script runs, and it ends as soon as the alert is there", code == 0 and set(ctx.machines["win11"].ran) == {"check", "scenario", "scenario-cleanup"} and not ctx.machines["dc"].ran.count("domain-test") and clock.now - begin < 300, (code, ctx.machines["win11"].ran, clock.now - begin, out[-400:]))
r = rows(ctx); check("small run: its rule passes, all others stay NOT TESTED", r["windows_powershell_encoded_command"]["result"] == "PASS" and {v["result"] for k, v in r.items() if k != "windows_powershell_encoded_command"} <= {"NOT TESTED", "NOT APPLICABLE"}, {k: v["result"] for k, v in r.items()})
check("small run: never the current campaign", not (ctx.home / "current").exists() and ctx.state["status"] == "closed" and "save dashboard" not in ctx.calls)
begin = clock.now; ctx, code, out = small(no_alert={"windows_powershell_encoded_command"})
check("small run without an alert: FAIL after the full waiting time", code == 1 and rows(ctx)["windows_powershell_encoded_command"]["result"] == "FAIL" and clock.now - begin >= 900, (code, clock.now - begin))
begin = clock.now; ctx, code, out = small(installed=False)
check("small run: a script that is not installed ends at once with the reason", code == 3 and "not installed" in out and clock.now - begin < 120, (code, out[-300:]))
ctx = scripted({"S20_ps1": PS}); ctx.machines["win11"].down = "switched off"; begin = clock.now
with contextlib.redirect_stdout(io.StringIO()) as out: code = campaign.small_run(ctx, ["S20"])
check("small run: a missing machine is reported at once, nothing is judged", code == 3 and "switched off" in out.getvalue() and clock.now - begin < 60 and not list(ctx.folder.glob("report-*")), (code, out.getvalue()[-300:]))
class Offline(FakeElastic):
    def agents(self): return {**super().agents(), "win11": "offline"}
ctx = scripted({"S20_ps1": PS}); ctx._elastic = Offline()
with contextlib.redirect_stdout(io.StringIO()) as out: code = campaign.small_run(ctx, ["S20"])
check("small run: with an offline agent nothing is started", code == 3 and "nothing was started" in out.getvalue() and not ctx.machines["win11"].ran, (code, out.getvalue()))
class OtherOffline(FakeElastic):
    def agents(self): return {**super().agents(), "dc": "offline"}
ctx = scripted({"S20_ps1": PS}); ctx._elastic = OtherOffline()
with contextlib.redirect_stdout(io.StringIO()): code = campaign.small_run(ctx, ["S20"])
check("small run: an offline agent of another machine does not matter", code == 0, code)
try:
    small(numbers=("S21",)); refused = False
except SystemExit as error:
    refused = "S21" in str(error)
check("small run: a scenario without a script is refused", refused)
class Silent(FakeTracer):
    def trace(self, *a): return {**super().trace(*a), "test_events": 0, "alerts": 0, "covered": 0}
ctx = scripted({"S20_ps1": PS}); ctx.tracer = lambda: Silent(ctx)
with contextlib.redirect_stdout(io.StringIO()) as out: code = campaign.small_run(ctx, ["S20"])
check("script ran but its event is not in Elastic: said clearly, FAIL", code == 1 and "EVENTS ARE MISSING" in out.getvalue() and "none of its events is stored" in rows(ctx)["windows_powershell_encoded_command"]["cause"], rows(ctx)["windows_powershell_encoded_command"])
def on_target(number, address, port): return correlation.Tracer.on_target(type("T", (), {"get": staticmethod(lambda e, k: e.get(k))}), scenarios.SCENARIOS[number], {"destination.ip": address, "destination.port": port})
check("network tests count only on their own target and ports", on_target("S24", "192.0.2.14", 3306) and not on_target("S24", "192.0.2.11", 3306) and not on_target("S24", "192.0.2.14", 22) and on_target("S11", "192.0.2.14", 22) and not on_target("S11", "192.0.2.12", 22) and on_target("S10", "192.0.2.12", 80))
def on_host(number, dataset, host, address): return correlation.Tracer.on_host(type("T", (), {"get": staticmethod(lambda e, k: e.get(k))}), scenarios.SCENARIOS[number], {"ENDPOINT-02"}, {"event.dataset": dataset, "host.name": host, "destination.ip": address})
check("web tests accept records of the network IDS only for their own target", on_host("S10", "suricata.eve", None, "192.0.2.12") and not on_host("S10", "suricata.eve", None, "192.0.2.14") and not on_host("S09", "suricata.eve", None, "192.0.2.12") and on_host("S10", "iis.access", "ENDPOINT-02", None) and not on_host("S10", "iis.access", "ENDPOINT-03", "192.0.2.12"))
begin = clock.now; ctx, code, out = small(numbers=("S10",))
check("small run of the web test: site, requests, removal, nothing else", ctx.state["only"] == ["S09", "S10"] and states(ctx) == {k: "done" for k in ("sensor", "iis_install", "web_requests", "iis_remove")} and "iis-remove" in ctx.machines["win11"].ran and "endpoint-test" not in ctx.machines["win11"].ran and "domain-test" not in ctx.machines["dc"].ran, (code, states(ctx), ctx.machines["win11"].ran, out[-300:]))
r = rows(ctx); check("small run of the web test: its rules are judged, the others are NOT TESTED", r["web_path_traversal"]["result"] == "PASS" and r["ids_web_attack"]["result"] == "PASS" and r["windows_new_account"]["result"] == "NOT TESTED", {k: (v["result"], v["cause"]) for k, v in r.items()})
check("small run of the web test never becomes the current campaign", not (ctx.home / "current").exists() and code == 0, (code, out[-300:]))
m = lab(); m["dc"].down = "no setup"
def session(machines, ports=(445,), numbers=("S01", "S06"), **more):
    ctx = scripted({"S20_ps1": PS}, **more); ctx.machines = machines; ctx.port_open = lambda address, port, seconds=2: port in ports
    with contextlib.redirect_stdout(io.StringIO()) as out: return ctx, campaign.small_run(ctx, list(numbers)), out.getvalue()
ctx, code, out = session(m); r = rows(ctx)
check("session without the domain controller: both Windows 11 tests run, nothing on the controller", code == 0 and states(ctx) == {"workstation_accounts": "done", "workstation_host": "done"} and {"endpoint-test", "host-test"} <= set(m["win11"].ran) and not m["dc"].ran, (code, states(ctx), m["win11"].ran, out[-400:]))
WANTED = {"windows_failed_logon", "windows_new_account", "windows_privileged_group_change", "network_port_sweep_threshold", "smb_many_targets", "suspicious_scheduled_task", "defender_exclusion"}
check("session without the domain controller: exactly its seven rules are judged", {k for k, v in r.items() if v["result"] == "PASS"} == WANTED and r["windows_failed_logon_threshold"]["result"] == "NOT TESTED", {k: v["result"] for k, v in r.items()})
check("session without the domain controller: the listener on Ubuntu is always ended", all(j["released"] or m["linux"].ask("status " + i)["state"] == "finished" for i, j in m["linux"].jobs.items()))
ctx, code, out = session(lab(), ports=(), numbers=("S06",))
check("session without the domain controller: no SMB target, nothing is started", code == 3 and "port 445" in out and "host-test" not in ctx.machines["win11"].ran, (code, out[-300:]))
bad = lab(); bad["win11"].fail = {"host-test": 1}; ctx, code, out = session(bad); r = rows(ctx)
check("session without the domain controller: a failed part gives no result, the other part counts", code == 1 and states(ctx)["workstation_host"] == "failed" and r["defender_exclusion"]["result"] == "NOT TESTED" and r["network_port_sweep_threshold"]["result"] == "PASS", (code, states(ctx)))
# the same tests on Windows 10
def on_win10(numbers, **more):
    ctx = scripted({"S20_ps1": PS}, **more); m = ctx.machines; m["win10"].facts["scenarios"] = m["win11"].facts["scenarios"]
    m["linux"].reached = lambda: any(j["action"] == "host-test" for j in m["win10"].jobs.values()); both = m["win11"], m["win10"]
    ctx.port_open = lambda address, port, seconds=2: address != both[0].address; ctx.use("win10")
    with contextlib.redirect_stdout(io.StringIO()) as out: return ctx, campaign.small_run(ctx, list(numbers)), out.getvalue(), *both
ctx, code, out, eleven, ten = on_win10(("S01", "S07", "S20")); r = rows(ctx)
check("on Windows 10: every test runs there and Windows 11 is never contacted", code == 0 and not eleven.ran and {"endpoint-test", "host-test", "scenario"} <= set(ten.ran), (code, eleven.ran, ten.ran, out[-400:]))
check("on Windows 10: events and alerts are looked for under its own alias", ctx.machines["win11"].alias == "ENDPOINT-01" and "ENDPOINT-01" in (next(ctx.public.glob("campaign-*")) / "summary.md").read_text() and json.loads((next(ctx.public.glob("campaign-*")) / "campaign.json").read_text())["workstation"] == "ENDPOINT-01")
check("on Windows 10: the SMB rule is not judged, because only two machines have port 445", "S06" not in ctx.state["only"] and r["smb_many_targets"]["result"] == "NOT TESTED" and r["suspicious_scheduled_task"]["result"] == "PASS" and all(ten.address not in t and eleven.address not in t for t in ten.texts_seen if "host-test" in t), (ctx.state["only"], r["smb_many_targets"]))
for words in (["test", "S09", "--on", "win10"], ["test", "S06", "--on", "win10"], ["test", "S20", "--on", "dc"], ["run", "--on", "win10"]):
    try:
        campaign.main(words); refused = False
    except SystemExit as stop_now:
        refused = True
    check(f"command line refuses {words}", refused)

def stops(text):
    """Lines where Windows PowerShell 5.1 would end the script although the program only wrote a message: 2> while errors are set to Stop, outside try."""
    mode, bad = "Stop", []
    for number, line in enumerate(text.splitlines(), 1):
        code = line.split("#")[0]
        redirect = re.search(r"&\s+\S+.*\s2>", code)
        before = re.findall(r"ErrorActionPreference = '(\w+)'", code[:redirect.start()] if redirect else code)
        mode = before[-1] if before else mode
        if redirect and mode == "Stop" and "try {" not in code and "function " not in code:
            bad.append(number)
        after = re.findall(r"ErrorActionPreference = '(\w+)'", code)
        mode = after[-1] if after else mode
    return bad
check("a redirect under Stop is found", stops("$ErrorActionPreference = 'Stop'\n& schtasks.exe /Query /TN x 2>$null | Out-Null") == [2])
found = {str(p.relative_to(ROOT)): stops(p.read_text()) for f in ("ops/validation/detection", "ops/campaign/scenarios") for p in (ROOT / f).glob("*.ps1")}
check("no test script ends early in Windows PowerShell 5.1", not any(found.values()), found)
ctx = scripted({"S20_ps1": PS}); moment = ctx.now_text(); clock.now += 60
with contextlib.redirect_stdout(io.StringIO()): code = campaign.record(ctx, "S29", moment, ctx.now_text())
check("a test by hand is recorded with its own time and runs nothing", ctx.state["only"] == ["S29"] and ctx.state["started"] == moment and not any(s.get("status") for s in ctx.state["steps"].values()) and rows(ctx)["ids_unlisted_machine"]["scenarios"].endswith("S29"), ctx.state)
for wrong in (("S28", moment, ctx.now_text()), ("S29", ctx.now_text(), moment)):
    try: campaign.record(ctx, *wrong); refused = False
    except SystemExit: refused = True
    check(f"record refuses {wrong[0]} with a wrong kind or time", refused)
check("a test of several machines counts on each of them and nowhere else", all(on_target("S25", f"192.0.2.{n}", 135) for n in (11, 12, 13)) and not on_target("S25", "192.0.2.10", 135) and not on_target("S25", "192.0.2.12", 22))
check("S24 sends to exactly the ports of the catalogue", scenarios.SCENARIOS["S24"]["ports"] == [*range(20001, 20031), 3306, 5432] and "[*range(20001, 20031), 3306, 5432]" in (scenarios.FOLDER / "S24.py").read_text())
check("the shipped scripts pass the static check", scenarios.present() == ["S20", "S21", "S22", "S24", "S25", "S26", "S27", "S28", "S30", "S31"] and all(ok for _, _, ok in scenarios.overview()), scenarios.overview())
text = "Get-Date -UFormat 'VANTAGE-S20 c20260101-000000-s20-1'"
import base64
line = {"process": {"command_line": '"C:\\x\\powershell.exe" -NoProfile -NonInteractive -EncodedCommand ' + base64.b64encode(text.encode("utf-16le")).decode()}}
manifest = json.loads((ROOT / "rules/validation-tests.json").read_text())
check("the command of S20 carries the marker that the campaign looks for", "Get-Date -UFormat '$text'" in (scenarios.FOLDER / "S20.ps1").read_text() and correlation.load("validate-detections").is_test(manifest["rules"]["windows_powershell_encoded_command"], manifest, line, {}))

# 7c. a machine that is on without the setup, a wrong sudo password, DC-A that switches itself off, and the status of several campaigns
clock.hooks = []
class Ports(Fast):
    open_ports = ()
    def port_open(self, address, port, seconds=2): return port in self.open_ports
def seen(ports, text=machine_manager.SILENT):
    m = lab(); m["dc"].down = text; ctx = Ports(tempfile.mkdtemp(), m, FakeElastic()); ctx.open_ports = ports; ctx.create()
    return preflight.machine_ready(ctx, "dc")
with contextlib.redirect_stdout(io.StringIO()):
    on, off, other = seen((445,)), seen(()), seen((445,), "its SSH identity has changed")
check("a machine that is on without the setup is not called switched off", not on[0] and on[1].startswith("switched on") and "setup is missing" in on[1], on)
check("a silent machine and other messages stay as they are", off == (False, machine_manager.SILENT) and other == (False, "its SSH identity has changed"), (off, other))
ctx = new(sensor=False, codes={"-v": (1, "")}); code, out = go(ctx)
class NoRecords(FakeElastic):
    def count(self, since, filters): return 0 if "suricata.eve" in json.dumps(filters) else 7
def sensor_row(active, elastic):
    ctx = new(sensor=active); ctx._elastic = elastic; ctx.root = ROOT
    return next(r for r in preflight.run(ctx, False) if r[0].startswith("Network IDS"))
check("the sensor is ready only if its records arrive", sensor_row(True, FakeElastic())[1] and not sensor_row(True, NoRecords())[1] and not sensor_row(False, FakeElastic())[1], (sensor_row(True, NoRecords()), sensor_row(False, FakeElastic())))
blind = new(); blind._elastic = NoRecords(); go(blind)
check("a sensor that does not record our own connection fails its step", states(blind)["sensor"] == "failed" and "test connection" in blind.step("sensor")["reason"], blind.step("sensor"))
real_run = machine_manager.subprocess.run
def answers(error):
    """What the program says about a machine when ssh ends with this error."""
    machine_manager.subprocess.run = lambda *a, **k: machine_manager.subprocess.CompletedProcess(a, 255, "", error)
    try:
        machine_manager.Machine("win11", {"address": "192.0.2.12"}, "key", "hosts").ask("status x")
    except machine_manager.Unavailable as problem:
        return str(problem)
    finally:
        machine_manager.subprocess.run = real_run
check("an open port 22 without an SSH answer is called a hanging machine", answers("Connection timed out during banner exchange\nConnection to 192.0.2.12 port 22 timed out") == machine_manager.HUNG)
check("a machine without any answer is still called silent", answers("ssh: connect to host 192.0.2.12 port 22: Connection timed out") == machine_manager.SILENT)
check("wrong sudo password: nothing is installed, the other tests run, the reason is named", code == 3 and states(ctx)["sensor"] == "blocked" and "password" in ctx.step("sensor")["reason"] and not any("install-suricata" in c for c in ctx.calls) and states(ctx)["iis_remove"] == "done", (code, states(ctx)))
fresh = again(ctx, codes={}); code, out = go(fresh)
check("the next 'run' asks again and completes the campaign", code == 0 and fresh.id == ctx.id and states(fresh)["sensor"] == "done" and ctx.machines["win11"].ran.count("endpoint-test") == 1, (code, states(fresh)))
def switched_off(left=(), port=False):
    """DC-A goes off after its test. left: it still has a test object right after the test."""
    m = lab(); ctx = new(m); m["dc"].facts["licence_valid"] = False
    ctx.port_open = lambda address, number, seconds=2: port if number == 445 else False if number == 80 else True
    def hook():
        if m["dc"].ran.count("domain-test") and left: m["dc"].left = list(left)
        if ctx.state and ctx.step("domain_session").get("status") == "done": m["dc"].down = machine_manager.SILENT
    clock.hooks = [hook]; code, out = go(ctx); clock.hooks = []
    return ctx, code, {r[0]: r for r in ctx.state["cleanup"]}["AD-SERVER-01"]
ctx, code, row = switched_off()
check("DC-A off at the end, asked right after its test: clean with the time, campaign complete", code == 0 and row[1] == "CLEAN" and "Switched off since" in row[2] and ctx.step("domain_session")["dc_clean"] in row[2], (code, row))
ctx, code, row = switched_off(left=["domain object VANTAGE-TEST-" + "000001"])
check("DC-A off with something left after its test: UNKNOWN, never clean", code == 1 and row[1] == "UNKNOWN", (code, row))
ctx, code, row = switched_off(port=True)
check("DC-A is on but does not answer: UNKNOWN, not the older answer", code == 1 and row[1] == "UNKNOWN", (code, row))
ctx = scripted({"S20_ps1": PS}); ctx.machines["dc"].down = "switched off"
with contextlib.redirect_stdout(io.StringIO()):
    ctx.create(); ctx.step("domain_session").update(status="blocked", reason="invented"); ctx.save(); big = ctx.id
    small_ctx = scripted({"S20_ps1": PS}); small_ctx.home = ctx.home
    before = (ctx.folder / "state.json").read_bytes(); campaign.small_run(small_ctx, ["S20"])
def told(name=None):
    out = io.StringIO(); view = Fast(ctx.home.parent, ctx.machines, ctx.elastic, scenario_folder=ctx.scenario_folder)
    with contextlib.redirect_stdout(out): code = campaign.status(view, name)
    return code, out.getvalue()
code, out = told()
check("status names the full campaign and shows the newer targeted test beside it", code == 0 and f"full campaign {big}" in out and "at the last change" in out and f"{small_ctx.id}  S20 PASS" in out, out)
check("a targeted test leaves the full campaign byte for byte as it is", (ctx.folder / "state.json").read_bytes() == before and (ctx.home / "current").read_text().strip() == big)
code, out = told(small_ctx.id)
check("status with an ID shows only that one", code == 0 and big not in out and f"targeted test {small_ctx.id}" in out and "S20 PASS" in out, out)
report_file = next(small_ctx.folder.glob("report-*/scenarios.csv")); original = report_file.read_text()
report_file.write_text(original.replace("yes,yes,yes,yes,yes", "yes,yes,yes,no,yes")); code, out = told()
check("status never says PASS if the alert was not traced", "S20 not passed: no alert correlated" in out and "S20 PASS" not in out, out)
report_file.unlink(); code, out = told()
check("status claims nothing without a report", "S20 not run" in out and "no report" in out, out)
check("status refuses an unknown ID", told("c20000101-000000")[0] == 2)

# 8. tracing with invented events and alerts
class Post:
    def __init__(self, events, alerts): self.events, self.alerts = events, alerts
    def __call__(self, path, body):
        words = json.dumps(body)
        if ".alerts" in path or ".internal" in path:
            hits = [(i, a) for i, a in self.alerts if a["kibana.alert.rule.rule_id"] in words]
        else:
            hits = [(i, e) for i, e in self.events if ("4720" in words) == (e["event"]["code"] == "4720")]
        return {"timed_out": False, "_shards": {"failed": 0}, "hits": {"hits": [{"_id": i, "_source": s, "sort": [1]} for i, s in hits]}}
ssh, burst = RULES["elastic", "linux_ssh_auth_failure"], RULES["elastic", "windows_failed_logon_threshold"]
def event(second, user="VANTAGE-Test-" + "77", host="ENDPOINT-03", late=1): return {"@timestamp": f"2026-01-01T10:00:{second:02d}Z", "event": {"code": "x", "ingested": f"2026-01-01T10:{late:02d}:{second:02d}Z"}, "user": {"name": user}, "host": {"name": host}, "source": {"ip": "192.0.2.12"}}
def raised(rule, ids=(), kind="scheduled", **more): return {"@timestamp": "2026-01-01T10:04:00Z", "kibana.alert.original_time": "2026-01-01T10:00:30Z", "kibana.alert.rule.rule_id": rule["rule_id"], "kibana.alert.rule.execution.type": kind, "kibana.alert.severity": "low", "kibana.alert.ancestors": [{"id": i, "type": "event"} for i in ids], **more}
def trace(number, stem, rule, events, alerts, claimed=None):
    tracer = correlation.Tracer(type("E", (), {"post": staticmethod(Post(events, alerts))}), lab(), ROOT, "2026-01-01T09:00:00Z")
    return tracer.trace(number, "elastic", stem, rule, "2026-01-01T10:00:00Z", "2026-01-01T10:01:00Z", set() if claimed is None else claimed)
SSH = "linux_ssh_auth_failure"
f = trace("S22", SSH, ssh, [("e1", event(1)), ("e2", event(2))], [("a1", raised(ssh, ["e1"])), ("a2", raised(ssh, ["e2"]))])
check("trace: every event has its alert", (f["test_events"], f["alerts"]) == (2, 2) and correlation.verdict(f, ssh, True)[0] == "PASS", f)
f = trace("S22", SSH, ssh, [("e1", event(1)), ("e2", event(2))], [("a1", raised(ssh, ["e1"])), ("a2", raised(ssh, ["e1"]))])
check("trace: two alerts for one event are one success and one repetition", (f["alerts"], f["repeated"]) == (1, 1) and correlation.verdict(f, ssh, True)[0] == "PARTIAL", f)
f = trace("S22", SSH, ssh, [("e1", event(1))], [("a1", raised(ssh, ["e1"], "manual"))])
check("trace: a manual rule run never counts", f["alerts"] == 0 and f["manual"] == 1 and correlation.verdict(f, ssh, True)[0] == "FAIL", f)
f = trace("S22", SSH, ssh, [("e1", event(1, "someone")), ("e2", event(2, host="ENDPOINT-02"))], [("a1", raised(ssh, ["e1"])), ("a2", raised(ssh, ["e2"]))])
check("trace: other accounts and other machines are not the test", f["test_events"] == 0 and f["alerts"] == 0 and f["other_alerts"] == 2, f)
taken = {"a1"}; f = trace("S22", SSH, ssh, [("e1", event(1))], [("a1", raised(ssh, ["e1"]))], taken)
check("trace: an alert of another scenario is not counted again", f["alerts"] == 0, f)
f = trace("S22", SSH, ssh, [("e1", event(1, late=5))], [])
check("trace: late events are named as the reason", f["late"] == 1 and "late" in correlation.verdict(f, ssh, True)[1], f)
check("trace: too early is PARTIAL, not FAIL", correlation.verdict(f, ssh, False)[0] == "PARTIAL")
limits = {"from": "2026-01-01T09:55:00Z", "terms": [{"field": "source.ip", "value": "192.0.2.12"}], "count": 6}
six = [(f"e{i}", event(i, host="AD-SERVER-01")) for i in range(6)]
f = trace("S02", "windows_failed_logon_threshold", burst, six, [("a1", raised(burst, kind="scheduled", **{"kibana.alert.threshold_result": limits}))])
check("trace: a threshold alert covers its events as a group", f["alerts"] == 1 and f["covered"] == 6 and correlation.verdict(f, burst, True)[0] == "PASS", f)
f = trace("S02", "windows_failed_logon_threshold", burst, six[:4], [("a1", raised(burst, **{"kibana.alert.threshold_result": limits}))])
check("trace: too few test events do not explain a threshold alert", f["alerts"] == 0, f)

# 9. command line
for words in ([], ["go"], ["run", "x"], ["mark"], ["mark", "S99", "start"], ["mark", "S20"], ["prepare", "--kali"], ["cleanup-check", "--all"], ["status", "x"], ["status", "../x"]):
    try:
        campaign.main(words); refused = False
    except SystemExit as stop_now:
        refused = "usage" in str(stop_now)
    check(f"command line refuses {words or 'nothing'}", refused)
path = pathlib.Path(tempfile.mkdtemp()) / "c.yaml"; path.write_text((ROOT / "ops/campaign/config.example.yaml").read_text())
config = campaign.yaml.safe_load(path.read_text())
with contextlib.redirect_stdout(io.StringIO()):
    campaign.set_kali(path, config, "192.0.2.77"); campaign.set_kali(path, config, "192.0.2.78")
check("the address of Kali can be stored and changed", campaign.yaml.safe_load(path.read_text())["machines"]["kali"]["address"] == "192.0.2.78")
for bad in ("192.0.2.10", "198.51.100.1"):
    try:
        campaign.set_kali(path, config, bad); refused = False
    except SystemExit:
        refused = True
    check(f"Kali cannot use {bad}", refused)
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
