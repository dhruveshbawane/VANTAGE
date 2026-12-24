"""The test steps, in the order of the run sheet. Every step returns a short text or raises. Nothing here judges a detection."""
import getpass
import random
import sys

from machine_manager import JobFailed, Unavailable

class Blocked(Exception):
    """A prerequisite is missing; the step can run later."""

def finish(answer, what):
    """A test counts as sent only if its script said PASS and ended with 0."""
    if answer["state"] != "finished" or answer.get("exit") != 0:
        raise JobFailed(f"{what}: {answer['state']}, exit code {answer.get('exit')}: {answer.get('log', '')[-400:].strip()}")
    return answer

def passed(answer, what):
    finish(answer, what)
    if "PASS" not in answer.get("log", ""):
        raise JobFailed(f"{what} did not report PASS: {answer.get('log', '')[-400:].strip()}")
    return answer

def telemetry(ctx, step, filters, what):
    """Did events of this step reach Elastic? Script success alone proves nothing."""
    begin, end = ctx.step(step)["started"], ctx.now_seconds() + ctx.timing["telemetry"]
    while True:
        found = ctx.elastic.count(begin, filters)
        if found or ctx.now_seconds() > end:
            ctx.step(step).setdefault("telemetry", {})[what] = found
            ctx.log(f"telemetry, {what}: {found} events" if found else f"telemetry, {what}: NO EVENTS arrived")
            return found
        ctx.sleep(10)

# --- step 0

def sensor(ctx, step):
    if not ctx.sensor_active():
        if not ctx.interactive():
            raise Blocked("the service vantage-suricata of the network IDS does not run; start this command in your own terminal, sudo asks for your password")
        siem = ctx.config["siem"]
        lab = [siem["interface"], siem["network"], ",".join(ctx.config["known_hosts"])]
        script = str(ctx.root / "ops/ids/install-suricata.sh")
        ctx.log(f"installing the network IDS; sudo asks for the password of the account {getpass.getuser()} on this SIEM machine")
        code, _ = ctx.local(["sudo", "-v"], step + "-sudo", 300, terminal=True)
        if code:                                                       # not a fault of the sensor: the next 'run' or 'resume' asks again
            raise Blocked(f"sudo did not accept the password; it must be the one of the account {getpass.getuser()} on this SIEM machine. Nothing was installed. Start the campaign again")
        for action in ("--check", "--install"):
            code, output = ctx.local(["sudo", script, action, *lab], step + action, 900, terminal=True)
            if code:
                raise JobFailed(f"install-suricata.sh {action} ended with code {code}; its message is above")
        if not ctx.sensor_active():
            raise JobFailed("the service vantage-suricata does not run")
    ports = []                                                         # our own connection must be recorded; other traffic may be missing for minutes
    for name in ("linux", "win10"):
        port, answered = ctx.probe(ctx.machines[name].address)
        ports.append(port)
        if answered:
            break
    found = telemetry(ctx, step, [{"term": {"data_stream.dataset": "suricata.eve"}}, {"term": {"suricata.eve.event_type": "flow"}}, {"term": {"destination.port": 9}}, {"terms": {"source.port": ports}}], "own test connection seen by the network IDS")
    if not found:
        raise JobFailed("the sensor runs, but the record of a test connection did not reach Elastic")
    return "sensor runs and its events arrive"

# --- steps 1 to 3

def domain_session(ctx, step):
    """DC-A keeps a test account open while the listener and the two Windows 11 tests run. A broken session is repeated once as a whole."""
    dc, win, linux = (ctx.machines[n] for n in ("dc", "win11", "linux"))
    state = ctx.step(step)
    state.pop("dc_clean", None)
    for old in state.get("open_jobs", []):                             # an interrupted session: end it before a new one starts
        stop(ctx, *old)
    last = None
    for _ in range(2):
        state["session"] = state.get("session", 0) + 1
        tag = f"{ctx.id}-s{state['session']}"
        for name in ("dc", "win11", "linux"):
            if ctx.facts.get(name, {}).get("leftovers"):
                ctx.log(f"{name}: removing leftovers of an earlier test")
                machine = ctx.machines[name]
                job = ctx.new_id("cleanup")
                machine.start(job, "cleanup")
                finish(machine.wait(job, 120, ctx.timing["poll"]), f"cleanup on {name}")
                ctx.facts[name]["leftovers"] = []
        number = f"{random.randrange(10**6):06d}"
        jobs = state["open_jobs"] = [["dc", f"{tag}-domain"], ["linux", f"{tag}-listener"]]
        ctx.save()
        try:
            poll = ctx.timing["poll"]
            dc.start(jobs[0][1], "domain-test", number=number)
            answer = dc.wait(jobs[0][1], 120, poll, until="Test account for")
            if answer["state"] != "running":
                raise JobFailed(f"the domain test ended early: {answer.get('log', '')[-300:].strip()}")
            linux.start(jobs[1][1], "listener", client=win.address)
            answer = linux.wait(jobs[1][1], 60, poll, until="listening for")
            if answer["state"] != "running":
                raise JobFailed(f"the listener ended early: {answer.get('log', '')[-300:].strip()}")
            win.start(f"{tag}-endpoint", "endpoint-test", linux=linux.address, number=number)
            passed(win.wait(f"{tag}-endpoint", 300, poll), "endpoint test")
            targets = ",".join(ctx.machines[n].address for n in ("dc", "win10", "linux"))
            win.start(f"{tag}-host", "host-test", smb=targets)
            passed(win.wait(f"{tag}-host", 180, poll), "host test")
            dc.release(jobs[0][1])
            passed(dc.wait(jobs[0][1], 120, poll), "domain test")
            finish(linux.wait(jobs[1][1], 60, poll), "port listener")
            state["open_jobs"] = []
            break
        except (JobFailed, Unavailable) as error:
            last = error
            ctx.log(f"session {state['session']} failed: {error}")
            for old in jobs:
                stop(ctx, *old)
            state["open_jobs"] = []
        finally:
            for name, job in ([["win11", f"{tag}-endpoint"], ["win11", f"{tag}-host"]] + jobs):
                ctx.keep_output(name, job)
    else:
        raise JobFailed(f"both attempts failed; last problem: {last}")
    telemetry(ctx, step, [{"terms": {"event.code": ["4720", "4771"]}}, {"term": {"host.name": dc.alias}}], "domain controller")
    telemetry(ctx, step, [{"term": {"event.code": "4625"}}, {"term": {"host.name": win.alias}}], "Windows 11 security log")
    telemetry(ctx, step, [{"term": {"event.code": "3"}}, {"range": {"destination.port": {"gte": 8081, "lte": 8092}}}, {"term": {"host.name": win.alias}}], "Windows 11 network connections")
    confirm_dc(ctx, state)
    return f"session {state['session']} passed on all three machines"

SYSTEMS = {"win11": "Windows 11", "win10": "Windows 10"}

def workstation_accounts(ctx, step):
    """S01, S04 and S05 without the domain controller. The six domain logons use a test name that does not exist there, so S02 and S03 stay open."""
    return workstation(ctx, step, False)

def workstation_host(ctx, step):
    """S06, S07 and S08. The domain controller only has to answer on port 445."""
    return workstation(ctx, step, True)

def workstation(ctx, step, host):
    win, linux, system = ctx.machines["win11"], ctx.machines["linux"], SYSTEMS[ctx.workstation]
    state = ctx.step(step)
    others = [ctx.machines[n] for n in (("dc", "win10") if ctx.workstation == "win11" else ("dc",))]      # Windows 11 does not open port 445
    for machine in others if host else []:
        if not ctx.port_open(machine.address, 445):
            raise Blocked(f"{machine.alias} does not answer on port 445, which the SMB test needs")
    if ctx.facts.get("win11", {}).get("leftovers") or ctx.facts.get("linux", {}).get("leftovers"):
        raise Blocked("an earlier test left something behind; look at it with: campaign.py cleanup-check")
    tag = f"{ctx.id}-{'h' if host else 'w'}{state['attempts']}"          # a job name is used once per machine
    listener = tag + "-listener"
    poll, number = ctx.timing["poll"], f"{random.randrange(10**6):06d}"
    linux.start(listener, "listener", client=win.address)
    try:
        answer = linux.wait(listener, 60, poll, until="listening for")
        if answer["state"] != "running":
            raise JobFailed(f"the listener ended early: {answer.get('log', '')[-300:].strip()}")
        if host:
            win.start(f"{tag}-host", "host-test", smb=",".join(m.address for m in [*others, linux]))
            passed(win.wait(f"{tag}-host", 180, poll), "host test")
        else:
            win.start(f"{tag}-endpoint", "endpoint-test", linux=linux.address, number=number)
            passed(win.wait(f"{tag}-endpoint", 300, poll), "endpoint test")
    finally:
        stop(ctx, "linux", listener)
        for name, job in (("win11", f"{tag}-host" if host else f"{tag}-endpoint"), ("linux", listener)):
            ctx.keep_output(name, job)
    if host:
        telemetry(ctx, step, [{"term": {"event.code": "3"}}, {"term": {"destination.port": 445}}, {"term": {"host.name": win.alias}}], f"{system} network connections")
        return f"{'SMB, scheduled' if ctx.workstation == 'win11' else 'scheduled'} task and Defender tests passed on {system}"
    telemetry(ctx, step, [{"term": {"event.code": "4732"}}, {"term": {"host.name": win.alias}}], f"{system} security log")
    telemetry(ctx, step, [{"term": {"event.code": "3"}}, {"range": {"destination.port": {"gte": 8081, "lte": 8092}}}, {"term": {"host.name": win.alias}}], f"{system} network connections")
    return f"local account, group and port tests passed on {system}; the domain part (S02, S03) did not run"

def confirm_dc(ctx, state):
    """DC-A has no later test, and without a licence it is off before the campaign ends. So it is asked for leftovers right after its test."""
    try:
        if not ctx.machines["dc"].check(ctx.new_id("check"))["leftovers"]:
            state["dc_clean"] = ctx.now_text()
            ctx.log("dc: no leftovers after its test")
    except Exception as error:
        ctx.log(f"dc: leftovers not checked yet: {error}")

def stop(ctx, name, job):
    """End a waiting job in an orderly way, so that its own cleanup runs."""
    machine = ctx.machines[name]
    try:
        if machine.status(job)["state"] == "running":
            machine.release(job)
            machine.wait(job, 120, ctx.timing["poll"])
    except (JobFailed, Unavailable) as error:
        ctx.log(f"{name}: job could not be ended: {error}")

# --- steps 4 and 5

def windows_job(ctx, step, action, seconds):
    """One IIS action; restarts Windows once if the action asks for it and the setup allowed it."""
    win, state = ctx.machines["win11"], ctx.step(step)
    if state.get("restart_asked") and ctx.facts["win11"]["uptime_minutes"] * 60 > ctx.now_seconds() - state["restart_asked"] + 60:
        raise Blocked("Windows 11 asks for a restart. Restart it; the campaign then continues with this step")
    state.pop("restart_asked", None)
    for part in (1, 2):
        job = f"{ctx.id}-{action}-{state['attempts']}-{part}"
        win.start(job, action)
        answer = finish(win.wait(job, seconds, ctx.timing["poll"]), action)
        ctx.keep_output("win11", job)
        if "Restart Windows" not in answer["log"]:
            return answer
        if part == 2:
            break
        if not ctx.facts.get("win11", {}).get("allow_restart"):
            state["restart_asked"] = ctx.now_seconds()
            raise Blocked("Windows 11 asks for a restart. Restart it; the campaign then continues with this step")
        ctx.log("Windows 11 restarts now, because the IIS features need it")
        restart = ctx.new_id("restart")
        win.start(restart, "restart")
        finish(win.wait(restart, 60, 2), "restart")
        ctx.sleep(ctx.timing["restart"])
        end = ctx.now_seconds() + 900
        while not ctx.ready("win11")[0]:
            if ctx.now_seconds() > end:
                raise Blocked("Windows 11 did not come back within 15 minutes after its restart")
            ctx.sleep(ctx.timing["machine_poll"])
    raise JobFailed(f"{action} still asks for a restart after one restart")

def iis_install(ctx, step):
    state = ctx.step(step)
    job = f"{ctx.id}-iis-check-{state['attempts']}"
    ctx.machines["win11"].start(job, "iis-check")
    finish(ctx.machines["win11"].wait(job, 180, ctx.timing["poll"]), "iis-check (WhatIf)")
    ctx.keep_output("win11", job)
    state["installed"] = True                                          # from here on the removal must run
    if ctx.step("iis_remove").get("status") == "done":                 # a repeated installation needs its own removal
        ctx.step("iis_remove")["status"] = "open"
    ctx.save()
    answer = windows_job(ctx, step, "iis-install", 1500)
    if "PASS: the test site is ready" not in answer["log"]:
        raise JobFailed(f"the site is not ready: {answer['log'][-300:].strip()}")
    return "temporary site is up; only the SIEM can reach it"

WEB = [{"term": {"data_stream.dataset": "iis.access"}}, {"query_string": {"query": '"detection-test"', "fields": ["user_agent.original", "message"]}}]

def web_requests(ctx, step):
    state = ctx.step(step)
    if not state.get("sent"):
        if state["attempts"] > 1 and ctx.elastic.count(state["first_started"], WEB):
            ctx.log("the requests of the interrupted run are already in Elastic; not sent again")
        else:
            code, output = ctx.local([sys.executable, str(ctx.root / "ops/validation/detection/web-request-test.py"), ctx.machines["win11"].address], step, 300)
            if code:
                raise JobFailed(f"web-request-test.py ended with code {code}: {output[-300:].strip()}")
        state["sent"] = ctx.now_text()
        ctx.save()
    state["started"] = state["first_started"]
    telemetry(ctx, step, WEB, "IIS log")
    ctx.wait_from(state["sent"], ctx.timing["web_window"], "detection time for the test site")
    return "37 harmless requests sent"

def iis_remove(ctx, step):
    if ctx.step("iis_install").get("status") != "done":                 # it may have failed before it changed anything; ask Windows now, never an old answer
        fresh = ctx.machines["win11"].check(f"check-{ctx.id}-iis-{ctx.step(step)['attempts']}")
        if not any("IIS" in l for l in fresh["leftovers"]) and not ctx.port_open(ctx.machines["win11"].address, 80):
            return "nothing to remove: the installation had not changed Windows"
    answer = windows_job(ctx, step, "iis-remove", 1500)
    if "PASS" not in answer["log"]:
        raise JobFailed(f"IIS is not removed: {answer['log'][-300:].strip()}")
    if ctx.port_open(ctx.machines["win11"].address, 80):
        raise JobFailed("port 80 of Windows 11 still answers")
    return "IIS, site and firewall rules are removed; port 80 is closed"

# --- step 6

def scan_job(ctx, step, action, seconds, **values):
    state, kali = ctx.step(step), ctx.machines["kali"]
    job = f"{ctx.id}-{action}-{state['attempts']}"
    before = state.get("job")
    if before and kali.status(before)["state"] in ("running", "finished"):   # interrupted SIEM side: take over the same scan
        job = before
    state["job"] = job
    ctx.save()
    kali.start(job, action, **values)
    try:
        answer = kali.wait(job, seconds, ctx.timing["poll"])
        if answer["state"] == "finished" and answer.get("exit") != 0:
            state.pop("job")                                           # a new attempt needs a new scan
        return passed(answer, action)
    finally:
        ctx.keep_output("kali", job)

def scan_unauthorised(ctx, step):
    code, output = ctx.local([sys.executable, str(ctx.root / "scripts/authorised-scanners.py")], step + "-list", 60)
    if code or "authorised, until" in output:
        raise JobFailed("a scanner is authorised at the moment, or the live list differs; see scripts/authorised-scanners.py")
    scan_job(ctx, step, "scan", 1800, target=ctx.machines["linux"].address)      # the only machine that may be scanned; Kali refuses any other
    found = telemetry(ctx, step, [{"term": {"data_stream.dataset": "suricata.eve"}}, {"term": {"source.ip": ctx.machines["kali"].alias}}], "scan seen by the sensor")
    ctx.step(step)["finished_scan"] = ctx.now_text()
    return "scan of the Ubuntu endpoint sent" + ("" if found else "; the sensor recorded none of it")

def scan_authorised(ctx, step):
    address, tool = ctx.machines["kali"].address, str(ctx.root / "scripts/authorised-scanners.py")
    ctx.wait_from(ctx.step("scan_unauthorised")["ended"], ctx.timing["scan_gap"], "gap between the two scans")
    ctx.step(step)["authorised"] = True                                # from here on the removal must run
    ctx.save()
    try:
        code, output = ctx.local([sys.executable, tool, "--add", address, "1"], step + "-add", 60)
        if code:
            raise JobFailed("the scanner could not be authorised")
        ctx.sleep(ctx.timing["list_delay"])
        ctx.step(step)["authorised_from"] = ctx.now_text()
        scan_job(ctx, step, "scan-short", 600, target=ctx.machines["linux"].address)
        telemetry(ctx, step, [{"term": {"data_stream.dataset": "suricata.eve"}}, {"term": {"tags": "authorised-scanner"}}], "authorised scan")
        ctx.sleep(ctx.timing["list_delay"])                            # events of the scan must pass the list before it is emptied
    finally:
        remove_authorisation(ctx)
    return "short authorised scan sent; the authorisation is removed"

def remove_authorisation(ctx):
    code, output = ctx.local([sys.executable, str(ctx.root / "scripts/authorised-scanners.py"), "--remove", ctx.machines["kali"].address], "authorisation-remove", 60)
    if code or "live hook: same" not in output:
        raise JobFailed("the scanner authorisation could not be removed; run scripts/authorised-scanners.py --remove by hand")
    ctx.step("scan_authorised")["authorised"] = False
    ctx.save()

class Step:
    def __init__(self, name, title, run, machines=(), after=(), always_if=None):
        self.name, self.title, self.run, self.machines, self.after, self.always_if = name, title, run, machines, after, always_if

# Only for "campaign.py test S01": the full campaign runs domain_session, which contains the same tests and the domain part.
WORKSTATION = [Step("workstation_accounts", "Step 2 without the domain controller: account, group and ports", workstation_accounts, ("linux", "win11")),
               Step("workstation_host", "Step 3 without the domain controller: SMB, task and Defender", workstation_host, ("linux", "win11"))]
STEPS = [
    Step("sensor", "Step 0: network IDS on the SIEM", sensor),
    Step("domain_session", "Steps 1 to 3: DC-A, Ubuntu listener, Windows 11 tests", domain_session, ("dc", "linux", "win11")),
    Step("iis_install", "Step 4: temporary web server on Windows 11", iis_install, ("win11",)),
    Step("web_requests", "Step 4: harmless web requests from the SIEM", web_requests, ("win11",), ("iis_install",)),
    Step("iis_remove", "Step 5: remove the web server", iis_remove, ("win11",), (), ("iis_install", "installed")),
    Step("scan_unauthorised", "Step 6a: Kali scans as an unauthorised machine", scan_unauthorised, ("kali",), ("sensor",)),
    Step("scan_authorised", "Step 6b: Kali scans as an authorised scanner", scan_authorised, ("kali",), ("scan_unauthorised",)),
]
