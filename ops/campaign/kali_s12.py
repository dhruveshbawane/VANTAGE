#!/usr/bin/env python3
"""SIEM side of S12 only. Connects to ops/validation/detection/kali-s12.py on Kali, checks who it is and that the finished S11 is stored, authorises that one
address for S12, proves the authorisation with the live pipeline, checks the stored events, removes it again and records S12. It never runs or records S11.
usage: kali_s12.py [HOURS to wait, default 8]
It opens no port. Private: secrets/kali-s12.json (identities, one-time key), evidence/kali-session/."""
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import secrets
import signal
import socket
import subprocess
import sys
import time

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
PORT, HOOK = 45111, "logs-suricata.integration@custom"
SILENT = ("ids_port_scan", "ids_many_ports", "ids_unlisted_machine", "ids_service_enumeration")       # must not report an authorised scan
EXPECTED = "ids_authorised_scan"
LOOKBACK, MARGIN = 360, 60                       # a rule searches the last 6 minutes every 5 minutes
HOURS = "0.25"                                   # the authorisation ends by itself after 15 minutes, whatever happens here
CLOCK = 5                                        # seconds between the clocks of Kali and the SIEM
QUIET, LATEST = 75, 420                          # connection records follow within about 45 seconds; stop waiting for them after 7 minutes
text = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
seconds = lambda t: datetime.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
say = lambda line: print(text(time.time()), line, flush=True)
read = lambda name: json.loads((ROOT / name).read_text())

def stop(why):
    raise SystemExit("STOP: " + why)

def scanners(*what):
    done = subprocess.run([sys.executable, str(ROOT / "scripts/authorised-scanners.py"), *what], capture_output=True, text=True)
    say("authorised scanners: " + (done.stdout or done.stderr).strip().replace("\n", "; "))
    return done.returncode == 0 and "live hook: same" in done.stdout

def listed():
    return read("secrets/authorised-scanners.json") if (ROOT / "secrets/authorised-scanners.json").exists() else []

def remove(address):
    for _ in range(5):
        if scanners("--remove", address) and not listed():
            return True
        time.sleep(10)
    say(f"FAILURE: the authorisation is still in the list. It ends by itself within {float(HOURS) * 60:.0f} minutes. Then: scripts/authorised-scanners.py --remove ADDRESS")
    return False

def elastic():
    sys.path.insert(0, str(ROOT / "ops/campaign"))
    from alert_collector import Elastic
    return Elastic()

def aliases(lab, config, scenario):
    """Events hold replacement addresses. They come from the address list of the pipeline, not from the name of a machine: that was the fault of the first session."""
    known = read("secrets/ip-anonymization-registry.json")["ipv4"]
    source, target = config["machines"]["kali"]["alias"], known.get(lab["target"])
    if not target or target != scenario["target_address"]:
        stop("the address list and the scenario name different target addresses")
    if lab["own"] in known or source in known.values():
        stop("Kali or its alias belongs to a registered machine")
    return source, target

def connect(address, end):
    while time.time() < end:
        try:
            return socket.create_connection((address, PORT), 5)
        except OSError:
            time.sleep(15)
    stop("Kali did not start the session; nothing was changed")

def receive(lines, lab, challenge):
    """A report counts only if it is signed for this question. An old or copied one cannot be."""
    signature, _, body = lines.readline().strip().partition(" ")
    if not hmac.compare_digest(signature, hmac.new(lab["key"].encode(), (challenge + body).encode(), hashlib.sha256).hexdigest()):
        stop("the report is not signed for this session")
    return json.loads(body)

def check_identity(report, lab, neighbour, first, now):
    """The same machine, account and adapter as in S11, with the same S11, and a clock that fits: the approved time is judged by it."""
    wanted = {"hostname": lab["hostname"], "account": lab["account"], "address": lab["own"], "mac": lab["own_mac"], "target": lab["target"], "siem": lab["siem"]}
    wrong = [k for k, v in wanted.items() if report.get(k) != v or first.get(k) != v] + ([] if report.get("S11") == first["S11"] else ["times of S11"])
    if neighbour != lab["own_mac"]:
        wrong.append("hardware address on the network")
    if abs(seconds(report["time"]) - now) > CLOCK:
        wrong.append("clock")
    if wrong:
        stop("the report does not fit the expected machine: " + ", ".join(wrong))

def stored(search, begin, end, source, target):
    """What the sensor stored from Kali to the target: all of it, and the part with the mark."""
    base = [{"range": {"@timestamp": {"gte": text(begin), "lte": text(end)}}}, {"term": {"data_stream.dataset": "suricata.eve"}}, {"term": {"network.transport": "tcp"}}, {"term": {"source.ip": source}}, {"term": {"destination.ip": target}}]
    parts = {"ports": {"cardinality": {"field": "destination.port"}}, "scan": {"filter": {"term": {"rule.id": "1000001"}}}, "unlisted": {"filter": {"term": {"rule.id": "1000005"}}}}
    found = search({"size": 0, "track_total_hits": True, "query": {"bool": {"filter": base}}, "aggs": {**parts, "marked": {"filter": {"term": {"tags": "authorised-scanner"}}, "aggs": parts}}})
    figures = lambda a, n: {"events": n, "ports": a["ports"]["value"], "scan": a["scan"]["doc_count"], "unlisted": a["unlisted"]["doc_count"]}
    a = found["aggregations"]
    return figures(a, found["hits"]["total"]["value"]), figures(a["marked"], a["marked"]["doc_count"])

def missing(every, marked, authorised):
    """S11 must be stored without any mark, S12 with the mark on every event."""
    return [w for w, bad in ((f"only {every['ports']} target ports", every["ports"] < 150), ("no port scan signature", not every["scan"]), ("no unlisted machine signature", not authorised and not every["unlisted"]),
                             (f"{marked['events']} of {every['events']} events are marked as authorised", marked["events"] != (every["events"] if authorised else 0))) if bad]

def rules_done(rules, names, end):
    """Did each rule finish a run in which the scan was no longer new?"""
    last = {r["rule_id"]: r for r in rules}
    ids = [read(f"rules/ids/{n}.json")["rule_id"] for n in names]
    return all(last.get(i) and last[i]["enabled"] and last[i]["last_status"] == "succeeded" and last[i]["last_run"] and seconds(last[i]["last_run"]) >= end + LOOKBACK + MARGIN for i in ids)

def check_list(entries, lab, now):
    """Exactly one entry, for exactly this address, valid now and for no longer than planned."""
    if len(entries) != 1 or entries[0]["ip"] != lab["own"] or not seconds(entries[0]["from"]) <= now < seconds(entries[0]["until"]) <= now + 3600 * float(HOURS) + 5:
        stop("the list does not hold exactly this scanner for the planned time")

def check_mark(simulate, lab, source, target, now, others):
    """Asks the pipeline itself, without storing anything: only Kali gets the mark, only now, and the addresses are replaced as expected.
    Every unregistered machine shares the alias of Kali, so the mark and not the alias tells them apart."""
    late = now + 3600 * float(HOURS) + 60
    cases = [(lab["own"], now, True), (lab["own"], late, False), (lab["own"], now - 3600, False)] + [(o, now, False) for o in others]
    docs = [{"_index": "logs-suricata.eve-default", "_source": {"@timestamp": text(t), "source": {"ip": a}, "destination": {"ip": lab["target"], "port": 1}}} for a, t, _ in cases]
    answers = simulate({"docs": docs})["docs"]
    for (address, _, wanted), a in zip(cases, answers):
        event = a.get("doc", {}).get("_source", {})
        if ("authorised-scanner" in event.get("tags", [])) != wanted or event.get("destination", {}).get("ip") != target or (address == lab["own"] and event.get("source", {}).get("ip") != source):
            stop("the live pipeline does not mark exactly this scanner")
    if len(answers) != len(cases):
        stop("the live pipeline did not answer every question")

def wait_for_records(search, begin, end, source, target):
    """Until no more connection records arrive. The authorisation must last until then, or late ones would lack the mark."""
    count, since = -1, time.time()
    while time.time() < end + LATEST:
        every, _ = stored(search, begin - 5, time.time() + CLOCK, source, target)
        if every["events"] != count:
            count, since = every["events"], time.time()
        elif count and time.time() - since >= QUIET and time.time() >= end + 90:
            break
        time.sleep(10)

def judge(server, begin, end, source, target):
    """After the last rule run: the record of the authorised scan must exist, and the four scan rules must have stayed silent."""
    names = {read(f"rules/ids/{n}.json")["name"]: n for n in (EXPECTED, *SILENT)}
    while not rules_done(server.rules(), (EXPECTED, *SILENT), end):
        if time.time() > end + 1500:
            return ["the rules did not run in time"]
        time.sleep(20)
    time.sleep(30)
    raised = []
    for alert in server.alerts(text(begin - 5)):
        from alert_collector import summarise
        a = summarise(alert)
        if a["source"] == source and a["destination"] == target and a["rule"] in names:
            raised.append(names[a["rule"]])
    say("alerts for this scan: " + (", ".join(raised) or "none"))
    return ([] if EXPECTED in raised else ["the authorised scan was not recorded"]) + [f"{n} reported the authorised scan" for n in SILENT if n in raised]

def main():
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, lambda number, _: stop(f"signal {number}"))      # so that the removal below also runs then
    started, folder = time.time(), ROOT / "evidence/kali-session"
    config, lab = yaml.safe_load((ROOT / "secrets/campaign.yaml").read_text()), read("secrets/kali-s12.json")
    scenario = yaml.safe_load((ROOT / "ops/campaign/scenarios.yaml").read_text())
    scenario = (scenario.get("scenarios") or scenario)["S12"]
    machines, first, once = config["machines"], read("evidence/kali-session/once.json"), folder / "s12-once.json"
    if (lab["own"], lab["target"], lab["siem"]) != (machines["kali"]["address"], machines["linux"]["address"], config["siem"]["address"]) or lab["own"] in config["known_hosts"]:
        stop("the addresses differ from secrets/campaign.yaml, or Kali is a known host")
    if len(first.get("S11", [])) != 2 or "S12" in first or once.exists():
        stop("S11 is not complete, or S12 was already started once")
    source, target = aliases(lab, config, scenario)
    if not scanners() or listed():
        stop("a scanner is authorised, or the live list differs")
    server = elastic()
    search = lambda body: server.post("logs-*/_search", body)
    begin, end = (seconds(t) for t in first["S11"])
    lacking = missing(*stored(search, begin - 5, end + 120, source, target), False)
    if lacking or not rules_done(server.rules(), SILENT, end):
        stop("S11 is not completely stored and checked: " + (", ".join(lacking) or "its rules have not finished"))
    say(f"S11 of {first['S11'][0]} is stored without the mark, and its rules have finished. Waiting for S12 on Kali")
    link, times = connect(lab["own"], started + 3600 * float(sys.argv[1] if len(sys.argv) > 1 else 8)), []
    try:
        with link:
            link.settimeout(60)
            link.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            lines, challenge = link.makefile(), secrets.token_hex(16)
            link.sendall(challenge.encode() + b"\n")
            report = receive(lines, lab, challenge)
            near = subprocess.run(["ip", "-j", "neigh", "show", lab["own"], "dev", config["siem"]["interface"]], capture_output=True, text=True).stdout
            check_identity(report, lab, (json.loads(near or "[]") or [{}])[0].get("lladdr"), first, time.time())
            if "S12" in report:
                stop("Kali reports S12 before it was authorised")
            say(f"{report['hostname']}, account {report['account']}: name, account, address, hardware address, S11 and signature are as expected")
            try:
                if not scanners("--add", lab["own"], HOURS):
                    stop("the scanner could not be authorised; S12 did not run")
                time.sleep(60)
                check_list(listed(), lab, time.time())
                check_mark(lambda body: server.post(f"_ingest/pipeline/{HOOK}/_simulate", body), lab, source, target, time.time(), [lab["siem"], lab["target"], lab["own"][:lab["own"].rindex(".")] + ".99"])
                say("the live pipeline marks this scanner, only now, and no other machine")
                with open(once, "x") as file:                          # fails if it exists: one permission, ever
                    json.dump(report, file)
                link.sendall(hmac.new(lab["key"].encode(), ("GO S12 " + challenge).encode(), hashlib.sha256).hexdigest().encode() + b"\n")
                link.settimeout(300)
                report = receive(lines, lab, challenge)
                once.write_text(json.dumps(report))
                check_identity(report, lab, lab["own_mac"], first, seconds(report["time"]))
                times = report.get("S12", [])
                if len(times) != 2 or not started - CLOCK <= seconds(times[0]) <= seconds(times[1]) <= time.time() + CLOCK:
                    times = []
                    stop("S12 did not run to its end")
                say(f"S12 ran {times[0]} to {times[1]}; waiting for its last records")
                wait_for_records(search, seconds(times[0]), seconds(times[1]), source, target)
            finally:
                remove(lab["own"])
    except (OSError, ValueError, KeyError, RuntimeError, SystemExit) as error:
        say(f"{'S12 ran, but a later step failed' if times else 'S12 is not complete'}: {error}")
        if not times:
            raise SystemExit(1)
    problems = judge(server, seconds(times[0]), seconds(times[1]), source, target)
    every, marked = stored(search, seconds(times[0]) - 5, time.time(), source, target)      # again, long after the removal: a late event without the mark counts too
    problems = missing(every, marked, True) + problems
    (folder / "s12-result.json").write_text(json.dumps({"S12": times, "events": every, "marked": marked, "problems": problems}))
    say(f"S12: {every['events']} events, {every['ports']} ports, {marked['events']} marked. " + ("PROBLEMS: " + "; ".join(problems) if problems else "All checks are as expected"))
    done = subprocess.run([sys.executable, str(ROOT / "ops/campaign/campaign.py"), "record", "S12", *times], capture_output=True, text=True)
    print(done.stdout + done.stderr, flush=True)
    raise SystemExit(2 if problems else done.returncode)

if __name__ == "__main__":
    os.umask(0o077)
    main()
