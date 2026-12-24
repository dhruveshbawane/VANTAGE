#!/usr/bin/env python3
"""SIEM side of S11 and S12 by hand, version 2. Waits for ops/validation/detection/kali-session.py on Kali, checks who sent S11 and that its events and
rule runs are stored, authorises the scanner for S12 only, removes that again and records both tests.
usage: kali_session.py [HOURS to wait, default 8]
It opens no port: it connects to Kali, to one address. Private: secrets/kali-session.json (identities, one-time key), evidence/kali-session/."""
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
PORT, S11_RULES = 45111, ("ids_port_scan", "ids_many_ports", "ids_unlisted_machine", "ids_service_enumeration")
LOOKBACK, MARGIN, LATEST = 360, 60, 1500        # a rule searches the last 6 minutes every 5 minutes; give up 25 minutes after S11
HOURS = "0.25"                                   # the authorisation ends by itself after 15 minutes, whatever happens here
text = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
seconds = lambda t: datetime.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
say = lambda line: print(text(time.time()), line, flush=True)

def stop(why):
    raise SystemExit("STOP: " + why)

def scanners(*what):
    done = subprocess.run([sys.executable, str(ROOT / "scripts/authorised-scanners.py"), *what], capture_output=True, text=True)
    say("authorised scanners: " + (done.stdout or done.stderr).strip().replace("\n", "; "))
    return done.returncode == 0 and "live hook: same" in done.stdout

def none_authorised():
    return scanners() and not json.loads((ROOT / "secrets/authorised-scanners.json").read_text() if (ROOT / "secrets/authorised-scanners.json").exists() else "[]")

def remove(address):
    for _ in range(5):
        if scanners("--remove", address):
            return True
        time.sleep(10)
    say(f"FAILURE: the authorisation is still in the list. It ends by itself within {float(HOURS) * 60:.0f} minutes. Then: scripts/authorised-scanners.py --remove ADDRESS")
    return False

def elastic():
    sys.path.insert(0, str(ROOT / "ops/campaign"))
    from alert_collector import Elastic
    return Elastic()

def connect(address, end):
    while time.time() < end:
        try:
            return socket.create_connection((address, PORT), 5)
        except OSError:
            time.sleep(45)
    stop("Kali did not start the session; nothing was changed")

def receive(lines, lab, challenge):
    """A report counts only if it is signed for this question. An old or copied one cannot be."""
    signature, _, body = lines.readline().strip().partition(" ")
    if not hmac.compare_digest(signature, hmac.new(lab["key"].encode(), (challenge + body).encode(), hashlib.sha256).hexdigest()):
        stop("the report is not signed for this session")
    return json.loads(body)

def check_report(report, lab, neighbour, started, now):
    wanted = {"hostname": lab["hostname"], "account": lab["account"], "address": lab["own"], "mac": lab["own_mac"], "target": lab["target"], "siem": lab["siem"]}
    wrong = [k for k, v in wanted.items() if report.get(k) != v]
    if wrong or neighbour != lab["own_mac"]:
        stop("the report does not fit the expected machine: " + ", ".join(wrong or ["hardware address on the network"]))
    begin, end = (seconds(t) for t in report["S11"]) if len(report.get("S11", [])) == 2 else stop("S11 did not run to its end")
    if not started - 5 <= begin < end <= now + 5 or now - end > 3600 or "S12" in report:
        stop("the times of S11 do not belong to this session")
    return begin, end

def s11_seen(search, begin, end, alias, target):
    """What must be stored before S12 may follow. Returns what is missing."""
    base = [{"range": {"@timestamp": {"gte": text(begin - 5), "lte": text(end + 120)}}}, {"term": {"data_stream.dataset": "suricata.eve"}}, {"term": {"source.ip": alias}}, {"term": {"destination.ip": target}}]
    found = search({"size": 0, "query": {"bool": {"filter": base}}, "aggs": {"ports": {"cardinality": {"field": "destination.port"}}, "tagged": {"filter": {"term": {"tags": "authorised-scanner"}}},
                    "scan": {"filter": {"term": {"rule.id": "1000001"}}}, "unlisted": {"filter": {"term": {"rule.id": "1000005"}}}}})["aggregations"]
    return [w for w, bad in ((f"only {found['ports']['value']} target ports", found["ports"]["value"] < 150), ("no port scan signature", not found["scan"]["doc_count"]),
                             ("no unlisted machine signature", not found["unlisted"]["doc_count"]), ("events marked as authorised", found["tagged"]["doc_count"] > 0)) if bad]

def rules_done(rules, wanted, end):
    """Did each rule of S11 finish a run in which S11 was no longer new? After that, S12 cannot mix with it."""
    last = {r["rule_id"]: r for r in rules}
    return all(last.get(i) and last[i]["enabled"] and last[i]["last_status"] == "succeeded" and last[i]["last_run"] and seconds(last[i]["last_run"]) >= end + LOOKBACK + MARGIN for i in wanted)

def wait_for_s11(server, begin, end, lab, config):
    wanted = [json.loads((ROOT / f"rules/ids/{r}.json").read_text())["rule_id"] for r in S11_RULES]
    target = json.loads((ROOT / "secrets/ip-anonymization-registry.json").read_text())["ipv4"][lab["target"]]      # the address in the events, not the name of the machine
    missing = ["not asked yet"]
    while time.time() < end + LATEST:
        missing = s11_seen(lambda body: server.post("logs-*/_search", body), begin, end, config["machines"]["kali"]["alias"], target)
        if not missing and rules_done(server.rules(), wanted, end):
            return say("S11 is stored, and its four rules have finished with it")
        time.sleep(20)
    stop("S12 is not authorised: " + (", ".join(missing) or "the rules of S11 did not run in time"))

def record(number, times):
    if len(times or []) != 2:
        return say(f"{number} did not run to its end; it is not recorded")
    say(f"{number}: {times[0]} to {times[1]}")
    done = subprocess.run([sys.executable, str(ROOT / "ops/campaign/campaign.py"), "record", number, *times], capture_output=True, text=True)
    print(done.stdout + done.stderr, flush=True)

def main():
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, lambda number, _: stop(f"signal {number}"))      # so that the removal below also runs then
    started = time.time()
    config, lab = yaml.safe_load((ROOT / "secrets/campaign.yaml").read_text()), json.loads((ROOT / "secrets/kali-session.json").read_text())
    machines, folder = config["machines"], ROOT / "evidence/kali-session"
    if (lab["own"], lab["target"], lab["siem"]) != (machines["kali"]["address"], machines["linux"]["address"], config["siem"]["address"]) or lab["own"] in config["known_hosts"]:
        stop("the addresses differ from secrets/campaign.yaml, or Kali is a known host")
    if (folder / "once.json").exists():
        stop("S11 and S12 were already started once")
    if not none_authorised():
        stop("a scanner is authorised, or the live list differs")
    server = elastic()
    say("waiting for the session on Kali")
    link = connect(lab["own"], started + 3600 * float(sys.argv[1] if len(sys.argv) > 1 else 8))
    report = {}
    try:
        with link:
            link.settimeout(60)
            link.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            lines, challenge = link.makefile(), secrets.token_hex(16)
            link.sendall(challenge.encode() + b"\n")
            first = receive(lines, lab, challenge)
            near = subprocess.run(["ip", "-j", "neigh", "show", lab["own"], "dev", config["siem"]["interface"]], capture_output=True, text=True).stdout
            begin, end = check_report(first, lab, (json.loads(near or "[]") or [{}])[0].get("lladdr"), started, time.time())
            folder.mkdir(parents=True, mode=0o700, exist_ok=True)
            with open(folder / "once.json", "x") as file:              # fails if it exists: one session, ever
                json.dump(first, file)
            report = first
            say(f"S11 ran {' to '.join(first['S11'])} on {first['hostname']}, account {first['account']}; name, account, address, hardware address and signature are as expected")
            wait_for_s11(server, begin, end, lab, config)
            try:
                if not scanners("--add", lab["own"], HOURS):
                    stop("the scanner could not be authorised; S12 did not run")
                time.sleep(60)
                link.sendall(hmac.new(lab["key"].encode(), ("GO S12 " + challenge).encode(), hashlib.sha256).hexdigest().encode() + b"\n")
                link.settimeout(300)
                report = receive(lines, lab, challenge)
                (folder / "once.json").write_text(json.dumps(report))
                time.sleep(90)                                         # the mark is set when the events are stored
            finally:
                remove(lab["own"])
    except (OSError, ValueError, SystemExit) as error:
        say(f"S12 is not complete: {error}")
        if not report:
            raise SystemExit(1)
    record("S11", report.get("S11"))
    record("S12", report.get("S12"))

if __name__ == "__main__":
    os.umask(0o077)
    main()
