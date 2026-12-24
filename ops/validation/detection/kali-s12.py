#!/usr/bin/env python3
"""S12 only, by hand. Run once on Kali, inside the isolated lab only: sudo python3 kali-s12.py

It never runs S11. It needs the marker of the finished S11 and only reads it. Before any scan it waits on port 45111 for the SIEM (ops/campaign/kali_s12.py),
proves who it is with a one-time key, and waits for a signed permission. Then: one SYN scan of ports 1-200 of one machine, at most 50 packets a second.
LAB is empty in the public copy; the private copy holds the lab addresses and the one-time key. There are no options and no other targets.
"""
import datetime, hashlib, hmac, json, os, pathlib, re, socket, subprocess, sys

LAB = {}  # private: network, own, own_mac, target, target_mac, siem, siem_mac, hostname, account, key
PORT, S11_DONE, ONCE = 45111, pathlib.Path("/var/lib/vantage-s11-s12.json"), pathlib.Path("/var/lib/vantage-s12-only.json")
now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
sign = lambda text: hmac.new(LAB["key"].encode(), text.encode(), hashlib.sha256).hexdigest()

def out(*command):
    return subprocess.run(command, capture_output=True, text=True).stdout.strip()

def ip(*what):
    return json.loads(out("ip", "-j", *what) or "[]")

def need(ok, why):
    if not ok:
        sys.exit(f"STOP: {why}. Nothing further was sent.")

def network():
    """Exactly one active adapter, with exactly the lab address, and no way out of the lab. Returns the adapter."""
    active = [l for l in ip("link", "show") if "LOOPBACK" not in l["flags"] and "UP" in l["flags"] and ("LOWER_UP" in l["flags"] or l.get("operstate") != "DOWN")]
    need(len(active) == 1, f"{len(active)} active network adapters ({', '.join(l['ifname'] for l in active) or 'none'}); exactly one is allowed")
    name, mac = active[0]["ifname"], active[0]["address"]
    found = [(a["family"], a["local"], a["prefixlen"], a["scope"]) for i in ip("addr", "show") if i["ifname"] != "lo" for a in i["addr_info"]]
    need([f[1:3] for f in found if f[0] == "inet"] == [(LAB["own"], int(LAB["network"].split("/")[1]))], "the IPv4 address is not exactly the lab address of this machine")
    need(all(f[3] == "link" for f in found if f[0] == "inet6"), "an IPv6 address beyond the local link is active")
    need(mac == LAB["own_mac"], "the adapter is not the one that the SIEM knows")
    for family, allowed in (("-4", {LAB["network"]}), ("-6", {"fe80::/64", "ff00::/8"})):
        for r in ip(family, "route", "show", "table", "all"):
            kind = r.get("type", "unicast")
            if kind in ("local", "broadcast", "anycast", "unreachable", "blackhole", "prohibit") or r.get("dev") == "lo":
                continue                                             # own addresses and refusals lead nowhere
            need("gateway" not in r and "via" not in r and "nexthops" not in r and r["dst"] != "default", f"a route leaves the lab network: {r['dst']}")
            need(r["dst"] in allowed and r.get("dev") == name, f"an unexpected route is active: {r['dst']}")
    return name

def neighbours(name):
    """The two lab machines must answer here with their known hardware addresses. An address alone could exist in any network."""
    for role in ("siem", "target"):
        subprocess.run(["ping", "-n", "-c", "1", "-W", "2", "-I", name, LAB[role]], capture_output=True)
        seen = [n.get("lladdr") for n in ip("-4", "neigh", "show", LAB[role], "dev", name)]
        need(seen == [LAB[role + "_mac"]], f"the {role} does not answer with its known hardware address; this is not the lab network")

def scan(*options):
    if subprocess.run(["nmap", "-n", "-Pn", "-T3", "--max-rate", "50", *options, LAB["target"]], stdout=subprocess.DEVNULL).returncode:
        sys.exit("FAILURE: nmap " + " ".join(options) + ". S12 must not be repeated; tell the SIEM side.")

def s11_times():
    """The marker of the first session: S11 complete, S12 never begun. It is read, never written."""
    need(S11_DONE.exists(), "the marker of S11 is missing on this machine")
    found = json.loads(S11_DONE.read_text())
    need(len(found.get("S11", [])) == 2 and "S12" not in found, "the marker does not show a finished S11 without S12")
    return found["S11"]

def main():
    need(LAB and len(sys.argv) == 1, "this copy holds no lab addresses, or options were given")
    need(os.geteuid() == 0, "run it with sudo")
    need(re.search(r'^ID="?kali"?$', pathlib.Path("/etc/os-release").read_text(), re.M), "this machine is not Kali")
    account = os.environ.get("SUDO_USER", "root")
    need((socket.gethostname(), account) == (LAB["hostname"], LAB["account"]), f"this is {account} on {socket.gethostname()}, not {LAB['account']} on {LAB['hostname']}")
    need(out("nmap", "--version"), "nmap is missing")
    need(not ONCE.exists(), "S12 was already started once on this machine")
    report = {k: LAB[k] for k in ("hostname", "account", "target", "siem")} | {"address": LAB["own"], "mac": LAB["own_mac"], "S11": s11_times()}
    neighbours(network())
    with socket.create_server((LAB["own"], PORT)) as server:
        print("Ready. No scan was sent. Waiting for the SIEM; leave this window open.", flush=True)
        server.settimeout(1800)
        while True:
            try:
                link, peer = server.accept()
            except socket.timeout:
                need(False, "the SIEM did not connect within 30 minutes; S12 did not run")
            if peer[0] == LAB["siem"]:
                break
            link.close()
    with link:
        lines = link.makefile()
        def answer():
            text = json.dumps(report | {"time": now()})
            link.sendall(f"{sign(challenge + text)} {text}\n".encode())
        link.settimeout(60)
        challenge = lines.readline().strip()
        need(re.fullmatch(r"[0-9a-f]{32}", challenge), "the SIEM sent no valid question; S12 did not run")
        answer()
        print("The SIEM is checking this machine and the stored S11. No scan was sent yet.", flush=True)
        link.settimeout(600)
        try:
            permission = lines.readline().strip()
        except OSError:
            permission = ""
        need(hmac.compare_digest(permission, sign("GO S12 " + challenge)), "the SIEM did not authorise S12, so it did not run")
        neighbours(network())                                          # still only the lab network?
        try:
            file = os.open(ONCE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)      # only one process can ever create it
        except FileExistsError:
            need(False, "S12 was already started once on this machine")
        report["S12"] = [now()]
        os.write(file, json.dumps(report).encode())
        os.fsync(file)
        os.close(file)
        print("The SIEM authorised S12. One scan of 200 ports begins.", flush=True)
        scan("-sS", "-p", "1-200", "--max-retries", "1")
        report["S12"].append(now())
        ONCE.write_text(json.dumps(report))
        answer()
    print("S12 is finished. Nothing else has to be done on this machine; the SIEM now checks the result.")

if __name__ == "__main__":
    main()
