#!/usr/bin/env python3
"""Test S11 and S12 by hand in a container without a network: real ip command and sockets; nmap, ping, Elastic and the scanner list are stand-ins. No scan is sent."""
import subprocess, sys, pathlib
if "--inside" not in sys.argv:
    r = pathlib.Path(__file__).resolve().parent.parent
    sys.exit(subprocess.run(["docker", "run", "--rm", "--network", "none", "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "-v", f"{r}/ops/validation/detection/kali-session.py:/v/a/b/kali-session.py:ro", "-v", f"{r}/ops/campaign/kali_session.py:/v/a/b/kali_session.py:ro", "-v", f"{pathlib.Path(__file__).resolve()}:/t.py:ro", "-e", "PYTHONDONTWRITEBYTECODE=1", "--entrypoint", "python3", "jasonish/suricata:8.0", "/t.py", "--inside"]).returncode)
import importlib.util, json, os, pathlib, signal, subprocess, sys, tempfile, threading, time
ok = []
def check(name, good, detail=""):
    ok.append(bool(good)); print(("PASS " if good else "FAIL ") + name + ("" if good else f"  {str(detail)[-500:]}"), flush=True)
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
invented = lambda last: ":".join(["02"] + ["00"] * 4 + [last]); LINK, LOCAL6 = "fe" + "80::", "fd" + "00::"
MAC, SM, TM = map(invented, ("50", "10", "40"))
def stops(f):
    sys.argv = sys.argv if "8.8.8.8" in sys.argv else ["x"]
    try: f(); return ""
    except SystemExit as e: return str(e)

pathlib.Path("/etc/os-release").write_text('ID=kali\nPRETTY_NAME="Kali Test"\n')
for n, body in (("nmap", '[ "$1" = --version ] && echo "Nmap test" && exit; echo "$*" >> /tmp/calls; sleep 0.25; [ ! -e /tmp/breaknmap ]'), ("ping", "true")):
    pathlib.Path(f"/usr/local/bin/{n}").write_text("#!/bin/sh\n" + body + "\n"); os.chmod(f"/usr/local/bin/{n}", 0o755)
k = load("k", "/v/a/b/kali-session.py")
k.LAB = {"network": "198.18.0.0/24", "own": "198.18.0.50", "own_mac": MAC, "target": "198.18.0.40", "target_mac": TM, "siem": "198.18.0.10", "siem_mac": SM, "hostname": __import__("socket").gethostname(), "account": "tester", "key": "k" * 32}
base = f"""ip link add lab0 type dummy; ip link set lab0 address {MAC} up; ip addr add 198.18.0.50/24 dev lab0
ip neigh replace 198.18.0.10 lladdr {SM} dev lab0 nud permanent; ip neigh replace 198.18.0.40 lladdr {TM} dev lab0 nud permanent"""
def fresh(extra=""):
    sh("for i in lab0 nat0; do ip link del $i 2>/dev/null; done; ip route flush cache"); r = sh(base + "\n" + extra); return r.stderr
def net(): k.neighbours(k.network())
fresh(); check("network: only the lab adapter is accepted", stops(net) == "", stops(net))
nat = "ip link add nat0 type dummy; ip link set nat0 up; "
for name, extra, words in (("second adapter without an address", nat, "2 active"), ("second adapter with NAT address", nat + "ip addr add 203.0.113.9/24 dev nat0", "2 active"),
    ("IPv4 default route", "ip route add default via 198.18.0.1 dev lab0", "leaves the lab"), ("default route in another table", "ip route add default via 198.18.0.1 dev lab0 table 77", "leaves the lab"),
    ("default route without a gateway", "ip route add default dev lab0", "leaves the lab"), ("route to another network", "ip route add 203.0.113.0/24 dev lab0", "unexpected route"), ("second IPv4 address", "ip addr add 203.0.113.9/24 dev lab0", "not exactly"),
    ("global IPv6 address", "ip addr add 2001:db8::5/64 dev lab0 nodad", "IPv6 address"), ("IPv6 default route", f"ip -6 route add default via {LINK}1 dev lab0", "leaves the lab"),
    ("IPv6 unique local address", f"ip addr add {LOCAL6}5/64 dev lab0 nodad", "IPv6 address"), ("another adapter address", f"ip link set lab0 address {invented('99')}", "not the one"),
    ("another machine at the SIEM address", f"ip neigh replace 198.18.0.10 lladdr {invented('77')} dev lab0 nud permanent", "siem does not answer"), ("no target", "ip neigh del 198.18.0.40 dev lab0", "target does not answer"), ("no adapter", "ip link set lab0 down", "0 active")):
    err = fresh(extra); got = stops(net); check("network refused: " + name, words in got and not (err and "IPv6" not in name), got + " / " + err)

# identity and single start
os.environ["SUDO_USER"] = "tester"; sys.argv = ["x"]; calls = pathlib.Path("/tmp/calls")
k.network = lambda: "lab0"; k.neighbours = lambda n: None
k.LAB.update(own="127.0.0.5", siem="127.0.0.1", target="127.0.0.7")
os.environ["SUDO_USER"] = "someone"; check("refused: another account", "this is someone" in stops(k.main)); os.environ["SUDO_USER"] = "tester"
sys.argv = ["x", "8.8.8.8"]; check("refused: an address as an option", "options were given" in stops(k.main)); sys.argv = ["x"]
check("nothing was scanned so far", not calls.exists())

s = load("s", "/v/a/b/kali_session.py"); real_sleep = time.sleep
class Fast:
    def __getattr__(self, n): return getattr(time, n)
    def sleep(self, n): real_sleep(.05)
s.time = Fast()
def session(name, missing=(), rules=True, tamper=None, gone=False, kill=False, breaknmap=False):
    """Both real programs against each other. Returns (actions of the SIEM in order, records, scans, text of the end)."""
    root = pathlib.Path(tempfile.mkdtemp()); (root / "secrets").mkdir(); (root / "evidence").mkdir()
    k.ONCE = root / "marker.json"; calls.unlink(missing_ok=True); pathlib.Path("/tmp/breaknmap").unlink(missing_ok=True)
    lab = {**k.LAB, **(tamper or {})}
    (root / "secrets/campaign.yaml").write_text("machines: {kali: {address: 127.0.0.5, alias: a}, linux: {address: 127.0.0.7, alias: b}}\nknown_hosts: []\nsiem: {address: 127.0.0.1, interface: lab0}\n")
    (root / "secrets/kali-session.json").write_text(json.dumps(lab)); (root / "rules/ids").mkdir(parents=True); (root / "secrets/ip-anonymization-registry.json").write_text(json.dumps({"ipv4": {"127.0.0.7": "192.0.2.14"}}))
    for r in s.S11_RULES: (root / f"rules/ids/{r}.json").write_text(json.dumps({"rule_id": r}))
    s.ROOT, order, records, end = root, [], [], []
    def scanners(*w):
        order.append(w[0] if w else "list")
        if kill and w and w[0] == "--add": os.kill(os.getpid(), signal.SIGTERM); real_sleep(.2)
        return True
    s.scanners = scanners; s.LATEST = 2 if (missing or not rules) else 1500
    class E:
        def post(self, *a): return {}
        def rules(self): return [{"rule_id": r, "enabled": True, "last_status": "succeeded", "last_run": s.text(time.time() + (900 if rules else 0))} for r in s.S11_RULES]
    s.elastic = lambda: E(); s.s11_seen = lambda *a: list(missing) if a[3:] == ("a", "192.0.2.14") else ["wrong addresses"]
    class R:
        def __init__(self, o=""): self.stdout, self.stderr, self.returncode = o, "", 0
    def run(c, **m):
        if c[0] == "ip": return R(json.dumps([{"lladdr": MAC}]))
        records.append(c[2:]); return R()
    s.subprocess = type("S", (), {"run": staticmethod(run)})
    if breaknmap: pathlib.Path("/tmp/breaknmap").write_text("")
    if gone:
        def network_gone():
            if calls.exists(): os._exit(9)
            return "lab0"
    child = os.fork()
    if child == 0:
        if gone: k.network = network_gone
        sys.argv = ['x']
        try: k.main(); os._exit(0)
        except SystemExit as e: print("   kali:", e, flush=True); os._exit(1)
    def siem():
        try: sys.argv = ["x", "0.002" if breaknmap else "0.004"]; s.main(); end.append("")
        except SystemExit as e: end.append(str(e))
    siem(); os.kill(child, 9) if os.waitpid(child, os.WNOHANG)[0] == 0 else None
    return order, [r[:2] for r in records], calls.read_text().splitlines(), end[0], root
order, rec, scans, end, root = session("good")
check("complete run: authorised once, removed, both recorded", order == ["list", "--add", "--remove"] and rec == [["record", "S11"], ["record", "S12"]], (order, rec, end))
check("complete run: six scans for S11, one for S12, one target, rate limit", len(scans) == 7 and all(x.endswith(" 127.0.0.7") and "--max-rate 50" in x for x in scans), scans)
check("second start refused on Kali", "already started" in stops(k.main)); check("second start refused on the SIEM", "already started" in stops(s.main))
for name, more in (("S11 is not stored", dict(missing=["no port scan signature"])), ("the rules did not run", dict(rules=False))):
    order, rec, scans, end, _ = session(name, **more); check(f"{name}: no authorisation, no S12, S11 kept", order == ["list"] and len(scans) == 6 and rec == [["record", "S11"]], (order, rec, scans))
for name, t in (("wrong hostname", {"hostname": "other"}), ("wrong account", {"account": "other"}), ("wrong hardware address", {"own_mac": SM}), ("wrong key", {"key": "z" * 32})):
    order, rec, scans, end, root = session(name, tamper=t); check(f"{name}: refused, nothing authorised or recorded", order == ["list"] and rec == [] and len(scans) == 6 and not (root / "evidence/kali-session/once.json").exists(), (order, rec, end))
order, rec, scans, end, _ = session("gone", gone=True); check("Kali disappears after the answer: authorisation removed, S11 kept, no S12", order == ["list", "--add", "--remove"] and rec == [["record", "S11"]], (order, rec, end))
order, rec, scans, end, _ = session("kill", kill=True); check("SIEM program is ended during the authorisation: removed", order[-1] == "--remove" and "--add" in order and len(scans) == 6, (order, scans))
order, rec, scans, end, root = session("nmap", breaknmap=True); check("nmap fails in S11: stops, no report, marker stays", order == ["list"] and rec == [] and len(scans) == 1 and (root / "marker.json").exists() and "already started" in stops(k.main), (order, scans, end))
# report checks
lab = {"hostname": "h", "account": "a", "own": "1", "own_mac": "m", "target": "t", "siem": "s", "key": "x"}; now = time.time()
rep = lambda b, e, **m: {"hostname": "h", "account": "a", "address": "1", "mac": "m", "target": "t", "siem": "s", "S11": [s.text(b), s.text(e)], **m}
check("report: fresh one accepted", s.check_report(rep(now - 60, now - 5), lab, "m", now - 100, now))
for name, r, t0 in (("older than this program", rep(now - 500, now - 400), now - 100), ("in the future", rep(now, now + 99), now - 100), ("S11 without an end", {**rep(now - 60, now - 5), "S11": [s.text(now)]}, now - 100), ("already holds S12", rep(now - 60, now - 5, S12=["a"]), now - 100)):
    check("report refused: " + name, "STOP" in stops(lambda: s.check_report(r, lab, "m", t0, now)))
print(f"{sum(ok)}/{len(ok)} checks passed", flush=True); os._exit(0 if all(ok) else 1)
