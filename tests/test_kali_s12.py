#!/usr/bin/env python3
"""Both S12 programs against each other in containers without a network: real ip command, sockets and signatures. nmap and ping are stand-ins; Elastic is a
small store that filters by address, time and mark as the real one does. No scan is sent. The three parts run at the same time."""
import subprocess, sys, pathlib
if len(sys.argv) == 1:
    r = pathlib.Path(__file__).resolve().parent.parent
    runs = [subprocess.Popen(["docker", "run", "--rm", "--network", "none", "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "-v", f"{r}/ops/validation/detection/kali-s12.py:/w/ops/validation/detection/kali-s12.py:ro",
        "-v", f"{r}/ops/campaign/kali_s12.py:/w/ops/campaign/kali_s12.py:ro", "-v", f"{pathlib.Path(__file__).resolve()}:/t.py:ro", "-e", "PYTHONDONTWRITEBYTECODE=1", "--entrypoint", "python3", "jasonish/suricata:8.0", "/t.py", part]) for part in ("network", "session1", "session2")]
    sys.exit(any([p.wait() for p in runs]))
import importlib.util, json, os, pathlib, signal, socket, subprocess, sys, tempfile, time
ok, part = [], sys.argv[1]
def check(name, good, detail=""):
    ok.append(bool(good)); print(("PASS " if good else "FAIL ") + name + ("" if good else f"  {str(detail)[-600:]}"), flush=True)
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
invented = lambda last: ":".join(["02"] + ["00"] * 4 + [last]); LINK, LOCAL6 = "fe" + "80::", "fd" + "00::"
MAC, SM, TM = map(invented, ("50", "10", "40"))
def stops(f):
    try: f(); return ""
    except SystemExit as e: return str(e)
pathlib.Path("/etc/os-release").write_text('ID=kali\nPRETTY_NAME="Kali Test"\n')
for n, body in (("nmap", '[ "$1" = --version ] && echo "Nmap test" && exit; echo "$*" >> /tmp/calls; sleep 1.2; [ ! -e /tmp/breaknmap ]'), ("ping", "true")):
    pathlib.Path(f"/usr/local/bin/{n}").write_text("#!/bin/sh\n" + body + "\n"); os.chmod(f"/usr/local/bin/{n}", 0o755)
k, s = load("k", "/w/ops/validation/detection/kali-s12.py"), load("s", "/w/ops/campaign/kali_s12.py")
k.LAB = {"network": "198.18.0.0/24", "own": "198.18.0.50", "own_mac": MAC, "target": "198.18.0.40", "target_mac": TM, "siem": "198.18.0.10", "siem_mac": SM, "hostname": socket.gethostname(), "account": "tester", "key": "k" * 32}
os.environ["SUDO_USER"] = "tester"; sys.argv = ["x"]; calls = pathlib.Path("/tmp/calls"); real_sleep = time.sleep

if part == "network":
    base = f"""ip link add lab0 type dummy; ip link set lab0 address {MAC} up; ip addr add 198.18.0.50/24 dev lab0
ip neigh replace 198.18.0.10 lladdr {SM} dev lab0 nud permanent; ip neigh replace 198.18.0.40 lladdr {TM} dev lab0 nud permanent"""
    def fresh(extra=""): sh("for i in lab0 nat0; do ip link del $i 2>/dev/null; done"); sh(base + "\n" + extra)
    net = lambda: k.neighbours(k.network())
    fresh(); check("network: only the lab adapter is accepted", stops(net) == "", stops(net))
    nat = "ip link add nat0 type dummy; ip link set nat0 up; "
    for name, extra, words in (("second adapter without an address", nat, "2 active"), ("second adapter with NAT address", nat + "ip addr add 203.0.113.9/24 dev nat0", "2 active"), ("IPv4 default route", "ip route add default via 198.18.0.1 dev lab0", "leaves the lab"),
        ("default route in another table", "ip route add default via 198.18.0.1 dev lab0 table 77", "leaves the lab"), ("route to another network", "ip route add 203.0.113.0/24 dev lab0", "unexpected route"), ("second IPv4 address", "ip addr add 203.0.113.9/24 dev lab0", "not exactly"),
        ("global IPv6 address", "ip addr add 2001:db8::5/64 dev lab0 nodad", "IPv6 address"), ("IPv6 default route", f"ip -6 route add default via {LINK}1 dev lab0", "leaves the lab"), ("another adapter address", f"ip link set lab0 address {invented('99')}", "not the one"),
        ("another machine at the SIEM address", f"ip neigh replace 198.18.0.10 lladdr {invented('77')} dev lab0 nud permanent", "siem does not answer"), ("no target", "ip neigh del 198.18.0.40 dev lab0", "target does not answer"), ("no adapter", "ip link set lab0 down", "0 active")):
        fresh(extra); got = stops(net); check("network refused: " + name, words in got, got)
    fresh(); d = pathlib.Path(tempfile.mkdtemp()); k.S11_DONE, k.ONCE = d / "s11", d / "s12"
    check("refused: no marker of S11", "marker of S11 is missing" in stops(k.main))
    for name, m in (("S11 not finished", {"S11": ["a"]}), ("S12 already begun in the first session", {"S11": ["a", "b"], "S12": ["c"]})):
        k.S11_DONE.write_text(json.dumps(m)); check("refused: " + name, "does not show a finished S11" in stops(k.main))
    k.S11_DONE.write_text(json.dumps({"S11": ["a", "b"]})); k.ONCE.write_text("{}"); check("refused: S12 already started", "already started once" in stops(k.main)); k.ONCE.unlink()
    os.environ["SUDO_USER"] = "someone"; check("refused: another account", "this is someone" in stops(k.main)); os.environ["SUDO_USER"] = "tester"
    sys.argv = ["x", "8.8.8.8"]; check("refused: an address as an option", "options were given" in stops(k.main)); sys.argv = ["x"]
    code = pathlib.Path("/w/ops/validation/detection/kali-s12.py").read_text()
    check("Kali program: exactly one scan call, and the marker of S11 is never written", code.count("    scan(") == 1 and code.count("S11_DONE") == 3 and not any(x in code for x in ("S11_DONE.write", "S11_DONE.unlink", "unlink(", "remove(", "rename(", "replace(ONCE")) and not calls.exists(), code.count("S11_DONE"))

S11 = [s.text(time.time() - 2000), s.text(time.time() - 1990)]; ALIAS, TARGET = "203.0.113.254", "192.0.2.14"
RULES = {n: f"id-{n}" for n in (*s.SILENT, s.EXPECTED)}
def session(tamper=None, more=None, first=None, s11=True, sees=True, listed=None, late=False, silent=True, gone=False, kill=False, breaknmap=False, two=False, outage=False):
    root = pathlib.Path(tempfile.mkdtemp()); [(root / d).mkdir(parents=True) for d in ("secrets", "evidence/kali-session", "rules/ids", "ops/campaign")]
    calls.unlink(missing_ok=True); pathlib.Path("/tmp/breaknmap").unlink(missing_ok=True); breaknmap and pathlib.Path("/tmp/breaknmap").write_text("")
    k.LAB.update(own="127.0.0.5", siem="127.0.0.1", target="127.0.0.7"); k.S11_DONE, k.ONCE = root / "kali-s11.json", root / "kali-s12.json"; k.network, k.neighbours = lambda: "lab0", lambda n: None
    identity = {x: k.LAB[x] for x in ("hostname", "account", "target", "siem")} | {"address": k.LAB["own"], "mac": MAC, "S11": S11}
    k.S11_DONE.write_text(json.dumps({**identity, **(more or {})})); before = k.S11_DONE.read_bytes()
    w = lambda n, d: (root / n).write_text(d if isinstance(d, str) else json.dumps(d))
    w("evidence/kali-session/once.json", {**identity, **(first or {})}); w("secrets/kali-s12.json", {**k.LAB, **(tamper or {})}); original = (root / "evidence/kali-session/once.json").read_bytes()
    w("secrets/campaign.yaml", f"machines: {{kali: {{address: 127.0.0.5, alias: {ALIAS}}}, linux: {{address: 127.0.0.7, alias: ENDPOINT-03}}}}\nknown_hosts: []\nsiem: {{address: 127.0.0.1, interface: lab0}}\n")
    w("ops/campaign/scenarios.yaml", f"scenarios: {{S12: {{target_address: {TARGET}}}}}\n"); w("secrets/ip-anonymization-registry.json", {"ipv4": {"127.0.0.7": TARGET, "127.0.0.1": "192.0.2.10"}})
    [w(f"rules/ids/{n}.json", {"rule_id": i, "name": "rule " + n}) for n, i in RULES.items()]
    store, order, records = [], [], []
    def scan_events(t, count, marked):
        store.extend({"t": t, "port": p, "rule": None, "tag": marked, "type": "flow"} for p in range(1, count + 1)); store.append({"t": t, "port": 21, "rule": "1000001", "tag": marked}); store.append({"t": t, "port": 22, "rule": "1000005", "tag": marked})
    if s11: scan_events(s.seconds(S11[0]) + 3, 200, False)
    s.ROOT, authorised = root, root / "secrets/authorised-scanners.json"
    entries = lambda: json.loads(authorised.read_text()) if authorised.exists() else []
    clock = {"skip": 0}
    def scanners(*a):
        order.append(a[0] if a else "list")
        if a and a[0] == "--add": authorised.write_text(json.dumps(listed if listed is not None else [{"ip": a[1], "from": s.text(time.time()), "until": s.text(time.time() + 900)}]))
        if a and a[0] == "--remove": authorised.write_text("[]")
        if kill and a and a[0] == "--add": os.kill(os.getpid(), signal.SIGTERM); real_sleep(.2)
        return True
    s.scanners = scanners
    seen = [0]
    def ingest():
        n = len(calls.read_text().splitlines()) if calls.exists() else 0
        if n > seen[0]: seen[0] = n; scan_events(time.time(), 200, sees); late and store.append({"t": time.time(), "port": 199, "rule": None, "tag": False})
    class E:
        def post(self, path, body):
            if path.endswith("_simulate"):
                docs = []
                for d in body["docs"]:
                    x = d["_source"]; t, ip = s.seconds(x["@timestamp"]), x["source"]["ip"]; known = json.loads((root / "secrets/ip-anonymization-registry.json").read_text())["ipv4"]
                    tag = any(e["ip"] == ip and s.seconds(e["from"]) <= t < s.seconds(e["until"]) for e in entries())
                    docs.append({"doc": {"_source": {"source": {"ip": known.get(ip, ALIAS)}, "destination": {"ip": known[x["destination"]["ip"]]}, **({"tags": ["authorised-scanner"]} if tag else {})}}})
                return {"docs": docs}
            ingest(); f = body["query"]["bool"]["filter"]; r = f[0]["range"]["@timestamp"]; terms = {a: b for x in f[1:] for a, b in x["term"].items()}
            hit = [d for d in store if s.seconds(r["gte"]) <= d["t"] <= s.seconds(r["lte"]) + 1 and terms["source.ip"] == ALIAS and terms["destination.ip"] == TARGET]
            def agg(h): return {"ports": {"value": len({d["port"] for d in h})}, "scan": {"doc_count": sum(d["rule"] == "1000001" for d in h)}, "unlisted": {"doc_count": sum(d["rule"] == "1000005" for d in h)}}
            m = [d for d in hit if d["tag"]]; return {"hits": {"total": {"value": len(hit)}}, "aggregations": {**agg(hit), "marked": {"doc_count": len(m), **agg(m)}}}
        def rules(self): return [{"rule_id": i, "enabled": True, "last_status": "succeeded", "last_run": s.text(time.time() + 900)} for i in RULES.values()]
        def alerts(self, since): return [s.EXPECTED] if silent else [s.EXPECTED, "ids_many_ports"]
    s.elastic = lambda: E(); sys.modules["alert_collector"] = type(sys)("alert_collector"); sys.modules["alert_collector"].summarise = lambda n: {"source": ALIAS, "destination": TARGET, "rule": "rule " + n}
    s.QUIET, s.time = .3, type("T", (), {"time": staticmethod(time.time), "strftime": staticmethod(time.strftime), "gmtime": staticmethod(time.gmtime), "sleep": staticmethod(lambda n: real_sleep(.05))})
    waits = s.wait_for_records; end90 = lambda q, b, e, *a: waits(q, b, e - 95, *a)      # the wait of 90 seconds is not lived through
    def fails(*a): raise RuntimeError("no answer")
    s.wait_for_records = fails if outage else end90
    class R:
        def __init__(self, o=""): self.stdout, self.stderr, self.returncode = o, "", 0
    def run(c, **m):
        if c[0] == "ip": return R(json.dumps([{"lladdr": MAC}]))
        records.append(c[2:4]); return R()
    real_run, s.subprocess = subprocess.run, type("S", (), {"run": staticmethod(run)})
    child = os.fork()
    if child == 0:
        if gone:
            k.scan = lambda *a: os._exit(9)
        sys.argv = ["x"]
        try: k.main(); os._exit(0)
        except SystemExit as e: print("   kali:", e, flush=True); os._exit(1)
    sys.argv = ["x", "0.004"]; end = stops(s.main); again = stops(s.main) if two else ""; sys.argv = ["x"]
    s.wait_for_records = waits; real_sleep(.2)
    if os.waitpid(child, os.WNOHANG)[0] == 0: os.kill(child, 9); os.waitpid(child, 0)
    result = json.loads((root / "evidence/kali-session/s12-result.json").read_text()) if (root / "evidence/kali-session/s12-result.json").exists() else None
    return type("O", (), dict(order=order, records=records, scans=calls.read_text().splitlines() if calls.exists() else [], end=end, again=again, result=result, permission=(root / "evidence/kali-session/s12-once.json").exists(), entries=entries(), spent=k.ONCE.exists(),
        kept=k.S11_DONE.read_bytes() == before and (root / "evidence/kali-session/once.json").read_bytes() == original, show=lambda self: {a: b for a, b in self.__dict__.items()}))()
nothing = lambda o: not o.scans and not o.permission and not o.spent and not o.records and not o.entries and o.kept
if part == "session1":
    o = session(two=True); d = type(o).__dict__
    check("complete run: authorised once, removed, only S12 recorded", o.order[:3] == ["list", "--add", "--remove"] and o.records == [["record", "S12"]] and o.result and o.result["problems"] == [] and o.end in ("0", ""), d)
    check("complete run: exactly one scan, one target, rate limit, no S11 scan types", len(o.scans) == 1 and o.scans[0].endswith("-p 1-200 --max-retries 1 127.0.0.7") and "--max-rate 50" in o.scans[0] and "-sS" in o.scans[0], d)
    check("complete run: marker and evidence of S11 unchanged", o.kept, d); check("second start refused on the SIEM", "already started once" in o.again, d); check("second start refused on Kali", "already started once" in stops(k.main))
    o = session(s11=False); check("S11 is not stored: refused before any connection", nothing(o) and "S11 is not completely stored" in o.end and "--add" not in o.order, type(o).__dict__)
    for name, m in (("S12 in the old evidence", {"S12": ["x"]}), ("S11 not finished in the evidence", {"S11": ["x"]})): o = session(first=m); check(name + ": refused", nothing(o) and "--add" not in o.order, type(o).__dict__)
    o = session(listed=[{"ip": "127.0.0.9", "from": s.text(time.time() - 9), "until": s.text(time.time() + 800)}]); check("the list holds another scanner: no permission, removed, no scan", nothing(o) and o.order[-1] == "--remove", type(o).__dict__)
    o = session(listed=[{"ip": "127.0.0.5", "from": s.text(time.time() - 9), "until": s.text(time.time() + 9000)}]); check("the authorisation is too long: no permission, removed, no scan", nothing(o) and o.order[-1] == "--remove", type(o).__dict__)
if part == "session2":
    for name, t in (("wrong hostname", {"hostname": "other"}), ("wrong account", {"account": "other"}), ("wrong hardware address", {"own_mac": SM}), ("wrong key", {"key": "z" * 32})): o = session(tamper=t); check(name + ": refused, no authorisation, no scan", nothing(o) and "--add" not in o.order, type(o).__dict__)
    o = session(more={"S11": [S11[0], S11[0]]}); check("Kali holds another S11: refused, no scan", nothing(o) and "--add" not in o.order, type(o).__dict__)
    o = session(kill=True); check("the SIEM program is ended during the authorisation: removed, no scan", nothing(o) and o.order[-1] == "--remove", type(o).__dict__)
    o = session(gone=True); check("Kali disappears during S12: removed, not recorded, no second attempt", o.order[-1] == "--remove" and not o.entries and not o.records and o.permission and o.spent and o.kept, type(o).__dict__)
    o = session(breaknmap=True); check("nmap fails: removed, not recorded, no second attempt", o.order[-1] == "--remove" and not o.records and len(o.scans) == 1 and o.spent and o.kept, type(o).__dict__)
    o = session(sees=False); check("events without the mark are reported as a problem", o.result and "0 of 202 events are marked as authorised" in o.result["problems"] and o.end == "2" and not o.entries, type(o).__dict__)
    o = session(late=True); check("one single event without the mark is reported as a problem", o.result and any("202 of 203" in p for p in o.result["problems"]), type(o).__dict__)
    o = session(outage=True); check("Elastic fails after the scan: removed, S12 is still judged and recorded", o.order[-1] == "--remove" and not o.entries and o.records == [["record", "S12"]] and o.result["problems"] == [], type(o).__dict__)
    o = session(silent=False); check("a scan rule that reports S12 is a problem", o.result and o.result["problems"] == ["ids_many_ports reported the authorised scan"], type(o).__dict__)
print(f"{sum(ok)}/{len(ok)} checks passed", flush=True); os._exit(0 if all(ok) else 1)
