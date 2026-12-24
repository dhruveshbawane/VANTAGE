#!/usr/bin/env python3
"""Test the network IDS without a network: invented packets -> Suricata (offline) -> lab ingest pipeline (simulated) -> Elastic rules.

usage: test_ids_rules.py       needs Docker, the Suricata image and the running stack; stores nothing
Simulated: this proves configuration, signatures, fields and rules. It does not prove that the sensor sees lab traffic.
"""
import importlib.util
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
import kql
import suricata_packets as net

RULES = {p.stem: json.loads(p.read_text()) for p in sorted((ROOT / "rules/ids").glob("*.json"))}
CORE = json.loads((ROOT / "rules/elastic/network_port_sweep_threshold.json").read_text())
KALI, TARGET, WEB, KNOWN = "192.0.2.50", "192.0.2.13", "192.0.2.12", "192.0.2.11"
spec = importlib.util.spec_from_file_location("web", ROOT / "ops/validation/detection/web-request-test.py")
web = importlib.util.module_from_spec(spec)
spec.loader.exec_module(web)
results = []

def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:400]}"))

def scan(source, target, ports, flags=net.SYN):
    return [net.packet(source, target, 40000 + i, port, flags) for i, port in enumerate(ports)]

def parsed(records):
    """Send the records through the ingest pipeline of the integration without storing them."""
    docs = [{"_index": "logs-suricata.eve-default", "_source": {"@timestamp": "2026-01-01T00:00:00Z", "message": json.dumps(r), "tags": ["forwarded"],
             "data_stream": {"type": "logs", "dataset": "suricata.eve", "namespace": "default"}}} for r in records]
    names = elastic("GET", "_ingest/pipeline/logs-suricata.eve-*")
    main = next(n for n in names if n.count("-") == 2)
    return [d["doc"]["_source"] for d in elastic("POST", f"_ingest/pipeline/{main}/_simulate", {"docs": docs})["docs"]]

def elastic(method, path, body=None):
    command = ["docker", "exec", "-i", "vantage-elasticsearch-1", "bash", "-c", 'curl -sS --fail-with-body --cacert config/certs/ca.crt -K <(printf "user=elastic:%s" "$ELASTIC_PASSWORD") '
               '-H "Content-Type: application/json" -X "$1" ${3:+--data-binary @-} "https://localhost:9200/$2"', "_", method, path] + (["body"] if body else [])
    return json.loads(subprocess.run(command, input=json.dumps(body or {}), capture_output=True, text=True, check=True).stdout)

def alerts(rule, events):
    spec, groups = rule["threshold"], {}
    for event in events:
        key = tuple(kql.get(event, f) for f in spec["field"])
        if None not in key and kql.matches(kql.parse(rule["query"]), event):
            groups.setdefault(key, []).append(event)
    return [k for k, found in groups.items() if len(found) >= spec["value"] and all(len({kql.get(e, c["field"]) for e in found}) >= c["value"] for c in spec["cardinality"])]

def load_hook():
    spec = importlib.util.spec_from_file_location("scanners", ROOT / "scripts/authorised-scanners.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.hook

def main():
    attack = scan(KALI, TARGET, range(1, 201))
    for flags in (0, net.FIN | net.PSH | net.URG, net.FIN):
        attack += scan(KALI, TARGET, range(1000, 1020), flags)
    for number, (_, path, extra, status) in enumerate(web.REQUESTS):
        attack += net.request(KNOWN, WEB, 50000 + number, path, status=status or 404, agent=extra.get("User-Agent", "detection-test/1.0"))
    attack += [p for host in (TARGET, WEB, KNOWN, "192.0.2.10") for p in scan(KALI, host, [22])]
    dialects = lambda *names: b"".join(b"\x02" + n + b"\0" for n in names)
    smb = lambda text: b"\0\0\0" + bytes([35 + len(text)]) + b"\xffSMB\x72" + b"\0" * 27 + b"\0" + len(text).to_bytes(2, "little") + text
    attack += net.session(KALI, TARGET, 41000, 445, smb(dialects(b"NT LM 0.12")))
    attack += net.request(KNOWN, WEB, 52000, "/", agent="${jndi:ldap://example.invalid/a}")
    normal = [p for i in range(40) for p in net.request(KNOWN, WEB, 53000 + i, f"/page-{i}.html?name=O'Connor&sort=order", status=200)]
    normal += scan(KNOWN, TARGET, [53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269, 5044, 8220] * 4) + scan(KNOWN, TARGET, range(8081, 8093))
    normal += scan(KNOWN, TARGET, [22, 3389]) + scan(KNOWN, WEB, [445]) + scan(KNOWN, "192.0.2.10", [5044])
    normal += net.session(KNOWN, TARGET, 41000, 445, smb(dialects(b"NT LM 0.12", b"SMB 2.002", b"SMB 2.???")))
    normal += [p for i in range(8) for p in scan(KNOWN, f"198.51.100.{i + 1}", [443])]
    events = {}
    for name, packets in (("attack", attack), ("normal", normal)):
        records, log, code = net.analyse(packets, "192.0.2.0/24", f"192.0.2.10,{KNOWN},{WEB},{TARGET}", None)
        check(f"{name}: Suricata accepts the configuration and all signatures", code == 0 and "error" not in log.lower(), log)
        # The source address differs from the registry; use a private one so that the anonymisation is tested as well.
        text = json.dumps(records).replace(KALI, "10.99" + ".7.50")
        events[name] = parsed(json.loads(text))
        check(f"{name}: no private address or address hash is left", "10.99" not in json.dumps(events[name]) and not any(kql.get(e, "network.community_id") for e in events[name]))
    # Documentation addresses are not private, so the direction of these events is set here; the hook itself is tested below.
    lab = lambda address: str(address).startswith("192.0.2.") or address == "203.0.113.254"
    for event in events["attack"] + events["normal"]:
        event["network"]["direction"] = "internal" if lab(kql.get(event, "source.ip")) and lab(kql.get(event, "destination.ip")) else "outbound"
    names = {n: {k[-1] for k in alerts(RULES[n], events["attack"])} for n in ("ids_port_scan", "ids_web_attack")}
    for word in ("Port scan with SYN", "NULL", "XMAS", "FIN"):
        check(f"port scan: {word}", any(word in str(n) for n in names["ids_port_scan"]), names)
    check("port scan: one alert for each scan type", len(alerts(RULES["ids_port_scan"], events["attack"])) == 4)
    check("many ports: the scan is found in the connection records", len(alerts(RULES["ids_many_ports"], events["attack"])) == 1)
    check("unlisted machine is reported once for each target", len(alerts(RULES["ids_unlisted_machine"], events["attack"])) == 4)
    for word in ("traversal", "SQL", "request address", "request header"):
        check(f"web attack: {word}", any(word in str(n) for n in names["ids_web_attack"]), names)
    check("host sweep: the scanner reaches four machines", [k[0] for k in alerts(RULES["ids_host_sweep"], events["attack"])] == ["203.0.113.254"], alerts(RULES["ids_host_sweep"], events["attack"]))
    check("SMB probe is reported", len(alerts(RULES["ids_smb_probe"], events["attack"])) == 1)
    def signature(name, port, source="192.0.2.10"):
        return {"data_stream": {"dataset": "suricata.eve"}, "suricata": {"eve": {"event_type": "alert"}}, "rule": {"name": name}, "source": {"ip": source}, "destination": {"ip": "192.0.2.14", "port": port}}
    enum, ssh = RULES["ids_service_enumeration"], "ET SCAN Potential SSH Scan OUTBOUND"
    check("service enumeration: management SSH of the SIEM stays silent", not alerts(enum, [signature(ssh, 22)]))
    check("service enumeration: the same SSH signature from any other machine alerts", len(alerts(enum, [signature(ssh, 22, "203.0.113.254")])) == 1)
    check("service enumeration: other signatures from the SIEM still alert", len(alerts(enum, [signature("ET SCAN Suspicious inbound to mySQL port 3306", 3306)])) == 1 and len(alerts(enum, [signature("Lab IDS SCAN Nmap service detection probe", 22)])) == 1)
    check("service enumeration: Nmap probe", len(alerts(RULES["ids_service_enumeration"], events["attack"])) == 1)
    check("scanner that names itself is identified", len(alerts(RULES["ids_vulnerability_scanner"], events["attack"])) == 1)
    tagged = [e | {"tags": ["authorised-scanner"]} for e in events["attack"]]
    check("authorised scan: only the record of low severity", [n for n, r in RULES.items() if alerts(r, tagged)] == ["ids_authorised_scan"])
    check("unauthorised scan is not recorded as authorised", not alerts(RULES["ids_authorised_scan"], events["attack"]))
    signature = {"data_stream": {"dataset": "suricata.eve"}, "suricata": {"eve": {"event_type": "alert"}}, "event": {"severity": 1}, "source": {"ip": "192.0.2.1"}, "destination": {"ip": "192.0.2.2"},
                 "rule": {"id": "2000001", "name": "ET EXPLOIT example", "category": "Attempted Administrator Privilege Gain"}}
    check("known signature with priority 1 alerts", len(alerts(RULES["ids_attack_signature"], [signature])) == 1)
    check("known signature with priority 3 stays silent", not alerts(RULES["ids_attack_signature"], [signature | {"event": {"severity": 3}}]))
    public = lambda name: signature | {"rule": {**signature["rule"], "name": name}}
    for name in ("ET SCAN Nessus User Agent", "GPL SCAN nessus 2.x 404 probe", "ET SCAN OpenVAS User-Agent Inbound", "ET SCAN Nikto Web App Scan in Progress"):
        hit = [n for n, r in RULES.items() if alerts(r, [public(name)])]
        check(f"public signature {name}: one rule only", hit == ["ids_vulnerability_scanner"], hit)
    hit = [n for n, r in RULES.items() if alerts(r, [public("ET SCAN NMAP OS Detection Probe")])]
    check("public signature of Nmap: one rule only", hit == ["ids_service_enumeration"], hit)
    different = [signature | {"rule": {**signature["rule"], "id": str(2000001 + i)}} for i in range(5)]
    check("five different attack signatures point to a scanner", len(alerts(RULES["ids_many_signatures"], different)) == 1)
    check("one signature five times does not", not alerts(RULES["ids_many_signatures"], [signature] * 5))
    check("web signature is not reported twice", not alerts(RULES["ids_attack_signature"], [signature | {"rule": {**signature["rule"], "category": "Web Application Attack"}}]))
    check("local signatures are not reported as known attacks", not alerts(RULES["ids_attack_signature"], events["attack"]))
    for name, rule in RULES.items():
        check(f"{name}: normal traffic stays silent", not alerts(rule, events["normal"]), alerts(rule, events["normal"]))
    hook = load_hook()
    event = {"@timestamp": "2026-01-01T12:00:00.000Z", "source": {"ip": "10.99" + ".7.50"}, "destination": {"ip": "10.99" + ".7.51"}, "network": {"community_id": "1:x"}}
    times = {"in time": ("2026-01-01T10:00:00Z", "2026-01-01T14:00:00Z"), "expired": ("2026-01-01T10:00:00Z", "2026-01-01T12:00:00Z")}
    for name, (start, end) in times.items():
        got = elastic("POST", "_ingest/pipeline/_simulate", {"pipeline": hook([{"ip": "10.99" + ".7.50", "from": start, "until": end}]), "docs": [{"_index": "logs-suricata.eve-default", "_source": event}]})["docs"][0]["doc"]["_source"]
        check(f"authorisation {name}: {'tag' if name == 'in time' else 'no tag'}", ("authorised-scanner" in got.get("tags", [])) == (name == "in time"), got)
        check(f"authorisation {name}: anonymised, direction internal", "10.99" not in json.dumps(got) and got["network"] == {"direction": "internal"}, got)
    check("the endpoint port rule ignores the sensor", not alerts(CORE, events["attack"]))
    print(f"{sum(results)}/{len(results)} passed")
    raise SystemExit(0 if all(results) else 1)

main()
