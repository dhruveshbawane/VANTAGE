#!/usr/bin/env python3
"""Test the rule files with invented events. Simulated only: this is not evidence that a live rule works.

With --live, also (read-only) pass the invented events through the installed Elastic parsers with _simulate,
and count what the file version and the version running in Kibana match in stored events.
"""
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import kql

RULES = {p.stem: json.loads(p.read_text()) for p in sorted((ROOT / "rules/elastic").glob("*.json"))}
TREES = {name: kql.parse(rule["query"]) for name, rule in RULES.items()}
SID = "S-1-5-21-" + "1-2-3-"  # invented domain
results = []

def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {detail}"))

def security(code, data=None, channel="Security", **fields):
    return dict({"event": {"code": code}, "winlog": {"channel": channel, "event_data": data or {}}}, **fields)

def raw(code, data):
    provider = "Microsoft-Windows-Security-Auditing"
    return {"@timestamp": "2026-01-01T00:00:00Z", "event": {"code": code, "provider": provider, "kind": "event"},
            "data_stream": {"type": "logs", "dataset": "system.security", "namespace": "default"},
            "winlog": {"channel": "Security", "event_id": code, "provider_name": provider, "computer_name": "EXAMPLE-DC", "event_data": data}}

FAILED, BURST, GROUP = "windows_failed_logon", "windows_failed_logon_threshold", "windows_privileged_group_change"
# name, raw Windows event, {rule: expected match}
DC_EVENTS = [
    ("4771 Kerberos wrong password", raw("4771", {"TargetUserName": "example", "TargetSid": SID + "1105", "IpAddress": "::ffff:198.51.100.7", "IpPort": "50000", "Status": "0x18"}), {FAILED: True, BURST: True}),
    ("4771 on the DC itself", raw("4771", {"TargetUserName": "example", "TargetSid": SID + "1105", "IpAddress": "::1", "IpPort": "0", "Status": "0x18"}), {FAILED: False, BURST: False}),
    ("4776 on the DC itself", raw("4776", {"TargetUserName": "example", "Workstation": "AD-SERVER-01", "Status": "0xc000006a"}), {FAILED: False, BURST: False}),
    ("4776 NTLM wrong password", raw("4776", {"TargetUserName": "example", "Workstation": "EXAMPLE-PC", "Status": "0xc000006a"}), {FAILED: True, BURST: False}),
    ("4776 NTLM success", raw("4776", {"TargetUserName": "example", "Workstation": "EXAMPLE-PC", "Status": "0x0"}), {FAILED: False, BURST: False}),
    ("4625 network logon", raw("4625", {"TargetUserName": "example", "IpAddress": "198.51.100.7", "IpPort": "50000", "LogonType": "3", "Status": "0xc000006d"}), {FAILED: True, BURST: True}),
    ("4624 success", raw("4624", {"TargetUserName": "example", "TargetUserSid": SID + "1105", "IpAddress": "198.51.100.7", "LogonType": "3"}), {FAILED: False, BURST: False}),
    ("4720 domain account created", raw("4720", {"TargetUserName": "example", "TargetSid": SID + "1105", "SubjectUserName": "admin.example"}), {"windows_new_account": True}),
    ("4728 Domain Admins", raw("4728", {"TargetUserName": "Domain Admins", "TargetSid": SID + "512", "MemberSid": SID + "1105"}), {GROUP: True}),
    ("4756 Enterprise Admins", raw("4756", {"TargetUserName": "Enterprise Admins", "TargetSid": SID + "519", "MemberSid": SID + "1105"}), {GROUP: True}),
    ("4732 Administrators", raw("4732", {"TargetUserName": "Administrators", "TargetSid": "S-1-5-32-544", "MemberSid": SID + "1105"}), {GROUP: True}),
    ("4728 default group", raw("4728", {"TargetUserName": "None", "TargetSid": SID + "513", "MemberSid": SID + "1105"}), {GROUP: False}),
]
S4 = lambda ip: {"source": {"ip": ip}}
CASES = [
    ("failed logon 4625", security("4625"), {FAILED: True}),
    ("failed logon in another channel", security("4625", channel="Application"), {FAILED: False, BURST: False}),
    ("4625 from IPv6 loopback", security("4625", **S4("::1")), {FAILED: True, BURST: False}),
    ("4776 without a status is kept", security("4776"), {FAILED: True}),
    ("group event without a group ID is kept", security("4732"), {GROUP: True}),
    ("RID that only ends in the same digits", security("4728", group={"id": SID + "1513"}), {GROUP: True}),
    ("default group with a masked domain", security("4728", group={"id": "S-1-5-21-UNMAPPED-513"}), {GROUP: False}),
    ("service installed", security("7045", channel="System"), {"windows_service_installation": True}),
    ("service event in another channel", security("7045"), {"windows_service_installation": False}),
    ("encoded PowerShell", {"event": {"action": "Process creation"}, "process": {"name": "powershell.exe", "command_line": "powershell.exe -EncodedCommand RwA="}}, {"windows_powershell_encoded_command": True}),
    ("plain PowerShell", {"event": {"action": "Process creation"}, "process": {"name": "powershell.exe", "command_line": "powershell.exe -File a.ps1"}}, {"windows_powershell_encoded_command": False}),
    ("known gap: shortened -enc switch", {"event": {"action": "Process creation"}, "process": {"name": "powershell.exe", "command_line": "powershell.exe -enc RwA="}}, {"windows_powershell_encoded_command": False}),
    ("SSH wrong password", {"event": {"category": ["authentication"]}, "process": {"name": "sshd-session"}, "message": "Failed password for invalid user example"}, {"linux_ssh_auth_failure": True}),
    ("systemd: new service", {"event": {"dataset": "fim.event", "category": ["file"], "action": ["created"]}, "file": {"type": "file", "path": "/etc/systemd/system/example.service"}}, {"linux_systemd_service_persistence": True}),
    ("systemd: changed service", {"event": {"dataset": "fim.event", "category": ["file"], "action": ["updated"]}, "file": {"type": "file", "path": "/etc/systemd/system/example.service"}}, {"linux_systemd_service_persistence": True}),
    ("systemd: new timer", {"event": {"dataset": "fim.event", "category": ["file"], "action": ["created"]}, "file": {"type": "file", "path": "/etc/systemd/system/example.timer"}}, {"linux_systemd_service_persistence": True}),
    ("systemd: drop-in file", {"event": {"dataset": "fim.event", "category": ["file"], "action": ["created"]}, "file": {"type": "file", "path": "/etc/systemd/system/ssh.service.d/override.conf"}}, {"linux_systemd_service_persistence": True}),
    ("systemd: first inventory of the folder", {"event": {"dataset": "fim.event", "category": ["file"], "action": ["initial_scan"]}, "file": {"type": "file", "path": "/etc/systemd/system/example.service"}}, {"linux_systemd_service_persistence": False}),
    ("systemd: service removed", {"event": {"dataset": "fim.event", "category": ["file"], "action": ["deleted"]}, "file": {"type": "file", "path": "/etc/systemd/system/example.service"}}, {"linux_systemd_service_persistence": False}),
    ("systemd: link of an enabled service", {"event": {"dataset": "fim.event", "category": ["file"], "action": ["created"]}, "file": {"type": "symlink", "path": "/etc/systemd/system/multi-user.target.wants/cron.service"}}, {"linux_systemd_service_persistence": False}),
    ("systemd: other file", {"event": {"dataset": "fim.event", "category": ["file"], "action": ["created"]}, "file": {"type": "file", "path": "/etc/systemd/system/notes.txt"}}, {"linux_systemd_service_persistence": False}),
    ("SSH accepted", {"event": {"category": ["authentication"]}, "process": {"name": "sshd-session"}, "message": "Accepted password for example"}, {"linux_ssh_auth_failure": False}),
]

def verdicts(name, document, expected, prefix):
    for rule, want in expected.items():
        check(f"{prefix}: {name} -> {rule} {'matches' if want else 'ignores'}", kql.matches(TREES[rule], document) == want, document)

def threshold_groups(rule, events):
    """Apply a threshold rule to a list of events, as one rule run would."""
    spec, groups = rule["threshold"], {}
    for event in events:
        key = tuple(kql.get(event, f) for f in spec["field"])
        if None not in key and kql.matches(kql.parse(rule["query"]), event):
            groups.setdefault(key, []).append(event)
    return [k for k, found in groups.items() if len(found) >= spec["value"] and
            all(len({kql.get(e, c["field"]) for e in found}) >= c["value"] for c in spec.get("cardinality", []))]

def connection(port, target="198.51.100.9"):
    return {"event": {"category": ["network"], "type": ["start", "connection"]}, "source": {"ip": "198.51.100.7"}, "destination": {"ip": target, "port": port}}

for name, event, expected in CASES:
    verdicts(name, event, expected, "file")
for bad in ("a: b or", "(a: b", "a > 5", 'a: "x" b'):
    try:
        kql.parse(bad); check(f"unsupported KQL is refused: {bad}", False)
    except ValueError:
        check(f"unsupported KQL is refused: {bad}", True)

burst, sweep = RULES[BURST], RULES["network_port_sweep_threshold"]
fail = security("4625", **S4("198.51.100.7"))
kerberos = security("4771", **S4("198.51.100.7"))
check("burst: 4 failures stay silent", not threshold_groups(burst, [fail] * 4))
check("burst: 5 failures alert once", len(threshold_groups(burst, [fail] * 5)) == 1)
check("burst: 4625 and 4771 are counted together", len(threshold_groups(burst, [fail] * 3 + [kerberos] * 2)) == 1)
check("burst: loopback failures of several hosts are not merged", not threshold_groups(burst, [security("4625", **S4("::1"))] * 6))
check("sweep: 8 connections to 8 other ports alert", len(threshold_groups(sweep, [connection(p) for p in range(8081, 8089)])) == 1)
check("sweep: 8 connections to 5 ports stay silent", not threshold_groups(sweep, [connection(8081 + n % 5) for n in range(8)]))
check("sweep: domain member traffic stays silent", not threshold_groups(sweep, [connection(p) for p in (53, 88, 123, 135, 389, 445, 464, 3268, 49668)]))
def answer(port, server):
    return {**connection(port), "source": {"ip": "198.51.100.7", "port": server}}
for server, name in ((389, "LDAP"), (1900, "SSDP"), (5355, "LLMNR")):
    check(f"sweep: {name} answers to changing client ports stay silent", not threshold_groups(sweep, [answer(p, server) for p in range(50000, 50012)]))
check("sweep: a scan from ordinary source ports still alerts", len(threshold_groups(sweep, [answer(p, 50000 + p) for p in range(8081, 8089)])) == 1)
check("sweep: known gap, ports spread over two hosts", not threshold_groups(sweep, [connection(p, f"198.51.100.{p % 2}") for p in range(8081, 8089)]))

ids = [r["rule_id"] for r in RULES.values()]
check("nine rules with unique IDs", len(ids) == 9 == len(set(ids)))
check("imports never enable a rule", all(r["enabled"] is False for r in RULES.values()))
for name, rule in RULES.items():
    techniques = {t["id"] for block in rule["threat"] for t in block["technique"]} | {s["id"] for block in rule["threat"] for t in block["technique"] for s in t.get("subtechnique", [])}
    tag = next(t for t in rule["tags"] if t.startswith("attack.t")).removeprefix("attack.").upper()
    check(f"{name}: ATT&CK field agrees with the tag", tag in techniques)

if "--live" in sys.argv:
    def elastic(path, body=None, method="POST"):
        command = ["docker", "exec", "-i", "vantage-elasticsearch-1", "bash", "-c",
                   'curl -sS --fail-with-body --cacert config/certs/ca.crt -K <(printf "user=elastic:%s" "$ELASTIC_PASSWORD") -H "Content-Type: application/json" -X "$1" ${3:+--data-binary @-} "https://localhost:9200/$2"', "_", method, path] + (["body"] if body else [])
        return json.loads(subprocess.run(command, input=json.dumps(body or {}).encode(), capture_output=True, check=True).stdout)
    settings = elastic("logs-system.security-default/_settings/index.default_pipeline", method="GET")
    pipeline = list(settings.values())[-1]["settings"]["index"]["default_pipeline"]
    reply = elastic(f"_ingest/pipeline/{pipeline}/_simulate", {"docs": [{"_index": "logs-system.security-default", "_source": e} for _, e, _ in DC_EVENTS]})
    for (name, _, expected), got in zip(DC_EVENTS, reply["docs"]):
        verdicts(name, got.get("doc", {}).get("_source", {}), expected, f"parsed by {pipeline}")
    running = elastic(".internal.alerts-security.alerts-default-*/_search", {"size": 0, "aggs": {"r": {"terms": {"field": "kibana.alert.rule.rule_id", "size": 20},
        "aggs": {"last": {"top_hits": {"size": 1, "sort": [{"@timestamp": "desc"}], "_source": ["kibana.alert.rule.parameters.query"]}}}}}})["aggregations"]["r"]["buckets"]
    queries = {b["key"]: kql.get(b["last"]["hits"]["hits"][0]["_source"], "kibana.alert.rule.parameters.query") for b in running}
    print("\nstored events matched (query of the newest alert / file)")
    for name, rule in RULES.items():
        if rule["rule_id"] not in queries:
            print(f"  {name}: no alert yet")
            continue
        old, new = (elastic("logs-*/_count", {"query": kql.to_dsl(kql.parse(q))})["count"] for q in (queries[rule["rule_id"]], rule["query"]))
        print(f"  {name}: {old} / {new}")

print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
