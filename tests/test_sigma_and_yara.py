#!/usr/bin/env python3
"""Check the Sigma conversions against stored lab events, and the YARA rules against the harmless fixtures. Read-only.

usage: test_sigma_and_yara.py [PATH_TO_YARA]
Sigma: runs each converted query and the running Elastic rule over the same stored events and compares the event sets.
       This proves that the fields match real data. It does not make the Sigma rules live alerts.
YARA:  each rule must match its own fixture and nothing else. The fixtures are invented text, not malware.
"""
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import kql

spec = importlib.util.spec_from_file_location("scanner", ROOT / "scripts/scan-public-evidence.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)
SINCE = "2026-12-20T00:00:00Z"
CONVERTED = ROOT / "rules/elastic/sigma-converted"
results = []

def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""))

def ids(query):
    found, after = set(), None
    while True:
        body = {"size": 5000, "_source": False, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": SINCE, "lte": "now-2m"}}}, query]}}, "sort": [{"@timestamp": "asc"}, {"_doc": "asc"}]}
        if after:
            body["search_after"] = after
        hits = scanner.post("logs-*/_search", body)["hits"]["hits"]
        found |= {h["_id"] for h in hits}
        if len(hits) < 5000:
            return found
        after = hits[-1]["sort"]

# Similar real events that must not match: successful logons, other SSH messages, other account and group changes, plain PowerShell.
NEAR_MISS = {
    "windows_failed_logons": 'event.code:(4624 OR 4648 OR 4634)', "windows_new_account": 'event.code:(4722 OR 4724 OR 4726 OR 4738)',
    "windows_new_service": 'winlog.channel:System AND NOT event.code:7045', "windows_privileged_group_change": 'event.code:(4729 OR 4733 OR 4757 OR 4798 OR 4799)',
    "windows_suspicious_powershell": 'process.name:powershell.exe AND event.code:(1 OR 4688) AND NOT process.command_line:*ncodedCommand*',
    "linux_ssh_auth_failure": 'process.name:sshd* AND NOT message:"Failed password"',
}

def query_string(text):
    return {"query_string": {"query": text, "analyze_wildcard": True}}

# file with the converted query, running rule, may the Sigma rule find more on purpose? A query: exactly these events more.
# The portable logon rule covers only event 4625; the running rule also covers domain logons. Exactly these events may be missing, no others.
ONLY_RUNNING = {"windows_failed_logons": "event.code:(4771 OR 4776)"}
# The running group rule leaves out the default group (RID 513) that every new account gets; the portable Sigma rule keeps it.
for file, rule, wider in (("lucene/windows_failed_logons", "windows_failed_logon", False), ("lucene/windows_new_account", "windows_new_account", False),
                          ("lucene/windows_new_service", "windows_service_installation", False), ("lucene/windows_privileged_group_change", "windows_privileged_group_change", "event.code:4728 AND winlog.event_data.TargetSid:*-513"),
                          ("lucene/windows_suspicious_powershell", "windows_powershell_encoded_command", True), ("linux_ssh_auth_failure", "linux_ssh_auth_failure", True)):
    name = file.split("/")[-1]
    sigma = ids(query_string((CONVERTED / f"{file}.lucene.txt").read_text().strip()))
    near = ids(query_string(NEAR_MISS[name]))
    # The prepared rule files are newer than the running rules, so the query that runs now is read from Kibana's stored alerts.
    alert = scanner.post(".internal.alerts-security.alerts-*/_search", {"size": 1, "sort": [{"@timestamp": "desc"}], "query": {"bool": {"filter": [
        {"term": {"kibana.alert.rule.rule_id": json.loads((ROOT / f"rules/elastic/{rule}.json").read_text())["rule_id"]}}]}}})["hits"]["hits"][0]["_source"]
    live = ids(kql.to_dsl(kql.parse(kql.get(alert, "kibana.alert.rule.parameters.query"))))
    ok = bool(live) and (sigma - live == ids(query_string(wider)) and live <= sigma if isinstance(wider, str) else live <= sigma if wider else live == sigma)
    if name in ONLY_RUNNING:
        domain = ids(query_string(ONLY_RUNNING[name]))
        ok = bool(sigma) and sigma <= live and live - sigma == live & domain and not sigma & domain
    check(f"sigma {name}", ok, f"{len(sigma)} events, running rule {len(live)}, both {len(sigma & live)}")
    check(f"sigma {name}, similar events", bool(near) and not near & sigma, f"{len(near)} similar events, {len(near & sigma)} matched")

query = (CONVERTED / "esql/mr_windows_failed_logon_burst.esql.txt").read_text().replace("from *", "from logs-*", 1).replace("| where winlog", f'| where @timestamp >= "{SINCE}" and winlog', 1)
rows = scanner.post("_query", {"query": query}).get("values", [])
check("sigma mr_windows_failed_logon_burst", len(rows) > 0, f"{len(rows)} bursts of 5 or more failures from one source")

yara = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yara") or str(ROOT / "tools/yara-runtime/usr/bin/yara")
library = ROOT / "tools/yara-runtime/usr/lib/x86_64-linux-gnu"
environment = dict(os.environ, LD_LIBRARY_PATH=str(library)) if library.exists() else None
pairs = {"vantage_simulation_marker": "synthetic-marker", "vantage_synthetic_powershell": "synthetic-powershell", "vantage_synthetic_config": "synthetic-config", "vantage_synthetic_payload": "synthetic-payload"}
others = [ROOT / "README.md", ROOT / "scripts/kql.py"]
for rule, own in pairs.items():
    matched = set()
    for target in [*sorted((ROOT / "fixtures/yara").glob("*.txt")), *others]:
        done = subprocess.run([yara, str(ROOT / f"rules/yara/{rule}.yar"), str(target)], capture_output=True, text=True, env=environment)
        if done.returncode:
            check(f"yara {rule}", False, done.stderr[:200])
        if done.stdout.strip():
            matched.add(target.stem)
    check(f"yara {rule}", matched == {own}, f"matches {sorted(matched)}")
print(f"{sum(results)}/{len(results)} passed")
raise SystemExit(0 if all(results) else 1)
