#!/usr/bin/env python3
"""Test the registration tools in a temporary directory with invented data. Changes nothing in the lab.

With --simulate, also run the public example pipeline through Elasticsearch's _simulate API (stores nothing).
"""
import json, os, pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
S, OTHER = "S-1-5-21-" + "1-2-3-", "S-1-5-21-" + "9-9-9"  # invented domains
work = pathlib.Path(tempfile.mkdtemp(prefix="vantage-anon-test-"))
params = work / "params.json"
params.write_text(json.dumps({"identities": {"mapped.person": "USER-01", "lab-pc1": "ENDPOINT-01", "vantage": "DOMAIN-01"}, "sids": {S + "1001": "USER-01"}}))
registry = work / "ip-anonymization-registry.json"
registry.write_text(json.dumps({"ipv4": {"192.168.0.10": "192.0.2.1"}, "ipv6": {}, "version": 1}))
env = dict(os.environ, VANTAGE_SECRETS_DIR=str(work), VANTAGE_TEST_PARAMS=str(params))
results = []

def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {detail}"))

def run(script, *args):
    return subprocess.run([sys.executable, str(ROOT / "scripts" / script), *args], env=env, capture_output=True, text=True)

ip = "register-anonymization-ip.py"
before = registry.read_text()
r = run(ip, "--check", "192.168.0.10"); check("check: registered address", r.returncode == 0 and r.stdout == "registered\n")
r = run(ip, "--check", "fd00::10"); check("check: unregistered address", r.returncode == 1 and registry.read_text() == before)
r = run(ip, "--quiet", "fe80::dead:beef:1:2".upper().replace("::", ":0::") + "%12"); data = json.loads(registry.read_text())
check("zone suffix and spelling are normalised", list(data["ipv6"]) == ["fe80::dead:beef:1:2"], r.stderr)
check("quiet mode does not print the alias", r.stdout == "registered\n", r.stdout)
run(ip, "--quiet", "fe80::dead:beef:1:2%3"); check("second registration adds nothing", json.loads(registry.read_text()) == data)
r = run(ip, "8.8.8.8"); check("public address refused", r.returncode == 2)

ident, store, table = "register-anonymization-identity.py", work / "identity-additions.json", work / "accounts.csv"
def rows(*lines): table.write_text("\n".join(("SamAccountName,SID,ObjectClass,DisplayName",) + lines) + "\n")
rows(f"jane.example,{S}1105,user,Jane Example", f"LAB-PC1$,{S}1106,computer,", f"NEW-PC9$,{S}1107,computer,", f"mapped.person,{S}1108,user,",
     f"Administrator,{S}500,user,", f"test,{S}1109,user,", f"jane,{S}1110,user,")
r = run(ident, "--check", str(table)); check("check mode saves nothing", r.returncode == 0 and not store.exists(), r.stderr)
r = run(ident, str(table)); saved = json.loads(store.read_text()) if store.exists() else {"identities": {}, "sids": {}}
check("name, display name and SID share one alias", {saved["identities"].get("jane.example"), saved["identities"].get("jane example"), saved["sids"].get(S + "1105")} == {"DIR-USER-01"}, saved)
check("known computer keeps its alias", saved["sids"].get(S + "1106") == "ENDPOINT-01$" and "lab-pc1" not in saved["identities"], saved)
check("new computer gets a host alias", saved["identities"].get("new-pc9") == "DIR-HOST-01" and saved["sids"].get(S + "1107") == "DIR-HOST-01$", saved)
check("known account's domain SID joins its alias", saved["sids"].get(S + "1108") == "USER-01", saved)
check("built-in account skipped", S + "500" not in saved["sids"])
check("common word is not replaced, but its SID is", "test" not in saved["identities"] and S + "1109" in saved["sids"], saved)
check("overlapping name is reported, not mapped", "jane" not in saved["identities"] and r.stdout.count("STAYS READABLE") == 2, r.stdout)
check("output shows no names, SIDs or aliases", not any(t in r.stdout.lower() for t in ("jane", "lab-pc1", "s-1-5", "dir-", "user-0")), r.stdout)
check("private file has mode 0600", store.exists() and store.stat().st_mode & 0o777 == 0o600)
text = store.read_text(); r = run(ident, str(table)); check("second run changes nothing", r.returncode == 0 and store.read_text() == text, r.stdout)
rows(f"mapped.person,{S}1001,user,VANTAGE Lab Person", f"VANTAGE-SRV7$,{S}1111,computer,"); r = run(ident, "--check", str(table))
check("a display name around the project name is reported, a host name is not", r.returncode == 0 and "2 new entries, 1 notes" in r.stdout and "project name" in r.stdout, r.stdout)
rows(f"other.person,{S}1105,user,", "broken,not-a-sid,user,"); r = run(ident, str(table)); check("a bad row stops the import", r.returncode == 1 and store.read_text() == text, r.stdout)

inventory, prepare = work / "inventory", "prepare-dc-registration.py"
inventory.mkdir()
def addresses(*lines): (inventory / "addresses.csv").write_text("\ufeff" + "\n".join(('"IPAddress","InterfaceAlias"',) + lines) + "\n", encoding="utf-8")
rows(f"jane.example,{S}1105,user,Jane Example"); (inventory / "accounts.csv").write_text(table.read_text())
state = registry.read_text(), store.read_text()
addresses('"fd00::10%7","Ethernet0"', '"192.168.0.10","Ethernet0"'); r = run(prepare, str(inventory))
check("inventory check counts addresses and changes nothing", r.returncode == 0 and "registered addresses: 1 of 2" in r.stdout and (registry.read_text(), store.read_text()) == state, r.stdout + r.stderr)
check("inventory check prints no address", "fd00" not in r.stdout and "192." not in r.stdout, r.stdout)
addresses('"8.8.8.8","Ethernet0"', '"fd00::10","Ethernet0"'); r = run(prepare, str(inventory), "--register")
check("a public address stops the registration", r.returncode == 1 and (registry.read_text(), store.read_text()) == state, r.stdout + r.stderr)
addresses('"not-an-address","Ethernet0"'); r = run(prepare, str(inventory), "--register")
check("an unreadable address stops the registration", r.returncode == 1 and registry.read_text() == state[0], r.stdout + r.stderr)

example = json.loads((ROOT / "elasticsearch/vantage-public-anonymization.example.json").read_text())
check("example pipeline matches the readable script", example["processors"][0]["script"]["source"] == (ROOT / "elasticsearch/vantage-public-anonymization.painless").read_text())
if "--simulate" in sys.argv:
    cases = [("S-1-5-21-0-0-0-1001", "USER-01"), (OTHER + "-1105", "S-1-5-21-UNMAPPED-1105"), (OTHER, "S-1-5-21-UNMAPPED"),
             ("from 192.168.0.10 to fd00::10", "from 192.0.2.1 to 2001:db8::1"), ("example-pc-01.corp.example", "ENDPOINT-01.DOMAIN-01"),
             ("--enrollment-token=Example1234== --url=x", "--enrollment-token=[REDACTED] --url=x"), ("fc:fd:fe:80:12:34 S-1-5-32-544", "fc:fd:fe:80:12:34 S-1-5-32-544")]
    cases += [("::ffff:192.168.0." + "99", "::ffff:203.0.113.254"), ("fe80::dead:beef:1:2", "2001:db8::ffff:ffff"), ("fe80::dead:beef:1:2%5", "2001:db8::ffff:ffff%5")]
    docs = [{"_source": {"host": {"ip": [t]}}} for t in [c[0] for c in cases]]
    out = subprocess.run(["docker", "exec", "-i", "vantage-elasticsearch-1", "bash", "-c", 'curl -sS --cacert config/certs/ca.crt -u "elastic:$ELASTIC_PASSWORD" '
                          "-X POST -H 'Content-Type: application/json' --data-binary @- 'https://localhost:9200/_ingest/pipeline/_simulate'"],
                         input=json.dumps({"pipeline": {"processors": example["processors"]}, "docs": docs}).encode(), capture_output=True).stdout
    reply = json.loads(out).get("docs", [])
    for (text, want), got in zip(cases, reply):
        check(f"simulate: {text}", got.get("doc", {}).get("_source") == {"host": {"ip": [want]}}, got)
    check("simulate: every case returned", len(reply) == len(docs), out[:300])
shutil.rmtree(work)
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
