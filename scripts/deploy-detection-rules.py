#!/usr/bin/env python3
"""Compare the rule files with the rules running in Kibana, and update them on request.

usage: deploy-detection-rules.py [RULE ...]                          show the differences, change nothing
       deploy-detection-rules.py --backup [RULE ...]                 save the running rules, change nothing
       deploy-detection-rules.py --status [RULE ...]                 show the last scheduled run of each rule
       deploy-detection-rules.py --apply --expect BACKUP RULE ...    update these rules
       deploy-detection-rules.py --rollback BACKUP [RULE ...]        put the saved versions back

RULE is a file name in rules/elastic without .json. --apply stops before the first change if a running rule no longer
equals BACKUP, and puts the changed rules back by itself if an update fails.
Only the name, query, threshold, description and ATT&CK fields are updated. Whether a rule is enabled, its schedule,
its actions and its existing alerts stay as they are. Nothing is run manually.
"""
import argparse
import json
import os
import pathlib
import subprocess
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIELDS = ("name", "description", "query", "threshold", "threat")
KEPT = ("enabled", "interval", "from", "to", "actions", "exceptions_list", "severity", "risk_score", "index", "type")

def kibana(method, path, body=None):
    # Goes through the Elasticsearch container so that the password never leaves it; the certificate is verified as localhost.
    command = ["docker", "exec", "-i", "vantage-elasticsearch-1", "bash", "-c",
               'curl -sS --fail-with-body --cacert config/certs/ca.crt --connect-to localhost:5601:kibana:5601 -K <(printf "user=elastic:%s" "$ELASTIC_PASSWORD") -H "kbn-xsrf: vantage" '
               '-H "Content-Type: application/json" -X "$1" ${3:+--data-binary @-} "https://localhost:5601$2"', "_", method, path] + (["body"] if body else [])
    done = subprocess.run(command, input=json.dumps(body).encode() if body else b"", capture_output=True)
    if done.returncode:
        raise RuntimeError(f"Kibana request failed: {(done.stdout or done.stderr).decode(errors='replace')[:400]}")
    return json.loads(done.stdout)

def plain(field, value):
    if field == "threshold" and value:
        return {"field": value["field"], "value": value["value"], "cardinality": value.get("cardinality") or []}
    return value or None

def differing(one, other):
    return [f for f in FIELDS if plain(f, one.get(f)) != plain(f, other.get(f))]

def fetch(rule_id):
    return kibana("GET", f"/api/detection_engine/rules?rule_id={rule_id}")

def save(rules):
    path = ROOT / "backups" / time.strftime("detection-rules-pre-%Y%m%dT%H%M%SZ.json", time.gmtime())
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
        json.dump(rules, stream, indent=1)
    print("rollback file:", path)

def update(wanted, before):
    """Change one rule, then read it again and compare."""
    fields = differing(wanted, before)
    if fields:
        kibana("PATCH", "/api/detection_engine/rules", {"rule_id": wanted["rule_id"], **{f: wanted.get(f) or [] for f in fields}})
    after = fetch(wanted["rule_id"])
    wrong = differing(wanted, after) + [f for f in KEPT if after.get(f) != before.get(f)]
    if wrong:
        raise RuntimeError(f"{before['name']}: unexpected value in {', '.join(wrong)}")
    print("updated" if fields else "already right:", after["name"])

def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("rules", nargs="*", metavar="RULE")
    action = parser.add_mutually_exclusive_group()
    for name in ("--backup", "--status", "--apply"):
        action.add_argument(name, action="store_true")
    action.add_argument("--rollback", metavar="BACKUP", type=pathlib.Path)
    parser.add_argument("--expect", metavar="BACKUP", type=pathlib.Path)
    options = parser.parse_args(arguments)
    files = {p.stem: json.loads(p.read_text()) for p in sorted((ROOT / "rules/elastic").glob("*.json"))}
    if set(options.rules) - set(files):
        parser.error("unknown rule; choose from " + ", ".join(files))
    if options.apply != bool(options.expect) or options.apply and not options.rules:
        parser.error("--apply needs --expect BACKUP and the names of the rules")
    chosen = [files[name] for name in options.rules or files]
    running = {r["rule_id"]: fetch(r["rule_id"]) for r in chosen}

    if options.backup:
        save(list(running.values()))
    elif options.status:
        for rule in running.values():
            last = (rule.get("execution_summary") or {}).get("last_execution", {})
            print(f"{rule['name']}: {last.get('status', 'no run')} at {last.get('date', '-')}, enabled: {rule['enabled']}, revision {rule.get('revision')}")
    elif options.rollback:
        saved = {r["rule_id"]: r for r in json.loads(options.rollback.read_text())}
        for rule in chosen:
            if rule["rule_id"] in saved:
                update(saved[rule["rule_id"]], running[rule["rule_id"]])
    else:
        for rule in chosen:
            fields = differing(rule, running[rule["rule_id"]])
            print(f"{rule['name']}: {'differs in ' + ', '.join(fields) if fields else 'same'}  (enabled: {running[rule['rule_id']]['enabled']})")
        if not options.apply:
            return
        saved = {r["rule_id"]: r for r in json.loads(options.expect.read_text())}
        for rule_id, now in running.items():
            if rule_id not in saved or differing(saved[rule_id], now) or any(saved[rule_id].get(f) != now.get(f) for f in KEPT):
                raise SystemExit(f"STOP, nothing changed: {now['name']} is not the version in the backup")
        save(list(running.values()))
        started = []
        try:
            for rule in chosen:
                started.append(rule["rule_id"])
                update(rule, running[rule["rule_id"]])
        except Exception as error:
            print(f"FAILED: {error}\nputting the previous versions back")
            for rule_id in started:
                update(running[rule_id], fetch(rule_id))
            raise SystemExit("rolled back; the previous versions are active")
        print("applied at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "- use this time for validate-detections.py --since")

if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        raise SystemExit(f"stopped: {error}")
