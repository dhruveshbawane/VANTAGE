#!/usr/bin/env python3
"""Make public records of original alert documents: docs/alert-records.json and docs/alert-records.md.

usage: extract-alert-records.py ORIGINALS_DIRECTORY    read the private campaign folder (*/report-*/alerts-full.json) and write both files
       extract-alert-records.py --check                compare the published records with the public test reports, without the originals

The originals are only read. A record holds the fields named in RECORDS and nothing else. A value that looks like an identifier stops the script.
"""
import csv, json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
TARGET, PAGE = DOCS / "alert-records.json", DOCS / "alert-records.md"
NEVER = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}|S-1-5-21-|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|\b[0-9a-f]{32,}\b|\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)(?:\.\d{1,3}){2,3}\b")
# Shown as a label when the original has the field, so a reader sees what was taken out.
IDENTITY = {"agent.id": "[REDACTED — AGENT IDENTIFIER]", "host.id": "[REDACTED — DEVICE IDENTIFIER]", "host.mac": "[REDACTED — INFRASTRUCTURE IDENTIFIER]"}
PROCESS = ["event.dataset", "event.code", "event.action", "host.name", "user.name", "process.parent.name", "process.name", "process.command_line"]
COUNT = ["kibana.alert.threshold_result.count", "kibana.alert.threshold_result.from"]
RECORDS = {     # evidence item: fields to keep, what made the rule match
    "EV-12": (["event.dataset", "event.category", "event.action", "event.outcome", "host.name", "user.name", "source.ip", "process.name", "system.auth.ssh.method"],
              "The rule matches every authentication message of `sshd-session` that reports a failed password. One refused password is enough, so the severity is low."),
    "EV-06": (["source.ip", *COUNT],
              "The rule counts failed logons for each `source.ip`. Six came from one address within its time window; five are needed."),
    "EV-08": (["event.dataset", "event.code", "event.action", "event.outcome", "host.name", "user.name", "user.target.name", "group.name"],
              "Windows event 4728: the account in `user.target.name` was added to the group in `group.name`. The rule matches each new member of a security group, except in the default group of all domain users."),
    "EV-16": (["event.dataset", "host.name", "source.ip", "destination.ip", "destination.port", "http.request.method", "http.response.status_code", "url.path", "url.query", "user_agent.original"],
              "The rule searches `url.query` for typical SQL injection text. Here it found `' or 1=1--`."),
    "EV-18": ([*PROCESS, "winlog.event_data.IntegrityLevel"],
              "The rule matches a shell whose parent is a web server process: `process.parent.name` is `w3wp.exe` and `process.name` is `cmd.exe`."),
    "EV-42": (["event.dataset", "event.code", "event.action", "host.name", "user.name", "process.args"],
              "The rule needs two events in order within one minute: a web server process starts a shell, and that shell starts a discovery command, here `whoami`. The document keeps only the values that both events share, so it names no single process."),
    "EV-19": (["event.dataset", "event.code", "event.action", "host.name", "user.name", "process.name", "file.path", "file.extension"],
              "The rule matches a script or program file written by a web server process: `process.name` is `w3wp.exe` and `file.extension` is `aspx`."),
    "EV-17": (["source.ip", "destination.ip", "rule.name", *COUNT],
              "The network IDS matched its signature for Log4Shell text in a web address. The rule raises one alert for each source, target and signature."),
}

def flat(value, name=""):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from flat(v, f"{name}.{k}" if name else k)
    elif isinstance(value, list) and any(isinstance(v, (dict, list)) for v in value):
        for v in value:
            yield from flat(v, name)
    else:
        yield name, value

def fail(text):
    sys.exit(f"stopped: {text}")

def facts():
    """What the public files say about the alert of each selected item."""
    register = {i["id"]: i for i in json.loads((DOCS / "evidence-register.json").read_text(encoding="utf-8"))["detections"]}
    for item in RECORDS:
        i = register[item]
        with open(DOCS / f"validation/runs/{i['run']}/correlation.csv", encoding="utf-8", newline="") as f:
            row = [r for r in csv.DictReader(f) if r["alert_id"] == i["alert"] and r["scenario"] == i["scenario"] and r["kind"] == "traced"]
        if len(row) != 1:
            fail(f"{item} is not traced in its public report")
        yield i, row[0]

def build(folder):
    found = {}
    for path in sorted(folder.glob("*/report-*/alerts-full.json")):
        for document in json.loads(path.read_text(encoding="utf-8")):
            found[(path.parents[1].name, document["id"][:12])] = document["source"]
    out = []
    for number, (i, row) in enumerate(facts(), 1):
        run = i["run"].split("-20")[0].removeprefix("campaign-")
        source = found.get((run, i["alert"])) or fail(f"{i['id']}: no original document")
        every = list(flat(source))
        values = dict(every)
        keep, why = RECORDS[i["id"]]
        missing = [k for k in keep if k not in values]
        if missing:
            fail(f"{i['id']}: the original has no {missing}")
        show = lambda v: " ".join(map(str, v)) if isinstance(v, list) else v if isinstance(v, (int, float)) else str(v)
        out.append({"id": f"AR-{number:02}", "evidence": i["id"], "rule": values["kibana.alert.rule.name"].removeprefix("VANTAGE "), "type": values["kibana.alert.rule.type"], "severity": values["kibana.alert.severity"],
                    "alert": i["alert"], "alert_time": values["@timestamp"], "event_time": row["first_event"], "scenario": i["scenario"], "run": run, "trigger": why,
                    "fields": {k: show(values[k]) for k in keep}, "redacted": {k: v for k, v in IDENTITY.items() if k in values}, "original_fields": len(values)})
    return out

def check(records):
    if [r["evidence"] for r in records] != list(RECORDS):
        fail("the records do not match the selection")
    for r, (i, row) in zip(records, facts()):
        same = [(r["alert"], i["alert"]), (r["alert_time"], row["alert_time"]), (r["event_time"], row["first_event"]), (r["severity"], row["severity"]), (r["rule"], i["rule"]), ("VANTAGE " + r["rule"], row["rule"]),
                (r["scenario"], i["scenario"]), (r["run"], i["run"].split("-20")[0].removeprefix("campaign-")), (list(r["fields"]), RECORDS[i["id"]][0]), (r["trigger"], RECORDS[i["id"]][1])]
        for a, b in same:
            if a != b:
                fail(f"{r['id']}: a value differs from the public report")
        if any(k not in IDENTITY or v != IDENTITY[k] for k, v in r["redacted"].items()):
            fail(f"{r['id']}: wrong label")
        text = json.dumps({k: v for k, v in r.items() if k != "alert"}, ensure_ascii=False)
        if NEVER.search(text):
            fail(f"{r['id']}: a value looks like an identifier")

def page(records):
    out = ["# Sanitised alert records", "",
           f"{len(records)} original alert documents, selected from different log sources and rule types. They come from the private campaign reports ([EV-21](evidence-register.md#archived-and-controlled-records)) and are reduced to the fields that explain the detection. They complement the pictures: a picture shows the alert in Kibana, a record shows the stored data.", "",
           "Built by `scripts/extract-alert-records.py`, which reads the originals without changing them and copies only a fixed list of fields. Rule, time, severity and test are compared with the public report of the run.", "",
           "## What is left out", "", "| Class | Examples | Handling |", "|---|---|---|",
           "| Endpoint identity metadata | Agent and device identifiers, account identifiers | Agent and device identifiers replaced by a label, account identifiers left out |",
           "| Infrastructure identifiers | Hardware addresses, internal index names | Hardware addresses replaced by a label, the rest left out |",
           "| Raw security telemetry | Complete event messages, process hashes and handles | Left out |",
           "| Operational security data | Rule parameters, agent and pipeline settings | Left out. The rules themselves are published in [`rules/`](../rules/) |", "",
           "Host names, accounts and addresses are the public [aliases](telemetry-anonymization.md), already set when the events were stored.", "",
           "The other alerts are in the test reports and, one for each rule, in the [evidence register](evidence-register.md)."]
    for r in records:
        run = next(p.name for p in (DOCS / "validation/runs").glob(f"campaign-{r['run']}-*"))
        body = json.dumps({**r["fields"], **r["redacted"]}, indent=2, ensure_ascii=False)
        out += ["", f"## {r['id']}", "", f"**{r['rule']}** ({r['type']} rule, {r['severity']})", "", "| | |", "|---|---|",
                f"| First source event | {r['event_time']} |", f"| Alert | {r['alert_time']}, `{r['alert']}` |", f"| Test | {r['scenario']}, run [{r['run']}](validation/runs/{run}/summary.md) |",
                "| Outcome | Scheduled alert, traced to the test. The rule is PASS |", f"| Picture | [{r['evidence']}](evidence-register.md#{r['evidence'].lower()}) |", "", r["trigger"], "", "```json", body, "```", "",
                f"*{len(r['fields'])} of {r['original_fields']} fields of the original are shown.*"]
    return "\n".join(out) + "\n"

def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    if sys.argv[1] == "--check":
        records = json.loads(TARGET.read_text(encoding="utf-8"))
        check(records)
        if PAGE.read_text(encoding="utf-8") != page(records):
            fail("docs/alert-records.md is out of date")
        print(f"{len(records)} alert records checked against the public reports")
        return
    records = build(pathlib.Path(sys.argv[1]))
    check(records)
    TARGET.write_text(json.dumps(records, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    PAGE.write_text(page(records), encoding="utf-8", newline="\n")
    print(f"{len(records)} alert records written")

if __name__ == "__main__":
    main()
