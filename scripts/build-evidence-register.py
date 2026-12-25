#!/usr/bin/env python3
"""Build docs/evidence-register.md from docs/evidence-register.json. With --check, compare only.

Every detection item must name an alert that a public campaign report lists as traced, for a rule that is PASS now. Otherwise nothing is written.
"""
import csv, json, pathlib, re, struct, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
data = json.loads((DOCS / "evidence-register.json").read_text())
for item in data["overview"]:      # an overview item has one picture or a list of them
    item.setdefault("pictures", [{"file": item.get("picture"), "label": item["name"]}])
texts = json.loads((DOCS / "evidence-text.json").read_text())
matrix = (DOCS / "rule-validation-matrix.md").read_text()
status = {m[1]: m[3] for m in re.finditer(r"^\| \[([^\]]+)\]\([^)]*\) \|([^|]*\|){3} (PASS|PARTIAL|FAIL|NOT APPLICABLE|NOT TESTED) \|", matrix, re.M)}
problems = []

def rows(run, name):
    with open(DOCS / f"validation/runs/{run}/{name}.csv") as f:
        return list(csv.DictReader(f))

def need(ok, text):
    if not ok:
        problems.append(text)

def picture(name):
    path = DOCS / "screenshots" / name
    need(path.exists(), f"missing picture {name}")
    if path.exists():
        head = path.read_bytes()[:24]
        need(head[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">I", head[16:20])[0] >= 500, f"{name} is no readable PNG")

ids = [i["id"] for part in ("overview", "detections", "archived") for i in data[part]]
need(len(ids) == len(set(ids)), "an evidence ID is used twice")
need(sorted(ids) == [f"EV-{n:02d}" for n in range(1, len(ids) + 1)], "the evidence IDs have a gap")      # an ID never changes, so newer items stand after the archived ones
need(len(status) == 36, f"{len(status)} rules found in the matrix instead of 36")
for item in data["overview"]:
    for p in item["pictures"]:
        picture(p["file"])
for item in data["detections"]:
    names = [f"{item['id'].lower()}-{item['slug']}-{kind}.png" for kind in ("alert", "event")]
    for name in names:
        picture(name)
        need(name in texts, f"{name} has no recorded text")
    need(status.get(item["rule"]) == "PASS", f"{item['id']}: the rule is not PASS")
    traced = [r for r in rows(item["run"], "correlation") if r["rule"] == "VANTAGE " + item["rule"] and r["scenario"] == item["scenario"] and r["alert_id"] == item["alert"] and r["kind"] == "traced"]
    need(bool(traced), f"{item['id']}: the alert is not in the public campaign report")
    if traced:
        item.update(time=traced[0]["alert_time"], events=traced[0]["source_events"], severity=traced[0]["severity"])
used = {f"{i['id'].lower()}-{i['slug']}-{k}.png" for i in data["detections"] for k in ("alert", "event")} | {p["file"] for i in data["overview"] for p in i["pictures"]}
need(used == {p.name for p in (DOCS / "screenshots").glob("*.png")}, "pictures and register do not match")
shown = {i["rule"] for i in data["detections"]}
passed = [r for r, s in status.items() if s == "PASS"]
gaps = [r for r in passed if r not in shown]
other = [(r, s) for r, s in status.items() if s != "PASS"]
if problems:
    sys.exit("\n".join(problems))

run_link = lambda run: f"[{run.split('-20')[0].removeprefix('campaign-')}](validation/runs/{run}/summary.md)"
out = ["# Evidence register", "",
       "Pictures of real alerts and of the events that raised them. Built by `scripts/build-evidence-register.py`, which checks every item against the public campaign reports.", "",
       f"**{len(data['overview']) + len(data['detections'])} published items with {len(used)} pictures. {len(shown)} of the {len(passed)} rules with the result PASS have their own pictures; {len(gaps)} do not.** One picture shows one alert, not every test of the rule: [proof of each rule](#proof-of-each-rule).", "",
       "| Section | Contents |", "|---|---|", "| [How the pictures were made](#how-the-pictures-were-made) | Source, anonymisation and checks |", "| [Published items](#published-items) | Register |",
       "| [Gallery](#gallery) | Pictures with explanations |", "| [Archived and controlled records](#archived-and-controlled-records) | Earlier captures, raw telemetry and project history |", "| [Proof of each rule](#proof-of-each-rule) | Picture, test and deciding run of every rule |", "",
       "## How the pictures were made", "", *data["method"], "", "## Published items", "",
       "| ID | Evidence | Shows | Test | Captured (UTC) | Original | Published | Anonymisation | Validation |", "|---|---|---|---|---|---|---|---|---|"]
for i in data["overview"]:
    out.append(f"| [{i['id']}](#{i['id'].lower()}) | {i['name']} | Overview | - | {i['captured']} | {i['original']} | Yes, {len(i['pictures'])} picture{'s' if len(i['pictures']) > 1 else ''} | {i['anonymisation']} | {i['validation']} |")
for i in data["detections"]:
    covered = sum(texts[f"{i['id'].lower()}-{i['slug']}-{k}.png"]["covered"] for k in ("alert", "event"))
    out.append(f"| [{i['id']}](#{i['id'].lower()}) | {i['rule']} | Alert and source event{'s' if int(i['events']) > 1 else ''} | {i['scenario']}, {run_link(i['run'])} | {data['captured']} | The published pictures, unedited | Yes, 2 pictures | Aliases since storage" + (f"; {covered} identifiers covered" if covered else "") + " | PASS, scheduled alert, traced |")
out += ["", "## Gallery", "", "Every alert below was raised by the rule's own schedule. The activity was a controlled, harmless test."]
for i in data["overview"]:
    out += ["", f"### {i['id']}", "", f"**{i['name']}.** {i['text']}", "", *(line for p in i["pictures"] for line in (f"![{p['label']}](screenshots/{p['file']})", "", *([f"*{p['caption']}*", ""] if p.get("caption") else []))), f"*Limit: {i['limit']}*"]
for i in data["detections"]:
    base = f"screenshots/{i['id'].lower()}-{i['slug']}"
    out += ["", f"### {i['id']}", "", f"**{i['rule']}.** {i['text']}", "", f"Alert `{i['alert']}`, {i['severity']}, {i['time'].replace('T', ' ')[:19]} UTC, from {i['events']} source event{'s' if int(i['events']) > 1 else ''}. Test {i['scenario']} in campaign {run_link(i['run'])}.", "",
            f"![Source events of {i['id']}: {i['rule']}]({base}-event.png)", "", f'<img src="{base}-alert.png" alt="Kibana alert of {i["id"]}: {i["rule"]}" width="900">', "", f"*Limit: {i['limit']}*"]
out += ["", "## Archived and controlled records", "", f"An evidence ID never changes, so these {len(data['archived'])} items keep their numbers. The originals are preserved unchanged outside this repository. None of them is the only proof of a rule.", "", "| ID | Item | Class | Status of the original | Public evidence |", "|---|---|---|---|---|"]
out += [f"| {i['id']} | {i['name']} | **{i['kind']}.** {i['reason']} | {i['original']} | {i['public']} |" for i in data["archived"]]
item_of, name_of = {i["rule"]: i for i in data["detections"]}, lambda i: i["run"].split("-20")[0].removeprefix("campaign-")
decides = {m[1]: m[2] for m in re.finditer(r"^\| \[([^\]]+)\]\([^)]*\) \|.*validation/runs/campaign-([^/]+?)-20\d{6}T\d{6}Z/", matrix, re.M)}
need(set(passed) <= set(decides), "a PASS rule names no deciding run")
early = [r for r in passed if r in item_of and name_of(item_of[r]) != decides[r]]
out += ["", "## Proof of each rule", "", f"A rule is PASS because of a scheduled alert that a test report traces to its test, not because of a picture. A picture shows one such alert. Of the {len(passed)} PASS rules, {len(shown)} have a picture and {len(gaps)} rest on the test report alone.", "",
        *([f"In {len(early)} cases the picture shows an alert of an earlier run that was traced as well, and a later run decides the result."] if early else []), "", "| Rule | Picture | Test and run in the picture | Run that decides the result |", "|---|---|---|---|"]
for r in passed:
    i = item_of.get(r)
    out.append(f"| {r} | " + (f"[{i['id']}](#{i['id'].lower()}) | {i['scenario']}, {name_of(i)}" if i else "None, traced alert in the report only | -") + f" | {'The same' if i and name_of(i) == decides[r] else decides[r]} |")
if other:
    out += ["", f"The other {len(other)} {'rule has' if len(other) == 1 else 'rules have'} no picture on purpose, because no complete live test exists: " + ", ".join(f"{r} ({s})" for r, s in other) + ".", ""]
else:
    out += [""]
if problems:
    sys.exit("\n".join(problems))
text, target = "\n".join(out), DOCS / "evidence-register.md"
if "--check" in sys.argv:
    if not target.exists() or target.read_text() != text:
        sys.exit("docs/evidence-register.md is out of date")
    print("evidence register checked: up to date")
else:
    target.write_text(text)
    print(f"{len(ids)} items, {len(used)} pictures, {len(shown)} rules shown, {len(gaps)} PASS rules without a picture")
