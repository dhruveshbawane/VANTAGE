#!/usr/bin/env python3
"""Build docs/evidence-register.md from docs/evidence-register.json. With --check, compare only.

Every detection item must name an alert that a public campaign report lists as traced, for a rule that is PASS now. Otherwise nothing is written.
"""
import csv, json, pathlib, re, struct, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
data = json.loads((DOCS / "evidence-register.json").read_text())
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

ids = [i["id"] for part in ("overview", "detections", "withheld") for i in data[part]]
need(len(ids) == len(set(ids)), "an evidence ID is used twice")
need(sorted(ids) == [f"EV-{n:02d}" for n in range(1, len(ids) + 1)], "the evidence IDs have a gap")      # an ID never changes, so newer items stand after the withheld ones
need(len(status) == 36, f"{len(status)} rules found in the matrix instead of 36")
for item in data["overview"]:
    picture(item["picture"])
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
used = {f"{i['id'].lower()}-{i['slug']}-{k}.png" for i in data["detections"] for k in ("alert", "event")} | {i["picture"] for i in data["overview"]}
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
       f"**{len(data['overview']) + len(data['detections'])} published items with {len(used)} pictures. {len(shown)} of the {len(passed)} rules with the result PASS have their own pictures; {len(gaps)} do not.** This is a selection, not complete coverage: [rules without a picture](#rules-without-a-picture).", "",
       "| Section | Contents |", "|---|---|", "| [How the pictures were made](#how-the-pictures-were-made) | Source, anonymisation and checks |", "| [Published items](#published-items) | Register |",
       "| [Gallery](#gallery) | Pictures with explanations |", "| [Withheld](#withheld) | What stays private, and why |", "| [Rules without a picture](#rules-without-a-picture) | Gaps |", "",
       "## How the pictures were made", "", *data["method"], "", "## Published items", "",
       "| ID | Evidence | Shows | Test | Captured (UTC) | Original | Published | Anonymisation | Validation |", "|---|---|---|---|---|---|---|---|---|"]
for i in data["overview"]:
    out.append(f"| [{i['id']}](#{i['id'].lower()}) | {i['name']} | Overview | - | {i['captured']} | {i['original']} | Yes, 1 picture | {i['anonymisation']} | {i['validation']} |")
for i in data["detections"]:
    covered = sum(texts[f"{i['id'].lower()}-{i['slug']}-{k}.png"]["covered"] for k in ("alert", "event"))
    out.append(f"| [{i['id']}](#{i['id'].lower()}) | {i['rule']} | Alert and source event{'s' if int(i['events']) > 1 else ''} | {i['scenario']}, {run_link(i['run'])} | {data['captured']} | Private, kept | Yes, 2 pictures | Aliases since storage; cropped" + (f"; {covered} identifiers covered" if covered else "") + " | PASS, scheduled alert, traced |")
out += ["", "## Gallery", "", "Every alert below was raised by the rule's own schedule. The activity was a controlled, harmless test."]
for i in data["overview"]:
    out += ["", f"### {i['id']}", "", f"**{i['name']}.** {i['text']}", "", f"![{i['name']}](screenshots/{i['picture']})", "", f"*Limit: {i['limit']}*"]
for i in data["detections"]:
    base = f"screenshots/{i['id'].lower()}-{i['slug']}"
    out += ["", f"### {i['id']}", "", f"**{i['rule']}.** {i['text']}", "", f"Alert `{i['alert']}`, {i['severity']}, {i['time'].replace('T', ' ')[:19]} UTC, from {i['events']} source event{'s' if int(i['events']) > 1 else ''}. Test {i['scenario']} in campaign {run_link(i['run'])}.", "",
            f"![Source events of {i['id']}: {i['rule']}]({base}-event.png)", "", f'<img src="{base}-alert.png" alt="Kibana alert of {i["id"]}: {i["rule"]}" width="380">', "", f"*Limit: {i['limit']}*"]
out += ["", "## Withheld", "", "| ID | Evidence | Status of the original | Why it is not published |", "|---|---|---|---|"]
out += [f"| {i['id']} | {i['name']} | {i['original']} | {i['reason']} |" for i in data["withheld"]]
out += ["", "## Rules without a picture", "", f"These {len(gaps)} rules passed a live test. Their proof is the traced alert in the campaign report, linked in the [rule validation matrix](rule-validation-matrix.md); no picture was made, because a similar case is shown above.", "", "| Rule | Similar item |", "|---|---|"]
for r in gaps:
    need(r in data["similar"], f"no similar item named for {r}")
    out.append(f"| {r} | {data['similar'].get(r, '')} |")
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
