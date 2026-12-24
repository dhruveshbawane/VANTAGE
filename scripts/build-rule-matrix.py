#!/usr/bin/env python3
"""Write docs/rule-validation-matrix.md: every rule with its state. Reads files only.

usage: build-rule-matrix.py [--check]     --check: fail if the page is out of date

Core rules: status from rules/core-validation-status.json, kept by hand together with its evidence.
All others: newest result under docs/validation/runs/ (exploitation-* and ids-*). Without a live result a rule is PARTIAL.
A rule that a campaign (campaign-*) exercised takes the newest such result, but only if the logic of the rule is still the same.
"""
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE, RUNS = ROOT / "docs/rule-validation-matrix.md", ROOT / "docs/validation/runs"
GROUPS = (("elastic", "Core rules", None), ("exploitation", "Web attacks and vulnerabilities", ("exploitation", "exploitation-test")), ("ids", "Network IDS", ("ids", "ids-test")))
DISABLED = set()      # rules that are switched off in Kibana; the rule files always say "enabled": false, the deployment switches them on
NOT_APPLICABLE = {}        # {rule: reason} for active rules whose system the lab does not have; rules/retired/ is not part of the catalogue
REAL_SCANNER = {"ids_vulnerability_scanner"}   # PASS only from a campaign with a real scanner

def techniques(rule):
    return ", ".join(dict.fromkeys(s["id"] for block in rule["threat"] for t in block["technique"] for s in t.get("subtechnique") or [t]))

# These pass only with their own controlled test (scenarios S25 and S26). An alert on other traffic is no evidence of one.
OWN_TEST_ONLY = {"ids_host_sweep": "Fired on the SIEM's own management connections; its controlled test S25 has not passed",
                     "ids_smb_probe": "Its controlled test S26 has not passed"}

def logic(rule):
    """Fingerprint of what a rule searches for. Evidence for another version does not count."""
    return hashlib.sha256(json.dumps([rule.get(k) for k in ("type", "query", "threshold")], sort_keys=True).encode()).hexdigest()[:16]

def build():
    core = json.loads((ROOT / "rules/core-validation-status.json").read_text())
    lines, count, total, enabled = [], {}, 0, 0
    campaign = {}
    runs = [(json.loads(p.read_text()), p) for p in RUNS.glob("campaign-*/campaign.json")]
    for data, path in sorted(runs, key=lambda r: r[0]["generated"]):
        campaign.update({(r["rule_id"], data["logic"].get(r["rule_id"])): {**r, "page": f"validation/runs/{path.parent.name}/summary.md"} for r in data["rules"] if r["result"] in ("PASS", "PARTIAL", "FAIL")})
    for folder, title, source in GROUPS:
        newest = sorted(RUNS.glob(f"{source[0]}-*/{source[1]}.json"))[-1:] if source else []
        found = {r["rule"]: r["result"] for r in json.loads(newest[0].read_text())["rules"]} if newest else {}
        lines += ["", f"## {title}", "", "| Rule | Severity | ATT&CK | Enabled | Result | Evidence |", "|---|---|---|---|---|---|"]
        for path in sorted((ROOT / "rules" / folder).glob("*.json")):
            rule = json.loads(path.read_text())
            name = rule["name"].removeprefix("VANTAGE ")
            if source is None:
                result, evidence = core[path.stem]["result"], core[path.stem]["evidence"]
            elif path.stem in NOT_APPLICABLE:
                result, evidence = "NOT APPLICABLE", NOT_APPLICABLE[path.stem]
            else:
                result = found.get(name, "PARTIAL").replace("WAITING", "PARTIAL")
                evidence = f"[Live test](validation/runs/{newest[0].parent.name}/{source[1]}.md)" if result != "PARTIAL" else "Invented events only"
            mine = campaign.get((rule["rule_id"], logic(rule)))
            if mine:
                result, evidence = mine["result"], f"[Campaign]({mine['page']})" + (f": {mine['cause']}" if mine["cause"] else "")
            elif path.stem in REAL_SCANNER and result == "PASS":
                result, evidence = "PARTIAL", "Only a request with a scanner's name; no real scanner was used"
            elif path.stem in OWN_TEST_ONLY and result != "PARTIAL":
                result, evidence = "PARTIAL", OWN_TEST_ONLY[path.stem]
            enabled += path.stem not in DISABLED
            count[result] = count.get(result, 0) + 1
            total += 1
            lines.append(f"| [{name}](../rules/{folder}/{path.name}) | {rule['severity'].capitalize()} | {techniques(rule)} | {'No' if path.stem in DISABLED else 'Yes'} | {result} | {evidence} |")
    head = ["# Rule validation matrix", "", "Every rule in the lab. Built by `scripts/build-rule-matrix.py` from the rule files and the newest test results.", "",
            f"**{total} rules, {enabled} enabled: " + ", ".join(f"{count[c]} {c}" for c in ("PASS", "PARTIAL", "FAIL", "NOT APPLICABLE") if c in count) + ".**", "",
            "- **PASS:** a controlled test on a real machine, its stored events and the matching alert were traced to each other. If a rule covers several event types, the evidence column names the ones still open.",
            "- **PARTIAL:** the logic works with invented events; live evidence for the running version is missing or incomplete.",
            "- **FAIL:** the live test ran, but the expected alert is missing.",
            *(["- **NOT APPLICABLE:** the lab has no such system."] if NOT_APPLICABLE else []), "",
            "One rule was replaced on 24 December 2026; [retired rules](../rules/retired/README.md) are not counted here.", "",
            "No result here means that a system is vulnerable or that a real attack was detected. Details: [core rules](detection-validation-matrix.md), [vulnerability coverage](vulnerability-coverage.md), [network IDS](network-ids.md)."]
    return "\n".join(head + lines) + "\n"

def main():
    text = build()
    if sys.argv[1:] == ["--check"]:
        same = PAGE.exists() and PAGE.read_text() == text
        print("rule matrix checked:", "up to date" if same else "OUT OF DATE")
        raise SystemExit(0 if same else 1)
    PAGE.write_text(text)
    print(text.split("**")[1])

if __name__ == "__main__":
    main()
