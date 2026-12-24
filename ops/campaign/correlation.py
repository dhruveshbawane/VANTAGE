"""Traces alerts to the stored events of one test, for every rule type. Read-only. Rules:
only scheduled alerts count; an event counts only inside the time of the test, on the right machine and with the test's marker;
an alert belongs to one test only; an alert that adds no new test event is a repetition and not a further success."""
import collections
import datetime
import json
import re

from alert_collector import ALERTS, field, load
from scenarios import SCENARIOS

BEFORE, AFTER = datetime.timedelta(seconds=5), datetime.timedelta(seconds=120)      # clock differences; events written just after the script
MARGIN = 60                                                                          # a rule looks back 6 minutes every 5 minutes

def addresses(item):
    """Aliases of the machines that a network test contacts: none, one or several."""
    found = item.get("target_address", [])
    return found if isinstance(found, list) else [found]

class Tracer:
    def __init__(self, elastic, machines, root, since):
        self.post, self.root, self.since = elastic.post, root, since          # since: start of the campaign
        self.validator, self.recorder = load("validate-detections"), load("record-exploitation-test")
        self.kql, self.get, self.when = self.validator.kql, self.validator.get, self.validator.when
        self.manifest = json.loads((root / "rules/validation-tests.json").read_text())
        self.alias = {n: m.alias for n, m in machines.items()}
        self.created = None

    def search(self, index, filters):
        return dict(self.validator.search(self.post, index, filters))

    def accounts(self):
        """Creation times of test accounts; group events name the member only by SID."""
        if self.created is None:
            self.created = collections.defaultdict(list)
            for event in self.search("logs-*", [{"range": {"@timestamp": {"gte": (self.when(self.since) - BEFORE).isoformat()}}}, {"term": {"event.code": "4720"}}]).values():
                if re.fullmatch(self.manifest["test_account"], str(self.get(event, "user.target.name") or "").strip(), re.I):
                    self.created[(self.get(event, "host.name"), self.get(event, "winlog.event_data.TargetSid"))].append(self.when(self.get(event, "@timestamp")))
        return self.created

    def is_test(self, folder, stem, event, scanner):
        if folder == "elastic":
            return self.validator.is_test(self.manifest["rules"][stem], self.manifest, event, self.accounts())
        if folder == "exploitation":
            return self.recorder.is_test(event)
        return self.get(event, "source.ip") == scanner

    def on_target(self, item, event):
        """A network test counts only on its own target and ports; the SIEM also talks to other machines at the same time."""
        return ("target_address" not in item or self.get(event, "destination.ip") in addresses(item)) and ("ports" not in item or int(self.get(event, "destination.port") or 0) in item["ports"])

    def on_host(self, item, hosts, event):
        """The machine that recorded the event. The network IDS records for others: there the target address of the test decides."""
        if self.get(event, "event.dataset") == "suricata.eve":
            return self.get(event, "destination.ip") in addresses(item)
        return self.get(event, "host.name") in hosts

    def matches(self, rule, window):
        if rule["type"] != "eql":
            return self.search("logs-*", [window, self.kql.to_dsl(self.kql.parse(rule["query"]))])
        hits = self.post("logs-*/_eql/search?ignore_unavailable=true", {"query": rule["query"], "size": 1000, "filter": window})["hits"]
        return {e["_id"]: e["_source"] for e in hits.get("events") or [e for s in hits.get("sequences", []) for e in s["events"]]}

    def trace(self, number, folder, stem, rule, begin, end, claimed):
        """One rule in one test. claimed: IDs of alerts that already belong to another test."""
        item = SCENARIOS[number]
        first, last = self.when(begin) - BEFORE, self.when(end) + AFTER
        scanner = self.alias["kali"] if item["machine"] == "kali" else "192.0.2.10"
        hosts = {self.alias[h] for h in item["hosts"]} if folder != "ids" else None
        stored = self.matches(rule, {"range": {"@timestamp": {"gte": first.isoformat(), "lte": last.isoformat()}}})
        tests = {i: e for i, e in stored.items() if (hosts is None or self.on_host(item, hosts, e)) and self.is_test(folder, stem, e, scanner) and (folder != "ids" or self.on_target(item, e))}
        alerts = self.search(ALERTS, [{"range": {"kibana.alert.original_time": {"gte": first.isoformat(), "lte": last.isoformat()}}}, {"term": {"kibana.alert.rule.rule_id": rule["rule_id"]}}])
        result = {"scenario": number, "rule": rule["name"], "rule_id": rule["rule_id"], "test_events": len(tests), "alerts": 0, "repeated": 0, "manual": 0, "other_alerts": 0, "covered": 0, "late": 0, "links": []}
        covered = set()
        for alert_id, alert in sorted(alerts.items(), key=lambda a: str(field(a[1], "@timestamp"))):
            if field(alert, "kibana.alert.building_block_type"):
                continue
            if field(alert, "kibana.alert.rule.execution.type") != "scheduled":
                result["manual"] += 1
                continue
            limits = field(alert, "kibana.alert.threshold_result")
            if limits:
                same = {t["field"]: str(t["value"]) for t in limits["terms"]}
                until = self.when(field(alert, "kibana.alert.original_time"))
                sources = {i for i, e in tests.items() if self.when(limits["from"]) <= self.when(self.get(e, "@timestamp")) <= until and all(str(self.get(e, k)) == v for k, v in same.items())}
                if not self.validator.reaches(rule["threshold"], [tests[i] for i in sources]):
                    sources = set()
            else:
                sources = {a["id"] for a in field(alert, "kibana.alert.ancestors") or [] if a["id"] in tests}
            if not sources or alert_id in claimed:
                result["other_alerts"] += 1
                continue
            claimed.add(alert_id)
            if sources <= covered:
                result["repeated"] += 1
                kind = "repetition"
            else:
                result["alerts"] += 1
                kind = "traced"
            covered |= sources
            result["links"].append({"scenario": number, "rule": rule["name"], "alert_id": alert_id[:12], "alert_time": field(alert, "@timestamp"), "severity": field(alert, "kibana.alert.severity"), "kind": kind,
                                    "source_events": len(sources), "first_event": min(str(self.get(tests[i], "@timestamp")) for i in sources), "event_ids": " ".join(sorted(i[:12] for i in sources))})
        result["covered"] = len(covered)
        result["late"] = sum((self.when(self.get(e, "event.ingested") or self.get(e, "@timestamp")) - self.when(self.get(e, "@timestamp"))).total_seconds() > MARGIN for i, e in tests.items() if i not in covered)
        return result

def verdict(found, rule, settled):
    """(result, cause) for one rule in one external or operator test."""
    if not found["test_events"]:
        return "FAIL", "the test ran, but none of its events is stored"
    if rule["type"] == "threshold" or "sequence" in rule["query"].split("\n")[0]:
        complete = found["alerts"] > 0                       # such an alert covers its events as a group
    else:
        complete = found["covered"] == found["test_events"]
    if complete:
        return "PASS", ""
    if not settled:
        return "PARTIAL", "validated too early; run validate again"
    late = f"; {found['late']} events arrived more than {MARGIN} seconds late, so the rule could not see them" if found["late"] else ""
    if found["alerts"]:
        return "PARTIAL", f"{found['test_events'] - found['covered']} of {found['test_events']} test events raised no alert{late}"
    return "FAIL", f"test events are stored, but no scheduled alert was traced to them{late}"

def combine(results):
    """One result from several tests of the same rule. One success never hides a failure."""
    kinds = {r for r, _ in results}
    causes = "; ".join(dict.fromkeys(c for _, c in results if c))
    return (results[0][0] if len(kinds) == 1 else "PARTIAL"), causes
