"""Reads Elastic: health, rules, agents, events and alerts. Read-only."""
import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
ALERTS = ".alerts-security.alerts-default"

def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / f"scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def field(document, path):
    """Alerts store some names flat and some nested."""
    if path in document:
        return document[path]
    for i in range(path.count("."), 0, -1):
        head = ".".join(path.split(".")[:i])
        if isinstance(document.get(head), dict):
            return field(document[head], path[len(head) + 1:])
    return None

class Elastic:
    def __init__(self):
        self.post = load("scan-public-evidence").post
        self.kibana = load("deploy-detection-rules").kibana

    def health(self):
        return "green" if self.post(f"{ALERTS}/_search", {"size": 0}).get("_shards", {}).get("failed") == 0 else "red"

    def rules(self):
        found = self.kibana("GET", "/api/detection_engine/rules/_find?per_page=200")["data"]
        def last(rule, key):
            return ((rule.get("execution_summary") or {}).get("last_execution") or {}).get(key)
        return [{"rule_id": r["rule_id"], "name": r["name"], "enabled": r["enabled"], "severity": r["severity"], "last_run": last(r, "date"), "last_status": last(r, "status"), "updated": r.get("updated_at")} for r in found]

    def agents(self):
        names = {p["id"]: p["name"] for p in self.kibana("GET", "/api/fleet/agent_policies?perPage=100")["items"]}
        return {names.get(a["policy_id"], a["policy_id"]): a["status"] for a in self.kibana("GET", "/api/fleet/agents?perPage=100")["items"]}

    def count(self, since, filters):
        return self.post("logs-*/_search", {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": since}}}, *filters]}}})["hits"]["total"]["value"]

    def alerts(self, since):
        """Every alert whose source event lies in the campaign, with the way it was raised. Manual rule runs are kept, but never counted."""
        rows, after = [], None
        while True:
            body = {"size": 1000, "sort": [{"@timestamp": "asc"}, {"kibana.alert.uuid": "asc"}], "query": {"bool": {"filter": [{"range": {"kibana.alert.original_time": {"gte": since}}}], "must_not": [{"exists": {"field": "kibana.alert.building_block_type"}}]}}}
            if after:
                body["search_after"] = after
            hits = self.post(f"{ALERTS}/_search", body)["hits"]["hits"]
            rows += [{"id": h["_id"], "source": h["_source"]} for h in hits]
            if len(hits) < 1000:
                return rows
            after = hits[-1]["sort"]

def summarise(alert):
    source = alert["source"]
    get = lambda path: field(source, path)
    threshold = {t["field"]: t["value"] for t in (get("kibana.alert.threshold_result") or {}).get("terms", [])}
    return {"alert_id": alert["id"][:12], "time": get("@timestamp"), "source_event_time": get("kibana.alert.original_time"), "rule_id": get("kibana.alert.rule.rule_id"), "rule": get("kibana.alert.rule.name"),
            "severity": get("kibana.alert.severity"), "raised_by": get("kibana.alert.rule.execution.type") or "unknown",
            "host": get("host.name") or threshold.get("host.name") or "", "source": get("source.ip") or threshold.get("source.ip") or "", "destination": get("destination.ip") or threshold.get("destination.ip") or ""}
