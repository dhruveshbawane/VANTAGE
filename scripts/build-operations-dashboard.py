#!/usr/bin/env python3
"""Build the VANTAGE operations dashboard from the panel list below.

usage: build-operations-dashboard.py            write kibana/exports/vantage-soc-operations.ndjson
       build-operations-dashboard.py --check    count what every panel matches in Elasticsearch (read-only)
       build-operations-dashboard.py --apply    also create or replace this one dashboard in Kibana
       add --web and --ids to include the web attack and network IDS sections; use them only after these sources have events

Panels use only data stored since 20 December 2026, when every host name had an alias.
Queries are valid both as KQL (Kibana) and, after one change to date limits, as query_string (--check), so both count the same events.
"""
import importlib.util
import json
import pathlib
import re
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
ID, TITLE, SINCE = "vantage-soc-operations", "VANTAGE — SOC Operations", "2026-12-20T00:00:00Z"
LOGS, METRICS, ALERTS = "logs-*", "metrics-*", "security-solution-alert-default"
INDEX = {LOGS: "logs-*", METRICS: "metrics-*", ALERTS: ".alerts-security.alerts-default"}

# Alerts can be raised later than their event, so they are limited by the time of the original event as well.
SCHEDULED = f'NOT kibana.alert.rule.execution.type:"manual" AND kibana.alert.original_time >= "{SINCE}"'
FAILED = '(event.code:("4625" OR "4771") OR (data_stream.dataset:"system.auth" AND message:"Failed password"))'   # one line per Linux attempt
SCRIPTS = 'event.code:"4104" AND log.level:"warning"'
ENCODED = SCHEDULED + ' AND kibana.alert.rule.name:"VANTAGE Windows PowerShell Encoded Command Switch"'
ACCOUNTS = 'event.code:("4720" OR "4726" OR "4728" OR "4732" OR "4756")'
SERVICES = 'event.code:"7045"'
CONNECTIONS = 'data_stream.dataset:"windows.sysmon_operational" AND event.code:"3"'
WEB = 'data_stream.dataset:"iis.access"'
EXPLOIT = SCHEDULED + ' AND kibana.alert.rule.tags:"Exploitation"'
WORKER = 'data_stream.dataset:"windows.sysmon_operational" AND event.code:"1" AND process.parent.name:"w3wp.exe"'
SEVERITY = {"critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#9dc8f7"}

NOTE = ("**Small isolated lab. Most activity here comes from controlled tests, not attacks.** Hosts, accounts and private addresses are aliases. "
        "Data since 20 December 2026; gaps are times when the lab was off. "
        "Network connections come from ENDPOINT-02 and, since 23 December, AD-SERVER-01. "
        "The group rule was renamed on 23 December; older alerts keep the old name.")

# --- column helpers -------------------------------------------------------------------------------------------------
def count(label):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "count", "isBucketed": False,
            "sourceField": "___records___", "params": {"emptyAsNull": False}}

def unique(label, field):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "unique_count", "isBucketed": False,
            "sourceField": field, "params": {"emptyAsNull": False}}

def latest(label):
    return {"label": label, "customLabel": True, "dataType": "date", "operationType": "last_value", "isBucketed": False,
            "sourceField": "@timestamp", "filter": {"query": "@timestamp: *", "language": "kuery"},
            "params": {"sortField": "@timestamp", "showArrayValues": False}}

def over_time():
    return {"label": "Time", "customLabel": True, "dataType": "date", "operationType": "date_histogram", "sourceField": "@timestamp",
            "isBucketed": True, "params": {"interval": "auto", "includeEmptyRows": True, "dropPartials": False}}

def top(label, field, size=10, other=False, kind="string"):
    return {"label": label, "customLabel": True, "dataType": kind, "operationType": "terms", "sourceField": field, "isBucketed": True,
            "params": {"size": size, "orderBy": {"type": "column", "columnId": "m"}, "orderDirection": "desc", "otherBucket": other,
                       "missingBucket": other, "parentFormat": {"id": "terms"}, "include": [], "exclude": [],
                       "includeIsRegex": False, "excludeIsRegex": False}}

# --- panel helpers --------------------------------------------------------------------------------------------------
def panel(title, view, query, kind, columns, visualization, grid, hide_title=False):
    layer, number = (str(uuid.uuid5(uuid.NAMESPACE_URL, f"{ID}/{title}/{part}")) for part in ("layer", "panel"))
    visualization = visualization(layer)
    body = {"title": "", "visualizationType": kind,
            "references": [{"type": "index-pattern", "id": view, "name": f"indexpattern-datasource-layer-{layer}"}],
            "state": {"visualization": visualization, "query": {"query": query, "language": "kuery"}, "filters": [],
                      "datasourceStates": {"formBased": {"layers": {layer: {"columns": columns, "columnOrder": list(columns),
                                           "incompleteColumns": {}, "sampling": 1, "ignoreGlobalFilters": False}}},
                                           "indexpattern": {"layers": {}}, "textBased": {"layers": {}}},
                      "internalReferences": [], "adHocDataViews": {}}, "version": 3}
    x, y, w, h = grid
    return {"type": "vis", "embeddableConfig": {"attributes": body, "drilldowns": [], "title": title, "hidePanelTitles": hide_title},
            "panelIndex": number, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": number}}

def metric(title, subtitle, view, query, column, grid):
    return panel(title, view, query, "lnsMetric", {"m": column}, lambda layer: {
        "layerId": layer, "layerType": "data", "metricAccessor": "m", "subtitle": subtitle, "titlesTextAlign": "left", "primaryAlign": "left",
        "secondaryAlign": "left", "primaryPosition": "bottom", "density": "default"}, grid, hide_title=True)

def chart(title, view, query, columns, grid, horizontal=False, colours=None):
    split = "s" in columns
    def visualization(layer):
        data = {"layerId": layer, "accessors": ["m"], "position": "top", "seriesType": "bar_horizontal" if horizontal else "bar_stacked",
                "showGridlines": False, "layerType": "data", "xAccessor": "x"}
        if split:
            data["splitAccessor"] = "s"
        else:
            data["yConfig"] = [{"forAccessor": "m", "color": "#6aabf1"}]
        if colours:
            data["colorMapping"] = {"assignments": [{"rules": [{"type": "raw", "value": v}], "color": {"type": "colorCode", "colorCode": c}, "touched": True}
                                                    for v, c in colours.items()],
                                    "specialAssignments": [{"rules": [{"type": "other"}], "color": {"type": "loop"}, "touched": False}],
                                    "paletteId": "default", "colorMode": {"type": "categorical"}}
        return {"legend": {"isVisible": split, "position": "top", "layout": "list", "showSingleSeries": split}, "fittingFunction": "Linear",
                "valueLabels": "show" if horizontal else "hide", "preferredSeriesType": data["seriesType"],
                "axisTitlesVisibilitySettings": {"x": False, "yLeft": False, "yRight": False},
                "tickLabelsVisibilitySettings": {"x": True, "yLeft": not horizontal, "yRight": False},
                "labelsOrientation": {"x": 0, "yLeft": 0, "yRight": 0},
                "gridlinesVisibilitySettings": {"x": False, "yLeft": not horizontal, "yRight": False}, "layers": [data]}
    return panel(title, view, query, "lnsXY", columns, visualization, grid)

def table(title, view, query, columns, grid, wide=300):
    return panel(title, view, query, "lnsDatatable", columns, lambda layer: {
        "layerId": layer, "layerType": "data", "columns": [{"columnId": c, "width": wide} if i == 0 else {"columnId": c} for i, c in enumerate(columns)], "paging": {"size": 20, "enabled": False},
        "rowHeightLines": 1, "density": "compact"}, grid)

HOST = lambda size=6: top("Host", "host.name", size)
PANELS = [
    metric("Log events", "In the selected time range", LOGS, "", count("Log events"), (0, 3, 8, 5)),
    metric("Hosts sending logs", "Including the SIEM's Fleet Server", LOGS, "", unique("Hosts sending logs", "host.name"), (8, 3, 8, 5)),
    metric("Scheduled alerts", "Manual rule runs are left out", ALERTS, SCHEDULED, count("Scheduled alerts"), (16, 3, 8, 5)),
    metric("High or critical", "Alerts by rule severity", ALERTS, SCHEDULED + ' AND kibana.alert.severity:("high" OR "critical")', count("High or critical"), (24, 3, 8, 5)),
    metric("Open alerts", "Not yet triaged", ALERTS, SCHEDULED + ' AND kibana.alert.workflow_status:"open"', count("Open alerts"), (32, 3, 8, 5)),
    metric("Failed logons", "Windows and Linux", LOGS, FAILED, count("Failed logons"), (40, 3, 8, 5)),

    chart("Security event volume by log source", LOGS, 'NOT data_stream.dataset:elastic_agent*',
          {"x": over_time(), "s": top("Log source", "data_stream.dataset", 8), "m": count("Events")}, (0, 8, 28, 12)),
    chart("Alerts over time by severity", ALERTS, SCHEDULED,
          {"x": over_time(), "s": top("Severity", "kibana.alert.severity", 4), "m": count("Alerts")}, (28, 8, 20, 12), colours=SEVERITY),

    chart("Alerts by detection rule", ALERTS, SCHEDULED, {"x": top("Rule", "kibana.alert.rule.name"), "m": count("Alerts")}, (0, 20, 24, 12), horizontal=True),
    table("Alerts by rule, severity and host", ALERTS, SCHEDULED,
          {"r": top("Rule", "kibana.alert.rule.name"), "s": top("Severity", "kibana.alert.severity", 1), "h": top("Host", "host.name", 4, other=True), "m": count("Alerts")}, (24, 20, 24, 12)),

    chart("Failed logons over time by host", LOGS, FAILED, {"x": over_time(), "s": HOST(), "m": count("Failed logons")}, (0, 32, 24, 11)),
    table("Failed logons by account and source", LOGS, FAILED,
          {"u": top("Account", "user.name", 8, other=True), "i": top("Source address (alias)", "source.ip", 10, other=True, kind="ip"), "h": HOST(3), "m": count("Failures")}, (24, 32, 24, 11), wide=230),

    chart("PowerShell scripts that Windows marked as suspicious", LOGS, SCRIPTS, {"x": over_time(), "s": HOST(), "m": count("Script blocks")}, (0, 43, 24, 11)),
    chart("Encoded PowerShell alerts by host", ALERTS, ENCODED, {"x": HOST(), "m": count("Alerts")}, (24, 43, 24, 11), horizontal=True),

    table("Account and group changes", LOGS, ACCOUNTS,
          {"a": top("Change", "event.action", 6), "t": top("Account or group", "winlog.event_data.TargetUserName", 8), "h": HOST(4), "m": count("Events")}, (0, 54, 24, 12)),
    table("Service installations", LOGS, SERVICES,
          {"n": top("Service", "winlog.event_data.ServiceName", 10), "h": HOST(4), "m": count("Installations")}, (24, 54, 24, 12)),

    chart("Network connections over time by host", LOGS, CONNECTIONS, {"x": over_time(), "s": HOST(), "m": count("Connections")}, (0, 66, 24, 11)),
    chart("Network connections by destination port", LOGS, CONNECTIONS, {"x": top("Port", "destination.port", 10, kind="number"), "m": count("Connections")}, (24, 66, 24, 11), horizontal=True),

    table("Log health: last event by host and source", LOGS, 'NOT data_stream.dataset:elastic_agent*',
          {"h": HOST(8), "d": top("Log source", "data_stream.dataset", 8), "l": latest("Last event"), "m": count("Events")}, (0, 77, 28, 16), wide=180),
    table("Host activity: last metric by host", METRICS, "", {"h": HOST(8), "l": latest("Last metric"), "m": count("Metrics")}, (28, 77, 20, 16), wide=200),
]

WEB_NOTE = ("**Web attacks and vulnerability rules.** All requests below are harmless look-alikes sent to a temporary IIS test site. "
            "An alert here means that the rule recognised the pattern. No exploit was run, and no CVE was confirmed.")
WEB_PANELS = [
    chart("Exploitation rules: alerts by rule", ALERTS, EXPLOIT, {"x": top("Rule", "kibana.alert.rule.name", 17), "m": count("Alerts")}, (0, 96, 24, 16), horizontal=True),
    table("Exploitation rules: alerts by severity and host", ALERTS, EXPLOIT,
          {"r": top("Rule", "kibana.alert.rule.name", 17), "s": top("Severity", "kibana.alert.severity", 1), "h": top("Host", "host.name", 4, other=True), "m": count("Alerts")}, (24, 96, 24, 16)),
    chart("Web requests by status code", LOGS, WEB, {"x": over_time(), "s": top("Status", "http.response.status_code", 6, kind="number"), "m": count("Requests")}, (0, 112, 24, 12)),
    table("Programs started by the web server", LOGS, WORKER, {"p": top("Program", "process.name", 10), "h": HOST(3), "m": count("Starts")}, (24, 112, 24, 12)),
]

IDS = 'data_stream.dataset:"suricata.eve"'
IDS_ALERT = IDS + ' AND suricata.eve.event_type:"alert"'
IDS_NOTE = ("**Network IDS (Suricata).** Packets seen by the sensor on the SIEM host. Scans and web patterns come from controlled tests. "
            "`203.0.113.254` stands for any machine without a registered alias. Encrypted content is not visible.")
IDS_PANELS = [
    chart("IDS signatures over time", LOGS, IDS_ALERT, {"x": over_time(), "s": top("Signature", "rule.name", 6), "m": count("Matches")}, (0, 96, 24, 12)),
    table("IDS signatures by source and target", LOGS, IDS_ALERT,
          {"r": top("Signature", "rule.name", 15), "s": top("Source (alias)", "source.ip", 5, kind="ip"), "d": top("Target (alias)", "destination.ip", 5, kind="ip"), "m": count("Matches")}, (24, 96, 24, 12)),
    chart("Network IDS alerts by rule", ALERTS, SCHEDULED + ' AND kibana.alert.rule.tags:"Network IDS"', {"x": top("Rule", "kibana.alert.rule.name"), "m": count("Alerts")}, (0, 108, 24, 11), horizontal=True),
    chart("Scanner activity: signatures by name", LOGS, IDS_ALERT + ' AND rule.name:(*SCAN* OR *can* OR *probe*)', {"x": top("Signature", "rule.name", 10), "m": count("Matches")}, (0, 119, 24, 11), horizontal=True),
    table("Machines contacted by one source", LOGS, IDS + ' AND suricata.eve.event_type:"flow" AND network.direction:"internal"',
          {"s": top("Source (alias)", "source.ip", 10, kind="ip"), "p": unique("Machines", "destination.ip"), "m": count("Connections")}, (24, 119, 24, 11)),
    table("Port scans: ports contacted by one machine", LOGS, IDS + ' AND suricata.eve.event_type:"flow" AND network.transport:"tcp"',
          {"s": top("Source (alias)", "source.ip", 8, kind="ip"), "d": top("Target (alias)", "destination.ip", 4, kind="ip"), "p": unique("Different ports", "destination.port"), "m": count("Connections")}, (24, 108, 24, 11)),
]

def section(panels, note, name, start):
    """Move a section to its row and return the text panel above it."""
    shift = start - 93
    for p in panels:
        p["gridData"]["y"] += shift
    number = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{ID}/{name}-note"))
    return {"type": "markdown", "embeddableConfig": {"content": note, "settings": {"open_links_in_new_tab": True}}, "panelIndex": number, "gridData": {"x": 0, "y": start, "w": 48, "h": 3, "i": number}}

def dashboard():
    number = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{ID}/note"))
    panels = [{"type": "markdown", "embeddableConfig": {"content": NOTE, "settings": {"open_links_in_new_tab": True}}, "panelIndex": number,
               "gridData": {"x": 0, "y": 0, "w": 48, "h": 3, "i": number}}] + PANELS
    start = 93
    for option, extra, note, height in (("--web", WEB_PANELS, WEB_NOTE, 31), ("--ids", IDS_PANELS, IDS_NOTE, 37)):
        if option in sys.argv:
            panels.append(section(extra, note, option.strip("-"), start))
            start += height
    since = {"meta": {"type": "range", "key": "@timestamp", "alias": "Data stored since 20 December 2026", "negate": False, "disabled": False,
                      "params": {"gte": SINCE}, "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.filter[0].meta.index"},
             "query": {"range": {"@timestamp": {"gte": SINCE}}}, "$state": {"store": "appState"}}
    references = [{"type": "index-pattern", "id": LOGS, "name": "kibanaSavedObjectMeta.searchSourceJSON.filter[0].meta.index"}]
    for p in PANELS:
        references += [dict(r, name=f'{p["panelIndex"]}:{r["name"]}') for r in p["embeddableConfig"]["attributes"]["references"]]
    return {"id": ID, "type": "dashboard", "managed": False, "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "10.3.0", "references": references, "attributes": {
        "title": TITLE, "description": "Events, detections and telemetry health of the VANTAGE lab. Built by scripts/build-operations-dashboard.py.",
        "timeRestore": True, "timeFrom": SINCE, "timeTo": "now", "refreshInterval": {"pause": True, "value": 60000},
        "optionsJSON": json.dumps({"useMargins": True, "syncColors": True, "syncCursor": True, "syncTooltips": False, "hidePanelTitles": False}),
        "panelsJSON": json.dumps(panels), "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": [since]})}}}

def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def check():
    scanner, empty = load("scanner", "scan-public-evidence.py"), 0
    for p in PANELS:
        body = p["embeddableConfig"]["attributes"]
        layer = next(iter(body["state"]["datasourceStates"]["formBased"]["layers"].values()))
        fields = sorted({c["sourceField"] for c in layer["columns"].values()} - {"___records___", "@timestamp"})
        text = re.sub(r' >= "([^"]+)"', r':["\1" TO *]', body["state"]["query"]["query"])
        query = {"bool": {"filter": [{"range": {"@timestamp": {"gte": SINCE}}}] + ([{"query_string": {"query": text}}] if text else [])}}
        found = scanner.post(INDEX[body["references"][0]["id"]] + "/_search", {"size": 0, "track_total_hits": True, "query": query,
                             "aggs": {f: {"filter": {"exists": {"field": f}}} for f in fields}} if fields else {"size": 0, "track_total_hits": True, "query": query})
        total = found["hits"]["total"]["value"]
        filled = {f: found["aggregations"][f]["doc_count"] for f in fields}
        bad = total == 0 or any(v == 0 for v in filled.values())
        empty += bad
        print(f'{"EMPTY" if bad else "ok   "} {p["embeddableConfig"]["title"]}: {total} documents; with field: {filled}')
    print(f"{len(PANELS) - empty} of {len(PANELS)} panels have data")
    return 1 if empty else 0

def main():
    arguments = [a for a in sys.argv[1:] if a not in ("--web", "--ids")]
    if "--web" in sys.argv:
        PANELS.extend(WEB_PANELS)
    if "--ids" in sys.argv:
        PANELS.extend(IDS_PANELS)
    if arguments == ["--check"]:
        return check()
    if arguments not in ([], ["--apply"]):
        raise SystemExit(__doc__)
    built = dashboard()
    path = ROOT / "kibana/exports" / f"{ID}.ndjson"
    path.write_text(json.dumps(built, ensure_ascii=False) + "\n")
    print(f"wrote {path.relative_to(ROOT)}: {len(PANELS)} panels")
    if arguments:
        done = load("rules", "deploy-detection-rules.py").kibana("POST", f"/api/saved_objects/dashboard/{ID}?overwrite=true",
                    {k: built[k] for k in ("attributes", "references", "coreMigrationVersion", "typeMigrationVersion")})
        print("saved in Kibana:", done["attributes"]["title"], done["updated_at"])
    return 0

raise SystemExit(main())
