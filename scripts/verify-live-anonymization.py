#!/usr/bin/env python3
"""Check real, newly indexed telemetry and alerts for anonymisation leaks (read-only).

usage: verify-live-anonymization.py SINCE [MARKER]
SINCE is an Elasticsearch date (for example now-15m). MARKER limits the check to one test run.
Reports counts only; matched values are never printed.
"""
import collections
import importlib.util
import json
import pathlib
import sys

spec = importlib.util.spec_from_file_location("scanner", pathlib.Path(__file__).with_name("scan-public-evidence.py"))
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)
LIMIT = 40000  # keeps the check short; truncation is reported, never hidden

def fetch(target, field, since, marker):
    query = {"bool": {"filter": [{"range": {field: {"gte": since}}}]}}
    if marker:
        query["bool"]["must"] = [{"query_string": {"query": f"*{marker}*", "analyze_wildcard": True, "lenient": True}}]
    after, seen = None, 0
    while seen < LIMIT:
        body = {"size": 2000, "query": query, "sort": [{field: "desc"}, {"_doc": "asc"}], "track_total_hits": after is None}
        if after:
            body["search_after"] = after
        page = scanner.post(target + "/_search?ignore_unavailable=true", body)
        if page.get("timed_out") or page["_shards"]["failed"]:
            raise RuntimeError("incomplete search result")
        hits = page["hits"]["hits"]
        if after is None:
            print(f"{target}: {page['hits']['total']['value']} matching documents" + (f" (checking newest {LIMIT})" if page["hits"]["total"]["value"] > LIMIT else ""))
        if not hits:
            return
        for hit in hits:
            seen += 1
            yield hit
        after = hits[-1]["sort"]

def dig(source, path):
    if path in source:
        return source[path]
    for part in path.split("."):
        source = source.get(part) if isinstance(source, dict) else None
    return source

def without_rule_text(source):
    """Rule titles and static rule settings contain the public project name; scan the event data only."""
    title = str(dig(source, "kibana.alert.rule.name"))
    return {k: v.replace(title, "") if isinstance(v, str) else v
            for k, v in source.items() if not k.startswith("kibana.alert.rule.")}

def main():
    since, marker = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else None)
    scanner.load_identities()
    kinds, leaks, newest = collections.Counter(), collections.Counter(), {}
    for target, field in (("logs-*,metrics-*", "@timestamp"), (".internal.alerts-security.alerts-*", "kibana.alert.rule.execution.timestamp")):
        for hit in fetch(target, field, since, marker):
            source = hit["_source"]
            if target.startswith(".internal"):
                label = ("ALERT", str(dig(source, "kibana.alert.rule.name")), "")
            else:
                label = (str(dig(source, "host.name")), str(dig(source, "data_stream.dataset")), str(dig(source, "event.code") or ""))
            kinds[label] += 1
            newest.setdefault(label, dig(source, "@timestamp"))
            found = set()
            scanner.walk(without_rule_text(source) if label[0] == "ALERT" else source, "", found)
            for kind, path in found:
                if kind in scanner.LEAKS:
                    leaks[(kind, label[0], label[1], path)] += 1
    for label, count in sorted(kinds.items()):
        print("\t".join(label), count, newest[label], sep="\t")
    print("LEAKS:", sum(leaks.values()))
    for key, count in leaks.most_common(40):
        print("  " + "\t".join(key), count, sep="\t")
    if not kinds:
        print("no matching documents: nothing was validated")
        return 2
    return 1 if leaks else 0

raise SystemExit(main())
