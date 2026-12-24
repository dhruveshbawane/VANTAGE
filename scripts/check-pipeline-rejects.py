#!/usr/bin/env python3
"""Report events that Elasticsearch refused, by reason and dataset. Read-only; never prints event content.

usage: check-pipeline-rejects.py [SINCE]      SINCE is a docker logs duration, for example 30m (default 1h)
Exit 0: none in the period. 1: rejects found. 2: the check itself failed.
"""
import collections
import importlib.util
import json
import pathlib
import re
import subprocess
import sys

REASONS = (("unregistered private IPv4", "unregistered private IPv4"), ("unregistered private IPv6", "unregistered private IPv6"),
           ("timestamp_error", "timestamp outside the writable time range"), ("mapper_parsing", "field mapping conflict"),
           ("document_parsing", "field mapping conflict"), ("security_exception", "missing write permission"), ("script_exception", "pipeline script error"))

def main():
    since = sys.argv[1] if len(sys.argv) > 1 else "1h"
    if not re.fullmatch(r"\d+[smh]", since):
        raise RuntimeError("SINCE must look like 30m or 2h")
    logs = subprocess.run(["docker", "logs", "--since", since, "vantage-logstash"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True).stdout
    found = collections.Counter()
    for line in logs.decode(errors="replace").splitlines():
        if "Could not index event" not in line:
            continue
        reason = next((label for text, label in REASONS if text in line), "other")
        dataset = re.search(r"\b((?:logs|metrics)-[a-z_]+(?:\.[a-z_]+)*)-default", line)
        found[(reason, dataset[1] if dataset else "unknown dataset")] += 1
    for (reason, dataset), count in found.most_common():
        print(f"{count}\t{reason}\t{dataset}")
    print(f"rejected in the last {since}: {sum(found.values())}")
    spec = importlib.util.spec_from_file_location("scanner", pathlib.Path(__file__).with_name("scan-public-evidence.py"))
    scanner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scanner)
    for node in scanner.curl("'https://localhost:9200/_nodes/stats/ingest?filter_path=nodes.*.ingest.pipelines.vantage-public-anonymization'")["nodes"].values():
        stats = node["ingest"]["pipelines"]["vantage-public-anonymization"]
        print(f"anonymisation pipeline since Elasticsearch started: {stats['count']} processed, {stats['failed']} failed")
    return 1 if found else 0

try:
    code = main()
except Exception as error:
    print(f"check failed: {error}", file=sys.stderr)
    code = 2
raise SystemExit(code)
