#!/usr/bin/env python3
"""Count account, group and SID values that are stored without an alias. Read-only; never prints the values.

usage: audit-unmapped-identities.py [SINCE]      SINCE is an Elasticsearch date (default now-24h)
Exit 0: nothing needs review. 1: values need review. 2: the check failed.
Review the listed fields privately in Kibana, then register accounts with register-anonymization-identity.py.
"""
import importlib.util
import pathlib
import re
import sys

NAMES = ("user.name", "user.target.name", "related.user", "winlog.event_data.TargetUserName", "winlog.event_data.SubjectUserName",
         "winlog.event_data.ServiceName", "host.name", "winlog.computer_name", "winlog.event_data.WorkstationName", "source.domain")
SIDS = ("user.id", "user.target.id", "group.id", "winlog.event_data.TargetUserSid", "winlog.event_data.SubjectUserSid",
        "winlog.event_data.TargetSid", "winlog.event_data.MemberSid", "winlog.user.identifier")
# Names that are the same on every Windows or Linux system.
KNOWN = re.compile(r"-|(nt authority\\|nt service\\|builtin\\)?(system|local service|network service|anonymous logon|localsystem)|nt (service|authority)\\.*"
                   r"|(window manager\\)?dwm-\d+|(font driver host\\)?umfd-\d+|administrators?|guests?|users|none|krbtgt|defaultaccount|wdagutilityaccount"
                   r"|domain (admins|users|guests|computers|controllers)|enterprise admins|schema admins|backup operators|account operators|remote desktop users"
                   r"|root|root\(uid=0\)|daemon|nobody|syslog|messagebus|sshd|www-data|systemd-[a-z-]+|_[a-z]+|polkitd|uuidd|tcpdump", re.I)

spec = importlib.util.spec_from_file_location("scanner", pathlib.Path(__file__).with_name("scan-public-evidence.py"))
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)

def main():
    since = sys.argv[1] if len(sys.argv) > 1 else "now-24h"
    live = scanner.curl("'https://localhost:9200/_ingest/pipeline/vantage-public-anonymization'")
    params = live["vantage-public-anonymization"]["processors"][0]["script"]["params"]
    aliases = {a.lower() for a in [*params["identities"].values(), *params["sids"].values()]}
    alias = re.compile(r"(?<![a-z0-9])(?:" + "|".join(re.escape(a) for a in sorted(aliases, key=len, reverse=True)) + r")(?![a-z0-9])", re.I)
    review = 0
    for field in NAMES + SIDS:
        page = scanner.post("logs-*/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": since}}}, "aggs": {
            "v": {"terms": {"field": field, "size": 5000}, "aggs": {"d": {"terms": {"field": "data_stream.dataset", "size": 3}}}}}})
        values, documents, datasets = 0, 0, set()
        for bucket in page.get("aggregations", {}).get("v", {}).get("buckets", []):
            text = str(bucket["key"]).strip()
            if field in SIDS:
                readable = scanner.DOMAIN_SID.fullmatch(text) is not None
            else:
                readable = not (alias.search(text) or KNOWN.fullmatch(text) or text.isdigit())
            if readable:
                values += 1
                documents += bucket["doc_count"]
                datasets |= {d["key"] for d in bucket["d"]["buckets"]}
        if values:
            review += values
            print(f"{field}\t{values} values\t{documents} events\t{', '.join(sorted(datasets))}")
    masked = scanner.post("logs-*,metrics-*/_count", {"query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": since}}}, {"bool": {"should": [
        {"terms": {f: ["203.0.113.254", "2001:db8::ffff:ffff"]}} for f in ("host.ip", "source.ip", "destination.ip", "client.ip", "related.ip")]}}]}}})["count"]
    print(f"events with an unregistered private address (masked): {masked}")
    review += masked > 0
    print(f"values to review since {since}: {review}")
    return 1 if review else 0

try:
    code = main()
except Exception as error:
    print(f"audit failed: {error}", file=sys.stderr)
    code = 2
raise SystemExit(code)
