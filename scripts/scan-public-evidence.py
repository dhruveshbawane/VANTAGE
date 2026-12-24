#!/usr/bin/env python3
"""Recursively scan every sanitised public evidence document and prove coverage.

Exit 0: all documents scanned, no leaks. 1: leaks found. 2: scan incomplete or failed.
Never prints matched values. Finding references (index, id, field, type) are stored privately.
"""
import collections
import functools
import ipaddress
import json
import math
import multiprocessing
import os
import pathlib
import re
import subprocess
import sys
import time

PREFIX = "vantage-public-evidence-"
EXPECTED_INDICES = 23
PAGE = 5000
SLICE_DOCS = 120000
WORKERS = max(1, min(4, (os.cpu_count() or 2) - 1))
ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = pathlib.Path(os.environ.get("VANTAGE_SECRETS_DIR", ROOT / "secrets")) / "ip-anonymization-registry.json"
BACKUPS = ROOT / "backups"
IPV4 = re.compile(r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")
IP6_TOKEN = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:]{2,39}(?![0-9A-Fa-f:])")
SECRET_KEYS = ("password", "passwd", "secret", "token", "api_key", "api-key", "apikey")
# key=value, key: value, --key value, and quoted JSON/PowerShell forms.
SECRET_TEXT = re.compile(
    r"(?<![A-Za-z0-9_.])(?:password|passwd|pwd|api[_-]?key|secret|token)"
    r"(?:[\"']?\s*[:=]\s*[\"']?|\s+)(?!\[REDACTED\])([^\s,;\"'=:][^\s,;\"']*)", re.I)
CREDENTIAL = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY|\bBearer\s+[A-Za-z0-9._~+/=-]{16,}|\bApiKey\s+[A-Za-z0-9+/=]{16,}"
    r"|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|://[^/\s:@]+:(?!\[REDACTED\])[^/\s:@]+@", re.I)
DOMAIN_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+")
MAC = re.compile(r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])")
V4_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")]
V6_NETS = [ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10")]
LEAKS = ("private_ipv4", "private_ipv6", "malformed_legacy_ipv6", "registered_original_ip",
         "identity_token", "identity_embedded", "mapped_sid",
         "secret_field", "secret_text", "credential_pattern")
# Reported for a policy decision; outside the current anonymisation policy, so not failures.
INFORMATIONAL = ("unmapped_domain_sid", "mac_address")
IDENTITY = {}

def curl(args, body=None):
    command = ["docker", "exec"] + (["-i"] if body is not None else []) + [
        "vantage-elasticsearch-1", "bash", "-c",
        'curl -sS --fail-with-body --cacert config/certs/ca.crt -u "elastic:$ELASTIC_PASSWORD" ' + args]
    proc = subprocess.run(command, input=None if body is None else json.dumps(body).encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode:
        raise RuntimeError("Elasticsearch request failed: " + proc.stderr.decode(errors="replace")[:300])
    reply = json.loads(proc.stdout)
    if "error" in reply:
        raise RuntimeError("Elasticsearch returned an error: " + str(reply["error"].get("type")))
    return reply

def post(path, body, method="POST"):
    return curl(f"-X {method} -H 'Content-Type: application/json' --data-binary @- 'https://localhost:9200/{path}'", body)

def load_identities():
    live = curl("'https://localhost:9200/_ingest/pipeline/vantage-public-anonymization'")
    params = live["vantage-public-anonymization"]["processors"][0]["script"]["params"]
    names = sorted((n.lower() for n in params["identities"]), key=len, reverse=True)
    registry = json.load(open(REGISTRY, encoding="utf-8"))
    def pattern(name):  # a trailing * stands for digits, as in the pipeline
        return re.escape(name[:-1]) + r"\d+" if name.endswith("*") else re.escape(name)
    alternatives = "|".join(map(pattern, names))
    embedded = "|".join(pattern(n) for n in names if n != "vantage")  # project name itself is public
    IDENTITY.update(
        token=re.compile(r"(?<![A-Za-z0-9_.-])(?:" + alternatives + r")(?![A-Za-z0-9_.-])", re.I),
        embedded=re.compile(embedded, re.I),
        sids=set(params["sids"]),
        ips={ipaddress.ip_address(a) for f in ("ipv4", "ipv6") for a in registry[f]})

@functools.lru_cache(maxsize=200000)
def scan_text(text):
    found = set()
    if "." in text:
        for token in IPV4.findall(text):
            octets = [int(p) for p in token.split(".")]
            if max(octets) > 255:
                continue
            address = ipaddress.ip_address(".".join(map(str, octets)))
            if any(address in n for n in V4_NETS):
                found.add("private_ipv4")
            if address in IDENTITY["ips"]:
                found.add("registered_original_ip")
    if ":" in text:
        for token in IP6_TOKEN.findall(text):
            if ":" not in token:
                continue
            try:
                address = ipaddress.IPv6Address(token)
            except ValueError:
                tail = token.lower().removeprefix("2001:db8::")
                if tail != token.lower() and len(tail) > 4 and ":" not in tail:
                    found.add("malformed_legacy_ipv6")
                continue
            if any(address in n for n in V6_NETS):
                found.add("private_ipv6")
            if address in IDENTITY["ips"]:
                found.add("registered_original_ip")
    if IDENTITY["token"].search(text):
        found.add("identity_token")
    elif IDENTITY["embedded"].search(text):
        found.add("identity_embedded")
    for sid in DOMAIN_SID.findall(text):
        found.add("mapped_sid" if sid in IDENTITY["sids"] else "unmapped_domain_sid")
    if SECRET_TEXT.search(text):
        found.add("secret_text")
    if CREDENTIAL.search(text):
        found.add("credential_pattern")
    if MAC.search(text):
        found.add("mac_address")
    return frozenset(found)

def walk(value, path, found):
    if isinstance(value, str):
        for kind in scan_text(value):
            found.add((kind, path))
    elif isinstance(value, dict):
        for key, child in value.items():
            here = f"{path}.{key}" if path else key
            for kind in scan_text(key):
                found.add((kind, path + ".<key>"))
            if isinstance(child, str) and child not in ("", "[REDACTED]") and any(p in key.lower() for p in SECRET_KEYS):
                found.add(("secret_field", here))
            walk(child, here, found)
    elif isinstance(value, list):
        for child in value:
            walk(child, path, found)

def scan_slice(job):
    index, pit, number, slices = job
    documents, findings, after = 0, [], None
    while True:
        body = {"size": PAGE, "pit": {"id": pit, "keep_alive": "5m"}, "sort": ["_shard_doc"],
                "track_total_hits": False}
        if slices > 1:
            body["slice"] = {"id": number, "max": slices}
        if after:
            body["search_after"] = after
        page = post("_search", body)
        if page.get("timed_out") or page["_shards"]["failed"]:
            raise RuntimeError(f"incomplete page from {index}")
        hits = page["hits"]["hits"]
        if not hits:
            return index, documents, findings
        for hit in hits:
            documents += 1
            found = set()
            walk(hit["_source"], "", found)
            findings.extend((index, hit["_id"], kind, path) for kind, path in found)
        after, pit = hits[-1]["sort"], page.get("pit_id", pit)

def main():
    started = time.time()
    load_identities()
    counts = {n: 0 for n in curl(f"'https://localhost:9200/{PREFIX}*/_settings?filter_path=*.settings.index.uuid'")}
    if len(counts) != EXPECTED_INDICES:
        raise RuntimeError(f"expected {EXPECTED_INDICES} destination indices, found {len(counts)}")
    pits, jobs, scanned, findings = {}, [], collections.Counter(), []
    try:
        for index in counts:
            pits[index] = curl(f"-X POST 'https://localhost:9200/{index}/_pit?keep_alive=5m'")["id"]
            total = post("_search", {"size": 0, "track_total_hits": True, "pit": {"id": pits[index]}})
            counts[index] = total["hits"]["total"]["value"]
            slices = max(1, math.ceil(counts[index] / SLICE_DOCS))
            jobs += [(index, pits[index], n, slices) for n in range(slices)]
        with multiprocessing.get_context("fork").Pool(WORKERS) as pool:
            for index, documents, found in pool.imap_unordered(scan_slice, jobs):
                scanned[index] += documents
                findings += found
    finally:
        for pit in pits.values():
            post("_pit", {"id": pit}, "DELETE")
    unscanned = {i: n - scanned[i] for i, n in counts.items() if n != scanned[i]}
    documents = collections.defaultdict(set)
    fields = collections.Counter()
    for index, doc_id, kind, path in findings:
        documents[kind].add((index, doc_id))
        fields[(kind, index.removeprefix(PREFIX), path)] += 1
    leaks = [f for f in findings if f[2] in LEAKS]
    if leaks:
        grouped = collections.defaultdict(set)
        for index, doc_id, kind, path in leaks:
            grouped[(index, doc_id)].add((kind, path))
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        target = BACKUPS / f"public-evidence-scan-findings-{stamp}.json"
        with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
            json.dump([{"index": i, "id": d, "types": sorted({k for k, _ in v}), "fields": sorted({p for _, p in v})}
                       for (i, d), v in grouped.items()], stream, indent=1)
        print("private finding references:", target)
        for (kind, index, path), n in fields.most_common():
            if kind in LEAKS:
                print(f"  {kind}\t{index}\t{path}\t{n}")
    print(json.dumps({"indices": len(counts), "documents_expected": sum(counts.values()),
                      "documents_scanned": sum(scanned.values()), "unscanned_by_index": unscanned,
                      "documents_with": {k: len(documents[k]) for k in LEAKS},
                      "informational": {k: len(documents[k]) for k in INFORMATIONAL},
                      "seconds": round(time.time() - started)}, indent=2))
    if unscanned:
        return 2
    return 1 if leaks else 0

if __name__ == "__main__":
    try:
        code = main()
    except Exception as error:
        print(f"privacy scan failed: {error}", file=sys.stderr)
        code = 2
    raise SystemExit(code)
