#!/usr/bin/env python3
"""Report the health of the VANTAGE services. Read-only; prints no secrets, addresses or event content.

usage: vantage-health-report.py [--json]
Exit 0: all good. 1: at least one warning. 2: a check could not run.
Called every 15 minutes by vantage-host-health. Problems only: journalctl -u vantage-host-health -p warning
"""
import concurrent.futures
import datetime
import json
import os
import pathlib
import subprocess
import sys
import time

CONTAINERS = ("vantage-elasticsearch-1", "vantage-kibana-1", "vantage-fleet-server", "vantage-logstash")
WITH_HEALTH_CHECK = {"vantage-elasticsearch-1", "vantage-kibana-1", "vantage-logstash"}
WINDOW = "16m"  # a little more than the timer interval, so that no reject falls between two runs
TIMEOUT = 25

def run(*command, body=None):
    done = subprocess.run(command, input=body, capture_output=True, timeout=TIMEOUT)
    if done.returncode:
        raise RuntimeError(f"{command[0]} {command[1]} failed")
    return done.stdout.decode(errors="replace")

def elastic(path, body=None):
    script = 'curl -sS --fail --max-time 20 --cacert config/certs/ca.crt -K <(printf "user=elastic:%s" "$ELASTIC_PASSWORD") ${2:+-H "Content-Type: application/json" --data-binary @-} "https://localhost:9200/$1"'
    return json.loads(run("docker", "exec", "-i", "vantage-elasticsearch-1", "bash", "-c", script, "_", path, *(["body"] if body else []), body=json.dumps(body).encode() if body else b""))

def percent(text):
    return float(text.rstrip("%"))

def host():
    memory = {k: int(v.split()[0]) for k, v in (l.split(":") for l in pathlib.Path("/proc/meminfo").read_text().splitlines())}
    disk = int(run("df", "--output=pcent", "/").split()[-1].rstrip("%"))
    free, swap = 100 * memory["MemAvailable"] // memory["MemTotal"], 100 * (memory["SwapTotal"] - memory["SwapFree"]) // max(memory["SwapTotal"], 1)
    yield disk < 80, f"root disk {disk}% used"
    yield free >= 15, f"memory {free}% available"
    yield swap < 80, f"swap {swap}% used"

def containers():
    for name in CONTAINERS:
        state = json.loads(run("docker", "inspect", "--format", "{{json .}}", name))
        health = (state["State"].get("Health") or {}).get("Status", "no health check")
        good = state["State"]["Status"] == "running" and (health == "healthy" if name in WITH_HEALTH_CHECK else True)
        yield good and not state["State"].get("OOMKilled"), f"{name} {state['State']['Status']}, {health}"
        open_ports = [p for p, binds in (state["NetworkSettings"]["Ports"] or {}).items() for b in binds or [] if b["HostIp"] in ("0.0.0.0", "::", "")]
        yield not open_ports, f"{name} listens on named addresses only" if not open_ports else f"{name} IS PUBLISHED ON EVERY INTERFACE: {', '.join(open_ports)}"

def container_memory():
    for line in run("docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemPerc}}", *CONTAINERS).splitlines():
        name, used = line.split()
        yield percent(used) < 92, f"{name} uses {used} of its memory limit"

def cluster():
    status = elastic("_cluster/health")
    # One node cannot hold replicas, so yellow is normal here; red means a missing primary.
    yield status["status"] != "red", f"cluster {status['status']}, {status['active_primary_shards']} primaries active"

def logstash():
    def ask():
        stats = json.loads(run("docker", "exec", "vantage-logstash", "curl", "-sS", "--fail", "--max-time", "10", "http://localhost:9600/_node/stats"))
        old = stats["jvm"]["gc"]["collectors"]["old"]
        return stats["pipelines"]["main"]["events"], stats["jvm"]["mem"]["heap_used_percent"], old["collection_count"], old["collection_time_in_millis"] / stats["jvm"]["uptime_in_millis"]
    events, heap, count, share = ask()
    if heap >= 90:                                                     # normal shortly before a collection; a problem only if collections no longer help
        time.sleep(10)
        events, heap, later, share = ask()
        yield later == count or heap < 90, f"Logstash heap {heap}% used" + (" although memory was just collected" if later != count and heap >= 90 else "")
    yield share < 0.05, f"Logstash spent {100 * share:.1f}% of its time on full memory collections"
    yield True, f"Logstash {events['in']} events in, {events['out']} out since it started"

def rejects():
    logs = subprocess.run(["docker", "logs", "--since", WINDOW, "vantage-logstash"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=TIMEOUT, check=True).stdout.decode(errors="replace")
    refused = sum("Could not index event" in line for line in logs.splitlines())
    yield refused == 0, f"{refused} events rejected in {WINDOW}" + (" (reasons: scripts/check-pipeline-rejects.py)" if refused else "")

def ingestion():
    page = elastic("logs-*,metrics-*/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
                   "aggs": {"h": {"terms": {"field": "host.name", "size": 20}, "aggs": {"last": {"max": {"field": "@timestamp"}}}}}})
    now = datetime.datetime.now(datetime.timezone.utc).timestamp()
    ages = {b["key"]: int((now - b["last"]["value"] / 1000) // 60) for b in page["aggregations"]["h"]["buckets"]}
    yield any(a <= 10 for a in ages.values()), "events are arriving" if ages else "no events in 24 hours"
    for name, age in sorted(ages.items()):
        # A lab machine that is switched off is normal, so this line informs and does not warn.
        yield True, f"{name} last event {age} min ago" + (" (switched off or not sending)" if age > 30 else "")

def snapshot():
    policies = elastic("_slm/policy")
    ages = [(datetime.datetime.now(datetime.timezone.utc).timestamp() - p["last_success"]["time"] / 1000) / 3600 for p in policies.values() if p.get("last_success")]
    yield bool(ages) and min(ages) < 50, f"last local snapshot {min(ages):.0f} h ago (same disk: not disaster recovery)" if ages else "no scheduled snapshot has succeeded"

def firewall():
    # The hook is specific to one network and not part of this repository; see docs/configuration.md.
    unit = pathlib.Path("/etc/systemd/system/docker.service.d/10-vantage-docker-user.conf")
    hook = pathlib.Path("/usr/local/sbin/vantage-docker-user-rules")
    yield unit.is_file() and str(hook) in unit.read_text(), "firewall hook is wired into the Docker start"
    installed = hook.stat() if hook.exists() else None
    safe = installed is not None and installed.st_uid == 0 and not installed.st_mode & 0o022
    yield safe, "firewall hook is installed, owned by root and not writable by others"

CHECKS = (host, containers, container_memory, cluster, logstash, rejects, ingestion, snapshot, firewall)

def collect(check):
    try:
        return [("ok" if good else "WARNING", text) for good, text in check()]
    except Exception as error:
        # Only the check and error type: messages could contain paths or addresses.
        return [("CHECK FAILED", f"{check.__name__}: {type(error).__name__}")]

def main():
    with concurrent.futures.ThreadPoolExecutor(len(CHECKS)) as pool:
        lines = [line for found in pool.map(collect, CHECKS) for line in found]
    if "--json" in sys.argv[1:]:
        print(json.dumps([{"status": s, "text": t} for s, t in lines], indent=1))
    else:
        for status, text in lines:
            # Under systemd, the <4> prefix gives the line the journal priority "warning".
            print(f"{'<4>' if status != 'ok' and 'JOURNAL_STREAM' in os.environ else ''}{status}: {text}")
    states = {s for s, _ in lines}
    return 2 if "CHECK FAILED" in states else 1 if "WARNING" in states else 0

if __name__ == "__main__":
    raise SystemExit(main())
