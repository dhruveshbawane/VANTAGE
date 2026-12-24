#!/usr/bin/env python3
"""Keep the list of machines that may scan the lab, each for a limited time, and publish it to the ingest hook of the network IDS.

usage: authorised-scanners.py                          show the list (without addresses) and whether the live hook equals it
       authorised-scanners.py --add PRIVATE_IP HOURS   authorise a scanner from now on, for at most 72 hours
       authorised-scanners.py --remove PRIVATE_IP
       authorised-scanners.py --publish                write the hook again

Events of an authorised scanner get the tag "authorised-scanner". The scan rules skip them; one rule of low severity records them.
After the time is over, the same machine counts as unauthorised again. The list is private: secrets/authorised-scanners.json
"""
import datetime
import importlib.util
import ipaddress
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
STORE = ROOT / "secrets/authorised-scanners.json"
HOOK = "logs-suricata.integration@custom"
SOURCE = """
if (ctx.source?.ip == null || ctx['@timestamp'] == null) return;
def time = ZonedDateTime.parse(ctx['@timestamp'].toString());
for (def s : params.scanners) {
  if (s.ip == ctx.source.ip && !time.isBefore(ZonedDateTime.parse(s.from)) && time.isBefore(ZonedDateTime.parse(s.until))) {
    if (ctx.tags == null) ctx.tags = [];
    if (!ctx.tags.contains('authorised-scanner')) ctx.tags.add('authorised-scanner');
    return;
  }
}"""

def hook(scanners):
    # The anonymisation comes last and is the only step that may not fail silently. A failed tag means "not authorised".
    return {"description": "VANTAGE custom Fleet extension for the network IDS; ends with the shared anonymization pipeline.", "processors": [
        {"remove": {"field": "network.community_id", "ignore_missing": True}},
        {"network_direction": {"internal_networks": ["private"], "ignore_missing": True, "ignore_failure": True}},
        {"script": {"source": SOURCE.strip(), "params": {"scanners": scanners}, "ignore_failure": True}},
        {"pipeline": {"name": "vantage-public-anonymization"}}]}

def elastic(method, path, body=None):
    command = ["docker", "exec", "-i", "vantage-elasticsearch-1", "bash", "-c", 'curl -sS --fail-with-body --cacert config/certs/ca.crt -K <(printf "user=elastic:%s" "$ELASTIC_PASSWORD") '
               '-H "Content-Type: application/json" -X "$1" ${3:+--data-binary @-} "https://localhost:9200/$2"', "_", method, path] + (["body"] if body else [])
    done = subprocess.run(command, input=json.dumps(body or {}), capture_output=True, text=True)
    if done.returncode:
        raise SystemExit("Elasticsearch refused the request; the live hook is unchanged")
    return json.loads(done.stdout)

def main():
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    text = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
    scanners = json.loads(STORE.read_text()) if STORE.exists() else []
    arguments = sys.argv[1:]
    if arguments:
        action, values = arguments[0], arguments[1:]
        if (action, len(values)) not in (("--add", 2), ("--remove", 1), ("--publish", 0)):
            raise SystemExit(__doc__)
        if values:
            address = ipaddress.ip_address(values[0])
            if not address.is_private or address.is_loopback:
                raise SystemExit("the scanner must have a private lab address")
            scanners = [s for s in scanners if s["ip"] != str(address)]
        if action == "--add":
            hours = float(values[1])
            if not 0 < hours <= 72:
                raise SystemExit("HOURS must be between 0 and 72")
            scanners.append({"ip": str(address), "from": text(now), "until": text(now + datetime.timedelta(hours=hours))})
        elastic("PUT", f"_ingest/pipeline/{HOOK}", hook(scanners))
        descriptor = os.open(str(STORE) + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(descriptor, "w") as file:
            json.dump(scanners, file, indent=1)
        os.replace(str(STORE) + ".new", STORE)
    live = elastic("GET", f"_ingest/pipeline/{HOOK}")[HOOK]["processors"]
    for number, s in enumerate(scanners, 1):
        print(f"scanner {number}: {'authorised' if s['from'] <= text(now) < s['until'] else 'expired'}, until {s['until']}")
    same = live == hook(scanners)["processors"]
    print(f"{len(scanners)} scanners in the list; live hook: {'same' if same else 'DIFFERENT, run --publish'}")
    raise SystemExit(0 if same else 1)

if __name__ == "__main__":
    main()
