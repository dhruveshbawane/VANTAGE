#!/usr/bin/env python3
"""Scenario S24: slow connection attempts to 32 ports of the Ubuntu endpoint. Runs on the SIEM, without special rights.
Contract: docs/event-script-interface.md. One attempt per second, no data, no login. Every other target is refused.
Two of the ports belong to databases (3306, 5432): public signatures report them. The endpoint has nothing to clean up.
usage: S24.py --run-id ID --targets IP [--cleanup]"""
import argparse
import datetime
import ipaddress
import json
import pathlib
import re
import socket
import subprocess
import time

import yaml

PORTS, PAUSE = [*range(20001, 20031), 3306, 5432], 1.0
now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def stop(text):
    raise SystemExit(f"FAILURE: {text}; nothing was sent")

def allowed(target):
    """Only the Ubuntu endpoint of the private configuration, inside the lab network, directly through the lab adapter."""
    path = pathlib.Path(__file__).resolve().parents[3] / "secrets/campaign.yaml"
    try:
        config = yaml.safe_load(path.read_text())
        linux, siem, address = ipaddress.ip_address(config["machines"]["linux"]["address"]), config["siem"], ipaddress.ip_address(target)
        inside = linux in ipaddress.ip_network(siem["network"]) and linux.is_private
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as error:
        stop(f"the target or secrets/campaign.yaml cannot be used ({type(error).__name__})")
    if address != linux or not inside:
        stop("the target is not the Ubuntu endpoint of the lab network")
    route = f" {subprocess.run(['ip', '-4', 'route', 'get', str(address)], capture_output=True, text=True).stdout} "
    if " via " in route or f" dev {siem['interface']} " not in route:
        stop("the target is not reached directly through the lab adapter")
    return str(address)

parser = argparse.ArgumentParser()
parser.add_argument("--run-id", required=True)
parser.add_argument("--targets", default="")
parser.add_argument("--cleanup", action="store_true")
options = parser.parse_args()
if not re.fullmatch(r"[a-z0-9-]{4,60}", options.run_id):
    stop("the run ID is not valid")
started, actions = now(), 0
if not options.cleanup:
    target, reached = allowed(options.targets), 0
    for port in PORTS:
        with socket.socket() as s:
            s.settimeout(0.5)                                          # shorter than the first repetition of a SYN packet
            reached += s.connect_ex((target, port)) in (0, 111)
        time.sleep(PAUSE)
    if not reached:
        raise SystemExit("FAILURE: the endpoint answered on no port; it is off, or its firewall drops everything")
    actions = 1                                                        # one scan; the rules raise one alert for it, not one per port
    print(f"{len(PORTS)} connection attempts sent, {reached} answered")
print("SCENARIO-RESULT " + json.dumps({"scenario": "S24", "run": options.run_id, "started": started, "ended": now(), "actions": actions, "cleanup": "done"}))
