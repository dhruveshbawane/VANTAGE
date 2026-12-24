"""Shared by the network tests S25 to S28: options, permitted targets, final line. A target must be a machine of secrets/campaign.yaml, in the lab network, reached directly through the lab adapter."""
import argparse
import datetime
import ipaddress
import json
import pathlib
import re
import subprocess

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def stop(text):
    raise SystemExit(f"FAILURE: {text}; nothing was sent")

def options():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--targets", default="")
    parser.add_argument("--cleanup", action="store_true")
    found = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9-]{4,60}", found.run_id):
        stop("the run ID is not valid")
    return found

def configuration():
    try:
        return yaml.safe_load((ROOT / "secrets/campaign.yaml").read_text())
    except (OSError, yaml.YAMLError) as error:
        stop(f"secrets/campaign.yaml cannot be used ({type(error).__name__})")

def permitted(given, names):
    """The addresses of exactly these machines, in this order; anything else is refused."""
    config = configuration()
    try:
        wanted, network = [config["machines"][n]["address"] for n in names], ipaddress.ip_network(config["siem"]["network"])
        if given.split(",") != wanted or not all(ipaddress.ip_address(a) in network and ipaddress.ip_address(a).is_private for a in wanted):
            stop("the targets are not the machines that this test may contact")
    except (KeyError, TypeError, ValueError) as error:
        stop(f"the targets cannot be checked ({type(error).__name__})")
    for address in wanted:
        route = f" {subprocess.run(['ip', '-4', 'route', 'get', address], capture_output=True, text=True).stdout} "
        if " via " in route or f" dev {config['siem']['interface']} " not in route:
            stop("a target is not reached directly through the lab adapter")
    return wanted

def finish(number, run, started, actions):
    print("SCENARIO-RESULT " + json.dumps({"scenario": number, "run": run, "started": started, "ended": now(), "actions": actions, "cleanup": "done"}))
