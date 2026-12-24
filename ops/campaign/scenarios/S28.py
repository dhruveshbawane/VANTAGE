#!/usr/bin/env python3
"""Scenario S28: a slow port scan by an authorised scanner. Runs on the SIEM, without special rights; target: the Ubuntu endpoint only.
Authorises the SIEM as a scanner, makes one connection attempt per second to 45 closed ports, waits until the events are stored, and removes the
authorisation, also after an error. No data, no login.
Contract: docs/event-script-interface.md. Prints SCENARIO-RESULT. usage: S28.py --run-id ID --targets IP [--cleanup]"""
import pathlib
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import network_test as net

PORTS = range(20101, 20146)      # the signature counts 20 attempts in fixed windows of 60 seconds; 45 reach that wherever a window begins
STORED = 90                      # seconds until the events are stored; the tag is set when they are stored

def authorise(*what):
    done = subprocess.run([sys.executable, str(net.ROOT / "scripts/authorised-scanners.py"), *what], capture_output=True, text=True)
    if done.returncode:
        raise SystemExit("FAILURE: the list of authorised scanners could not be changed")

options, started, actions = net.options(), net.now(), 0
siem = net.configuration()["siem"]["address"]
if options.cleanup:
    authorise("--remove", siem)
else:
    address, reached = net.permitted(options.targets, ["linux"])[0], 0
    try:
        authorise("--add", siem, "0.25")
        for port in PORTS:
            with socket.socket() as s:
                s.settimeout(0.5)
                reached += s.connect_ex((address, port)) in (0, 111)
            time.sleep(1)
        time.sleep(STORED)
    finally:
        authorise("--remove", siem)
    if not reached:
        raise SystemExit("FAILURE: the endpoint answered on no port")
    actions = 1
    print(f"{len(PORTS)} connection attempts sent, {reached} answered; the authorisation is removed")
net.finish("S28", options.run_id, started, actions)
