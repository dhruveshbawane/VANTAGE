#!/usr/bin/env python3
"""Scenario S25: one TCP connection to each of four lab machines. Runs on the SIEM, without special rights. No data, no login.
Three Windows machines on port 135, the Ubuntu endpoint on the closed port 20001. The SIEM never uses these ports otherwise.
Contract: docs/event-script-interface.md. Prints SCENARIO-RESULT. usage: S25.py --run-id ID --targets IP,IP,IP,IP [--cleanup]"""
import pathlib
import socket
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import network_test as net

options, started, actions = net.options(), net.now(), 0
if not options.cleanup:
    answered = 0
    for address, port in zip(net.permitted(options.targets, ["dc", "win11", "win10", "linux"]), (135, 135, 135, 20001)):
        with socket.socket() as s:
            s.settimeout(2)
            answered += s.connect_ex((address, port)) in (0, 111)
        time.sleep(1)
    if answered < 4:
        raise SystemExit(f"FAILURE: only {answered} of 4 machines answered; the rule needs four")
    actions = 4
    print("4 machines contacted once each, all answered")
net.finish("S25", options.run_id, started, actions)
