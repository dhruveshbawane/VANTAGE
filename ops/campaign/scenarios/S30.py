#!/usr/bin/env python3
"""Scenario S30: six failed network logons to Windows 10. Runs on the SIEM, without special rights.
Starts ops/validation/detection/failed-network-logon-test.py: SMB logons with an account that does not exist and random proofs. No password, no lockout.
Contract: docs/event-script-interface.md. Prints SCENARIO-RESULT. usage: S30.py --run-id ID --targets IP [--cleanup]"""
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import network_test as net

options, started, actions = net.options(), net.now(), 0
if not options.cleanup:
    target = net.permitted(options.targets, ["win10"])[0]
    test = net.ROOT / "ops/validation/detection/failed-network-logon-test.py"
    done = subprocess.run([sys.executable, str(test), target], capture_output=True, text=True, timeout=120)
    actions = done.stdout.count("logon failure, as expected")
    if done.returncode or actions != 6:
        raise SystemExit(f"FAILURE: {actions} of 6 logons were refused as expected (code {done.returncode}): {(done.stdout + done.stderr)[-300:].strip()}")
    print("6 network logons refused, as expected")
net.finish("S30", options.run_id, started, actions)
