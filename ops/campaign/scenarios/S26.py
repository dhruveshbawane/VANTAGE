#!/usr/bin/env python3
"""Scenario S26: one SMB greeting that offers only version 1, sent to the file sharing port of Windows 10. Runs on the SIEM, without special rights.
It is the first message of the protocol (Negotiate, dialect "NT LM 0.12"). No session, no login, no share, no exploit; Windows refuses version 1.
Contract: docs/event-script-interface.md. Prints SCENARIO-RESULT. usage: S26.py --run-id ID --targets IP [--cleanup]"""
import pathlib
import socket
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import network_test as net

HEADER = b"\xffSMB\x72" + bytes(4) + b"\x18\x01\x28" + bytes(12) + b"\xff\xff" + bytes(2) + b"\xff\xff" + bytes(2)      # 32 bytes
DIALECT = b"\x02NT LM 0.12\x00"
MESSAGE = HEADER + b"\x00" + len(DIALECT).to_bytes(2, "little") + DIALECT

options, started, actions = net.options(), net.now(), 0
if not options.cleanup:
    address = net.permitted(options.targets, ["win10"])[0]
    with socket.create_connection((address, 445), 5) as s:
        s.sendall(len(MESSAGE).to_bytes(4, "big") + MESSAGE)
        s.settimeout(3)
        try:
            answer = len(s.recv(256))
        except OSError:
            answer = 0
    actions = 1
    print(f"one SMB version 1 greeting sent, {answer} bytes answered")
net.finish("S26", options.run_id, started, actions)
