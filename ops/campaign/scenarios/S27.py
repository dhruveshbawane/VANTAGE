#!/usr/bin/env python3
"""Scenario S27: harmless text that public signatures know. Runs on the SIEM, without special rights; target: the SSH port of the Ubuntu endpoint.
The text is ordinary output of system commands, as it would leave a machine after a break-in: the answer of "id", the start lines of PowerShell and
Windows Script Host, a WMI prompt, a service list. It is no command and no exploit. The SSH server refuses the line as an invalid greeting and closes.
Six public signatures match: 2100498, 2019284, 2020084, 2020085, 2020086 and 2020088.
Contract: docs/event-script-interface.md. Prints SCENARIO-RESULT. usage: S27.py --run-id ID --targets IP [--cleanup]"""
import pathlib
import socket
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import network_test as net

TEXT = ("detection-test uid=0(root) gid=0(root) groups=0(root)",
        "Windows PowerShell Copyright (C) Microsoft Corporation",
        "Windows Script Host Version 5.812 Copyright (C) Microsoft Corporation",
        "wmic:root\\cli>",
        "SERVICE_NAME: detection-test TYPE : 10 SERVICE_EXIT_CODE : 0",
        "Windows PowerShell running as user detection-test on detection-test")

options, started, actions = net.options(), net.now(), 0
if not options.cleanup:
    address = net.permitted(options.targets, ["linux"])[0]
    with socket.create_connection((address, 22), 5) as s:
        s.sendall((" ".join(TEXT) + "\r\n").encode("ascii"))
        s.settimeout(3)
        try:
            while s.recv(256):
                pass
        except OSError:
            pass
    actions = 1
    print("one line of text sent to the SSH port")
net.finish("S27", options.run_id, started, actions)
