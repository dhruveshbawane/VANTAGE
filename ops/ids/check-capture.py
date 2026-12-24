#!/usr/bin/env python3
"""Prove that Suricata captures and records packets: open one TCP connection to a lab machine and look for exactly this connection in eve.json.

usage: sudo check-capture.py EVE INTERFACE KNOWN_HOSTS [SECONDS]      KNOWN_HOSTS: addresses separated by commas; SECONDS: longest wait, default 180
A quiet network proves nothing: Suricata writes a connection record when the connection is over, and keeps a UDP exchange open for five minutes.
The connection goes to port 9, which normally is closed. A refusal is enough; nothing is sent.
"""
import json
import pathlib
import socket
import subprocess
import sys
import time

PORT = 9

def own_address(interface):
    out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", interface], capture_output=True, text=True).stdout.splitlines()
    return {line.split()[3].split("/")[0] for line in out}

def probe(address, source=""):
    """(source port, answered). A refused connection is an answer."""
    with socket.socket() as s:
        s.settimeout(3)
        s.bind((source, 0))
        return s.getsockname()[1], s.connect_ex((address, PORT)) in (0, 111)

def recorded(eve, start, sent):
    """The record of one of our own connections, written after START."""
    if not eve.exists():
        return None
    with open(eve, "rb") as file:
        file.seek(start if eve.stat().st_size >= start else 0)
        for line in file:
            try:
                r = json.loads(line)
            except ValueError:                                         # the last line may still be growing
                continue
            if r.get("event_type") == "flow" and (r.get("dest_ip"), r.get("dest_port"), r.get("src_port")) in sent:
                return r
    return None

def main():
    if len(sys.argv) not in (4, 5):
        raise SystemExit(__doc__)
    eve, interface = pathlib.Path(sys.argv[1]), sys.argv[2]
    own = own_address(interface)
    hosts = [h for h in sys.argv[3].split(",") if h not in own]
    limit = int(sys.argv[4]) if len(sys.argv) == 5 else 180
    if not own or not hosts:
        raise SystemExit("FAILURE: the interface has no address, or there is no other known machine")
    start, begin, sent, again = eve.stat().st_size if eve.exists() else 0, time.monotonic(), set(), 0
    while time.monotonic() - begin < limit:
        if time.monotonic() >= again:                                  # Suricata may still be loading its signatures
            for host in hosts:
                port, answered = probe(host, sorted(own)[0])
                sent.add((host, PORT, port))
                if answered:
                    break
            again = time.monotonic() + 30
        found = recorded(eve, start, sent)
        if found:
            if found.get("in_iface") != interface:
                raise SystemExit(f"FAILURE: the record comes from the interface {found.get('in_iface')}, not from {interface}")
            print(f"capture proven: own test connection recorded on {interface} after {time.monotonic() - begin:.0f} seconds")
            return
        time.sleep(2)
    raise SystemExit(f"FAILURE: {len(sent)} test connections were sent, none was recorded within {limit} seconds")

if __name__ == "__main__":
    main()
