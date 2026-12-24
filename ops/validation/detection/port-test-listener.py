#!/usr/bin/env python3
"""Open 12 harmless listeners for the port-rule test, for up to ten minutes. Run on the Linux lab endpoint.

usage: port-test-listener.py LISTEN_IP CLIENT_IP [--smb]      --smb also opens TCP 445 for the SMB test (needs sudo)
Accepts connections on TCP 8081-8092 from CLIENT_IP only and closes them at once. Sends and stores nothing.
A host firewall may also need a temporary rule; the test procedure shows it.
"""
import ipaddress
import selectors
import socket
import sys
import time

PORTS, SECONDS = list(range(8081, 8093)), 600

def main():
    options = [a for a in sys.argv[1:] if a != "--smb"]
    if len(options) != 2:
        raise SystemExit(__doc__)
    if "--smb" in sys.argv:
        PORTS.append(445)
    listen, client = (ipaddress.IPv4Address(a) for a in options)
    if not (listen.is_private and client.is_private) or listen.is_unspecified:
        raise SystemExit("refusing: use the private lab addresses of the two machines")
    seen, others, selector = set(), set(), selectors.DefaultSelector()
    for port in PORTS:
        server = socket.create_server((str(listen), port))
        server.setblocking(False)
        selector.register(server, selectors.EVENT_READ, port)
    print(f"listening for up to {SECONDS} seconds; start the Windows 11 test now", flush=True)
    end = time.monotonic() + SECONDS
    while time.monotonic() < end and len(seen) < len(PORTS):
        for key, _ in selector.select(timeout=1):
            connection, (address, _) = key.fileobj.accept()
            connection.close()
            if address == str(client):
                seen.add(key.data)
            elif address not in others:
                others.add(address)
                print(f"ignored a connection from {address}; expected {client}", flush=True)
    print(f"ports reached by the client: {len(seen)} of {len(PORTS)}")
    raise SystemExit(0 if len(seen) == len(PORTS) else 1)

main()
