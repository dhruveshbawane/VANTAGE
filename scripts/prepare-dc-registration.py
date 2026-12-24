#!/usr/bin/env python3
"""Prepare the anonymisation of a new domain controller from the files written by Get-VantageDCInventory.ps1.

usage: prepare-dc-registration.py FOLDER              check only, change nothing
       prepare-dc-registration.py FOLDER --register   add the addresses and accounts to the private registry

FOLDER holds addresses.csv and accounts.csv. Addresses, names and aliases are never printed.
The live pipeline is only simulated here. It changes when you run deploy-anonymization-pipeline.py afterwards.
Exit 0: ready for the next step. 1: something must be fixed first.
"""
import csv
import ipaddress
import pathlib
import subprocess
import sys

SCRIPTS = pathlib.Path(__file__).resolve().parent

def tool(name, *arguments):
    done = subprocess.run([sys.executable, str(SCRIPTS / name), *arguments], capture_output=True, text=True)
    return done.returncode, (done.stdout + done.stderr).strip()

def read_addresses(path):
    with open(path, encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if not rows or "IPAddress" not in rows[0]:
        raise SystemExit("addresses.csv needs the column IPAddress and at least one row")
    found = {"private": [], "loopback": [], "public": []}
    for number, row in enumerate(rows, 2):
        try:
            address = ipaddress.ip_address((row["IPAddress"] or "").strip().split("%", 1)[0])
        except ValueError:
            raise SystemExit(f"addresses.csv row {number}: not an IP address")
        ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16") if address.version == 4 else ("fc00::/7", "fe80::/10")
        kind = "loopback" if address.is_loopback else "private" if any(address in ipaddress.ip_network(r) for r in ranges) else "public"
        found[kind].append(str(address))
    return {kind: sorted(set(values)) for kind, values in found.items()}

def main():
    arguments = [a for a in sys.argv[1:] if a != "--register"]
    register = "--register" in sys.argv[1:]
    if len(arguments) != 1 or arguments[0].startswith("-"):
        raise SystemExit(__doc__)
    folder = pathlib.Path(arguments[0])
    addresses, accounts = read_addresses(folder / "addresses.csv"), folder / "accounts.csv"
    for kind in ("private", "public"):
        print(f"{kind} addresses: IPv4 {sum(':' not in a for a in addresses[kind])}, IPv6 {sum(':' in a for a in addresses[kind])}")
    if addresses["public"]:
        print("STOP: the pipeline does not replace public addresses. An isolated lab machine should have none; check its network first.")
        return 1
    if not addresses["private"]:
        print("STOP: no private address found")
        return 1
    code, output = tool("register-anonymization-identity.py", "--check", str(accounts))
    print("accounts (check):", output)
    if code:
        return 1
    if register:
        for address in addresses["private"]:
            code, _ = tool("register-anonymization-ip.py", "--quiet", address)
            if code:
                print("STOP: an address could not be registered")
                return 1
        code, output = tool("register-anonymization-identity.py", str(accounts))
        print("accounts (saved):", output)
        if code:
            return 1
    states = [tool("register-anonymization-ip.py", "--check", a)[0] for a in addresses["private"]]
    print(f"registered addresses: {states.count(0)} of {len(states)}")
    if any(states):
        print("next: run again with --register")
        return 0 if not register and set(states) <= {0, 1} else 1
    code, output = tool("deploy-anonymization-pipeline.py", "--check")
    print(output)
    if code == 0:
        print("next: deploy-anonymization-pipeline.py (publishes)" if register else "next: run again with --register, then deploy-anonymization-pipeline.py")
    return 1 if code else 0

raise SystemExit(main())
