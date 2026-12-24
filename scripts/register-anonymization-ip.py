#!/usr/bin/env python3
"""Atomically register a private IP in VANTAGE's private anonymization registry.

usage: register-anonymization-ip.py [--check | --quiet] PRIVATE_IP

Registration reserves a unique documentation address. Run deploy-anonymization-pipeline.py
afterwards to publish the updated registry snapshot to the shared ingest pipeline.
--check changes nothing and reports only whether the address is registered (exit 0 yes, 1 no).
--quiet registers without printing the alias. A Windows zone suffix such as %5 is ignored.
"""
import fcntl
import ipaddress
import json
import os
import sys
import tempfile

ROOT = os.path.join(os.environ.get("VANTAGE_SECRETS_DIR", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "secrets")), "ip-anonymization-registry.json")
LOCK = ROOT + ".lock"

def fail(message):
    print(message, file=sys.stderr)
    raise SystemExit(2)

options = [a for a in sys.argv[1:] if a.startswith("--")]
arguments = [a for a in sys.argv[1:] if not a.startswith("--")]
if len(arguments) != 1 or len(options) > 1 or set(options) - {"--check", "--quiet"}:
    fail("usage: register-anonymization-ip.py [--check | --quiet] PRIVATE_IP")
quiet = "--quiet" in options
try:
    # The zone (the %5 in a Windows address) is local to one machine; the pipeline looks addresses up without it.
    address = ipaddress.ip_address(arguments[0].split("%", 1)[0])
except ValueError as exc:
    fail(f"invalid IP address: {exc}")

if address.version == 4:
    # Deliberately accept only RFC1918 and IPv4 link-local addresses.
    private = (address in ipaddress.ip_network("10.0.0.0/8") or
               address in ipaddress.ip_network("172.16.0.0/12") or
               address in ipaddress.ip_network("192.168.0.0/16") or
               address in ipaddress.ip_network("169.254.0.0/16"))
    pool = [ipaddress.ip_network(x) for x in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    family = "ipv4"
elif address.version == 6:
    private = address in ipaddress.ip_network("fc00::/7") or address in ipaddress.ip_network("fe80::/10")
    pool = [ipaddress.ip_network("2001:db8::/32")]
    family = "ipv6"
else:
    private = False
if not private:
    fail("only RFC1918/link-local IPv4 and ULA/link-local IPv6 addresses can be registered")

if "--check" in options:
    with open(ROOT, encoding="utf-8") as stream:
        known = str(address) in json.load(stream)[family]
    print("registered" if known else "not registered")
    raise SystemExit(0 if known else 1)

os.makedirs(os.path.dirname(ROOT), mode=0o700, exist_ok=True)
os.chmod(os.path.dirname(ROOT), 0o700)
with open(LOCK, "a+") as lock:
    os.chmod(LOCK, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX)
    with open(ROOT, encoding="utf-8") as stream:
        registry = json.load(stream)
    key = str(address) if address.version == 4 else address.compressed
    mappings = registry[family]
    if key in mappings:
        print("already registered" if quiet else mappings[key])
        raise SystemExit(0)
    used = set(mappings.values()) | {"203.0.113.254", "2001:db8::ffff:ffff"}  # reserved for unregistered addresses
    if family == "ipv4":
        used.update(registry.get("legacy_reserved_ipv4", []))
    candidate = None
    for network in pool:
        for item in network.hosts():
            value = str(item)
            if value not in used:
                candidate = value
                break
        if candidate is not None:
            break
    if candidate is None:
        fail(f"{family} documentation address pool exhausted; no mapping was added")
    mappings[key] = candidate
    directory = os.path.dirname(ROOT)
    fd, temporary = tempfile.mkstemp(prefix=".ip-registry-", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(registry, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, ROOT)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    print("registered" if quiet else candidate)
