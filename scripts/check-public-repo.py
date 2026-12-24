#!/usr/bin/env python3
"""Check every file Git would publish for private data and broken links. Never prints matched values.

usage: check-public-repo.py [--offline]

Originals are read from the private registry, the live pipeline and an optional private word list
(secrets/private-terms.txt, one term per line). Images need manual review and are listed.
With --offline only patterns are checked (private addresses, SIDs, MACs, paths, credentials, links);
that finds no unknown host or account names.
"""
import importlib.util
import ipaddress
import os
import pathlib
import posixpath
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("scanner", ROOT / "scripts/scan-public-evidence.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)

# The project name is deliberately public. Real host and domain names are not.
PUBLIC_NAMES = {"vantage", "vantage-fleet-server", "vantage_anon_none"}  # project, container and the invented account in the public logon test
RANGES = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
EXAMPLE_IPS = {"192.168.0.10", "fd00::10", "fd12:3456:789a::dead", "fe80::dead:beef:1:2"}
EXAMPLE_MACS = {"fc:fd:fe:80:12:34"}
EXAMPLE_SIDS = {"S-1-5-21-0-0-0-1001"}
FORBIDDEN_NAME = re.compile(r"(^|/)\.env$|\.(key|p12|pfx|pem|crt|token|env)$|(^|/)(secrets|backups|evidence|data)/|registry.*\.json$", re.I)
HOST_PATH = re.compile(r"[A-Z]:\\+Users\\+(?!Public|<)[A-Za-z0-9._-]+|/home/(?!<)[a-z][a-z0-9_-]+|[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.(?:com|net|org|de|in)\b|[.]vmx\b", re.I)
PARTIAL_IP = re.compile(r"(?<![0-9A-Za-z.])\.([0-9]{1,3})\.([0-9]{1,3})(?![0-9.]*[0-9])")
LITERAL_SECRET = re.compile(r"(?:password|passwd|api[_-]?key|secret|token)[A-Za-z_]*[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/_=-]{16,})", re.I)

def main():
    names = {}
    if "--offline" not in sys.argv[1:]:
        scanner.load_identities()
        live = scanner.curl("'https://localhost:9200/_ingest/pipeline/vantage-public-anonymization'")
        names = live["vantage-public-anonymization"]["processors"][0]["script"]["params"]["identities"]
    private = [n for n, alias in names.items() if n not in PUBLIC_NAMES]
    terms = scanner.REGISTRY.parent / "private-terms.txt"
    if terms.exists():
        private += [t.strip() for t in terms.read_text(encoding="utf-8").splitlines() if t.strip()]
    identity = re.compile(r"(?!)" if not private else r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(n[:-1]) + r"\d+" if n.endswith("*") else re.escape(n) for n in private) + r")(?![A-Za-z0-9])", re.I)
    subnets = {str(a).split(".")[2] for a in scanner.IDENTITY.get("ips", ()) if str(a).startswith("192.168.")}
    listing = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-co", "--exclude-standard", "-z"], check=True, stdout=subprocess.PIPE)
    files = sorted(set(listing.stdout.decode().split("\0")) - {""})
    problems, review = [], []
    for name in files:
        path = ROOT / name
        if not path.exists():
            continue
        if FORBIDDEN_NAME.search(name):
            problems.append((name, 0, "forbidden file type or location"))
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            review.append(name)
            continue
        for number, line in enumerate(text.splitlines(), 1):
            def add(kind):
                problems.append((name, number, kind))
            for match in scanner.IPV4.finditer(line):
                try:
                    address = ipaddress.ip_address(match[0])
                except ValueError:
                    continue
                cidr = re.match(r"/\d+", line[match.end():])
                if any(address in n for n in scanner.V4_NETS) and match[0] not in EXAMPLE_IPS and match[0] + (cidr[0] if cidr else "") not in RANGES:
                    add("private IPv4")
            for token in scanner.IP6_TOKEN.findall(line):
                try:
                    address = ipaddress.IPv6Address(token)
                except ValueError:
                    continue
                if any(address in n for n in scanner.V6_NETS) and token not in EXAMPLE_IPS and int(address) & ((1 << 64) - 1):
                    add("private IPv6")
            if any(m[1] in subnets for m in PARTIAL_IP.finditer(line)):
                add("shortened lab IP")
            if set(scanner.MAC.findall(line)) - EXAMPLE_MACS:
                add("MAC address")
            if set(scanner.DOMAIN_SID.findall(line)) - EXAMPLE_SIDS:
                add("account SID")
            if identity.search(line):
                add("private name")
            if HOST_PATH.search(line):
                add("personal path, email or VM file")
            if scanner.CREDENTIAL.search(line) or any(re.search(r"\d", m[1]) and not m[1].startswith("REPLACE") for m in LITERAL_SECRET.finditer(line)):
                add("possible credential")
        if name.endswith(".md"):
            for link in re.findall(r"\]\(([^)#\s]+)", text):
                if "://" in link:
                    continue
                target = posixpath.normpath(posixpath.join(posixpath.dirname(name), link))
                if target not in files and not any(f.startswith(target + "/") for f in files):
                    problems.append((name, 0, f"broken link: {link}"))
    for name, number, kind in problems:
        print(f"{name}:{number}: {kind}")
    for name in review:
        print(f"{name}: binary, review manually")
    print(f"{len(files)} files checked, {len(problems)} problems, {len(review)} for manual review")
    return 1 if problems else 0

if __name__ == "__main__":
    try:
        code = main()
    except Exception as error:
        print(f"check failed: {error}", file=sys.stderr)
        code = 2
    raise SystemExit(code)
