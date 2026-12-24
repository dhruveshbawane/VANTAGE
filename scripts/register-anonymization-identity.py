#!/usr/bin/env python3
"""Register directory accounts in VANTAGE's private identity mapping. Never prints names, SIDs or aliases.

usage: register-anonymization-identity.py [--check] ACCOUNTS.csv

The CSV needs the columns SamAccountName, SID and ObjectClass (user or computer); DisplayName is optional.
Rows are reported by number only. --check validates the file and changes nothing.
The result is stored in secrets/identity-additions.json; deploy-anonymization-pipeline.py publishes it.
"""
import csv
import fcntl
import importlib.util
import json
import os
import pathlib
import re
import sys
import tempfile

SECRETS = pathlib.Path(os.environ.get("VANTAGE_SECRETS_DIR", pathlib.Path(__file__).resolve().parent.parent / "secrets"))
STORE = SECRETS / "identity-additions.json"
SID = re.compile(r"S-1-5-21-\d+-\d+-\d+-(\d+)", re.I)
# The same in every Windows domain, so they identify nobody; the pipeline shortens their SIDs.
BUILT_IN = {"administrator", "guest", "krbtgt", "defaultaccount", "wdagutilityaccount"}
# Replacing these words everywhere would damage ordinary log text.
COMMON = {"admin", "backup", "client", "default", "domain", "helpdesk", "local", "login", "logon", "monitor", "network",
          "none", "office", "operator", "public", "root", "scan", "scanner", "security", "server", "service", "support",
          "system", "temp", "test", "tester", "user", "users", "windows"}

# The pipeline replaces the project name as a separate word first, so a longer name around it would never match.
PROJECT = re.compile(r"(?<![a-z0-9._-])vantage(?![a-z0-9._-])")

def live_params():
    fixture = os.environ.get("VANTAGE_TEST_PARAMS")
    if fixture:
        return json.loads(pathlib.Path(fixture).read_text(encoding="utf-8"))
    spec = importlib.util.spec_from_file_location("scanner", pathlib.Path(__file__).with_name("scan-public-evidence.py"))
    scanner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scanner)
    live = scanner.curl("'https://localhost:9200/_ingest/pipeline/vantage-public-anonymization'")
    return live["vantage-public-anonymization"]["processors"][0]["script"]["params"]

def contains(longer, shorter):
    return longer != shorter and re.search(r"(?<![a-z0-9])" + re.escape(shorter) + r"(?![a-z0-9])", longer) is not None

def main():
    check = "--check" in sys.argv[1:]
    paths = [a for a in sys.argv[1:] if a != "--check"]
    if len(paths) != 1:
        raise SystemExit(__doc__)
    with open(paths[0], encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if not rows or not {"SamAccountName", "SID", "ObjectClass"} <= set(rows[0]):
        raise SystemExit("the CSV needs the columns SamAccountName, SID and ObjectClass")
    params = live_params()
    with open(str(STORE) + ".lock", "a+") as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        store = json.loads(STORE.read_text(encoding="utf-8")) if STORE.exists() else {"identities": {}, "sids": {}}
        names = {k.lower(): v for k, v in {**params["identities"], **store["identities"]}.items()}
        sids = {**params["sids"], **store["sids"]}
        used = set(names.values()) | set(sids.values())
        added, notes, errors = 0, [], []

        def new_alias(prefix):
            number = 1
            while f"{prefix}-{number:02d}" in used or f"{prefix}-{number:02d}$" in used:
                number += 1
            used.add(f"{prefix}-{number:02d}")
            return f"{prefix}-{number:02d}"

        for number, row in enumerate(rows, 2):  # row 1 is the header
            name, sid = (row["SamAccountName"] or "").strip().lower(), (row["SID"] or "").strip().upper()
            computer = (row["ObjectClass"] or "").strip().lower() == "computer"
            if not name or not SID.fullmatch(sid):
                errors.append(f"row {number}: missing name or not an account SID")
                continue
            if name in BUILT_IN:
                notes.append(f"row {number}: built-in account, not needed")
                continue
            base = name.rstrip("$") if computer else name
            alias = names.get(base) or (sids[sid].rstrip("$") if sid in sids else None)
            if alias is None:
                alias = new_alias("DIR-HOST" if computer else "DIR-USER")
            sid_alias = alias + "$" if computer else alias
            if sids.get(sid, sid_alias) != sid_alias:
                errors.append(f"row {number}: SID and name already have different aliases")
                continue
            if sid not in sids:
                sids[sid] = store["sids"][sid] = sid_alias
                added += 1
            display = "" if computer else (row.get("DisplayName") or "").strip().lower()
            for text in dict.fromkeys(t for t in (base, display) if t):
                if text in names:
                    if names[text] != alias:
                        errors.append(f"row {number}: a name is already mapped to another alias")
                    continue
                if len(text) < 4 or text in COMMON or text.isdigit():
                    notes.append(f"row {number}: SID covered, but a name is too short or common to replace and STAYS READABLE")
                    continue
                if PROJECT.search(text):
                    notes.append(f"row {number}: SID covered; in the display name only the project name is replaced and the other words STAY READABLE")
                    continue
                if any(contains(text, other) or contains(other, text) for other in names if other != "vantage" and not other.endswith("*")):
                    notes.append(f"row {number}: SID covered, but a name overlaps another mapped name and STAYS READABLE")
                    continue
                names[text] = store["identities"][text] = alias
                added += 1
        for line in notes + errors:
            print(line)
        print(f"{len(rows)} rows, {added} new entries, {len(notes)} notes, {len(errors)} errors")
        if errors:
            print("nothing was saved")
            return 1
        if check or not added:
            return 0
        fd, temporary = tempfile.mkstemp(prefix=".identity-", dir=SECRETS)  # created with mode 0600
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(store, stream, indent=2, sort_keys=True)
            stream.write("\n")
        os.replace(temporary, STORE)
        print("saved; now run deploy-anonymization-pipeline.py --check, then without --check")
    return 0

raise SystemExit(main())
