#!/usr/bin/env python3
"""Run every test at the same time and show one line for each.

usage: run-all.py [--lab]      --lab adds the checks that need the running stack; all of them are read-only
"""
import concurrent.futures
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LAB = "--lab" in sys.argv[1:]
JOBS = {
    "rule logic" + (" and installed parsers" if LAB else ""): ["tests/test_detection_rules.py"] + (["--live"] if LAB else []),
    "validation logic": ["tests/test_validation_logic.py"],
    "public files (patterns only)": ["scripts/check-public-repo.py", "--offline"],
    "rule matrix": ["scripts/build-rule-matrix.py", "--check"],
    "evidence register": ["scripts/build-evidence-register.py", "--check"],
    "public dashboard": ["scripts/build-public-dashboard.py", "--check"],
    "detection-to-test mapping": ["scripts/build-test-mapping.py", "--check"],
    "session recorder": ["tests/test_session_recorder.py"],
    "exploitation recorder": ["tests/test_exploitation_recorder.py"],
    "campaign (invented machines)": ["tests/test_campaign.py"],
    "anonymisation tools" + (" and example pipeline" if LAB else ""): ["tests/test_anonymization_tools.py"] + (["--simulate"] if LAB else []),
}
if LAB:
    JOBS["lab pipeline (simulated)"] = ["scripts/deploy-anonymization-pipeline.py", "--check"]
    JOBS["Sigma on stored events, YARA on fixtures"] = ["tests/test_sigma_and_yara.py"]
    JOBS["network IDS on invented packets"] = ["tests/test_ids_rules.py"]
    JOBS["campaign, Linux side over real SSH"] = ["tests/test_campaign_linux.py"]
    JOBS["S11 and S12 by hand (simulated Kali)"] = ["tests/test_kali_session.py"]
    JOBS["S12 alone by hand (simulated Kali)"] = ["tests/test_kali_s12.py"]
    JOBS["campaign, Windows side (simulated)"] = ["docker", "run", "--rm", "--network", "none", "--memory", "1200m", "-v", f"{ROOT}:/r:ro", "mcr.microsoft.com/powershell:latest", "pwsh", "-NoProfile", "-File", "/r/tests/Test-CampaignWindows.ps1", "/r"]
    JOBS["Windows 10 setup (simulated)"] = ["docker", "run", "--rm", "--network", "none", "--memory", "1200m", "-v", f"{ROOT}:/r:ro", "mcr.microsoft.com/powershell:latest", "pwsh", "-NoProfile", "-File", "/r/tests/Test-Win10Setup.ps1", "/r"]
    JOBS["every PASS against stored alerts"] = ["scripts/verify-pass-evidence.py"]
    JOBS["live rules against files and mappings"] = ["scripts/audit-live-rules.py"]
    JOBS["public files, with the private lists"] = ["scripts/check-public-repo.py"]
    JOBS["service health"] = ["ops/monitoring/vantage-health-report.py"]

def run(item):
    name, command = item
    try:
        done = subprocess.run(command if command[0] == "docker" else [sys.executable, str(ROOT / command[0]), *command[1:]], cwd=ROOT, capture_output=True, text=True, timeout=170)
        return name, done.returncode, done.stdout + done.stderr
    except subprocess.TimeoutExpired:
        return name, 124, "timed out"

failed = 0
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    for name, code, output in pool.map(run, JOBS.items()):
        lines = output.strip().splitlines() or ["no output"]
        summary = next((l for l in reversed(lines) if "passed" in l or "checked" in l), lines[-1])
        print(f"{'ok  ' if code == 0 else 'FAIL'} {name}: {summary}")
        if code:
            failed += 1
            print("\n".join("     " + l for l in lines if not l.startswith(("PASS", "ok:"))))
print(f"{len(JOBS) - failed}/{len(JOBS)} test groups passed")
sys.exit(1 if failed else 0)
