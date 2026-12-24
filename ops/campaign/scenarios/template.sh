#!/usr/bin/env bash
# Template for a scenario on Linux or on the SIEM. Copy it to S22.sh and replace the part between the lines.
# Contract: docs/event-script-interface.md. Real, harmless activity only. Never writes to Elastic, never touches objects that it did not create.
set -euo pipefail
scenario=S00 run= targets= cleanup=                     # scenario: the number of the scenario
while [ $# -gt 0 ]; do
  case $1 in --run-id) run=$2; shift 2 ;; --targets) targets=$2; shift 2 ;; --cleanup) cleanup=1; shift ;; *) echo "unknown option $1"; exit 1 ;; esac
done
[[ "$run" =~ ^[a-z0-9-]{4,60}$ ]] || { echo "usage: $0 --run-id ID [--targets IP,IP] [--cleanup]"; exit 1; }
started=$(date -u +%Y-%m-%dT%H:%M:%SZ) actions=0 state=done
remove_test_objects() { :; }                            # only objects with the fixed test names; must work if nothing exists
trap remove_test_objects EXIT
if [ -z "$cleanup" ]; then
  : # ---- the activity; count it with actions=$((actions + 1)); exit 1 if the machine did not log it ----
fi
remove_test_objects || state=open
printf 'SCENARIO-RESULT {"scenario":"%s","run":"%s","started":"%s","ended":"%s","actions":%d,"cleanup":"%s"}\n' "$scenario" "$run" "$started" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$actions" "$state"
[ "$state" = done ]
