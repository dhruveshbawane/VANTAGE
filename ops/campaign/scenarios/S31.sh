#!/usr/bin/env bash
# Scenario S31: a harmless systemd service is created, changed and removed on the Ubuntu endpoint. Runs as root through job.py.
# Contract: docs/event-script-interface.md. The service only runs /bin/true once. It is never enabled, so it cannot start after a restart.
set -euo pipefail
scenario=S31 run= targets= cleanup= folder=/etc/systemd/system pause=${S31_PAUSE:-4}
while [ $# -gt 0 ]; do
  case $1 in --run-id) run=${2:-}; shift 2 ;; --targets) targets=${2:-}; shift 2 ;; --cleanup) cleanup=1; shift ;; *) echo "unknown option $1"; exit 1 ;; esac
done
[[ "$run" =~ ^[a-z0-9-]{4,60}$ ]] || { echo "usage: $0 --run-id ID [--cleanup]"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "FAILURE: this scenario needs root"; exit 1; }
started=$(date -u +%Y-%m-%dT%H:%M:%SZ) actions=0 state=done
left() { find "$folder" -maxdepth 1 -name 'vantage-test-*.service*' | grep -q .; }
remove_test_objects() {                                 # only objects with the fixed test name; works if nothing exists
  left || return 0
  find "$folder" -maxdepth 2 -path "$folder/vantage-test-*.service.d/override.conf" -type f -delete
  find "$folder" -maxdepth 1 -name 'vantage-test-*.service.d' -type d -empty -delete
  find "$folder" -maxdepth 1 -name 'vantage-test-*.service' -type f -delete
  systemctl daemon-reload || true
  ! left
}
trap 'remove_test_objects || true' EXIT
if [ -z "$cleanup" ]; then
  left && { echo "FAILURE: a test service of an earlier run exists; run the cleanup first"; exit 1; }
  unit="vantage-test-$(printf %s "$run" | sha256sum | cut -c1-8).service"
  printf '[Unit]\nDescription=VANTAGE harmless test service\n\n[Service]\nType=oneshot\nExecStart=/bin/true\n' > "$folder/$unit"
  actions=1; echo "Created $unit"; sleep "$pause"
  mkdir "$folder/$unit.d"; sleep "$pause"                # the monitor needs a moment to watch a new folder
  printf '[Service]\nNice=5\n' > "$folder/$unit.d/override.conf"
  actions=2; echo "Changed it with a drop-in file"; sleep "$pause"
  systemctl daemon-reload
  systemctl start "$unit"
  [ "$(systemctl show "$unit" -p Result --value)" = success ] || { echo "FAILURE: the test service did not run"; exit 1; }
  [ "$(systemctl is-enabled "$unit" 2>/dev/null || true)" != enabled ] || { echo "FAILURE: the test service is enabled"; exit 1; }
  echo "The service ran /bin/true once and is not enabled."; sleep "$pause"
fi
remove_test_objects || state=open
printf 'SCENARIO-RESULT {"scenario":"%s","run":"%s","started":"%s","ended":"%s","actions":%d,"cleanup":"%s"}\n' "$scenario" "$run" "$started" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$actions" "$state"
[ "$state" = done ]
