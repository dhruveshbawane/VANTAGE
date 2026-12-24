#!/usr/bin/env bash
# Scenario S22: two SSH logins with a wrong password to the Ubuntu endpoint. Runs on the SIEM, without special rights.
# Contract: docs/event-script-interface.md. The account name is a test name that does not exist. Every password is random, made by a helper at the
# moment ssh asks for it, and never stored or shown. A machine with another SSH identity than the stored one gets no password. Two attempts, because OpenSSH refuses a source for a while after about three.
set -euo pipefail
scenario=S22 run= targets= cleanup= attempts=2 pause=${S22_PAUSE:-6}
while [ $# -gt 0 ]; do
  case $1 in --run-id) run=${2:-}; shift 2 ;; --targets) targets=${2:-}; shift 2 ;; --cleanup) cleanup=1; shift ;; *) echo "unknown option $1"; exit 1 ;; esac
done
[[ "$run" =~ ^[a-z0-9-]{4,60}$ ]] || { echo "usage: $0 --run-id ID --targets IP [--cleanup]"; exit 1; }
started=$(date -u +%Y-%m-%dT%H:%M:%SZ) actions=0 work=
remove_helper() { [ -z "$work" ] || rm -rf "$work"; }
trap remove_helper EXIT
secrets=$(cd "$(dirname "$0")/../../.." && pwd)/secrets
if [ -z "$cleanup" ]; then
  [[ "$targets" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "FAILURE: exactly one target address is needed; nothing was sent"; exit 1; }
  # Only the Ubuntu endpoint of the private configuration, only inside the lab network, only through the lab adapter.
  adapter=$(python3 -I - "$secrets/campaign.yaml" "$targets" <<'PY'
import ipaddress, sys, yaml
try:
    config = yaml.safe_load(open(sys.argv[1]))
    linux, siem = ipaddress.ip_address(config["machines"]["linux"]["address"]), config["siem"]
    if ipaddress.ip_address(sys.argv[2]) != linux:
        sys.exit("FAILURE: the target is not the Ubuntu endpoint of secrets/campaign.yaml; nothing was sent")
    if linux not in ipaddress.ip_network(siem["network"]) or not linux.is_private:
        sys.exit("FAILURE: the Ubuntu endpoint is not inside the lab network; nothing was sent")
    print(siem["interface"])
except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as error:
    sys.exit(f"FAILURE: secrets/campaign.yaml cannot be used ({type(error).__name__}); nothing was sent")
PY
  ) || exit 1
  route=" $(ip -4 route get "$targets" 2>/dev/null | head -n 1) " || true
  case "$route" in
    *" via "*) echo "FAILURE: the target is only reachable through a router; nothing was sent"; exit 1 ;;
    *" dev $adapter "*) ;;
    *) echo "FAILURE: the target is not reached through the lab adapter; nothing was sent"; exit 1 ;;
  esac
  work=$(mktemp -d)
  printf '#!/bin/sh\nhead -c 18 /dev/urandom | base64\n' > "$work/askpass"; chmod 700 "$work/askpass"
  account=VANTAGE-Test-$((RANDOM % 90 + 10))
  for ((n = 1; n <= attempts; n++)); do
    [ "$n" = 1 ] || sleep "$pause"
    code=0
    env -u SSH_AUTH_SOCK SSH_ASKPASS="$work/askpass" SSH_ASKPASS_REQUIRE=force timeout 40 \
      ssh -F /dev/null -v -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o ConnectTimeout=10 \
      -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$secrets/campaign/known_hosts" -o GlobalKnownHostsFile=/dev/null "$account@$targets" true < /dev/null > "$work/log" 2>&1 || code=$?
    if [ "$code" = 0 ]; then echo "FAILURE: the login was accepted; check the endpoint"; exit 1; fi
    if ! grep -q 'Next authentication method: password' "$work/log"; then
      echo "FAILURE: attempt $n reached no password check (code $code): $(grep -v '^debug1' "$work/log" | tail -n 1)"; exit 1
    fi
    grep -q 'Permission denied' "$work/log" || { echo "FAILURE: attempt $n ended without a refusal (code $code)"; exit 1; }
    actions=$n
    echo "Attempt $n: password refused, as expected."
  done
fi
printf 'SCENARIO-RESULT {"scenario":"%s","run":"%s","started":"%s","ended":"%s","actions":%d,"cleanup":"done"}\n' "$scenario" "$run" "$started" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$actions"
