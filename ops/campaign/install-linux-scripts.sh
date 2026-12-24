#!/usr/bin/env bash
# Puts the current test scripts on the Ubuntu endpoint, over SSH from the SIEM. Run it in your own terminal: it asks for the password of your Ubuntu account
# (SSH, then sudo). Nothing is stored. The campaign key cannot do this, on purpose: it may only start scripts that an administrator installed.
# usage: install-linux-scripts.sh [ACCOUNT]     account of an Ubuntu administrator; without it, the script asks
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
[ "$(id -u)" != 0 ] || { echo "run it without sudo"; exit 1; }
address=$(python3 -I -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["machines"]["linux"]["address"])' "$root/secrets/campaign.yaml")
account=${1:-}
[ -n "$account" ] || read -rp "Ubuntu account with sudo rights: " account
[[ "$account" =~ ^[a-z_][a-z0-9_.-]{0,31}$ ]] || { echo "this is not an account name"; exit 1; }
work=$(mktemp -d)
options=(-o ControlPath="$work/ssh" -o UserKnownHostsFile="$root/secrets/campaign/known_hosts" -o StrictHostKeyChecking=yes -o PubkeyAuthentication=no -o ConnectTimeout=10)
finish() { ssh "${options[@]}" -O exit "$account@$address" 2>/dev/null || true; rm -rf "$work"; }
trap finish EXIT
mkdir -p "$work/setup/tests" "$work/setup/scenarios"
cp "$root/ops/campaign/endpoint/setup-linux.sh" "$work/setup/"
cp "$root/ops/validation/detection/port-test-listener.py" "$root/ops/validation/detection/ids-scan-test.sh" "$work/setup/tests/"
cp "$root/ops/campaign/scenarios/S31.sh" "$work/setup/scenarios/"
(cd "$work/setup" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
echo "Connecting to the Ubuntu endpoint as $account ..."
ssh "${options[@]}" -o ControlMaster=yes -o ControlPersist=120 "$account@$address" true
folder=$(ssh "${options[@]}" "$account@$address" 'mktemp -d /tmp/vantage-setup-XXXXXX')
[[ "$folder" =~ ^/tmp/vantage-setup-[A-Za-z0-9]{6}$ ]] || { echo "STOP: no temporary folder on the endpoint"; exit 1; }
tar -C "$work/setup" -cf - . | ssh "${options[@]}" "$account@$address" "tar -C $folder -xf -"
echo "Now the sudo password on the Ubuntu endpoint:"
ssh -t "${options[@]}" "$account@$address" "cd $folder && sha256sum --quiet -c SHA256SUMS && sudo bash $folder/setup-linux.sh --scenarios-only; code=\$?; rm -rf $folder; exit \$code"
