#!/usr/bin/env bash
set -euo pipefail
marker="VANTAGE_ANON_VALIDATION_$(date -u +%Y%m%dT%H%M%SZ)_$$"
ip=$(hostname -I | tr ' ' '\n' | awk '/^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|169\.254\.)/ {print; exit}')
if [[ -z "$ip" ]]; then echo 'No private IPv4 found; no test event generated.' >&2; exit 2; fi

# One authentication failure using an intentionally nonexistent username and no password auth.
# It targets this host's own lab address so the auth log contains a private IP to anonymise.
# This creates no account and cannot lock out an existing user.
fake_user="vantage-anon-${marker,,}"
timeout 8 ssh -o BatchMode=yes -o NumberOfPasswordPrompts=0 \
  -o PreferredAuthentications=none -o StrictHostKeyChecking=accept-new \
  -o UserKnownHostsFile=/tmp/vantage-anon-test-known-hosts \
  "${fake_user}@${ip}" true >/dev/null 2>&1 || true
echo "Linux authentication probe marker: $marker; inspect sshd/auth logs for this marker."

# Optional single connection attempt to Kibana; the endpoint is supplied locally and is not
# stored in the repository. No port sweep, credentials, or retry loop is used.
if [[ -n "${VANTAGE_KIBANA_TEST_URL:-}" ]]; then
  curl --silent --show-error --max-time 4 --output /dev/null "$VANTAGE_KIBANA_TEST_URL" || true
  echo "Single network connection probe complete ($marker). Confirm whether an existing enabled network rule matched."
else
  echo "Network probe skipped: set VANTAGE_KIBANA_TEST_URL locally to the approved Kibana health URL."
fi
