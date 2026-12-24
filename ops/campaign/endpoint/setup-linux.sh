#!/usr/bin/env bash
# One-time setup of a Linux lab machine (Ubuntu endpoint or Kali) for the detection campaign.
# usage: sudo bash setup-linux.sh            sudo bash setup-linux.sh --remove
#        sudo bash setup-linux.sh --scenarios-only      only replace the test scripts of a finished setup
# Creates the account "labcampaign" without a password. The key of the SIEM can log in only from the SIEM and can start only job.py,
# which accepts a short list of harmless tests. No shell, no forwarding, no file transfer.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
user=labcampaign base=/opt/vantage-campaign rule=/etc/sudoers.d/vantage-campaign extra=/etc/ssh/sshd_config.d/10-vantage-campaign.conf
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
service=$(systemctl list-unit-files 2>/dev/null | grep -q '^ssh\.service' && echo ssh || echo sshd)
if [ "${1:-}" = --remove ]; then
  [ -f "$base/job.py" ] && python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import job; job.remove_rules()' "$base"
  rm -f "$rule"
  if [ -f "$extra" ]; then rm -f "$extra"; systemctl disable --now "$service" ssh.socket >/dev/null 2>&1 || true; echo "the SSH server, which this setup had started, is off again"; fi
  if id "$user" >/dev/null 2>&1; then pkill -u "$user" 2>/dev/null || true; userdel "$user"; rm -rf /var/lib/labcampaign; fi
  rm -rf "$base"; echo "PASS: the campaign access is removed."; exit 0
fi
copy_tests() {                       # writable for root only
  rm -rf "$base/tests" "$base/scenarios"; install -d -m 755 -o root -g root "$base/tests" "$base/scenarios"
  install -m 644 "$here/tests/port-test-listener.py" "$here/tests/ids-scan-test.sh" "$base/tests/"
  for f in "$here"/scenarios/S[0-9][0-9].sh "$here"/scenarios/S[0-9][0-9].py; do [ ! -f "$f" ] || install -m 644 "$f" "$base/scenarios/"; done
}
if [ "${1:-}" = --scenarios-only ]; then
  [ -f "$base/job.py" ] || { echo "no finished setup found; run this script without options first"; exit 1; }
  copy_tests; echo "PASS: scripts replaced. Scenarios installed: $(ls "$base/scenarios" | tr '\n' ' ')"; exit 0
fi
[ $# = 0 ] || { sed -n 2,6p "$0"; exit 1; }
. "$here/campaign-setup.conf"      # SIEM, KEY and SCAN_TARGET
[[ "$SIEM" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)[0-9.]+$ && "$KEY" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+$ ]] || { echo "campaign-setup.conf is not valid"; exit 1; }
[[ "${SCAN_TARGET:-}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "campaign-setup.conf names no scan target"; exit 1; }
case "$(ip route get "$SIEM")" in *" via "*) echo "STOP: this machine is not in the lab network"; exit 1 ;; esac
command -v sshd >/dev/null || [ -x /usr/sbin/sshd ] || { echo "STOP: the SSH server is missing. Install it first: sudo apt install openssh-server"; exit 1; }
grep -q '^ID="\?kali' /etc/os-release && { command -v nmap >/dev/null || { echo "STOP: nmap is missing"; exit 1; }; }
id "$user" >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/labcampaign --shell /bin/sh "$user"
usermod -p '*' "$user"               # no password can ever match; key login stays possible
install -d -m 755 -o root -g root "$base"; install -d -m 700 "$base/jobs"
install -m 644 "$here/linux/job.py" "$base/job.py"
copy_tests
printf '{"siem": "%s", "scan_target": "%s"}\n' "$SIEM" "$SCAN_TARGET" > "$base/settings.json"
home=$(getent passwd "$user" | cut -d: -f6)
install -d -m 755 -o root -g root "$home" "$home/.ssh"
printf 'restrict,from="%s",command="/usr/bin/sudo -n /usr/bin/python3 -I %s/job.py \\"$SSH_ORIGINAL_COMMAND\\"" %s vantage-campaign\n' "$SIEM" "$base" "$KEY" > "$home/.ssh/authorized_keys"
chmod 644 "$home/.ssh/authorized_keys"
printf '%s ALL=(root) NOPASSWD: %s -I %s/job.py *\n' "$user" /usr/bin/python3 "$base" > "$rule.new"
chmod 440 "$rule.new"; visudo -cqf "$rule.new" || { rm -f "$rule.new"; echo "STOP: the sudo rule is not valid"; exit 1; }
mv "$rule.new" "$rule"
if ! systemctl is-active -q "$service" 2>/dev/null && ! systemctl is-active -q ssh.socket 2>/dev/null; then
  # The SSH server was off (normal on Kali). It starts for keys only, so no password can be guessed.
  printf '# written by the VANTAGE campaign setup\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers %s\n' "$user" > "$extra"
  systemctl enable --now "$service" >/dev/null 2>&1 || { echo "STOP: the SSH server did not start"; exit 1; }
fi
if command -v ufw >/dev/null && ufw status | grep -q 'Status: active' && ! ufw status | grep -qE '^(22|OpenSSH)'; then
  echo "NOTE: the firewall is active. If the SIEM cannot connect: sudo ufw allow from $SIEM to any port 22 proto tcp"
fi
own=$(ip route get "$SIEM" | grep -oP 'src \K\S+')
echo "PASS: this machine is ready for the campaign. Address: $own"
grep -q '^ID="\?kali' /etc/os-release && echo "Tell the SIEM once: python3 ops/campaign/campaign.py prepare --kali $own"
grep -q '^ID="\?kali' /etc/os-release && echo "The campaign can scan only this machine from here: $SCAN_TARGET"
exit 0
