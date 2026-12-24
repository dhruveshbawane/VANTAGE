#!/bin/sh
# Run only on a new, dedicated Ubuntu VANTAGE endpoint VM as root.
# Installs/enables audit logging; never disables existing security controls.
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo 'Run as root on the dedicated endpoint VM.' >&2
    exit 1
fi
if [ "$#" -ne 1 ] || [ "$1" != "$(hostname -s)" ]; then
    echo 'Inspect the guest first, then give its exact short hostname as the only argument, for example ENDPOINT-03.' >&2
    exit 1
fi
if [ ! -r /sys/class/dmi/id/sys_vendor ] || ! grep -qi VMware /sys/class/dmi/id/sys_vendor; then
    echo 'This script is restricted to a VMware guest; refusing to modify a host or other platform.' >&2
    exit 1
fi
if [ ! -r /etc/os-release ] || ! . /etc/os-release || [ "${ID:-}" != ubuntu ]; then
    echo 'This preparation script supports Ubuntu only.' >&2
    exit 1
fi

backup="/root/vantage-audit-backup-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -m 0700 "$backup"
if [ -e /etc/audit/rules.d/vantage-lab.rules ]; then
    cp -a /etc/audit/rules.d/vantage-lab.rules "$backup/"
fi

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y auditd audispd-plugins
cat > /etc/audit/rules.d/vantage-lab.rules <<'EOF'
# VANTAGE lab telemetry: process execution and sensitive identity configuration.
-a always,exit -F arch=b64 -S execve -k vantage-process
-a always,exit -F arch=b32 -S execve -k vantage-process
-w /etc/passwd -p wa -k vantage-identity
-w /etc/group -p wa -k vantage-identity
-w /etc/sudoers -p wa -k vantage-privilege
-w /etc/sudoers.d/ -p wa -k vantage-privilege
EOF
chown root:root /etc/audit/rules.d/vantage-lab.rules
chmod 0640 /etc/audit/rules.d/vantage-lab.rules
augenrules --load
systemctl enable --now auditd
systemctl --no-pager --full status auditd
printf 'VANTAGE audit rules installed. Prior same-name file backup: %s\n' "$backup"
