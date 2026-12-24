#!/usr/bin/env bash
# Install Suricata as a detection-only sensor on the SIEM host. Changes no firewall rule, no container and no network setting.
# usage: sudo ./install-suricata.sh --check   INTERFACE HOME_NET KNOWN_HOSTS     look only, change nothing
#        sudo ./install-suricata.sh --install INTERFACE HOME_NET KNOWN_HOSTS     KNOWN_HOSTS: addresses separated by commas
#        sudo ./install-suricata.sh --verify  INTERFACE HOME_NET KNOWN_HOSTS     prove that the running sensor captures packets
#        sudo ./install-suricata.sh --update                                     load newer signatures
#        sudo ./install-suricata.sh --remove                                     stop and uninstall; the log folder stays
# The service reads all packets that reach INTERFACE and writes alerts, HTTP requests and connection records to eve.json.
# It opens no port. The log folder is inside the folder that the Fleet Server's agent already sees, so no container restarts.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd)
log=$root/data/fleet-server/suricata rules=/var/lib/suricata/vantage-rules config=/etc/suricata/vantage.yaml
unit=/etc/systemd/system/vantage-suricata.service rotate=/etc/logrotate.d/vantage-suricata
files="emerging-attack_response emerging-exploit emerging-scan emerging-web_server emerging-web_specific_apps emerging-sql emerging-netbios emerging-shellcode emerging-worm emerging-current_events"
fail() { echo "STOP: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "run with sudo"
action=${1:-}

fetch() {  # open Emerging Threats rules; tested before they replace the old ones
  local new; new=$(mktemp -d /var/lib/suricata/new.XXXXXX)
  suricata-update --no-test --no-reload --no-merge -D "$new/work" -o "$new/rules" --suricata /usr/bin/suricata >"$new/log" 2>&1 || { tail -5 "$new/log"; rm -rf "$new"; fail "the signatures could not be downloaded"; }
  cp "$root/rules/ids/vantage-local.rules" "$new/rules/"
  for f in $files; do [ -s "$new/rules/$f.rules" ] || { rm -rf "$new"; fail "$f.rules is missing in the download"; }; done
  [ -s "$new/rules/classification.config" ] || { rm -rf "$new"; fail "classification.config is missing in the download"; }
  suricata -T -c "$1" --set default-rule-path="$new/rules" --set classification-file="$new/rules/classification.config" -l "$new" >"$new/test" 2>&1 || { tail -8 "$new/test"; rm -rf "$new"; fail "Suricata rejects the configuration or the signatures"; }
  rm -rf "$rules.old"; [ -d "$rules" ] && mv "$rules" "$rules.old"; mv "$new/rules" "$rules"; chmod 755 "$rules"; rm -rf "$new"
  echo "signatures loaded: $(cat "$rules"/vantage-local.rules $(printf "$rules/%s.rules " $files) | grep -c '^alert')"
}

verify() {  # the service runs, and one connection of our own is in its records
  systemctl is-active -q vantage-suricata || { journalctl -u vantage-suricata -n 15 --no-pager; fail "the service does not run"; }
  python3 -I "$here/check-capture.py" "$log/eve.json" "$1" "$2" || { journalctl -u vantage-suricata -n 15 --no-pager; fail "the service runs, but it does not record packets of $1"; }
}

case $action in
--check|--install)
  [ $# = 4 ] || fail "see the usage text at the top of this file"
  interface=$2 home=$3 known=$4
  ip link show "$interface" >/dev/null 2>&1 || fail "no interface $interface"
  python3 - "$interface" "$home" "$known" <<'PY' || fail "check the addresses"
import ipaddress, subprocess, sys
interface, home, known = sys.argv[1:]
net = ipaddress.ip_network(home)
assert net.is_private and net.prefixlen >= 16, "HOME_NET must be a private lab network"
assert net.prefixlen >= 16 and all(ipaddress.ip_address(a) in net for a in known.split(",")), "every known machine must be in HOME_NET"
assert any(ipaddress.ip_address(l.split()[3].split("/")[0]) in net for l in subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", interface], capture_output=True, text=True).stdout.splitlines()), "the interface is not in HOME_NET"
PY
  [ -d "$root/data/fleet-server" ] || fail "the Fleet Server folder is missing"
  free=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo); echo "available memory: $free MB"
  [ "$free" -ge 1200 ] || fail "less than 1200 MB of memory available"
  if systemctl is-active -q suricata 2>/dev/null; then fail "another Suricata service is already running"; fi
  [ "$action" = --check ] && { echo "All checks passed. Nothing changed."; exit 0; }
  systemctl mask suricata.service >/dev/null 2>&1   # the package would start its own service with example settings
  systemctl reset-failed suricata.service 2>/dev/null || true   # an earlier start with the example settings fails: they name an adapter eth0
  apt-get update -qq || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq suricata suricata-update >/dev/null || fail "apt could not install Suricata"
  suricata -V | grep -q 'version 8\.' || fail "Suricata 8 is needed"
  lines=$(printf '  - %s.rules\\n' $files)
  sed -e "s|@HOME_NET@|$home|" -e "s|@KNOWN_HOSTS@|$known|" -e "s|@INTERFACE@|$interface|" -e "s|@LOG_DIR@|$log|" -e "s|@RULE_DIR@|$rules|" -e "s|@CLASSIFICATION@|$rules/classification.config|" -e "s|@RULE_FILES@|$lines|" "$here/vantage-suricata.yaml.template" > "$config.new"
  chmod 600 "$config.new"; fetch "$config.new"; mv "$config.new" "$config"
  install -d -m 700 "$log"
  cat > "$unit" <<UNIT
[Unit]
Description=VANTAGE network IDS (Suricata, detection only)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/suricata -c $config --af-packet
ExecReload=/bin/kill -USR2 \$MAINPID
Restart=on-failure
RestartSec=30
MemoryMax=1000M
CPUQuota=100%
Nice=5
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_NICE CAP_IPC_LOCK
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$log
RuntimeDirectory=suricata

[Install]
WantedBy=multi-user.target
UNIT
  cat > "$rotate" <<ROTATE
$log/*.json $log/*.log {
    su root root
    size 100M
    rotate 3
    missingok
    nocompress
    create 600 root root
    postrotate
        systemctl kill -s HUP vantage-suricata.service 2>/dev/null || true
    endscript
}
ROTATE
  systemctl daemon-reload; systemctl enable -q vantage-suricata; systemctl restart vantage-suricata
  verify "$interface" "$known"
  echo "PASS: Suricata runs on $interface and records events. Memory: $(($(systemctl show -P MemoryCurrent vantage-suricata) / 1048576)) MB" ;;
--verify)
  [ $# = 4 ] || fail "see the usage text at the top of this file"
  verify "$2" "$4"; echo "PASS: Suricata runs on $2 and records events" ;;
--update)
  [ -f "$config" ] || fail "not installed"
  fetch "$config"; systemctl reload vantage-suricata; echo "PASS: signatures updated" ;;
--remove)
  systemctl disable -q --now vantage-suricata 2>/dev/null || true
  rm -f "$unit" "$rotate" "$config"; rm -rf "$rules" "$rules.old"; systemctl daemon-reload
  DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq suricata suricata-update >/dev/null || true
  systemctl unmask suricata.service >/dev/null 2>&1 || true
  echo "PASS: Suricata is removed. The recorded events stay in $log" ;;
*) sed -n '2,9p' "$0"; exit 1 ;;
esac
