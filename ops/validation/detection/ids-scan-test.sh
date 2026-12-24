#!/usr/bin/env bash
# Harmless, slow scan for the network IDS. Run on Kali, inside the isolated lab only.
# usage: sudo ./ids-scan-test.sh TARGET              the one lab machine that may be scanned (the Ubuntu endpoint)
#        sudo ./ids-scan-test.sh --short TARGET      one SYN scan, to test an authorised scanner
# SYN scan of 200 ports and three database ports, three short scans with unusual flags, port 22 and its version.
# At most 50 packets a second. No login, no exploit, no change on the target. Exactly one target; more are refused.
set -euo pipefail
usage() { sed -n '2,6p' "$0"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run with sudo: SYN scans need it"; exit 1; }
short=; [ "${1:-}" = --short ] && { short=1; shift; }
[ $# = 1 ] || usage
t=$1
command -v nmap >/dev/null || { echo "nmap is missing"; exit 1; }
python3 -c 'import ipaddress,sys; a=ipaddress.ip_address(sys.argv[1]); sys.exit(not any(a in ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))' "$t" 2>/dev/null || { echo "refusing $t: not a private lab address"; exit 1; }
settings=$(dirname "$(readlink -f "$0")")/../settings.json
if [ -f "$settings" ]; then
  only=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("scan_target",""))' "$settings")
  [ "$t" = "$only" ] || { echo "refusing $t: the setup allows only one scan target"; exit 1; }
fi
case "$(ip route get "$t")" in *" via "*) echo "refusing $t: not in the same network as this machine"; exit 1 ;; esac
scan() { nmap -n -Pn -T3 --max-rate 50 "$@" "$t" >/dev/null || { echo "FAILURE: nmap $*"; exit 1; }; }
echo "start (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ), from $(ip route get "$t" | grep -oP 'src \K\S+')"
scan -sS -p 1-200 --max-retries 1
if [ -z "$short" ]; then
  scan -sS -p 1433,3306,5432 --max-retries 1
  for kind in -sN -sX -sF; do scan "$kind" -p 1000-1019 --max-retries 0; done
  scan -sV -p 22 --host-timeout 90s
fi
echo "end (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "PASS: all scans sent to one machine. Whether the sensor saw them is checked on the SIEM."
