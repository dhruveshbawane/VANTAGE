#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")/../.."
mkdir -p backups/config
chmod 700 backups backups/config
stamp=$(date -u +%Y%m%dT%H%M%SZ)
archive="backups/config/vantage-config-${stamp}.tar.gz"
# Collect only the paths that exist, so the script also works on a fresh clone.
set --
for path in .env .gitignore *.md docker/elastic-stack config/certificates \
  ops scripts tests elasticsearch docs deployment rules kibana fixtures; do
  if [ -e "$path" ]; then set -- "$@" "$path"; fi
done
tar -czf "$archive" "$@"
chmod 600 "$archive"
printf 'Created protected VANTAGE configuration archive: %s\n' "$archive"
printf 'Archive mode: '
stat -c '%a' "$archive"
