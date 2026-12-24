#!/bin/bash
# Copy the configuration, the private files and the latest snapshots to another disk, encrypted.
# usage: vantage-offhost-backup.sh DESTINATION_DIRECTORY      (a mounted external disk or network share)
#        vantage-offhost-backup.sh --verify ARCHIVE           (decrypt and list, write nothing)
# The archive contains keys and the private alias mapping. Keep the passphrase somewhere other than the archive.
set -euo pipefail
umask 077
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
export GPG_TTY=${GPG_TTY:-$(tty 2>/dev/null || true)}
PASS=(); [ -n "${VANTAGE_BACKUP_PASSPHRASE_FILE:-}" ] && PASS=(--batch --pinentry-mode loopback --passphrase-file "$VANTAGE_BACKUP_PASSPHRASE_FILE")

if [ "${1:-}" = --verify ] && [ $# -eq 2 ]; then
  (cd "$(dirname "$2")" && sha256sum --check --quiet "$(basename "$2").sha256")
  gpg "${PASS[@]}" --quiet --decrypt "$2" | tar -tzf - | awk 'END { if (!NR) exit 1; print NR " files can be read from the archive" }'
  exit
fi
[ $# -eq 1 ] && [ -d "$1" ] || { sed -n '2,5p' "$0" >&2; exit 2; }
if [ "$(stat -c %d "$1")" = "$(stat -c %d "$ROOT")" ]; then
  echo 'Refusing: the destination is on the same disk as VANTAGE, so it would not survive a disk failure.' >&2; exit 1
fi
cd "$ROOT"
paths=(); for p in .env .gitignore README.md docker config secrets ops scripts rules tests docs elasticsearch kibana deployment operator-package data/snapshots; do [ -e "$p" ] && paths+=("$p"); done
target="$1/vantage-$(date -u +%Y%m%dT%H%M%SZ).tar.gz.gpg"
unreadable=$(find "${paths[@]}" ! -readable 2>/dev/null | wc -l)
[ "$unreadable" -eq 0 ] || { echo "Refusing: $unreadable files are not readable by this user, so the backup would be incomplete." >&2; exit 1; }
trap 'rm -f "$target"' ERR
tar --exclude=__pycache__ -cf - "${paths[@]}" | gzip -1 | gpg "${PASS[@]}" --quiet --compress-algo none --symmetric --cipher-algo AES256 --output "$target"
trap - ERR
(cd "$1" && sha256sum "$(basename "$target")" > "$(basename "$target").sha256")
echo "Encrypted backup written: $target ($(du -h "$target" | cut -f1))"
echo "Check it now: $0 --verify $target"
