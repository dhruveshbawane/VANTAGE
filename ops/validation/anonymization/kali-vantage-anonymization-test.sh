#!/usr/bin/env bash
set -euo pipefail
# Kali uses the same bounded localhost-only authentication and one-endpoint connectivity probes as Ubuntu.
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
exec "$script_dir/ubuntu-vantage-anonymization-test.sh"
