#!/bin/bash
set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
STACK_DIR="$ROOT/docker/elastic-stack"

echo "=================================="
echo "       VANTAGE SHUTDOWN"
echo "=================================="

echo "[1/2] Stopping Elastic Stack..."
cd "$STACK_DIR"

docker compose \
  --env-file "$ROOT"/.env \
  --env-file "$ROOT"/secrets/fleet.env \
  --env-file "$ROOT"/secrets/logstash.env \
  -f compose.yml \
  -f compose.fleet.yml \
  -f compose.logstash.yml \
  -f compose.kibana-published.yml \
  down

echo "[2/2] Checking remaining containers..."
docker ps

echo "=================================="
echo "VANTAGE STACK STOPPED"
echo "Your persistent data volumes remain."
echo "You can now shut down Ubuntu."
echo "=================================="
