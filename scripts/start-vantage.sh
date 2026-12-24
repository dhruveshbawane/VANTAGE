#!/bin/bash
set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
STACK_DIR="$ROOT/docker/elastic-stack"

echo "=================================="
echo "       VANTAGE STARTUP"
echo "=================================="

echo "[1/4] Starting Docker..."
sudo systemctl start docker

echo "[2/4] Checking Docker..."
sudo systemctl is-active --quiet docker

echo "[3/4] Starting Elastic Stack..."
cd "$STACK_DIR"

docker compose \
  --env-file "$ROOT"/.env \
  --env-file "$ROOT"/secrets/fleet.env \
  --env-file "$ROOT"/secrets/logstash.env \
  -f compose.yml \
  -f compose.fleet.yml \
  -f compose.logstash.yml \
  -f compose.kibana-published.yml \
  -f compose.logging.yml \
  up -d

echo "[4/4] Checking containers..."
docker compose \
  --env-file "$ROOT"/.env \
  --env-file "$ROOT"/secrets/fleet.env \
  --env-file "$ROOT"/secrets/logstash.env \
  -f compose.yml \
  -f compose.fleet.yml \
  -f compose.logstash.yml \
  -f compose.kibana-published.yml \
  -f compose.logging.yml \
  ps

echo "=================================="
echo "VANTAGE STARTUP COMMAND COMPLETED"
echo "Wait for Kibana health check."
echo "=================================="
