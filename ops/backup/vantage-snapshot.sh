#!/bin/sh
set -eu

# Reads the elastic password only inside the running Elasticsearch container.
# Curl's temporary config is mode 0600 and removed on exit; credentials do not
# appear in this script's arguments or its output.
docker exec -i vantage-elasticsearch-1 bash -s <<'IN_CONTAINER'
set -eu
umask 077
cfg=$(mktemp)
trap 'rm -f "$cfg"' EXIT
cat > "$cfg" <<EOF_CURL
user = "elastic:${ELASTIC_PASSWORD}"
cacert = "/usr/share/elasticsearch/config/certs/ca.crt"
EOF_CURL
curl --silent --show-error --fail-with-body --config "$cfg" \
  --url 'https://localhost:9200/_snapshot/vantage-local' \
  --request PUT --header 'Content-Type: application/json' \
  --data '{"type":"fs","settings":{"location":"/usr/share/elasticsearch/snapshots","compress":true}}'
printf '\n'
curl --silent --show-error --fail-with-body --config "$cfg" \
  --url 'https://localhost:9200/_snapshot/vantage-local/_verify' --request POST
printf '\n'
snapshot="vantage-$(date -u +%Y%m%dt%H%M%Sz | tr '[:upper:]' '[:lower:]')"
curl --silent --show-error --fail-with-body --config "$cfg" \
  --url "https://localhost:9200/_snapshot/vantage-local/${snapshot}?wait_for_completion=true" \
  --request PUT --header 'Content-Type: application/json' \
  --data '{"include_global_state":true}'
printf '\n'
IN_CONTAINER
