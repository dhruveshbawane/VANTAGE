# Setup guide

These steps describe how the lab was built. **They have not been replayed from start to finish on a clean machine**, so expect to adapt them. Read [configuration](configuration.md) first: it lists machines, networks, templates and values to change.

## Requirements

- An isolated virtual network with a Linux SIEM host and at least one endpoint you own
- SIEM host: Docker with Compose, about 10 GB RAM, 4 CPU cores and 100 GB disk
- `vm.max_map_count` of at least 262144: `sudo sysctl -w vm.max_map_count=262144`, and an entry in `/etc/sysctl.d/` to keep it
- Python 3 with `pip install -r requirements.txt`; the Sigma CLI and YARA only to repeat those checks

Run all commands from the root of the repository unless a step says otherwise.

## 1. Certificates

Create a private certificate authority and server certificates, for example with `elasticsearch-certutil` in PEM format. Save them in `config/certificates/runtime/` as `ca.crt`, `es.crt`, `es.key`, `kibana.crt` and `kibana.key`. The Elasticsearch certificate must cover the names `elasticsearch` and `localhost`. Keep the CA key off the SIEM host if you can.

## 2. Elasticsearch and Kibana

```bash
cp .env.example .env && chmod 600 .env     # then set unique values
mkdir -p data/elasticsearch data/snapshots # must be writable for the container user 1000
cd docker/elastic-stack
cp compose.kibana-published.example.yml compose.kibana-published.yml
docker compose --env-file ../../.env -f compose.yml -f compose.kibana-published.yml up -d
```

**Check:** `docker compose ps` shows both services as healthy, and Kibana asks for a login.

## 3. Fleet Server and Logstash

1. Follow the [Fleet Server steps](../deployment/fleet/README.md).
2. For Logstash, copy `compose.logstash.example.yml` to `compose.logstash.yml`. Issue a server certificate, saved as `config/certificates/logstash-server/logstash-server.crt`, and one client certificate per endpoint.
3. Create an API key that may only write to `logs-*` and `metrics-*`, and store it in `secrets/logstash.env`.
4. Set the Logstash output on the endpoint policies in Fleet.

**Check:** Fleet Server is healthy in Kibana, and a connection to port 5044 without a client certificate is refused.

## 4. Anonymisation

Do this before enrolling endpoints; it does not change events that are already stored.

1. Edit the mappings in the [example pipeline](../elasticsearch/) and create it as `vantage-public-anonymization`.
2. Call it from the `@custom` ingest pipeline of each integration you use.
3. Send a test event with an unregistered private address.

**Check:** the event is stored with the alias `203.0.113.254` instead of the address.

## 5. Endpoints

1. Run the preparation script for the system in [`deployment/`](../deployment/). It switches on the logs that the rules need. Read it before you run it. You must give the exact name of the machine, and the script stops on any other one.
2. On Windows, install Sysmon with the [template](../operator-package/windows/) for a workstation or a domain controller.
3. Enrol Elastic Agent with the System integration, and on Windows also with the Windows integration.

**Check:** the agent is healthy, and events with the right `host.name` appear in Discover.

## 6. Detections and dashboards

- Create the core rules by sending each file in `rules/elastic/` to Kibana's detection rule API. For the web and IDS rules, use `scripts/deploy-exploitation-rules.py`; without options it only compares.
- The files are switched off. Enable each rule after checking its fields against your events and [adapting it](configuration.md#rules-to-adapt).
- Import the files in `kibana/exports/` under Stack Management, Saved Objects.

## 7. Network IDS, optional

Install Suricata with `ops/ids/install-suricata.sh`, starting with `--check` ([steps](network-ids.md#install-test-remove)).

## 8. Limits

The default lifecycle never deletes data. Set a retention period and schedule [snapshots](backup-and-recovery.md) before you leave the lab running.

## 9. Validate

Run the [campaign program](../ops/campaign/README.md) or the [tests by hand](validation/endpoint-tests.md), and confirm that each expected alert appears. A rule without a test is only an assumption.

## Changing the administrator password

`ops/maintenance/rotate-elastic-password.py --check` looks for problems and changes nothing. `--apply` sets a new random password and restarts Elasticsearch once, for one to two minutes. The password is never shown and never on a command line. It is stored in `.env`, which only the owner can read; the file before the change is kept next to it.

Kibana, Logstash and Fleet Server use their own credentials and are not affected. Agents and Logstash keep their events during the restart and send them afterwards. This was done on 24 December 2026: all services were healthy again after about 100 seconds, all agents stayed online, and events with times inside the restart were stored.
