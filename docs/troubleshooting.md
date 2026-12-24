# Troubleshooting

Run the commands from the root of the repository. All addresses are aliases, so use your own.

While you search for a problem, do not print `.env`, enrollment tokens, private keys or other passwords. Keep TLS verification switched on. Turning it off hides the problem and does not solve it.

## Docker Compose reports a missing variable

Compose needs the main `.env` file and the private file of the service. This command only checks the configuration:

```sh
docker compose --env-file .env --env-file secrets/fleet.env \
  -f docker/elastic-stack/compose.yml -f docker/elastic-stack/compose.fleet.yml config --quiet
```

If a variable is missing, use `stat` to check that the private file exists and has the right permissions. Do not display its contents. Do not run `docker compose down` for the whole stack, and do not remove volumes: they hold the data.

## Fleet Server

- **Firewall:** the host firewall and the `DOCKER-USER` chain must both allow TCP 8220, but only from the endpoint addresses.
- **Address:** the port must be published on exactly `192.0.2.10:8220`, not on the management or NAT address.
- **Certificate:** it must match the lab address and be signed by the VANTAGE CA. Do not use the insecure TLS options.
- **No agents in Fleet:** first check that Fleet Server itself is healthy. Then check on each endpoint: network and firewall, system time, trust in the CA, enrollment token and output of the policy.

## Logstash

- **Ports:** Logstash listens on `192.0.2.10:5044`. Elasticsearch, port 9200, must stay unpublished.
- **Server certificate:** it needs the IP address `192.0.2.10` as a SAN. Its private key must be in PKCS#8 format with mode 0600.
- **Client certificates:** every endpoint needs one that is signed by the VANTAGE CA. Client authentication must be set to required.
- **Write errors:** the API key may write only to `logs-*` and `metrics-*`. Read the pipeline status and the answers of Elasticsearch, but do not print the key. Do not solve an error by giving it `manage` or `all` rights.
- **Policies:** in Fleet, the endpoint policies must use the Logstash output. Fleet Server itself keeps its private Elasticsearch output.

See also the [Elastic guide to secure Logstash connections](https://www.elastic.co/docs/reference/fleet/secure-logstash-connections).

## No events, or an empty dashboard

An installed integration or a saved dashboard does not prove that events arrive. Check in this order:

1. Are the agents healthy in Fleet?
2. Do the data streams exist in Elasticsearch?
3. Does the policy collect the right logs: Windows Application, Security and System, or Linux auth and syslog?
4. Do the events contain the fields that the search or rule uses?

| What you see | Cause | What to do |
|---|---|---|
| `Could not index` with a timestamp error on `metrics-*` in the Logstash log | The lab was paused, and Elasticsearch has not yet extended the time range for writing | Wait a few minutes. These metrics are lost, but logs are not affected |
| The address `203.0.113.254` or `2001:db8::ffff:ffff` in events | A private address is not registered | Add it with `scripts/register-anonymization-ip.py`, then deploy the pipeline again |

For a summary of containers, Logstash, rejected events and snapshots, run `python3 ops/monitoring/vantage-health-report.py`. To read the warnings of the timer, run `journalctl -u vantage-host-health -p warning`.

## Logstash runs out of memory

If the log shows `OutOfMemoryError`, raise `LS_JAVA_OPTS` in `compose.logstash.yml` and recreate only this service. Keep the heap about 512 MB below the memory limit of the container.

## A detection does not fire

1. Check that the event exists and has the fields that the rule uses.
2. For a threshold rule, count the events that have the grouping field and lie inside the time window of the rule.
3. Check the last execution of the rule in Kibana.

The [failed logon investigation](investigation-example.md#what-this-case-taught) shows this with a real case.
