# Fleet Server deployment

Fleet Server runs beside Elasticsearch in Docker. Endpoints use it for policy and control; their events go to Logstash.

1. Keep Elastic Stack, Fleet Server and Elastic Agent on the same version (9.6.0 here).
2. In Kibana, create the Fleet Server policy, host URL and service token.
3. Create a server certificate whose SAN matches the lab address. Store its key, the token file and `fleet.env` with mode 0600, outside Git.
4. Allow TCP 8220 only from the endpoint addresses. Docker-published ports can bypass host INPUT rules, so check the `DOCKER-USER` chain too.
5. Copy `docker/elastic-stack/compose.fleet.example.yml` to `compose.fleet.yml`, set the variables, and start only that service:

   ```bash
   docker compose --env-file .env --env-file secrets/fleet.env \
     -f docker/elastic-stack/compose.yml -f docker/elastic-stack/compose.fleet.yml \
     up -d --no-deps fleet-server
   ```

6. Confirm Fleet Server is healthy before enrolling endpoints.

Do not disable certificate verification to work around a trust error, and keep enrollment tokens out of shell history. See Elastic's [Fleet Server environment variables](https://www.elastic.co/docs/reference/fleet/agent-environment-variables).
