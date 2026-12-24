# Kibana saved objects

| File in `exports/` | Contents |
|---|---|
| `vantage-security-operations-overview.ndjson` | Alert overview dashboard. Needs the built-in Security alert data view, a `logs-*` data view and the Kibana event log data view. |
| `vantage-soc-operations.ndjson` | Large SOC operations dashboard, built by `scripts/build-operations-dashboard.py`. Needs `logs-*`, `metrics-*` and the Security alert data view. |
| `vantage-soc-triage.ndjson` | `logs-*` data view, event triage search and dashboard |

Import them under Stack Management, Saved Objects. They only read data.

The overview dashboard excludes alerts raised from events before 20 December 2026, when anonymisation began in this lab, and alerts from manual rule runs. Remove those conditions from each alert panel if you do not need them.
