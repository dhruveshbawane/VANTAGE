# Retired rules

Rules that no longer belong to the active catalogue. They are kept with their logic and history, and are switched off in Kibana.

| Rule | Retired | Reason | Last result | Replaced by |
|---|---|---|---|---|
| [Script Text in an Outlook on the Web Request](exchange_owa_script_request.json) | 24 December 2026 | It reads the web log of an Exchange Server. The lab has none, so the rule could never be tested with real events | NOT APPLICABLE; 3 checks with invented events passed | [Linux Systemd Service Created or Changed](../elastic/linux_systemd_service_persistence.json) |

The new rule is a different detection with its own identifier, not a new name for the old one. Reports from before that day still list the old rule. Where an Exchange Server exists, the rule can be tested and used again.
