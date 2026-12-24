# Elastic Security rules

Each JSON file is a request body for Kibana's [detection rule API](https://www.elastic.co/docs/api/kibana/v9/operation/operation-createrule), written for version 9.6.0.

The files are set to `enabled: false` so that an import never starts a rule you have not reviewed. In the lab, all nine are enabled. `scripts/deploy-detection-rules.py` shows differences between the files and Kibana, and has options to back up, apply and roll back named rules.

- **Logic, evidence and weaknesses:** [detection matrix](../../docs/detection-validation-matrix.md)
- **ATT&CK techniques:** [mapping file](../mitre-attack-mapping.csv)
- **Queries converted from Sigma:** [sigma-converted/](sigma-converted/). These are separate from the JSON rules.

**Needed for the systemd rule:** the Elastic integration File Integrity Monitoring on the Linux endpoint, with the single path `/etc/systemd/system`, recursive. Create the ingest hook `logs-fim.integration@custom` before the first event arrives, or real host names are stored.
