# Anonymisation ingest pipeline

- `vantage-public-anonymization.example.json`: complete pipeline with placeholder mappings.
- `vantage-public-anonymization.painless`: the same script in readable form.

Replace the placeholder mappings with your own, create the pipeline, then call it from each integration's `@custom` pipeline. Keep real mappings private: they reverse the anonymisation. `scripts/deploy-anonymization-pipeline.py` updates an existing pipeline from the private registry.

Design and limits: [telemetry anonymisation](../docs/telemetry-anonymization.md).
