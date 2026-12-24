# YARA validation — 2026-12-13

YARA 4.5.5, isolated local runtime. All four independently scanned synthetic fixtures matched the expected rule. No non-target file scanning or executable payload was used.

```text
VANTAGE_Simulation_Marker fixtures/yara/synthetic-marker.txt
VANTAGE_Synthetic_PowerShell_Demo fixtures/yara/synthetic-powershell.txt
VANTAGE_Synthetic_Config_Indicator fixtures/yara/synthetic-config.txt
VANTAGE_Synthetic_Payload_Strings fixtures/yara/synthetic-payload.txt
```

Fixture SHA-256 hashes are in `fixture-sha256-2026-12-13.txt`. These results validate only the sample strings in the synthetic fixtures; they do not measure malware detection efficacy or connect YARA to Elastic.
