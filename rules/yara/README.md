# YARA rules

Four rules that match harmless text files made for this project. They show how file scanning works. They are not malware signatures and not Elastic rules. No malware was downloaded or run.

A simple text pattern can also match a normal file. The marker texts here are unique to the sample files, so this is unlikely.

| Rule | Sample file | Shows | Limit |
|---|---|---|---|
| `VANTAGE_Simulation_Marker` | `fixtures/yara/synthetic-marker.txt` | Marker of [exercise 3](../../docs/exercises/03-yara-triage.md) | Finds only this marker |
| `VANTAGE_Synthetic_PowerShell_Demo` | `fixtures/yara/synthetic-powershell.txt` | Marker inside script text | Does not recognise malicious PowerShell |
| `VANTAGE_Synthetic_Config_Indicator` | `fixtures/yara/synthetic-config.txt` | Marker inside a configuration text | Not made for a real configuration format |
| `VANTAGE_Synthetic_Payload_Strings` | `fixtures/yara/synthetic-payload.txt` | Two texts that must appear together | Does not recognise a real program |

Run them from the root of the repository with YARA 4.5.5. Each command must give exactly one match:

```sh
yara rules/yara/vantage_simulation_marker.yar fixtures/yara/synthetic-marker.txt
yara rules/yara/vantage_synthetic_powershell.yar fixtures/yara/synthetic-powershell.txt
yara rules/yara/vantage_synthetic_config.yar fixtures/yara/synthetic-config.txt
yara rules/yara/vantage_synthetic_payload.yar fixtures/yara/synthetic-payload.txt
```

`sha256sum fixtures/yara/*.txt` shows the hashes of the sample files. Results and hashes are in [`results/`](results/). `tests/test_sigma_and_yara.py` also checks that no rule matches another sample file or two normal project files.
