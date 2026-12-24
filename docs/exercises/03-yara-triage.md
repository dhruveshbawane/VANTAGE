# Exercise 3: check a file with YARA

**Goal:** scan a harmless sample file with YARA and judge the result.

**Where:** in a temporary folder on a Linux test machine. Use only the text files in `fixtures/yara/`.

1. Copy the sample file to a temporary folder and scan it with `rules/yara/vantage_simulation_marker.yar`.
2. Write down the rule name, the file hash, the path and the result.
3. Confirm that the match comes from the marker text and that the file is not malware. Explain why a YARA match alone does not prove a compromise.
4. Keep the hash and your notes. Delete only the copy that you made.

## Recorded result

On 13 December 2026, YARA 4.5.5 matched the sample file as expected. The scan was local and sent nothing to Elastic.

```bash
yara rules/yara/vantage_simulation_marker.yar fixtures/yara/synthetic-marker.txt
```

SHA-256 of the sample file: `c587d26d4bc248d5008f27478429875ef9f5a86c96c5937a3686423576ba7070`
