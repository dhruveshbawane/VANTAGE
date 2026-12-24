# Detection validation results

Generated 2026-12-24T10:21Z by `scripts/validate-detections.py` from scheduled alerts since 2026-12-23T13:57:00Z; only alerts raised by the rule files in this repository.

| Rule | Status | Scheduled alerts | Traced to a test | Test events | Missed | Endpoints |
|---|---|---|---|---|---|---|
| Windows PowerShell Encoded Command Switch | VALIDATED | 2 | 2 | 2 | 0 | ENDPOINT-02 (2) |
| Windows Failed Logon Event | VALIDATED | 33 | 33 | 33 | 0 | AD-SERVER-01 (6), ENDPOINT-01 (6), ENDPOINT-02 (21) |
| Windows Failed Logons by Source | VALIDATED | 2 | 2 | 12 | not measured | AD-SERVER-01 (1), ENDPOINT-01 (1) |
| Windows Service Installation | VALIDATED | 7 | 2 | 2 | 0 | ENDPOINT-02 (2) |
| Windows Account Created | VALIDATED | 7 | 4 | 4 | 0 | AD-SERVER-01 (1), ENDPOINT-02 (3) |
| Windows Security Group Membership Changed | VALIDATED | 5 | 4 | 4 | 0 | AD-SERVER-01 (1), ENDPOINT-02 (3) |
| Linux SSH Authentication Failure | VALIDATED | 8 | 8 | 8 | 0 | ENDPOINT-03 (8) |
| Multiple Destination Port Connections | VALIDATED | 3 | 3 | 36 | not measured | ENDPOINT-02 (3) |
