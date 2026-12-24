# Detection validation results

Generated 2026-12-24T14:15Z by `scripts/validate-detections.py` from scheduled alerts since 2026-12-23T13:57:00Z; only alerts raised by the rule files in this repository.

| Rule | Status | Scheduled alerts | Traced to a test | Test events | Missed | Endpoints |
|---|---|---|---|---|---|---|
| Windows PowerShell Encoded Command Switch | VALIDATED | 3 | 3 | 3 | 0 | ENDPOINT-01 (1), ENDPOINT-02 (2) |
| Windows Failed Logon Event | VALIDATED | 49 | 46 | 46 | 0 | AD-SERVER-01 (6), ENDPOINT-01 (19), ENDPOINT-02 (21) |
| Windows Failed Logons by Source | VALIDATED | 3 | 3 | 18 | not measured | AD-SERVER-01 (1), ENDPOINT-01 (2) |
| Windows Service Installation | VALIDATED | 9 | 3 | 3 | 0 | ENDPOINT-01 (1), ENDPOINT-02 (2) |
| Windows Account Created | VALIDATED | 9 | 5 | 5 | 0 | AD-SERVER-01 (1), ENDPOINT-01 (1), ENDPOINT-02 (3) |
| Windows Security Group Membership Changed | VALIDATED | 7 | 5 | 5 | 0 | AD-SERVER-01 (1), ENDPOINT-01 (1), ENDPOINT-02 (3) |
| Linux SSH Authentication Failure | VALIDATED | 11 | 8 | 8 | 0 | ENDPOINT-03 (8) |
| Linux Systemd Service Created or Changed | VALIDATED | 2 | 2 | 2 | 0 | ENDPOINT-03 (2) |
| Multiple Destination Port Connections | VALIDATED | 4 | 4 | 48 | not measured | ENDPOINT-01 (1), ENDPOINT-02 (3) |
