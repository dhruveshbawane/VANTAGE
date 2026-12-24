# Detection validation results

Generated 2026-12-24T14:15Z by `scripts/validate-detections.py` from scheduled alerts since 2026-12-21T00:00:00Z; all rule versions.

| Rule | Status | Scheduled alerts | Traced to a test | Test events | Missed | Endpoints |
|---|---|---|---|---|---|---|
| Windows PowerShell Encoded Command Switch | VALIDATED | 25 | 25 | 25 | 0 | ENDPOINT-01 (14), ENDPOINT-02 (11) |
| Windows Failed Logon Event | VALIDATED | 96 | 87 | 87 | 0 | AD-SERVER-01 (7), ENDPOINT-01 (50), ENDPOINT-02 (30) |
| Windows Failed Logons by Source | VALIDATED | 7 | 6 | 38 | not measured | AD-SERVER-01 (1), ENDPOINT-01 (5) |
| Windows Service Installation | VALIDATED | 27 | 19 | 19 | 0 | ENDPOINT-01 (10), ENDPOINT-02 (9) |
| Windows Account Created | VALIDATED | 25 | 21 | 21 | 0 | AD-SERVER-01 (2), ENDPOINT-01 (10), ENDPOINT-02 (9) |
| Windows Security Group Membership Changed | VALIDATED | 38 | 36 | 21 | 0 | AD-SERVER-01 (2), ENDPOINT-01 (19), ENDPOINT-02 (15) |
| Linux SSH Authentication Failure | VALIDATED | 29 | 26 | 26 | 0 | ENDPOINT-03 (26) |
| Linux Systemd Service Created or Changed | VALIDATED | 2 | 2 | 2 | 0 | ENDPOINT-03 (2) |
| Multiple Destination Port Connections | VALIDATED | 30 | 4 | 48 | not measured | ENDPOINT-01 (1), ENDPOINT-02 (3) |
