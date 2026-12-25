# Documentation

| If you want to know | Read |
|---|---|
| What was built, why, and what was learned | [Project report (PDF, preliminary version 0.9)](../VANTAGE-Project-Report.pdf), [short version](project-report.md) |
| How it fits together | [Architecture](architecture.md) |
| How detections are written and tested | [Detection engineering](detection-engineering.md) |
| What does not work or was not tested | [Limitations](limitations.md) |

## Results and evidence

| Document | Contents |
|---|---|
| [Dashboard](../dashboard/) | Alerts, rules, adversary simulation, investigations, telemetry and evidence; open `dashboard/index.html` in a browser |
| [Adversary simulation](adversary-simulation.md) | Which machine attacks which, what is known about Kali, and why some results are incomplete |
| [Updating the dashboard](updating-the-dashboard.md) | Where its numbers come from and how to rebuild it with new evidence |
| [Rule validation matrix](rule-validation-matrix.md) | All 36 rules with their result |
| [Evidence register](evidence-register.md) | Pictures of real alerts and their source events |
| [Sanitised alert records](alert-records.md) | Eight original alert documents, reduced to the fields that explain the detection |
| [Detection-to-test mapping](detection-test-mapping.md) | What every rule needs, and which test proves it |
| [Core rules in detail](detection-validation-matrix.md), [one-page status](detection-coverage.md) | Logic, evidence, false positives and weaknesses |
| [Web attacks and vulnerabilities](vulnerability-coverage.md) | 16 rules, and what they cannot prove |
| [Network IDS](network-ids.md) | Suricata: design, visibility and limits |
| [Windows 10 compared with Windows 11](windows-10-integration.md) | Telemetry of both machines and the ten test results on Windows 10 |

## Practice

| Document | Contents |
|---|---|
| Investigations: [failed logons](investigation-example.md), [new administrator](investigation-admin-account.md), [port scan](investigation-network-scan.md), [vulnerability scan](investigation-vulnerability-scan.md), [new Linux service](investigation-linux-service.md), [scan from an unregistered machine](investigation-unregistered-scan.md) | From alert to conclusion |
| [Threat hunting queries](threat-hunting-queries.md) and [exercises](exercises/) | Queries and six small exercises |

## Build and operate

| Document | Contents |
|---|---|
| [Configuration](configuration.md) | Templates, values to change, network and machines |
| [Setup guide](setup.md) | Steps in order |
| [Telemetry anonymisation](telemetry-anonymization.md) | Design, results and limits |
| [Campaign program](../ops/campaign/README.md) and [interface for new tests](event-script-interface.md) | Automated live tests |
| [Endpoint tests by hand](validation/endpoint-tests.md) | The same tests, step by step |
| [Backup and recovery](backup-and-recovery.md), [troubleshooting](troubleshooting.md) | Operation |
| [Third-party software](third-party.md) | Products used and their licences |
