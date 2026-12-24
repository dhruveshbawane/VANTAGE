# Detection engineering

How the 36 detections of VANTAGE were chosen, written, tested and corrected.

**Result on 24 December 2026: 36 PASS.** The [rule validation matrix](rule-validation-matrix.md) lists every rule.

## Objectives

1. Cover behaviour that analysts see often: failed logons, new accounts, PowerShell, services, scans and web attacks.
2. Know for each rule which event it needs, when it fires falsely, and what it misses.
3. Accept a rule only after a real event has raised its alert.

## From idea to accepted rule

```mermaid
flowchart LR
  I[Behaviour and ATT&CK technique] --> D[Which log records it?]
  D --> R[Write the rule]
  R --> S[Test with invented events]
  S --> H[Replay on stored events: noise?]
  H --> L[Live test on a lab machine]
  L --> T{Scheduled alert traced to the test?}
  T -->|yes| P[PASS]
  T -->|no| F[Find the cause: test, telemetry or rule]
  F --> R
```

A changed rule loses its result and must be tested again. The tools compare a fingerprint of the rule's logic, so old evidence cannot count for a new version.

## Telemetry

| Source | Events | Rules |
|---|---|---|
| Windows Security log | 4625, 4771, 4776, 4720, 4728, 4732, 4756 | Logons, accounts, groups |
| Windows System log | 7045 | New services |
| Sysmon | 1 process, 3 connection, 11 file, 13 registry | PowerShell, web server processes, files, ports, SMB, tasks, Defender |
| IIS access log | Requests to a temporary test site | Web attacks |
| Linux authentication log | Failed SSH passwords | SSH |
| File Integrity Monitoring on Ubuntu | New and changed files in the systemd folder | Services that start by themselves |
| Suricata | Alerts, HTTP records, connection records | Scans, probes, web attacks |

## Rule groups

| Group | Rules | Result | Details |
|---|---|---|---|
| Core: accounts, logons, hosts | 9 | 9 PASS | [Logic, evidence, weaknesses](detection-validation-matrix.md) |
| Web attacks and vulnerabilities | 16 | 16 PASS | [What each rule can prove](vulnerability-coverage.md) |
| Network IDS | 11 | 11 PASS | [Design and visibility](network-ids.md) |

All rules run every five minutes and are mapped to [MITRE ATT&CK](../rules/mitre-attack-mapping.csv) techniques in their tags.

### Elastic rules

The rules use the type that fits the question:

| Type | Used for | Example |
|---|---|---|
| Query (KQL) | One event is enough | New service, new account |
| Threshold | A number of events from one source | Five failed logons; ports of one host |
| EQL sequence | Events in a certain order | The web server starts the compiler, then an unusual program |

### Sigma rules

Seven portable [Sigma rules](../rules/sigma/) describe the core detections independently of a product. They convert to Elastic queries. The converted queries were compared with the running rules on stored events; they never ran as live alerts and keep `status: test`.

### YARA rules

Four [YARA rules](../rules/yara/) match harmless sample files. They show how file scanning works. They are not malware signatures and are not counted among the 36 rules.

## Validation method

The [campaign program](../ops/campaign/README.md) starts fixed, harmless tests on the lab machines and answers five questions separately:

| Question | Proof |
|---|---|
| Did the test run? | Exit code and a final line with the test ID |
| Was the event stored? | An event on the right machine, at the right time, with the marker of the test |
| Did the rule alert? | An alert from a scheduled run; rules started by hand never count |
| Does the alert belong to the test? | The alert's source events are the test's events. Two independent programs must agree |
| Is everything removed? | Windows machines are asked for leftover accounts, services, tasks and firewall rules, Linux machines for firewall rules only |

| Result | Meaning |
|---|---|
| PASS | Every tested event type has its traced alert |
| PARTIAL | The logic works with invented data; live evidence is missing or incomplete |
| FAIL | The live test ran, but the alert is missing |

The status reflects the scope of the tests and the machines that were available. PARTIAL is not a hidden failure, and PASS is not a guarantee against evasion.

### Scenarios

| Area | Harmless activity |
|---|---|
| Logons | Wrong passwords for invented accounts, locally, over the network and against the domain |
| Accounts | A test account is created, added to a group and deleted |
| Host | A harmless encoded command, a service on Windows and on Linux, a scheduled task that never runs, a Defender exclusion command that is never executed |
| Network | 12 connections to approved ports; slow scans of up to 45 ports on one permitted machine; single connections to four machines; one Nessus scan with safe checks |
| Web | A temporary IIS site receives requests with attack-like text; one page runs `whoami` and `hostname` |

The [mapping](detection-test-mapping.md) connects every rule with its scenario.

## Examples of what testing revealed

**A rule was right and the test was wrong.** The threshold rule for failed logons stayed silent. The test had used local logons, which Windows records without a source address, so there was nothing to count. The test was corrected, not the rule.

**Telemetry was missing.** Two file rules passed every simulated check and failed on a real web server, because Sysmon did not record new files in the web folder. One entry in the Sysmon configuration fixed it.

**A log hid the attack.** IIS removes a certain token from the address before it writes its log. The rule now also reads the HTTP records of the network IDS, which keep the address as it was sent.

**Normal traffic looked like a scan.** Windows records answers of LDAP and LLMNR as if the server had opened many connections. Over all stored events since 20 December, the port rule matched 9 windows falsely before the correction and none after it.

## The last seven rules

Seven network IDS rules were PARTIAL until the morning of 24 December, because only invented packets had raised them. Each then got its own live test:

| Rule | Test that proved it |
|---|---|
| IDS One Source Probes Several Hosts | One connection to each of four machines ([S25](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md)) |
| IDS SMB Service Probe | One SMB greeting that offers only version 1 ([S26](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md)) |
| IDS Known Attack Signature, IDS Many Different Attack Signatures | Harmless text that six public signatures know ([S27](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md)) |
| IDS Authorised Scan Recorded | A slow scan while the scanner was authorised ([S28](validation/runs/campaign-t20261224-113412-20261224T113944Z/summary.md)) |
| IDS Unlisted Machine Contacts a Management Port | One connection from Kali, which is not registered ([S29](validation/runs/campaign-t20261224-113336-20261224T113410Z/summary.md)) |
| IDS Vulnerability Scanner Identified | A [real Nessus scan](network-ids.md#the-nessus-scan) ([S23](validation/runs/campaign-t20261224-130132-20261224T130207Z/summary.md)). A request that only carries a scanner's name was not accepted |

One rule needs care in other networks. It is not broken:

- **IDS One Source Probes Several Hosts** alerted on the SIEM, which really contacts all machines to manage them. Exclude known management servers.

## A rule that could never be tested

The rule for script text in Outlook on the web needs the web log of an Exchange Server. The lab has none, so the rule was NOT APPLICABLE and would have stayed so. On 24 December it was [retired](../rules/retired/README.md): switched off, with its file and history kept.

Its place went to a different detection, [Linux Systemd Service Created or Changed](detection-validation-matrix.md#linux-systemd-service-created-or-changed). The Linux system log shows that a service starts, but not that its file was created or changed. File Integrity Monitoring, an official part of the Elastic Agent that already ran there, now records this for one folder. The test was rehearsed first in a container with the same monitoring program. The [live test](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md) on the Ubuntu endpoint then passed at the first attempt.

## Automated tests

These tests use invented data. They prove logic, not detection in the lab.

| Test | Checks | Needs |
|---|---|---|
| Core rule logic | 51, or 70 with the running lab | Nothing |
| Campaign program with invented machines | 166 | PyYAML |
| Web attack rules in a temporary Elasticsearch | 81 | Docker |
| Network IDS: invented packets through real Suricata to the rule | 51 | Docker, running lab |
| Anonymisation pipeline | 67 | Running lab |
| Campaign, Linux side over real SSH in a container | 58 | Docker, internet |
| Campaign, Windows side in PowerShell | 80 | Docker |
| Sigma and YARA | 17 | Running lab, Sigma CLI, YARA |

`python3 tests/run-all.py` runs everything that needs no lab; `--lab` adds the rest.

## Investigation workflow

1. **Triage:** rule, severity, host, account, process and time.
2. **Check the events** behind the alert. Missing telemetry is not a negative result.
3. **Scope:** search for the same source, account, command or file on all machines.
4. **Timeline:** order the events around the alert.
5. **Conclude:** true positive, false positive or authorised test, with the evidence.
6. **Improve:** note gaps and noise, and change the rule if needed.

VANTAGE does not respond automatically. Six cases show the workflow: [failed logons](investigation-example.md), [new administrator](investigation-admin-account.md), [port scan](investigation-network-scan.md), [vulnerability scan](investigation-vulnerability-scan.md), [new Linux service](investigation-linux-service.md) and [scan from an unregistered machine](investigation-unregistered-scan.md).

## Evidence that can be added later

| Evidence | Condition |
|---|---|
| Alert and event pictures of the 16 validated rules without one ([list](evidence-register.md#rules-without-a-picture)) | Their alerts are stored; no new test is needed |
| Failed logon with event 4776 alone | A test for this event |
| Result of a clean installation and of a full restore | Both must be carried out |

`scripts/build-evidence-register.py` accepts a picture only if its rule is PASS and the alert is listed as traced in a published campaign report.

## Limits

- Rules were tested with simple, known activity, not against someone who tries to avoid them.
- Alert numbers come from tests and say nothing about a real network.
- Some limits and names fit this small lab and must be adapted ([configuration](configuration.md#rules-to-adapt)).
- Kerberos ticket requests (4768, 4769) and directory changes (5136) have no rule.
