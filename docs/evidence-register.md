# Evidence register

Pictures of real alerts and of the events that raised them. Built by `scripts/build-evidence-register.py`, which checks every item against the public campaign reports.

**43 published items with 85 pictures. 36 of the 36 rules with the result PASS have their own pictures; 0 do not.** One picture shows one alert, not every test of the rule: [proof of each rule](#proof-of-each-rule).

| Section | Contents |
|---|---|
| [How the pictures were made](#how-the-pictures-were-made) | Source, anonymisation and checks |
| [Published items](#published-items) | Register |
| [Gallery](#gallery) | Pictures with explanations |
| [Archived and controlled records](#archived-and-controlled-records) | Earlier captures, raw telemetry and project history |
| [Proof of each rule](#proof-of-each-rule) | Picture, test and deciding run of every rule |

## How the pictures were made

- **Source:** pages of the running Kibana, opened in a browser on 25 December 2026: the alert in Elastic Security and its source events in Discover, with the time range of the original test. EV-26 shows Nessus in the same way. No test was repeated and no event was created for a picture.
- **Picture:** the whole Kibana page as the browser showed it, times in UTC. The window was made as high as the record needs.
- **Unedited, with two exceptions:** solid boxes cover the original host names in the agent inventory of EV-31 and the target address in two pages of EV-26, where the words "Private target" belong to the box and not to Nessus. Nothing was covered or drawn into any other picture. EV-26 also leaves out a part of the window, the top bar with the login name. The pictures of alerts and events replace the cropped pictures of 24 December, which are kept privately.
- **Aliases:** names, accounts and private addresses were already replaced when the events were stored ([anonymisation](telemetry-anonymization.md)). So the same machine has the same alias in every picture, in the campaign reports and in the documents. The pictures show no real addresses.
- **Kept readable:** times (UTC), ports, event IDs, status codes, severity, rule names and the harmless test commands. Kibana writes ports with a comma: `8,081` is port 8081.
- **EV-32 to EV-47:** taken later on 25 December, after a check of the 16 rules that had no picture until then. Their alerts were still stored in Kibana. Nothing was tested again, and no result changed: these rules were already PASS through their traced alerts.
- **Checks:** for every alert and event picture, the evidence (`text`) and the visible text of the whole page (`page`) are in [evidence-text.json](evidence-text.json) and are searched for private data by `scripts/check-public-repo.py`. In addition, every picture was looked at.

| Alias | Machine |
|---|---|
| `ENDPOINT-01`, `192.0.2.13` | Windows 10 |
| `ENDPOINT-02`, `192.0.2.12` | Windows 11 |
| `ENDPOINT-03`, `192.0.2.14` | Ubuntu |
| `AD-SERVER-01`, `192.0.2.11` | Domain controller |
| `192.0.2.10` | SIEM and test sender |

## Published items

| ID | Evidence | Shows | Test | Captured (UTC) | Original | Published | Anonymisation | Validation |
|---|---|---|---|---|---|---|---|---|
| [EV-01](#ev-01) | Security operations dashboard | Overview | - | 2026-12-25 | The published picture, unedited | Yes, 1 picture | Aliases since storage | 55 alerts of three rounds of tests with the first eight rules |
| [EV-02](#ev-02) | The 36 active detection rules | Overview | - | 2026-12-25 | The published picture, unedited | Yes, 1 picture | Not needed: rule names and states only | 36 of 37 rules switched on; last run succeeded |
| [EV-03](#ev-03) | SOC operations dashboard | Overview | - | 2026-12-25 | The published picture, unedited | Yes, 1 picture | Aliases since storage | Upper 10 panels, with stored data |
| [EV-26](#ev-26) | Nessus scan of test S23 | Overview | - | 2026-12-25 | Scan summary and findings, unedited; the host and target pages without the cover and the result files stay private | Yes, 4 pictures | Taken below the top bar, which shows the login name. Scanned host and target configuration: a solid dark box with the words "Private target" covers the target address | Completed, 24 December 2026, 12:47 to 12:55 UTC; target checked privately |
| [EV-30](#ev-30) | Demonstration case in Kibana | Overview | - | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Written with aliases | Facts taken from the published investigation of S11 |
| [EV-31](#ev-31) | Elastic Fleet Agent Health and Inventory | Overview | - | 2026-12-25 | The agent health summary, unedited; the agent inventory without the covers stays private | Yes, 2 pictures | Agent inventory: five host names covered, aliases shown as Fleet tags. Agent health summary: ends above the agent rows | 5 of 5 agents healthy |
| [EV-04](#ev-04) | Windows PowerShell Encoded Command Switch | Alert and source event | S20, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-05](#ev-05) | Windows Failed Logon Event | Alert and source event | S02, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-06](#ev-06) | Windows Failed Logons by Source | Alert and source events | S02, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-07](#ev-07) | Windows Account Created | Alert and source event | S03, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-08](#ev-08) | Windows Security Group Membership Changed | Alert and source event | S03, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-09](#ev-09) | Windows Service Installation | Alert and source event | S21, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-10](#ev-10) | Suspicious Scheduled Task Created | Alert and source event | S07, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-11](#ev-11) | Defender Exclusion Added | Alert and source event | S08, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-12](#ev-12) | Linux SSH Authentication Failure | Alert and source event | S22, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-13](#ev-13) | Multiple Destination Port Connections | Alert and source events | S05, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-14](#ev-14) | IDS Port Scan | Alert and source event | S24, [t20261224-073512](validation/runs/campaign-t20261224-073512-20261224T073956Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-15](#ev-15) | IDS Connections to Many Ports | Alert and source events | S24, [t20261224-073512](validation/runs/campaign-t20261224-073512-20261224T073956Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-16](#ev-16) | SQL Injection Pattern in a Web Request | Alert and source event | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-17](#ev-17) | IDS Web Attack Pattern | Alert and source event | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-18](#ev-18) | Web Server Process Started a Shell | Alert and source event | S09, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-19](#ev-19) | Web Server Process Wrote a Script or Program | Alert and source event | S09, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-24](#ev-24) | IDS Vulnerability Scanner Identified | Alert and source events | S23, [t20261224-130132](validation/runs/campaign-t20261224-130132-20261224T130207Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-25](#ev-25) | Multiple Destination Port Connections | Alert and source events | S05, [t20261224-124459](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-27](#ev-27) | Linux Systemd Service Created or Changed | Alert and source event | S31, [t20261224-141147](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-28](#ev-28) | IDS Unlisted Machine Contacts a Management Port | Alert and source event | S11, [t20261224-170056](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-29](#ev-29) | IDS Authorised Scan Recorded | Alert and source events | S12, [t20261224-172953](validation/runs/campaign-t20261224-172953-20261224T173033Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-32](#ev-32) | ASP.NET Compile Followed by Unusual Child Process | Alert and source events | S09, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-33](#ev-33) | IIS Cookieless Path With Traversal (CVE-2026-105519 Traits) | Alert and source event | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-34](#ev-34) | IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits) | Alert and source events | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-35](#ev-35) | ASP.NET Runtime Compiled VB.NET Code | Alert and source event | S09, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-36](#ev-36) | IIS Request With NemesIIS Traits (CVE-2026-142748) | Alert and source event | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-37](#ev-37) | SMB Connections to Several Hosts | Alert and source events | S06, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-38](#ev-38) | Log4Shell-Style or OGNL Expression in a Web Request | Alert and source event | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-39](#ev-39) | Path Traversal in a Web Request | Alert and source event | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-40](#ev-40) | Web Server Scan With Many Failed Requests | Alert and source events | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-41](#ev-41) | Script File Created in a Web Folder | Alert and source event | S09, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-42](#ev-42) | System Discovery From a Web Server Shell | Alert and source events | S09, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-43](#ev-43) | IDS Known Attack Signature | Alert and source event | S27, [t20261224-110946](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-44](#ev-44) | IDS One Source Probes Several Hosts | Alert and source events | S25, [t20261224-110946](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-45](#ev-45) | IDS Many Different Attack Signatures | Alert and source events | S27, [t20261224-110946](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-46](#ev-46) | IDS Service and Port Enumeration | Alert and source events | S11, [t20261224-170056](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |
| [EV-47](#ev-47) | IDS SMB Service Probe | Alert and source event | S26, [t20261224-110946](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) | 2026-12-25 | The published pictures, unedited | Yes, 2 pictures | Aliases since storage | PASS, scheduled alert, traced |

## Gallery

Every alert below was raised by the rule's own schedule. The activity was a controlled, harmless test.

### EV-01

**Security operations dashboard.** Alerts by severity, rule, endpoint and source during a controlled test of the first eight rules. Time range: 22 December 2026, 14:30 to 15:00 UTC. The table of single alerts further down the page is not in the picture.

![Security operations dashboard](screenshots/security-operations-overview.png)

*Limit: Shows an early state with 8 rules and 3 endpoints. Rule versions have changed since.*

### EV-02

**The 36 active detection rules.** The rule list in Kibana, filtered to enabled rules. Kibana holds 37 rules: these 36 and the retired Outlook rule, which is switched off.

![The 36 active detection rules](screenshots/detection-rules.png)

*Limit: Shows that rules run, not that they are validated. The state is that of 25 December 2026. On 24 December the page also reported gaps in rule runs, probably from times when the lab was switched off.*

### EV-03

**SOC operations dashboard.** Events, alerts and hosts from 20 December 2026 to the morning of 24 December, so it shows 374 alerts and not the later tests. The picture ends above the panels on logons and accounts, because their tables name two invented test accounts that have no alias.

![SOC operations dashboard](screenshots/soc-operations.png)

*Limit: Most activity comes from controlled tests. Shows the upper part of the dashboard only.*

### EV-26

**Nessus scan of test S23.** The scan of the domain controller (`192.0.2.11`) in Nessus itself: summary, findings, scanned host and target configuration. Nessus lists 27 rows, all of the level "Info". Two rows are groups of 5 and 2 findings, which makes 32 different findings. The host page counts 46, because some findings were reported more than once. Target address redacted for privacy.

![Scan summary](screenshots/ev-26-nessus-scan-summary.png)

![Findings](screenshots/ev-26-nessus-scan-findings.png)

![Scanned host](screenshots/ev-26-nessus-host-redacted.png)

*Target address redacted for privacy.*

![Target configuration](screenshots/ev-26-nessus-target-redacted.png)

*Target address redacted for privacy.*

*Limit: Not proof of a secure server: the scan had no credentials, looked at four ports and used safe checks only. "Fail" under Auth on the host page fits a scan without credentials. The result files show real addresses and machine names, so they stay private ([investigation](investigation-vulnerability-scan.md)).*

### EV-30

**Demonstration case in Kibana.** A case created on 25 December 2026 to show case handling, after the tests. It describes the alert of EV-28 with notes and a conclusion.

![Case list](screenshots/ev-30-case-list.png)

![Case details](screenshots/ev-30-case-details.png)

*Limit: A demonstration: no case existed during the tests. The alert is named by its ID and not attached, because attaching would change the stored alert. So Kibana counts 0 alerts in the case ([investigation](investigation-unregistered-scan.md)).*

### EV-31

**Elastic Fleet Agent Health and Inventory.** The agent page of Fleet in two pictures. The inventory shows five Elastic Agents with their aliases and policies, all reporting Healthy: the four machines of the lab and the Fleet Server. The health summary shows the overall count, 5 healthy and 0 in every other state. The aliases are Fleet tags, and the original host names above them are hidden for privacy.

![Agent inventory](screenshots/ev-31-fleet-agent-list.png)

![Agent health summary](screenshots/ev-31-fleet-agent-health.png)

*Limit: One moment on 25 December 2026. The tags were added that day for this picture; no machine was renamed for it. In the other pictures `VANTAGE-DC01` is `AD-SERVER-01`, `VANTAGE-WIN10-01` is `ENDPOINT-01`, `VANTAGE-WIN11-01` is `ENDPOINT-02` and `VANTAGE-LINUX01` is `ENDPOINT-03`; `VANTAGE-SIEM` is the Fleet Server. Kali is not among them, because it has no agent.*

### EV-04

**Windows PowerShell Encoded Command Switch.** PowerShell was started with the switch `-EncodedCommand`, which hides the command from a quick look. The decoded text only prints the date.

Alert `ed3f2d0a4c12`, medium, 2026-12-24 06:38:56 UTC, from 1 source event. Test S20 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-04: Windows PowerShell Encoded Command Switch](screenshots/ev-04-encoded-powershell-event.png)

<img src="screenshots/ev-04-encoded-powershell-alert.png" alt="Kibana alert of EV-04: Windows PowerShell Encoded Command Switch" width="900">

*Limit: Finds the switch, not what the command does.*

### EV-05

**Windows Failed Logon Event.** The domain controller refused a Kerberos logon from Windows 11: event 4771 with status `0x18`, wrong password.

Alert `feb13deeb328`, low, 2026-12-24 08:08:55 UTC, from 1 source event. Test S02 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-05: Windows Failed Logon Event](screenshots/ev-05-domain-failed-logon-event.png)

<img src="screenshots/ev-05-domain-failed-logon-alert.png" alt="Kibana alert of EV-05: Windows Failed Logon Event" width="900">

*Limit: One failure proves no attack. The rule raises one alert for every failure.*

### EV-06

**Windows Failed Logons by Source.** The same six failures counted by source address: six events in one alert, instead of six alerts to read.

Alert `8d6e9d8efc3d`, medium, 2026-12-24 08:09:07 UTC, from 6 source events. Test S02 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-06: Windows Failed Logons by Source](screenshots/ev-06-repeated-failed-logons-event.png)

<img src="screenshots/ev-06-repeated-failed-logons-alert.png" alt="Kibana alert of EV-06: Windows Failed Logons by Source" width="900">

*Limit: Slow guessing below five failures in six minutes stays below the threshold.*

### EV-07

**Windows Account Created.** A test account was created in the domain (event 4720) and deleted after the test.

Alert `2e35e0667193`, medium, 2026-12-24 08:08:46 UTC, from 1 source event. Test S03 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-07: Windows Account Created](screenshots/ev-07-account-created-event.png)

<img src="screenshots/ev-07-account-created-alert.png" alt="Kibana alert of EV-07: Windows Account Created" width="900">

*Limit: The rule does not judge whether the account was approved.*

### EV-08

**Windows Security Group Membership Changed.** The test account was added to a domain group (event 4728).

Alert `a66171eff6b3`, high, 2026-12-24 08:08:46 UTC, from 1 source event. Test S03 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-08: Windows Security Group Membership Changed](screenshots/ev-08-group-membership-event.png)

<img src="screenshots/ev-08-group-membership-alert.png" alt="Kibana alert of EV-08: Windows Security Group Membership Changed" width="900">

*Limit: The test group had no rights. The rule reports every security group except the default group of new accounts.*

### EV-09

**Windows Service Installation.** A new service was registered (event 7045). It was disabled, its program does not exist, and it was removed again.

Alert `766b2b52b83a`, medium, 2026-12-24 06:43:59 UTC, from 1 source event. Test S21 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-09: Windows Service Installation](screenshots/ev-09-service-installed-event.png)

<img src="screenshots/ev-09-service-installed-alert.png" alt="Kibana alert of EV-09: Windows Service Installation" width="900">

*Limit: The pipeline also replaces the word VANTAGE inside the service name with `DOMAIN-01`, because it is the name of the lab domain.*

### EV-10

**Suspicious Scheduled Task Created.** `schtasks.exe` created a task that would run a file from a folder every user can write to. Its start date was in 2099.

Alert `c00fbfef3d8e`, medium, 2026-12-24 08:08:31 UTC, from 1 source event. Test S07 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-10: Suspicious Scheduled Task Created](screenshots/ev-10-scheduled-task-event.png)

<img src="screenshots/ev-10-scheduled-task-alert.png" alt="Kibana alert of EV-10: Suspicious Scheduled Task Created" width="900">

*Limit: Tasks created through PowerShell or the Windows interface are not covered.*

### EV-11

**Defender Exclusion Added.** A command line that contains the Defender exclusion command. It stood behind `if ($false)`, so Defender was never changed.

Alert `953498d29b81`, medium, 2026-12-24 08:09:10 UTC, from 1 source event. Test S08 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-11: Defender Exclusion Added](screenshots/ev-11-defender-exclusion-event.png)

<img src="screenshots/ev-11-defender-exclusion-alert.png" alt="Kibana alert of EV-11: Defender Exclusion Added" width="900">

*Limit: Finds the command text. It does not show whether an exclusion took effect. Kibana puts a warning sign next to the ATT&CK technique of this rule.*

### EV-12

**Linux SSH Authentication Failure.** A login with an invented user name was refused by the Ubuntu endpoint. The pipeline also cut the words after "password" from the message.

Alert `b1b0240a2372`, low, 2026-12-24 05:48:51 UTC, from 1 source event. Test S22 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-12: Linux SSH Authentication Failure](screenshots/ev-12-ssh-failed-login-event.png)

<img src="screenshots/ev-12-ssh-failed-login-alert.png" alt="Kibana alert of EV-12: Linux SSH Authentication Failure" width="900">

*Limit: One alert per failure; no count over time.*

### EV-13

**Multiple Destination Port Connections.** Windows 11 connected to twelve ports of the Ubuntu endpoint within a second. Sysmon recorded each connection.

Alert `e80e310f5268`, medium, 2026-12-24 08:09:07 UTC, from 12 source events. Test S05 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-13: Multiple Destination Port Connections](screenshots/ev-13-port-connections-event.png)

<img src="screenshots/ev-13-port-connections-alert.png" alt="Kibana alert of EV-13: Multiple Destination Port Connections" width="900">

*Limit: Seen by the endpoint itself. A machine without Sysmon needs the network IDS.*

### EV-14

**IDS Port Scan.** Suricata recognised a slow scan of the Ubuntu endpoint from its packets, without any software on the target.

Alert `584007d55ead`, medium, 2026-12-24 07:39:04 UTC, from 1 source event. Test S24 in campaign [t20261224-073512](validation/runs/campaign-t20261224-073512-20261224T073956Z/summary.md).

![Source events of EV-14: IDS Port Scan](screenshots/ev-14-ids-port-scan-event.png)

<img src="screenshots/ev-14-ids-port-scan-alert.png" alt="Kibana alert of EV-14: IDS Port Scan" width="900">

*Limit: One signature match. The scan came from the SIEM, not from an outside machine.*

### EV-15

**IDS Connections to Many Ports.** The same scan as connection records: 32 connections to 32 ports, one alert.

Alert `274835441d8a`, medium, 2026-12-24 07:39:04 UTC, from 32 source events. Test S24 in campaign [t20261224-073512](validation/runs/campaign-t20261224-073512-20261224T073956Z/summary.md).

![Source events of EV-15: IDS Connections to Many Ports](screenshots/ev-15-ids-many-ports-event.png)

<img src="screenshots/ev-15-ids-many-ports-alert.png" alt="Kibana alert of EV-15: IDS Connections to Many Ports" width="900">

*Limit: Very slow scans over several rule windows are missed.*

### EV-16

**SQL Injection Pattern in a Web Request.** A request with a typical SQL injection text, found in the web server log.

Alert `7ab4e0149463`, medium, 2026-12-24 08:28:37 UTC, from 1 source event. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-16: SQL Injection Pattern in a Web Request](screenshots/ev-16-sql-injection-event.png)

<img src="screenshots/ev-16-sql-injection-alert.png" alt="Kibana alert of EV-16: SQL Injection Pattern in a Web Request" width="900">

*Limit: The test page has no database. The alert shows an attempt, not a success.*

### EV-17

**IDS Web Attack Pattern.** Suricata found the Log4Shell text in the address of a web request.

Alert `f578c9f262a2`, medium, 2026-12-24 08:29:04 UTC, from 1 source event. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-17: IDS Web Attack Pattern](screenshots/ev-17-ids-web-attack-event.png)

<img src="screenshots/ev-17-ids-web-attack-alert.png" alt="Kibana alert of EV-17: IDS Web Attack Pattern" width="900">

*Limit: Works only for unencrypted web traffic. The test page does not use Log4j.*

### EV-18

**Web Server Process Started a Shell.** The web server process `w3wp.exe` started `cmd.exe`. This is a strong sign of a web shell.

Alert `3c81a11ac1ca`, high, 2026-12-24 08:28:46 UTC, from 1 source event. Test S09 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-18: Web Server Process Started a Shell](screenshots/ev-18-web-server-shell-event.png)

<img src="screenshots/ev-18-web-server-shell-alert.png" alt="Kibana alert of EV-18: Web Server Process Started a Shell" width="900">

*Limit: The test page starts a fixed, harmless command and accepts no input.*

### EV-19

**Web Server Process Wrote a Script or Program.** The web server process wrote an `.aspx` file into its own folder, as an attacker would to leave a web shell. The first live test failed here, because Sysmon did not record this folder; after the correction it passed.

Alert `e8b110af6841`, high, 2026-12-24 08:28:43 UTC, from 1 source event. Test S09 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-19: Web Server Process Wrote a Script or Program](screenshots/ev-19-web-server-wrote-file-event.png)

<img src="screenshots/ev-19-web-server-wrote-file-alert.png" alt="Kibana alert of EV-19: Web Server Process Wrote a Script or Program" width="900">

*Limit: The file had harmless content. Only Windows 11 records this folder.*

### EV-24

**IDS Vulnerability Scanner Identified.** A real Nessus scan of the domain controller, started by hand with safe checks and without credentials. The scanner named itself in its web requests to the remote management port.

Alert `bc2ee0ecdacc`, medium, 2026-12-24 12:49:06 UTC, from 2 source events. Test S23 in campaign [t20261224-130132](validation/runs/campaign-t20261224-130132-20261224T130207Z/summary.md).

![Source events of EV-24: IDS Vulnerability Scanner Identified](screenshots/ev-24-nessus-scan-event.png)

<img src="screenshots/ev-24-nessus-scan-alert.png" alt="Kibana alert of EV-24: IDS Vulnerability Scanner Identified" width="900">

*Limit: Finds scanners that name themselves. A scanner with a changed name is not recognised by this rule.*

### EV-25

**Multiple Destination Port Connections.** The same test as EV-13, on Windows 10. It connected to twelve ports of the Ubuntu endpoint within a second, and Sysmon recorded each connection.

Alert `e129b9ea0ccf`, medium, 2026-12-24 12:49:12 UTC, from 12 source events. Test S05 in campaign [t20261224-124459](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md).

![Source events of EV-25: Multiple Destination Port Connections](screenshots/ev-25-windows-10-ports-event.png)

<img src="screenshots/ev-25-windows-10-ports-alert.png" alt="Kibana alert of EV-25: Multiple Destination Port Connections" width="900">

*Limit: Seen by the endpoint itself. A machine without Sysmon needs the network IDS.*

### EV-27

**Linux Systemd Service Created or Changed.** A test service was created in the systemd folder of the Ubuntu endpoint, changed with a drop-in file, started once and removed. This is the alert for the new service file; the drop-in file raised a second one.

Alert `bde9f9cf03ef`, medium, 2026-12-24 14:14:36 UTC, from 1 source event. Test S31 in campaign [t20261224-141147](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md).

![Source events of EV-27: Linux Systemd Service Created or Changed](screenshots/ev-27-systemd-service-event.png)

<img src="screenshots/ev-27-systemd-service-alert.png" alt="Kibana alert of EV-27: Linux Systemd Service Created or Changed" width="900">

*Limit: The event names the file, not the user or program that wrote it. Only one folder on one machine is watched. Editing an existing service file in place was not tested live.*

### EV-28

**IDS Unlisted Machine Contacts a Management Port.** Kali, a machine that the lab does not know, reached port 22 of the Ubuntu endpoint at the start of its scan.

Alert `122b54622264`, medium, 2026-12-24 16:39:18 UTC, from 1 source event. Test S11 in campaign [t20261224-170056](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md).

![Source events of EV-28: IDS Unlisted Machine Contacts a Management Port](screenshots/ev-28-unlisted-machine-event.png)

<img src="screenshots/ev-28-unlisted-machine-alert.png" alt="Kibana alert of EV-28: IDS Unlisted Machine Contacts a Management Port" width="900">

*Limit: The source is the alias of every unregistered machine. That it was Kali rests on the report of Kali itself ([case](investigation-unregistered-scan.md)).*

### EV-29

**IDS Authorised Scan Recorded.** Kali scanned the Ubuntu endpoint again, this time as an authorised scanner. Both signature events carry the mark `authorised-scanner`, so only this low-severity record was raised and the four scan rules stayed silent.

Alert `0bdd6928ca17`, low, 2026-12-24 17:19:05 UTC, from 2 source events. Test S12 in campaign [t20261224-172953](validation/runs/campaign-t20261224-172953-20261224T173033Z/summary.md).

![Source events of EV-29: IDS Authorised Scan Recorded](screenshots/ev-29-authorised-scan-event.png)

<img src="screenshots/ev-29-authorised-scan-alert.png" alt="Kibana alert of EV-29: IDS Authorised Scan Recorded" width="900">

*Limit: The mark depends on a list kept by hand. The source is the alias of every unregistered machine; that it was Kali rests on its signed report.*

### EV-32

**ASP.NET Compile Followed by Unusual Child Process.** The web server process `w3wp.exe` started the Visual Basic compiler, and 25 seconds later `cmd.exe`. The order of the two is what the rule looks for.

Alert `c2c0e3ba8a5b`, high, 2026-12-24 08:29:07 UTC, from 2 source events. Test S09 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-32: ASP.NET Compile Followed by Unusual Child Process](screenshots/ev-32-compile-then-shell-event.png)

<img src="screenshots/ev-32-compile-then-shell-alert.png" alt="Kibana alert of EV-32: ASP.NET Compile Followed by Unusual Child Process" width="900">

*Limit: The test page was compiled by its first visit. No vulnerability was used, and the command is fixed and harmless.*

### EV-33

**IIS Cookieless Path With Traversal (CVE-2026-105519 Traits).** The network IDS recorded a request for `WebResource.axd` with the extra path part `(X(...))`, a trait described for CVE-2026-105519.

Alert `0f5f4ddbd1ab`, medium, 2026-12-24 08:28:55 UTC, from 1 source event. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-33: IIS Cookieless Path With Traversal (CVE-2026-105519 Traits)](screenshots/ev-33-cookieless-traversal-event.png)

<img src="screenshots/ev-33-cookieless-traversal-alert.png" alt="Kibana alert of EV-33: IIS Cookieless Path With Traversal (CVE-2026-105519 Traits)" width="900">

*Limit: The rule finds the form of the request. No exploit was sent, and the server answered 404.*

### EV-34

**IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits).** A request for the short file name `DETECT~1.TXT` was answered with 404, and a request for a part of `sample.txt` with 206. The rule needs both from the same source.

Alert `adf0fc314822`, medium, 2026-12-24 08:28:55 UTC, from 2 source events. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-34: IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits)](screenshots/ev-34-short-name-probe-event.png)

<img src="screenshots/ev-34-short-name-probe-alert.png" alt="Kibana alert of EV-34: IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits)" width="900">

*Limit: Both answers are normal server behaviour. The alert shows the traits of CVE-2026-145705, not an attack with it.*

### EV-35

**ASP.NET Runtime Compiled VB.NET Code.** The web server process started the compiler `vbc.exe`. This also happens in normal operation, so the severity is low.

Alert `c89801349209`, low, 2026-12-24 08:28:55 UTC, from 1 source event. Test S09 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-35: ASP.NET Runtime Compiled VB.NET Code](screenshots/ev-35-vb-compilation-event.png)

<img src="screenshots/ev-35-vb-compilation-alert.png" alt="Kibana alert of EV-35: ASP.NET Runtime Compiled VB.NET Code" width="900">

*Limit: A web page in Visual Basic causes this alert the first time it is opened. Alone it proves nothing.*

### EV-36

**IIS Request With NemesIIS Traits (CVE-2026-142748).** A request with `/.../.../` and `aspnet_webadmin` in its address, two traits described for CVE-2026-142748.

Alert `fb43af587f72`, high, 2026-12-24 08:29:07 UTC, from 1 source event. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-36: IIS Request With NemesIIS Traits (CVE-2026-142748)](screenshots/ev-36-nemesiis-request-event.png)

<img src="screenshots/ev-36-nemesiis-request-alert.png" alt="Kibana alert of EV-36: IIS Request With NemesIIS Traits (CVE-2026-142748)" width="900">

*Limit: The rule finds the form of the request. No exploit was sent, and the server answered 404.*

### EV-37

**SMB Connections to Several Hosts.** Windows 11 opened port 445 on three other machines within 9 milliseconds. Sysmon recorded each connection.

Alert `b1ae0d3bee4c`, medium, 2026-12-24 08:08:55 UTC, from 3 source events. Test S06 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-37: SMB Connections to Several Hosts](screenshots/ev-37-smb-many-targets-event.png)

<img src="screenshots/ev-37-smb-many-targets-alert.png" alt="Kibana alert of EV-37: SMB Connections to Several Hosts" width="900">

*Limit: Three connections are the minimum of the rule. Only connections were opened, no logon and no file access.*

### EV-38

**Log4Shell-Style or OGNL Expression in a Web Request.** A Log4Shell text in the query of a web request, found in the web server log. The network IDS saw the same kind of request in EV-17.

Alert `f2e212dbb288`, medium, 2026-12-24 08:28:31 UTC, from 1 source event. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-38: Log4Shell-Style or OGNL Expression in a Web Request](screenshots/ev-38-expression-injection-event.png)

<img src="screenshots/ev-38-expression-injection-alert.png" alt="Kibana alert of EV-38: Log4Shell-Style or OGNL Expression in a Web Request" width="900">

*Limit: The address in the text ends in `.invalid` and cannot exist. The test page does not use Log4j.*

### EV-39

**Path Traversal in a Web Request.** A web request asked for `../../detection-test.txt`, a path outside the web folder.

Alert `23ef2e1d5e5f`, medium, 2026-12-24 08:28:37 UTC, from 1 source event. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-39: Path Traversal in a Web Request](screenshots/ev-39-path-traversal-event.png)

<img src="screenshots/ev-39-path-traversal-alert.png" alt="Kibana alert of EV-39: Path Traversal in a Web Request" width="900">

*Limit: The test page ignores the value. The answer 200 is the normal page, not the file.*

### EV-40

**Web Server Scan With Many Failed Requests.** 29 requests for pages that do not exist, all in the same second. The rule needs at least 20 failed requests for 10 different addresses.

Alert `d79754567624`, medium, 2026-12-24 08:28:46 UTC, from 29 source events. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-40: Web Server Scan With Many Failed Requests](screenshots/ev-40-web-reconnaissance-event.png)

<img src="screenshots/ev-40-web-reconnaissance-alert.png" alt="Kibana alert of EV-40: Web Server Scan With Many Failed Requests" width="900">

*Limit: A slow scan stays below the limit. A broken web application can also cause many errors.*

### EV-41

**Script File Created in a Web Folder.** PowerShell wrote `default.aspx` into a web folder. A file placed from outside the web server is one way to leave a web shell.

Alert `a3ed04a1c54a`, medium, 2026-12-24 08:28:43 UTC, from 1 source event. Test S09 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-41: Script File Created in a Web Folder](screenshots/ev-41-script-created-event.png)

<img src="screenshots/ev-41-script-created-alert.png" alt="Kibana alert of EV-41: Script File Created in a Web Folder" width="900">

*Limit: Only Windows 11 records its web folder. The file here was the harmless page of the test itself.*

### EV-42

**System Discovery From a Web Server Shell.** The web server process started `cmd.exe`, and this shell started `whoami.exe` 42 milliseconds later. This continues the process tree of EV-18.

Alert `cb36ea91ff72`, high, 2026-12-24 08:28:37 UTC, from 2 source events. Test S09 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-42: System Discovery From a Web Server Shell](screenshots/ev-42-web-server-discovery-event.png)

<img src="screenshots/ev-42-web-server-discovery-alert.png" alt="Kibana alert of EV-42: System Discovery From a Web Server Shell" width="900">

*Limit: The rule joins the shell and the command. The command is fixed and harmless.*

### EV-43

**IDS Known Attack Signature.** A public Suricata signature recognised the start text of a Windows script tool in a message to the Ubuntu endpoint.

Alert `8fa24fb2ee96`, high, 2026-12-24 11:13:58 UTC, from 1 source event. Test S27 in campaign [t20261224-110946](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md).

![Source events of EV-43: IDS Known Attack Signature](screenshots/ev-43-ids-attack-signature-event.png)

<img src="screenshots/ev-43-ids-attack-signature-alert.png" alt="Kibana alert of EV-43: IDS Known Attack Signature" width="900">

*Limit: The message was one line of harmless text to the SSH port, which refused it. No attack took place and no command ran.*

### EV-44

**IDS One Source Probes Several Hosts.** One source reached four machines within three seconds. The picture shows the seven connection records of this test. The alert counted nine, because its time window also held one connection each from the next two tests. The last three records are closing packets, not new connections.

Alert `7e81bbbe1f91`, medium, 2026-12-24 11:14:10 UTC, from 7 source events. Test S25 in campaign [t20261224-110946](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md).

![Source events of EV-44: IDS One Source Probes Several Hosts](screenshots/ev-44-ids-host-sweep-event.png)

<img src="screenshots/ev-44-ids-host-sweep-alert.png" alt="Kibana alert of EV-44: IDS One Source Probes Several Hosts" width="900">

*Limit: Normal administration that reaches four machines in a short time causes the same alert.*

### EV-45

**IDS Many Different Attack Signatures.** Six different public signatures matched within one connection to the Ubuntu endpoint. The rule needs five.

Alert `4f5b78939340`, high, 2026-12-24 11:14:04 UTC, from 6 source events. Test S27 in campaign [t20261224-110946](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md).

![Source events of EV-45: IDS Many Different Attack Signatures](screenshots/ev-45-ids-many-signatures-event.png)

<img src="screenshots/ev-45-ids-many-signatures-alert.png" alt="Kibana alert of EV-45: IDS Many Different Attack Signatures" width="900">

*Limit: All six texts were in one harmless line, sent on purpose. Real activity would be spread over time.*

### EV-46

**IDS Service and Port Enumeration.** The scan from Kali reached three database ports of the Ubuntu endpoint. Suricata has a public signature for each. It is the same scan as in EV-28.

Alert `1e757ed4da4c`, medium, 2026-12-24 16:39:12 UTC, from 3 source events. Test S11 in campaign [t20261224-170056](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md).

![Source events of EV-46: IDS Service and Port Enumeration](screenshots/ev-46-ids-service-enumeration-event.png)

<img src="screenshots/ev-46-ids-service-enumeration-alert.png" alt="Kibana alert of EV-46: IDS Service and Port Enumeration" width="900">

*Limit: The source is the alias of every unregistered machine. That it was Kali rests on the report of Kali itself ([case](investigation-unregistered-scan.md)).*

### EV-47

**IDS SMB Service Probe.** A machine offered only version 1 of the file sharing protocol SMB, as some scanners do.

Alert `3f771de5d60e`, medium, 2026-12-24 11:13:58 UTC, from 1 source event. Test S26 in campaign [t20261224-110946](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md).

![Source events of EV-47: IDS SMB Service Probe](screenshots/ev-47-ids-smb-probe-event.png)

<img src="screenshots/ev-47-ids-smb-probe-alert.png" alt="Kibana alert of EV-47: IDS SMB Service Probe" width="900">

*Limit: Finds the greeting only. No exploit was sent, and nothing shows whether the target accepts version 1.*

## Archived and controlled records

An evidence ID never changes, so these 4 items keep their numbers. The originals are preserved unchanged outside this repository. None of them is the only proof of a rule.

| ID | Item | Class | Status of the original | Public evidence |
|---|---|---|---|---|
| EV-20 | Full-page pictures of 24 December for EV-04 to EV-19, EV-24, EV-25, EV-27, EV-28 and EV-29 (47 pictures; four alerts were captured twice, because the first window was too low, and one event table twice, because it also showed a connection of another test) | **Superseded capture.** Earlier pictures of the same records. The pictures of 25 December are the authoritative ones | Private, unchanged | The pictures of 25 December in the items named on the left |
| EV-21 | Complete campaign reports with raw alert documents | **Raw security telemetry.** Complete alert documents with endpoint identity metadata and infrastructure identifiers. They are excluded on purpose, as part of responsible evidence handling | Private, unchanged | [Sanitised alert records](alert-records.md) of eight original documents, the public report of each test run in `docs/validation/runs`, and one alert for each rule in this register |
| EV-22 | Earlier dashboard pictures from campaigns | **Superseded capture.** They show the same dashboard with the data of earlier runs. EV-03 is the authoritative one | Private, unchanged | EV-03, the same dashboard with the final data |
| EV-23 | Alert register of 21 December 2026 (five Windows alerts) | **Historical record.** A list of five alerts of older rule versions, kept as project history. It is not evidence for the current rules, and no pictures of it were ever taken | Private, unchanged; pictures were never taken | EV-04, EV-05, EV-07, EV-08 and EV-09 show an alert of the current version of each of the five rules |

## Proof of each rule

A rule is PASS because of a scheduled alert that a test report traces to its test, not because of a picture. A picture shows one such alert. Of the 36 PASS rules, 36 have a picture and 0 rest on the test report alone.

In 10 cases the picture shows an alert of an earlier run that was traced as well, and a later run decides the result.

| Rule | Picture | Test and run in the picture | Run that decides the result |
|---|---|---|---|
| Linux SSH Authentication Failure | [EV-12](#ev-12) | S22, c20261224-054432 | The same |
| Linux Systemd Service Created or Changed | [EV-27](#ev-27) | S31, t20261224-141147 | The same |
| Multiple Destination Port Connections | [EV-25](#ev-25) | S05, t20261224-124459 | The same |
| Windows Failed Logon Event | [EV-05](#ev-05) | S02, c20261224-054432 | t20261224-124459 |
| Windows Failed Logons by Source | [EV-06](#ev-06) | S02, c20261224-054432 | t20261224-115631 |
| Windows Account Created | [EV-07](#ev-07) | S03, c20261224-054432 | t20261224-124459 |
| Windows PowerShell Encoded Command Switch | [EV-04](#ev-04) | S20, c20261224-054432 | t20261224-122743 |
| Windows Security Group Membership Changed | [EV-08](#ev-08) | S03, c20261224-054432 | t20261224-124459 |
| Windows Service Installation | [EV-09](#ev-09) | S21, c20261224-054432 | t20261224-122743 |
| Defender Exclusion Added | [EV-11](#ev-11) | S08, c20261224-054432 | t20261224-124459 |
| ASP.NET Compile Followed by Unusual Child Process | [EV-32](#ev-32) | S09, t20261224-082358 | The same |
| IIS Cookieless Path With Traversal (CVE-2026-105519 Traits) | [EV-33](#ev-33) | S10, t20261224-082358 | The same |
| IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits) | [EV-34](#ev-34) | S10, t20261224-082358 | The same |
| ASP.NET Runtime Compiled VB.NET Code | [EV-35](#ev-35) | S09, t20261224-082358 | The same |
| IIS Request With NemesIIS Traits (CVE-2026-142748) | [EV-36](#ev-36) | S10, t20261224-082358 | The same |
| SMB Connections to Several Hosts | [EV-37](#ev-37) | S06, c20261224-054432 | The same |
| Suspicious Scheduled Task Created | [EV-10](#ev-10) | S07, c20261224-054432 | t20261224-124459 |
| Log4Shell-Style or OGNL Expression in a Web Request | [EV-38](#ev-38) | S10, t20261224-082358 | The same |
| Path Traversal in a Web Request | [EV-39](#ev-39) | S10, t20261224-082358 | The same |
| Web Server Scan With Many Failed Requests | [EV-40](#ev-40) | S10, t20261224-082358 | The same |
| Script File Created in a Web Folder | [EV-41](#ev-41) | S09, t20261224-082358 | The same |
| System Discovery From a Web Server Shell | [EV-42](#ev-42) | S09, t20261224-082358 | The same |
| Web Server Process Started a Shell | [EV-18](#ev-18) | S09, t20261224-082358 | The same |
| Web Server Process Wrote a Script or Program | [EV-19](#ev-19) | S09, t20261224-082358 | The same |
| SQL Injection Pattern in a Web Request | [EV-16](#ev-16) | S10, t20261224-082358 | The same |
| IDS Known Attack Signature | [EV-43](#ev-43) | S27, t20261224-110946 | The same |
| IDS Authorised Scan Recorded | [EV-29](#ev-29) | S12, t20261224-172953 | The same |
| IDS One Source Probes Several Hosts | [EV-44](#ev-44) | S25, t20261224-110946 | The same |
| IDS Connections to Many Ports | [EV-15](#ev-15) | S24, t20261224-073512 | t20261224-170056 |
| IDS Many Different Attack Signatures | [EV-45](#ev-45) | S27, t20261224-110946 | The same |
| IDS Port Scan | [EV-14](#ev-14) | S24, t20261224-073512 | t20261224-170056 |
| IDS Service and Port Enumeration | [EV-46](#ev-46) | S11, t20261224-170056 | The same |
| IDS SMB Service Probe | [EV-47](#ev-47) | S26, t20261224-110946 | The same |
| IDS Unlisted Machine Contacts a Management Port | [EV-28](#ev-28) | S11, t20261224-170056 | The same |
| IDS Vulnerability Scanner Identified | [EV-24](#ev-24) | S23, t20261224-130132 | The same |
| IDS Web Attack Pattern | [EV-17](#ev-17) | S10, t20261224-082358 | The same |
