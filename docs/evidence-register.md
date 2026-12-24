# Evidence register

Pictures of real alerts and of the events that raised them. Built by `scripts/build-evidence-register.py`, which checks every item against the public campaign reports.

**24 published items with 45 pictures. 20 of the 36 rules with the result PASS have their own pictures; 16 do not.** This is a selection, not complete coverage: [rules without a picture](#rules-without-a-picture).

| Section | Contents |
|---|---|
| [How the pictures were made](#how-the-pictures-were-made) | Source, anonymisation and checks |
| [Published items](#published-items) | Register |
| [Gallery](#gallery) | Pictures with explanations |
| [Withheld](#withheld) | What stays private, and why |
| [Rules without a picture](#rules-without-a-picture) | Gaps |

## How the pictures were made

- **Source:** pages of the running Kibana, opened with `scripts/capture-evidence.py`: the alert in Elastic Security and its source events in Discover. No test was repeated and no event was created for a picture.
- **Original:** the full page is kept in the private evidence folder and never changed. It shows menus, search bars and internal IDs that a reader does not need.
- **Public copy:** a separate file with only the alert panel or the event table, made by `scripts/publish-evidence.py`. It covers machine GUIDs, account SIDs, hardware addresses and long IDs, if any are visible.
- **Aliases:** names, accounts and private addresses were already replaced when the events were stored ([anonymisation](telemetry-anonymization.md)). So the same machine has the same alias in every picture, in the campaign reports and in the documents. Not even the private originals of these pages show real addresses.
- **Kept readable:** times (UTC), ports, event IDs, status codes, severity, rule names and the harmless test commands. Kibana writes ports with a comma: `8,081` is port 8081.
- **Checks:** the visible text of every alert and event picture is in [evidence-text.json](evidence-text.json) and is searched for private data by `scripts/check-public-repo.py`. In addition, every picture was looked at.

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
| [EV-01](#ev-01) | Security operations dashboard | Overview | - | 2026-12-22 | No separate original; captured with aliases | Yes, 1 picture | Aliases since storage; no Kibana frame | 55 alerts of three rounds of tests with the first eight rules |
| [EV-02](#ev-02) | The 36 active detection rules | Overview | - | 2026-12-24 | No separate original; shows no host data | Yes, 1 picture | Not needed: rule names and states only | 36 of 37 rules switched on; last run succeeded |
| [EV-03](#ev-03) | SOC operations dashboard | Overview | - | 2026-12-24 | Private, kept unchanged | Yes, 1 picture | Aliases since storage; two account names replaced in the public copy | 30 of 30 panels with stored data |
| [EV-04](#ev-04) | Windows PowerShell Encoded Command Switch | Alert and source event | S20, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-05](#ev-05) | Windows Failed Logon Event | Alert and source event | S02, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-06](#ev-06) | Windows Failed Logons by Source | Alert and source events | S02, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-07](#ev-07) | Windows Account Created | Alert and source event | S03, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-08](#ev-08) | Windows Security Group Membership Changed | Alert and source event | S03, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-09](#ev-09) | Windows Service Installation | Alert and source event | S21, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-10](#ev-10) | Suspicious Scheduled Task Created | Alert and source event | S07, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-11](#ev-11) | Defender Exclusion Added | Alert and source event | S08, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-12](#ev-12) | Linux SSH Authentication Failure | Alert and source event | S22, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-13](#ev-13) | Multiple Destination Port Connections | Alert and source events | S05, [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-14](#ev-14) | IDS Port Scan | Alert and source event | S24, [t20261224-073512](validation/runs/campaign-t20261224-073512-20261224T073956Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-15](#ev-15) | IDS Connections to Many Ports | Alert and source events | S24, [t20261224-073512](validation/runs/campaign-t20261224-073512-20261224T073956Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-16](#ev-16) | SQL Injection Pattern in a Web Request | Alert and source event | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-17](#ev-17) | IDS Web Attack Pattern | Alert and source event | S10, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-18](#ev-18) | Web Server Process Started a Shell | Alert and source event | S09, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-19](#ev-19) | Web Server Process Wrote a Script or Program | Alert and source event | S09, [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-24](#ev-24) | IDS Vulnerability Scanner Identified | Alert and source events | S23, [t20261224-130132](validation/runs/campaign-t20261224-130132-20261224T130207Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-25](#ev-25) | Multiple Destination Port Connections | Alert and source events | S05, [t20261224-124459](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-27](#ev-27) | Linux Systemd Service Created or Changed | Alert and source event | S31, [t20261224-141147](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped; 3 identifiers covered | PASS, scheduled alert, traced |
| [EV-28](#ev-28) | IDS Unlisted Machine Contacts a Management Port | Alert and source event | S11, [t20261224-170056](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |
| [EV-29](#ev-29) | IDS Authorised Scan Recorded | Alert and source events | S12, [t20261224-172953](validation/runs/campaign-t20261224-172953-20261224T173033Z/summary.md) | 2026-12-24 | Private, kept | Yes, 2 pictures | Aliases since storage; cropped | PASS, scheduled alert, traced |

## Gallery

Every alert below was raised by the rule's own schedule. The activity was a controlled, harmless test.

### EV-01

**Security operations dashboard.** Alerts by severity, rule, endpoint and source during a controlled test of the first eight rules.

![Security operations dashboard](screenshots/security-operations-overview.png)

*Limit: Shows an early state with 8 rules and 3 endpoints. Rule versions have changed since.*

### EV-02

**The 36 active detection rules.** The rule list in Kibana, filtered to enabled rules. Kibana holds 37 rules: these 36 and the retired Outlook rule, which is switched off.

![The 36 active detection rules](screenshots/detection-rules.png)

*Limit: Shows that rules run, not that they are validated. The notice at the top reports gaps in rule runs, probably from times when the lab was switched off.*

### EV-03

**SOC operations dashboard.** Events, logons, PowerShell, services, network, web attack and IDS alerts since 20 December 2026. Taken in the morning of 24 December, so it shows 374 alerts and not the later tests. In this public copy two names of invented test accounts were replaced on 25 December by `lab-user-01` and `lab-user-02` (three table cells); nothing else was changed. The original is kept in the private evidence.

![SOC operations dashboard](screenshots/soc-operations.png)

*Limit: Most activity comes from controlled tests. The page is long; open the picture to read details.*

### EV-04

**Windows PowerShell Encoded Command Switch.** PowerShell was started with the switch `-EncodedCommand`, which hides the command from a quick look. The decoded text only prints the date.

Alert `ed3f2d0a4c12`, medium, 2026-12-24 06:38:56 UTC, from 1 source event. Test S20 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-04: Windows PowerShell Encoded Command Switch](screenshots/ev-04-encoded-powershell-event.png)

<img src="screenshots/ev-04-encoded-powershell-alert.png" alt="Kibana alert of EV-04: Windows PowerShell Encoded Command Switch" width="380">

*Limit: Finds the switch, not what the command does.*

### EV-05

**Windows Failed Logon Event.** The domain controller refused a Kerberos logon from Windows 11: event 4771 with status `0x18`, wrong password.

Alert `feb13deeb328`, low, 2026-12-24 08:08:55 UTC, from 1 source event. Test S02 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-05: Windows Failed Logon Event](screenshots/ev-05-domain-failed-logon-event.png)

<img src="screenshots/ev-05-domain-failed-logon-alert.png" alt="Kibana alert of EV-05: Windows Failed Logon Event" width="380">

*Limit: One failure proves no attack. The rule raises one alert for every failure.*

### EV-06

**Windows Failed Logons by Source.** The same six failures counted by source address: six events in one alert, instead of six alerts to read.

Alert `8d6e9d8efc3d`, medium, 2026-12-24 08:09:07 UTC, from 6 source events. Test S02 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-06: Windows Failed Logons by Source](screenshots/ev-06-repeated-failed-logons-event.png)

<img src="screenshots/ev-06-repeated-failed-logons-alert.png" alt="Kibana alert of EV-06: Windows Failed Logons by Source" width="380">

*Limit: Slow guessing below five failures in six minutes stays below the threshold.*

### EV-07

**Windows Account Created.** A test account was created in the domain (event 4720) and deleted after the test.

Alert `2e35e0667193`, medium, 2026-12-24 08:08:46 UTC, from 1 source event. Test S03 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-07: Windows Account Created](screenshots/ev-07-account-created-event.png)

<img src="screenshots/ev-07-account-created-alert.png" alt="Kibana alert of EV-07: Windows Account Created" width="380">

*Limit: The rule does not judge whether the account was approved.*

### EV-08

**Windows Security Group Membership Changed.** The test account was added to a domain group (event 4728).

Alert `a66171eff6b3`, high, 2026-12-24 08:08:46 UTC, from 1 source event. Test S03 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-08: Windows Security Group Membership Changed](screenshots/ev-08-group-membership-event.png)

<img src="screenshots/ev-08-group-membership-alert.png" alt="Kibana alert of EV-08: Windows Security Group Membership Changed" width="380">

*Limit: The test group had no rights. The rule reports every security group except the default group of new accounts.*

### EV-09

**Windows Service Installation.** A new service was registered (event 7045). It was disabled, its program does not exist, and it was removed again.

Alert `766b2b52b83a`, medium, 2026-12-24 06:43:59 UTC, from 1 source event. Test S21 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-09: Windows Service Installation](screenshots/ev-09-service-installed-event.png)

<img src="screenshots/ev-09-service-installed-alert.png" alt="Kibana alert of EV-09: Windows Service Installation" width="380">

*Limit: The pipeline also replaces the word VANTAGE inside the service name with `DOMAIN-01`, because it is the name of the lab domain.*

### EV-10

**Suspicious Scheduled Task Created.** `schtasks.exe` created a task that would run a file from a folder every user can write to. Its start date was in 2099.

Alert `c00fbfef3d8e`, medium, 2026-12-24 08:08:31 UTC, from 1 source event. Test S07 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-10: Suspicious Scheduled Task Created](screenshots/ev-10-scheduled-task-event.png)

<img src="screenshots/ev-10-scheduled-task-alert.png" alt="Kibana alert of EV-10: Suspicious Scheduled Task Created" width="380">

*Limit: Tasks created through PowerShell or the Windows interface are not covered.*

### EV-11

**Defender Exclusion Added.** A command line that contains the Defender exclusion command. It stood behind `if ($false)`, so Defender was never changed.

Alert `953498d29b81`, medium, 2026-12-24 08:09:10 UTC, from 1 source event. Test S08 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-11: Defender Exclusion Added](screenshots/ev-11-defender-exclusion-event.png)

<img src="screenshots/ev-11-defender-exclusion-alert.png" alt="Kibana alert of EV-11: Defender Exclusion Added" width="380">

*Limit: Finds the command text. It does not show whether an exclusion took effect. Kibana puts a warning sign next to the ATT&CK technique of this rule.*

### EV-12

**Linux SSH Authentication Failure.** A login with an invented user name was refused by the Ubuntu endpoint. The pipeline also cut the words after "password" from the message.

Alert `b1b0240a2372`, low, 2026-12-24 05:48:51 UTC, from 1 source event. Test S22 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-12: Linux SSH Authentication Failure](screenshots/ev-12-ssh-failed-login-event.png)

<img src="screenshots/ev-12-ssh-failed-login-alert.png" alt="Kibana alert of EV-12: Linux SSH Authentication Failure" width="380">

*Limit: One alert per failure; no count over time.*

### EV-13

**Multiple Destination Port Connections.** Windows 11 connected to twelve ports of the Ubuntu endpoint within a second. Sysmon recorded each connection.

Alert `e80e310f5268`, medium, 2026-12-24 08:09:07 UTC, from 12 source events. Test S05 in campaign [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md).

![Source events of EV-13: Multiple Destination Port Connections](screenshots/ev-13-port-connections-event.png)

<img src="screenshots/ev-13-port-connections-alert.png" alt="Kibana alert of EV-13: Multiple Destination Port Connections" width="380">

*Limit: Seen by the endpoint itself. A machine without Sysmon needs the network IDS.*

### EV-14

**IDS Port Scan.** Suricata recognised a slow scan of the Ubuntu endpoint from its packets, without any software on the target.

Alert `584007d55ead`, medium, 2026-12-24 07:39:04 UTC, from 1 source event. Test S24 in campaign [t20261224-073512](validation/runs/campaign-t20261224-073512-20261224T073956Z/summary.md).

![Source events of EV-14: IDS Port Scan](screenshots/ev-14-ids-port-scan-event.png)

<img src="screenshots/ev-14-ids-port-scan-alert.png" alt="Kibana alert of EV-14: IDS Port Scan" width="380">

*Limit: One signature match. The scan came from the SIEM, not from an outside machine.*

### EV-15

**IDS Connections to Many Ports.** The same scan as connection records: 32 connections to 32 ports, one alert.

Alert `274835441d8a`, medium, 2026-12-24 07:39:04 UTC, from 32 source events. Test S24 in campaign [t20261224-073512](validation/runs/campaign-t20261224-073512-20261224T073956Z/summary.md).

![Source events of EV-15: IDS Connections to Many Ports](screenshots/ev-15-ids-many-ports-event.png)

<img src="screenshots/ev-15-ids-many-ports-alert.png" alt="Kibana alert of EV-15: IDS Connections to Many Ports" width="380">

*Limit: Very slow scans over several rule windows are missed.*

### EV-16

**SQL Injection Pattern in a Web Request.** A request with a typical SQL injection text, found in the web server log.

Alert `7ab4e0149463`, medium, 2026-12-24 08:28:37 UTC, from 1 source event. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-16: SQL Injection Pattern in a Web Request](screenshots/ev-16-sql-injection-event.png)

<img src="screenshots/ev-16-sql-injection-alert.png" alt="Kibana alert of EV-16: SQL Injection Pattern in a Web Request" width="380">

*Limit: The test page has no database. The alert shows an attempt, not a success.*

### EV-17

**IDS Web Attack Pattern.** Suricata found the Log4Shell text in the address of a web request.

Alert `f578c9f262a2`, medium, 2026-12-24 08:29:04 UTC, from 1 source event. Test S10 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-17: IDS Web Attack Pattern](screenshots/ev-17-ids-web-attack-event.png)

<img src="screenshots/ev-17-ids-web-attack-alert.png" alt="Kibana alert of EV-17: IDS Web Attack Pattern" width="380">

*Limit: Works only for unencrypted web traffic. The test page does not use Log4j.*

### EV-18

**Web Server Process Started a Shell.** The web server process `w3wp.exe` started `cmd.exe`. This is a strong sign of a web shell.

Alert `3c81a11ac1ca`, high, 2026-12-24 08:28:46 UTC, from 1 source event. Test S09 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-18: Web Server Process Started a Shell](screenshots/ev-18-web-server-shell-event.png)

<img src="screenshots/ev-18-web-server-shell-alert.png" alt="Kibana alert of EV-18: Web Server Process Started a Shell" width="380">

*Limit: The test page starts a fixed, harmless command and accepts no input.*

### EV-19

**Web Server Process Wrote a Script or Program.** The web server process wrote an `.aspx` file into its own folder, as an attacker would to leave a web shell. The first live test failed here, because Sysmon did not record this folder; after the correction it passed.

Alert `e8b110af6841`, high, 2026-12-24 08:28:43 UTC, from 1 source event. Test S09 in campaign [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md).

![Source events of EV-19: Web Server Process Wrote a Script or Program](screenshots/ev-19-web-server-wrote-file-event.png)

<img src="screenshots/ev-19-web-server-wrote-file-alert.png" alt="Kibana alert of EV-19: Web Server Process Wrote a Script or Program" width="380">

*Limit: The file had harmless content. Only Windows 11 records this folder.*

### EV-24

**IDS Vulnerability Scanner Identified.** A real Nessus scan of the domain controller, started by hand with safe checks and without credentials. The scanner named itself in its web requests to the remote management port.

Alert `bc2ee0ecdacc`, medium, 2026-12-24 12:49:06 UTC, from 2 source events. Test S23 in campaign [t20261224-130132](validation/runs/campaign-t20261224-130132-20261224T130207Z/summary.md).

![Source events of EV-24: IDS Vulnerability Scanner Identified](screenshots/ev-24-nessus-scan-event.png)

<img src="screenshots/ev-24-nessus-scan-alert.png" alt="Kibana alert of EV-24: IDS Vulnerability Scanner Identified" width="380">

*Limit: Finds scanners that name themselves. A scanner with a changed name is not recognised by this rule.*

### EV-25

**Multiple Destination Port Connections.** The same test as EV-13, on Windows 10. It connected to twelve ports of the Ubuntu endpoint within a second, and Sysmon recorded each connection.

Alert `e129b9ea0ccf`, medium, 2026-12-24 12:49:12 UTC, from 12 source events. Test S05 in campaign [t20261224-124459](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md).

![Source events of EV-25: Multiple Destination Port Connections](screenshots/ev-25-windows-10-ports-event.png)

<img src="screenshots/ev-25-windows-10-ports-alert.png" alt="Kibana alert of EV-25: Multiple Destination Port Connections" width="380">

*Limit: Seen by the endpoint itself. A machine without Sysmon needs the network IDS.*

### EV-27

**Linux Systemd Service Created or Changed.** A test service was created in the systemd folder of the Ubuntu endpoint, changed with a drop-in file, started once and removed. This is the alert for the new service file; the drop-in file raised a second one.

Alert `bde9f9cf03ef`, medium, 2026-12-24 14:14:36 UTC, from 1 source event. Test S31 in campaign [t20261224-141147](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md).

![Source events of EV-27: Linux Systemd Service Created or Changed](screenshots/ev-27-systemd-service-event.png)

<img src="screenshots/ev-27-systemd-service-alert.png" alt="Kibana alert of EV-27: Linux Systemd Service Created or Changed" width="380">

*Limit: The event names the file, not the user or program that wrote it. Only one folder on one machine is watched. Editing an existing service file in place was not tested live.*

### EV-28

**IDS Unlisted Machine Contacts a Management Port.** Kali, a machine that the lab does not know, reached port 22 of the Ubuntu endpoint at the start of its scan.

Alert `122b54622264`, medium, 2026-12-24 16:39:18 UTC, from 1 source event. Test S11 in campaign [t20261224-170056](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md).

![Source events of EV-28: IDS Unlisted Machine Contacts a Management Port](screenshots/ev-28-unlisted-machine-event.png)

<img src="screenshots/ev-28-unlisted-machine-alert.png" alt="Kibana alert of EV-28: IDS Unlisted Machine Contacts a Management Port" width="380">

*Limit: The source is the alias of every unregistered machine. That it was Kali rests on the report of Kali itself ([case](investigation-unregistered-scan.md)).*

### EV-29

**IDS Authorised Scan Recorded.** Kali scanned the Ubuntu endpoint again, this time as an authorised scanner. Both signature events carry the mark `authorised-scanner`, so only this low-severity record was raised and the four scan rules stayed silent.

Alert `0bdd6928ca17`, low, 2026-12-24 17:19:05 UTC, from 2 source events. Test S12 in campaign [t20261224-172953](validation/runs/campaign-t20261224-172953-20261224T173033Z/summary.md).

![Source events of EV-29: IDS Authorised Scan Recorded](screenshots/ev-29-authorised-scan-event.png)

<img src="screenshots/ev-29-authorised-scan-alert.png" alt="Kibana alert of EV-29: IDS Authorised Scan Recorded" width="380">

*Limit: The mark depends on a list kept by hand. The source is the alias of every unregistered machine; that it was Kali rests on its signed report.*

## Withheld

| ID | Evidence | Status of the original | Why it is not published |
|---|---|---|---|
| EV-20 | Full-page originals of EV-04 to EV-19, EV-24, EV-25, EV-27, EV-28 and EV-29 (47 pictures; four alerts were captured twice, because the first window was too low, and one event table twice, because it also showed a connection of another test) | Private, unchanged | Show the Kibana frame, menus and search bars around the evidence. The public copies contain everything that matters |
| EV-21 | Complete campaign reports with raw alert documents | Private, unchanged | Contain agent IDs, machine GUIDs and full event documents. Public summaries are linked above |
| EV-22 | Earlier dashboard pictures from campaigns | Private, unchanged | Replaced by EV-03, which shows the same dashboard with the final data |
| EV-23 | Alert register of 21 December 2026 (five Windows alerts) | Private, unchanged; pictures were never taken | The five rules are shown with their current versions in EV-04, EV-05, EV-07, EV-08 and EV-09 |
| EV-26 | Results of the Nessus scan of test S23: summary and 32 findings as CSV, HTML and JSON. Generated by VANTAGE from read-only answers of the Nessus API, not an original Nessus export | Private, unchanged; compared with the network sensor by time, machines and port | Contain real lab addresses, machine names and details of the domain controller. The result in short is in the [investigation](investigation-vulnerability-scan.md) |

## Rules without a picture

These 16 rules passed a live test. Their proof is the traced alert in the campaign report, linked in the [rule validation matrix](rule-validation-matrix.md); no picture was made, because a similar case is shown above.

| Rule | Similar item |
|---|---|
| ASP.NET Compile Followed by Unusual Child Process | EV-18 (same process tree) |
| IIS Cookieless Path With Traversal (CVE-2026-105519 Traits) | EV-17 (web request seen by the IDS) |
| IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits) | EV-16 (web server log) |
| ASP.NET Runtime Compiled VB.NET Code | EV-18 (processes of the web server) |
| IIS Request With NemesIIS Traits (CVE-2026-142748) | EV-16 (web server log) |
| SMB Connections to Several Hosts | EV-13 (connections recorded by Sysmon) |
| Log4Shell-Style or OGNL Expression in a Web Request | EV-17 (same request, seen by the IDS) |
| Path Traversal in a Web Request | EV-16 (web server log) |
| Web Server Scan With Many Failed Requests | EV-16 (web server log) |
| Script File Created in a Web Folder | EV-19 (same file) |
| System Discovery From a Web Server Shell | EV-18 (same process tree) |
| IDS Known Attack Signature | None |
| IDS One Source Probes Several Hosts | None |
| IDS Many Different Attack Signatures | None |
| IDS Service and Port Enumeration | EV-14, EV-15 (same scan) |
| IDS SMB Service Probe | None |
