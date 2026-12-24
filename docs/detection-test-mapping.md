# Detection-to-test mapping

All 36 rules: what each one needs and which test proves it. Built by `scripts/build-test-mapping.py`; counts measured 2026-12-24T17:31Z. The [interface for event scripts](event-script-interface.md) describes the tests.

A count of matches is no validation: normal activity also matches. Only the status line says what was proven.

## Overview

| Group | Rules |
|---|---|
| Real events and alerts exist: 36 | Linux SSH Authentication Failure, Linux Systemd Service Created or Changed, Multiple Destination Port Connections, Windows Failed Logon Event, Windows Failed Logons by Source, Windows Account Created, Windows PowerShell Encoded Command Switch, Windows Security Group Membership Changed, Windows Service Installation, Defender Exclusion Added, ASP.NET Compile Followed by Unusual Child Process, IIS Cookieless Path With Traversal (CVE-2026-105519 Traits), IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits), ASP.NET Runtime Compiled VB.NET Code, IIS Request With NemesIIS Traits (CVE-2026-142748), SMB Connections to Several Hosts, Suspicious Scheduled Task Created, Log4Shell-Style or OGNL Expression in a Web Request, Path Traversal in a Web Request, Web Server Scan With Many Failed Requests, Script File Created in a Web Folder, System Discovery From a Web Server Shell, Web Server Process Started a Shell, Web Server Process Wrote a Script or Program, SQL Injection Pattern in a Web Request, IDS Known Attack Signature, IDS Authorised Scan Recorded, IDS One Source Probes Several Hosts, IDS Connections to Many Ports, IDS Many Different Attack Signatures, IDS Port Scan, IDS Service and Port Enumeration, IDS SMB Service Probe, IDS Unlisted Machine Contacts a Management Port, IDS Vulnerability Scanner Identified, IDS Web Attack Pattern |
| Invented events only so far: 0 |  |
| Tested by an own script or by hand: 16 | Linux SSH Authentication Failure (S22), Linux Systemd Service Created or Changed (S31), Windows Failed Logon Event (S30), Windows Failed Logons by Source (S30), Windows PowerShell Encoded Command Switch (S20), Windows Service Installation (S21), IDS Known Attack Signature (S27), IDS Authorised Scan Recorded (S28), IDS One Source Probes Several Hosts (S25), IDS Connections to Many Ports (S24), IDS Many Different Attack Signatures (S27), IDS Port Scan (S24), IDS Service and Port Enumeration (S24), IDS SMB Service Probe (S26), IDS Unlisted Machine Contacts a Management Port (S29), IDS Vulnerability Scanner Identified (S23) |

A rule in the third group is also in one of the first two.

## How late events arrive

Rules run every 5 minutes and look back 6. An event that arrives more than 60 seconds late can be missed. Last hour before the measurement:

| Data | Events | Half within | 95 % within | Over 60 s |
|---|---|---|---|---|
| suricata.eve | 1095 | 8.6 s | 16.6 s | 2 |
| system.application | 76 | 0.1 s | 0.8 s | 0 |
| system.auth | 54 | 5.8 s | 9.3 s | 0 |
| system.security | 1627 | 1.0 s | 1.8 s | 0 |
| system.syslog | 180 | 2.5 s | 6.0 s | 0 |
| system.system | 29 | 1.2 s | 1.9 s | 0 |
| windows.powershell | 582 | 0.3 s | 1.3 s | 0 |
| windows.powershell_operational | 983 | 0.5 s | 1.2 s | 0 |
| windows.sysmon_operational | 8962 | 1.0 s | 2.4 s | 8 |

## Rules

### Linux SSH Authentication Failure

| | |
|---|---|
| Rule ID | `7fb9bc1b-240f-4fc0-a669-151465c7d0fc` |
| Enabled, severity, type | Yes, low, query |
| Machine | Ubuntu (ENDPOINT-03) |
| Integration | System |
| Telemetry | /var/log/auth.log, program sshd-session, text Failed password in logs-system.auth-* |
| Fields | process.name, event.category, message, user.name, host.name |
| Condition | sshd-session writes Failed password |
| Test | S22 Failed SSH password (own script) |
| Expected alert | One per attempt, low |
| Stored since 20 December | Real events: 29 matches, 29 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) |

### Linux Systemd Service Created or Changed

| | |
|---|---|
| Rule ID | `0eaeb9db-bd2c-5c03-b548-9bcb9b2370ac` |
| Enabled, severity, type | Yes, medium, query |
| Machine | Ubuntu (ENDPOINT-03) |
| Integration | File Integrity Monitoring |
| Telemetry | File integrity events with the action created in logs-fim.event-* |
| Fields | event.dataset, event.action, file.type, file.path, host.name |
| Condition | a service, timer or drop-in file below /etc/systemd/system is created or changed |
| Test | S31 New and changed systemd service (own script) |
| Expected alert | One per file event, medium |
| Stored since 20 December | Real events: 2 matches, 2 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md) |

### Multiple Destination Port Connections

| | |
|---|---|
| Rule ID | `e7b3bb9e-9077-4d07-9909-c679d503668f` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 3 in logs-windows.sysmon_operational-* |
| Fields | event.category, event.type, source.ip, destination.ip, destination.port |
| Condition | 8 connections to at least 6 ports of one host, 16 common domain ports left out, within 6 minutes |
| Test | S05 Connections to 12 ports of one host (built in) |
| Expected alert | One per source and destination, medium |
| Stored since 20 December | Real events: 4571 matches, 30 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |

### Windows Failed Logon Event

| | |
|---|---|
| Rule ID | `2ac1fe2f-4b5c-4621-bda3-56e90ad6c271` |
| Enabled, severity, type | Yes, low, query |
| Machine | Windows 11 (ENDPOINT-02), Domain controller (AD-SERVER-01), Windows 10 (ENDPOINT-01) |
| Integration | System |
| Telemetry | Security 4625 in logs-system.security-*; Security 4771 on the domain controller in logs-system.security-*; Security 4625 on Windows 10 in logs-system.security-* |
| Fields | winlog.channel, event.code, source.ip, user.name, host.name |
| Condition | 4625, 4771 from another machine, or a refused 4776 |
| Test | S01 One failed local logon (built in); S02 Failed domain logons from one source (built in); S30 Failed network logons to Windows 10 (own script) |
| Expected alert | One per event, low |
| Stored since 20 December | Real events: 96 matches, 96 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |

### Windows Failed Logons by Source

| | |
|---|---|
| Rule ID | `54eaf3b1-0d35-4d28-a41c-6bf6cd1a8a70` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | Domain controller (AD-SERVER-01), Windows 10 (ENDPOINT-01) |
| Integration | System |
| Telemetry | Security 4771 on the domain controller in logs-system.security-*; Security 4625 on Windows 10 in logs-system.security-* |
| Fields | winlog.channel, event.code, source.ip |
| Condition | 5 events 4625 or 4771 with the same source address within 6 minutes |
| Test | S02 Failed domain logons from one source (built in); S30 Failed network logons to Windows 10 (own script) |
| Expected alert | One per source, medium |
| Stored since 20 December | Real events: 82 matches, 7 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-115631-20261224T115958Z/summary.md) |

### Windows Account Created

| | |
|---|---|
| Rule ID | `61e283e1-9536-4a9b-bbe1-f9f7044ee15d` |
| Enabled, severity, type | Yes, medium, query |
| Machine | Domain controller (AD-SERVER-01), Windows 11 (ENDPOINT-02) |
| Integration | System |
| Telemetry | Security 4720, 4728 in logs-system.security-*; Security 4720, 4732 in logs-system.security-* |
| Fields | event.code, winlog.channel, user.target.name |
| Condition | 4720 |
| Test | S03 Domain account and group (built in); S04 Local account in the Administrators group (built in) |
| Expected alert | One per account, medium |
| Stored since 20 December | Real events: 25 matches, 25 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |

### Windows PowerShell Encoded Command Switch

| | |
|---|---|
| Rule ID | `1ed45b22-74a7-441e-8613-4de9009612dc` |
| Enabled, severity, type | Yes, medium, query |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 1 in logs-windows.sysmon_operational-* |
| Fields | event.action, process.name, process.command_line |
| Condition | powershell.exe starts with EncodedCommand in the command line |
| Test | S20 Encoded PowerShell command (own script) |
| Expected alert | One per start, medium |
| Stored since 20 December | Real events: 25 matches, 25 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-122743-20261224T123001Z/summary.md) |

### Windows Security Group Membership Changed

| | |
|---|---|
| Rule ID | `5c6aeebf-469f-4f99-9a78-02b1f3303548` |
| Enabled, severity, type | Yes, high, query |
| Machine | Domain controller (AD-SERVER-01), Windows 11 (ENDPOINT-02) |
| Integration | System |
| Telemetry | Security 4720, 4728 in logs-system.security-*; Security 4720, 4732 in logs-system.security-* |
| Fields | event.code, winlog.channel, group.id, winlog.event_data.MemberSid |
| Condition | 4728, 4732 or 4756, but not the default domain group |
| Test | S03 Domain account and group (built in); S04 Local account in the Administrators group (built in) |
| Expected alert | One per member added, high |
| Stored since 20 December | Real events: 23 matches, 38 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |

### Windows Service Installation

| | |
|---|---|
| Rule ID | `0d98e6e2-a226-4ae2-8fd9-76086f846214` |
| Enabled, severity, type | Yes, medium, query |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | System |
| Telemetry | System 7045 in logs-system.system-* |
| Fields | event.code, winlog.channel, winlog.event_data.ServiceName |
| Condition | 7045 |
| Test | S21 Service installation (own script) |
| Expected alert | One per service, medium |
| Stored since 20 December | Real events: 28 matches, 27 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-122743-20261224T123001Z/summary.md) |

### Defender Exclusion Added

| | |
|---|---|
| Rule ID | `c5faaa12-84e1-5a21-af88-79fb0a12e60e` |
| Enabled, severity, type | Yes, medium, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 1 in logs-windows.sysmon_operational-* |
| Fields | event.dataset, process.command_line, registry.path |
| Condition | Add- or Set-MpPreference with an exclusion, or the registry key of an exclusion |
| Test | S08 Text of a Defender exclusion command (built in) |
| Expected alert | One per start or registry change, medium |
| Stored since 20 December | Real events: 2 matches, 2 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |

### ASP.NET Compile Followed by Unusual Child Process

| | |
|---|---|
| Rule ID | `987eae90-45dd-578f-b9ac-a628c189c23d` |
| Enabled, severity, type | Yes, high, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 1, Sysmon 11 in logs-windows.sysmon_operational-* |
| Fields | process.parent.entity_id, process.parent.name, process.name |
| Condition | the same w3wp.exe starts vbc.exe and within 45 seconds an unusual program |
| Test | S09 Activity of a web server process (built in) |
| Expected alert | One per sequence, high |
| Stored since 20 December | Real events: 6 matches, 6 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### IIS Cookieless Path With Traversal (CVE-2026-105519 Traits)

| | |
|---|---|
| Rule ID | `c33d93cd-6583-571e-ad32-326f0b664a8f` |
| Enabled, severity, type | Yes, medium, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Suricata HTTP records; IIS removes the token from its log |
| Telemetry | IIS log; Suricata http and alert records in logs-iis.access-*, logs-suricata.eve-* |
| Fields | url.original, url.query |
| Condition | a cookieless part such as (X( together with dots or webresource.axd |
| Test | S10 Web requests with attack text (built in) |
| Expected alert | One per request, medium |
| Stored since 20 December | Real events: 3 matches, 2 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits)

| | |
|---|---|
| Rule ID | `9e5f27d8-d102-5dd9-920c-2fb901ad9d23` |
| Enabled, severity, type | Yes, medium, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | IIS |
| Telemetry | IIS log; Suricata http and alert records in logs-iis.access-*, logs-suricata.eve-* |
| Fields | source.ip, url.original, http.response.status_code |
| Condition | a 404 for a name with ~1, then a 206, from one source within 5 minutes |
| Test | S10 Web requests with attack text (built in) |
| Expected alert | One per sequence, medium |
| Stored since 20 December | Real events: 6 matches, 9 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### ASP.NET Runtime Compiled VB.NET Code

| | |
|---|---|
| Rule ID | `fca826de-ba6c-571c-b2aa-9c4ea355c93d` |
| Enabled, severity, type | Yes, low, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 1, Sysmon 11 in logs-windows.sysmon_operational-* |
| Fields | process.parent.name, process.name |
| Condition | w3wp.exe starts vbc.exe |
| Test | S09 Activity of a web server process (built in) |
| Expected alert | One per compilation, low |
| Stored since 20 December | Real events: 3 matches, 3 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### IIS Request With NemesIIS Traits (CVE-2026-142748)

| | |
|---|---|
| Rule ID | `953af600-f2c5-5614-9397-94268d320f8b` |
| Enabled, severity, type | Yes, high, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | IIS |
| Telemetry | IIS log; Suricata http and alert records in logs-iis.access-*, logs-suricata.eve-* |
| Fields | url.original |
| Condition | /.../ with aspnet_webadmin or winsxs, or unusual line separators with quotes |
| Test | S10 Web requests with attack text (built in) |
| Expected alert | One per request, high |
| Stored since 20 December | Real events: 3 matches, 3 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### SMB Connections to Several Hosts

| | |
|---|---|
| Rule ID | `0de1d901-d288-58ae-98bc-37786537e9a4` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 3 in logs-windows.sysmon_operational-* |
| Fields | host.name, destination.ip, destination.port, network.direction |
| Condition | outgoing port 445 to 3 machines within 6 minutes |
| Test | S06 SMB connections to three hosts (built in) |
| Expected alert | One per host, medium |
| Stored since 20 December | Real events: 448 matches, 1 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) |

### Suspicious Scheduled Task Created

| | |
|---|---|
| Rule ID | `115766ff-1c48-5ac5-9a4d-bb8cbfca5a85` |
| Enabled, severity, type | Yes, medium, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 1 in logs-windows.sysmon_operational-* |
| Fields | process.name, process.command_line, process.parent.name |
| Condition | schtasks /create with a script host or a program in a writable folder, or started by a web server |
| Test | S07 Scheduled task in ProgramData (built in) |
| Expected alert | One per command, medium |
| Stored since 20 December | Real events: 2 matches, 2 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |

### Log4Shell-Style or OGNL Expression in a Web Request

| | |
|---|---|
| Rule ID | `4c94e128-6c31-5ab9-85cd-df85e3aa0900` |
| Enabled, severity, type | Yes, medium, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | IIS |
| Telemetry | IIS log; Suricata http and alert records in logs-iis.access-*, logs-suricata.eve-* |
| Fields | url.query, user_agent.original |
| Condition | Log4Shell-style or OGNL text |
| Test | S10 Web requests with attack text (built in) |
| Expected alert | One per request, medium |
| Stored since 20 December | Real events: 3 matches, 3 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### Path Traversal in a Web Request

| | |
|---|---|
| Rule ID | `99cf3ec1-1f48-5236-8c19-0178b9f0aa3f` |
| Enabled, severity, type | Yes, medium, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | IIS |
| Telemetry | IIS log; Suricata http and alert records in logs-iis.access-*, logs-suricata.eve-* |
| Fields | url.original, url.query |
| Condition | ../ in one of its spellings |
| Test | S10 Web requests with attack text (built in) |
| Expected alert | One per request, medium |
| Stored since 20 December | Real events: 3 matches, 3 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### Web Server Scan With Many Failed Requests

| | |
|---|---|
| Rule ID | `0f7a8b06-9cb1-5437-aa39-a5bd05c2da8d` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | IIS |
| Telemetry | IIS log; Suricata http and alert records in logs-iis.access-*, logs-suricata.eve-* |
| Fields | source.ip, url.original, http.response.status_code |
| Condition | 20 refused requests for at least 10 addresses from one source within 6 minutes |
| Test | S10 Web requests with attack text (built in) |
| Expected alert | One per source, medium |
| Stored since 20 December | Real events: 87 matches, 3 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### Script File Created in a Web Folder

| | |
|---|---|
| Rule ID | `74648ab2-9c00-5b34-aff8-3cea69b92cfc` |
| Enabled, severity, type | Yes, medium, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 1, Sysmon 11 in logs-windows.sysmon_operational-* |
| Fields | file.path, file.extension, process.name |
| Condition | a program other than the web server or an installer writes a script below inetpub |
| Test | S09 Activity of a web server process (built in) |
| Expected alert | One per file, medium |
| Stored since 20 December | Real events: 2 matches, 2 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### System Discovery From a Web Server Shell

| | |
|---|---|
| Rule ID | `c8afe477-9063-554b-8019-4982226f19fe` |
| Enabled, severity, type | Yes, high, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 1, Sysmon 11 in logs-windows.sysmon_operational-* |
| Fields | process.entity_id, process.parent.entity_id, process.name |
| Condition | a shell of the web server starts whoami, hostname or a similar program within 1 minute |
| Test | S09 Activity of a web server process (built in) |
| Expected alert | One per sequence, high |
| Stored since 20 December | Real events: 6 matches, 9 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### Web Server Process Started a Shell

| | |
|---|---|
| Rule ID | `cce89230-da15-5878-a2d3-32393aa72186` |
| Enabled, severity, type | Yes, high, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 1, Sysmon 11 in logs-windows.sysmon_operational-* |
| Fields | process.parent.name, process.name |
| Condition | w3wp.exe starts a shell or a similar program |
| Test | S09 Activity of a web server process (built in) |
| Expected alert | One per start, high |
| Stored since 20 December | Real events: 3 matches, 3 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### Web Server Process Wrote a Script or Program

| | |
|---|---|
| Rule ID | `1fe94c61-6a39-542d-94eb-46cc8e18bbc9` |
| Enabled, severity, type | Yes, high, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Windows (Sysmon) |
| Telemetry | Sysmon 1, Sysmon 11 in logs-windows.sysmon_operational-* |
| Fields | process.name, file.extension, file.path |
| Condition | w3wp.exe writes a script or program outside the compiler's folders |
| Test | S09 Activity of a web server process (built in) |
| Expected alert | One per file, high |
| Stored since 20 December | Real events: 1 matches, 1 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### SQL Injection Pattern in a Web Request

| | |
|---|---|
| Rule ID | `dc839b8d-16f7-5bac-910c-d94f0384a2e9` |
| Enabled, severity, type | Yes, medium, eql |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | IIS |
| Telemetry | IIS log; Suricata http and alert records in logs-iis.access-*, logs-suricata.eve-* |
| Fields | url.query |
| Condition | typical SQL injection text |
| Test | S10 Web requests with attack text (built in) |
| Expected alert | One per request, medium |
| Stored since 20 December | Real events: 3 matches, 3 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

### IDS Known Attack Signature

| | |
|---|---|
| Rule ID | `688b1774-b7e0-5234-8022-7fff416b1510` |
| Enabled, severity, type | Yes, high, threshold |
| Machine | The network IDS on the SIEM; scans come from SIEM |
| Integration | Suricata |
| Telemetry | Suricata alert records of six public signatures in logs-suricata.eve-* |
| Fields | suricata.eve.event_type, event.severity, rule.id, rule.name, rule.category |
| Condition | a public signature of severity 1 or 2 that is neither a scan nor a web attack |
| Test | S27 Harmless text known to public signatures (own script) |
| Expected alert | One per source, target and signature, high |
| Stored since 20 December | Real events: 542 matches, 61 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) |

### IDS Authorised Scan Recorded

| | |
|---|---|
| Rule ID | `32e974b7-cb74-5a70-abed-992939ea71ab` |
| Enabled, severity, type | Yes, low, threshold |
| Machine | The network IDS on the SIEM; scans come from Kali, SIEM |
| Integration | Suricata |
| Telemetry | Suricata alert records with the tag authorised-scanner in logs-suricata.eve-* |
| Fields | tags, suricata.eve.event_type |
| Condition | any signature with the tag authorised-scanner |
| Test | S12 Scan by an authorised scanner (built in); S28 Slow port scan by an authorised scanner (own script) |
| Expected alert | One per source and target, low |
| Stored since 20 December | Real events: 3 matches, 2 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-172953-20261224T173033Z/summary.md) |

### IDS One Source Probes Several Hosts

| | |
|---|---|
| Rule ID | `a8716aaa-7c85-59f7-8a15-196caec92695` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | The network IDS on the SIEM; scans come from SIEM |
| Integration | Suricata |
| Telemetry | Suricata flow records in logs-suricata.eve-* |
| Fields | source.ip, destination.ip, network.transport, network.direction |
| Condition | one source contacts 4 machines inside the lab within 6 minutes |
| Test | S25 One connection to each of four machines (own script) |
| Expected alert | One per source, medium |
| Stored since 20 December | Real events: 4612 matches, 16 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) |

### IDS Connections to Many Ports

| | |
|---|---|
| Rule ID | `0eb90316-a918-50fb-8670-4b3ea1460204` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | The network IDS on the SIEM; scans come from Kali, SIEM |
| Integration | Suricata |
| Telemetry | Suricata flow and alert records in logs-suricata.eve-* |
| Fields | source.ip, destination.ip, destination.port |
| Condition | 20 ports of one machine within 6 minutes |
| Test | S11 Scan by an unauthorised machine (built in); S24 Slow port scan of one machine (own script) |
| Expected alert | One per source and target, medium |
| Stored since 20 December | Real events: 3489 matches, 5 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) |

### IDS Many Different Attack Signatures

| | |
|---|---|
| Rule ID | `d6af7a61-0867-53c9-a1be-c368e14ab58a` |
| Enabled, severity, type | Yes, high, threshold |
| Machine | The network IDS on the SIEM; scans come from SIEM |
| Integration | Suricata |
| Telemetry | Suricata alert records of six public signatures in logs-suricata.eve-* |
| Fields | source.ip, destination.ip, rule.id |
| Condition | 5 different public signatures between two machines within 6 minutes |
| Test | S27 Harmless text known to public signatures (own script) |
| Expected alert | One per source and target, high |
| Stored since 20 December | Real events: 598 matches, 4 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) |

### IDS Port Scan

| | |
|---|---|
| Rule ID | `9c18bd08-c39f-5749-9c74-21927551fb41` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | The network IDS on the SIEM; scans come from Kali, SIEM |
| Integration | Suricata |
| Telemetry | Suricata flow and alert records in logs-suricata.eve-* |
| Fields | source.ip, destination.ip, rule.id, rule.name |
| Condition | own signatures for SYN, NULL, XMAS and FIN scans |
| Test | S11 Scan by an unauthorised machine (built in); S24 Slow port scan of one machine (own script) |
| Expected alert | One per source, target and signature, medium |
| Stored since 20 December | Real events: 16 matches, 12 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) |

### IDS Service and Port Enumeration

| | |
|---|---|
| Rule ID | `96df8458-572f-5839-9b0b-9cf7a5fbe95a` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | The network IDS on the SIEM; scans come from Kali, SIEM |
| Integration | Suricata |
| Telemetry | Suricata flow and alert records in logs-suricata.eve-* |
| Fields | rule.name |
| Condition | a signature with SCAN in its name, apart from named vulnerability scanners |
| Test | S11 Scan by an unauthorised machine (built in); S24 Slow port scan of one machine (own script) |
| Expected alert | One per source and target, medium |
| Stored since 20 December | Real events: 21 matches, 44 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) |

### IDS SMB Service Probe

| | |
|---|---|
| Rule ID | `f3de012e-f04b-5840-baf3-599b86760d77` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | The network IDS on the SIEM; scans come from SIEM |
| Integration | Suricata |
| Telemetry | Suricata alert record of the local signature 1000030 in logs-suricata.eve-* |
| Fields | rule.id |
| Condition | own signature for a request that offers only SMB version 1 |
| Test | S26 SMB greeting that offers only version 1 (own script) |
| Expected alert | One per source and target, medium |
| Stored since 20 December | Real events: 2 matches, 2 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) |

### IDS Unlisted Machine Contacts a Management Port

| | |
|---|---|
| Rule ID | `4dcf725f-2067-5f49-a9cd-605377ff089d` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | The network IDS on the SIEM; scans come from Kali |
| Integration | Suricata |
| Telemetry | Suricata flow and alert records in logs-suricata.eve-*; Suricata alert record of the local signature 1000005 in logs-suricata.eve-* |
| Fields | rule.id |
| Condition | own signature: a machine outside the known list contacts a management port |
| Test | S11 Scan by an unauthorised machine (built in); S29 One connection from an unlisted machine (by hand) |
| Expected alert | One per source and target, medium |
| Stored since 20 December | Real events: 5 matches, 5 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) |

### IDS Vulnerability Scanner Identified

| | |
|---|---|
| Rule ID | `7d8b0fe5-2c42-570b-9664-e61aa67279d2` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Suricata |
| Telemetry | IIS log; Suricata http and alert records in logs-iis.access-*, logs-suricata.eve-*; Suricata alert records in logs-suricata.eve-* |
| Fields | rule.name |
| Condition | a signature that names Nessus, OpenVAS, Nikto or Acunetix |
| Test | S10 Web requests with attack text (built in); S23 Scan with a real vulnerability scanner (by hand) |
| Expected alert | One per source, target and signature, medium |
| Stored since 20 December | Real events: 15 matches, 10 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-130132-20261224T130207Z/summary.md) |

### IDS Web Attack Pattern

| | |
|---|---|
| Rule ID | `8b4b05e9-f3f9-53f2-b4f9-34f2fa520963` |
| Enabled, severity, type | Yes, medium, threshold |
| Machine | Windows 11 (ENDPOINT-02) |
| Integration | Suricata |
| Telemetry | IIS log; Suricata http and alert records in logs-iis.access-*, logs-suricata.eve-* |
| Fields | rule.id, rule.category, rule.name |
| Condition | own or public signatures for web attacks |
| Test | S10 Web requests with attack text (built in) |
| Expected alert | One per source, target and signature, medium |
| Stored since 20 December | Real events: 72 matches, 27 scheduled alerts |
| Status | **PASS**: [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
