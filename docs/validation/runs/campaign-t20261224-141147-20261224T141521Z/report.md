# Technical report, campaign t20261224-141147

Results are in [summary.md](summary.md). This page explains how they were made.

## Lab

One Elastic node with Kibana, Logstash and Fleet Server; a domain controller, two Windows workstations and an Ubuntu endpoint with Elastic Agent; Sysmon on Windows; Suricata as network IDS on the SIEM. The lab network is isolated.

## Method

1. A program on the SIEM starts fixed, harmless tests on the machines over SSH. The key can start only listed tests.
2. The program waits until the events of each test are stored.
3. The rules run by themselves every five minutes and look back six. No rule is started by hand for the result.
4. Two independent traces connect every scheduled alert with the stored events behind it: time, machine and a marker of the test must fit.
5. Every machine is asked whether anything of the test is left.

## Rules

| Rule | Data | Condition | Expected alert | Scenarios |
|---|---|---|---|---|
| Linux SSH Authentication Failure | System | sshd-session writes Failed password | One per attempt | S22 |
| Linux Systemd Service Created or Changed | File Integrity Monitoring | a service, timer or drop-in file below /etc/systemd/system is created or changed | One per file event | S31 |
| Multiple Destination Port Connections | Windows (Sysmon) | 8 connections to at least 6 ports of one host, 16 common domain ports left out, within 6 minutes | One per source and destination | S05 |
| Windows Failed Logon Event | System | 4625, 4771 from another machine, or a refused 4776 | One per event | S01 S02 S30 |
| Windows Failed Logons by Source | System | 5 events 4625 or 4771 with the same source address within 6 minutes | One per source | S02 S30 |
| Windows Account Created | System | 4720 | One per account | S03 S04 |
| Windows PowerShell Encoded Command Switch | Windows (Sysmon) | powershell.exe starts with EncodedCommand in the command line | One per start | S20 |
| Windows Security Group Membership Changed | System | 4728, 4732 or 4756, but not the default domain group | One per member added | S03 S04 |
| Windows Service Installation | System | 7045 | One per service | S21 |
| Defender Exclusion Added | Windows (Sysmon) | Add- or Set-MpPreference with an exclusion, or the registry key of an exclusion | One per start or registry change | S08 |
| ASP.NET Compile Followed by Unusual Child Process | Windows (Sysmon) | the same w3wp.exe starts vbc.exe and within 45 seconds an unusual program | One per sequence | S09 |
| IIS Cookieless Path With Traversal (CVE-2026-105519 Traits) | Suricata HTTP records; IIS removes the token from its log | a cookieless part such as (X( together with dots or webresource.axd | One per request | S10 |
| IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits) | IIS | a 404 for a name with ~1, then a 206, from one source within 5 minutes | One per sequence | S10 |
| ASP.NET Runtime Compiled VB.NET Code | Windows (Sysmon) | w3wp.exe starts vbc.exe | One per compilation | S09 |
| IIS Request With NemesIIS Traits (CVE-2026-142748) | IIS | /.../ with aspnet_webadmin or winsxs, or unusual line separators with quotes | One per request | S10 |
| SMB Connections to Several Hosts | Windows (Sysmon) | outgoing port 445 to 3 machines within 6 minutes | One per host | S06 |
| Suspicious Scheduled Task Created | Windows (Sysmon) | schtasks /create with a script host or a program in a writable folder, or started by a web server | One per command | S07 |
| Log4Shell-Style or OGNL Expression in a Web Request | IIS | Log4Shell-style or OGNL text | One per request | S10 |
| Path Traversal in a Web Request | IIS | ../ in one of its spellings | One per request | S10 |
| Web Server Scan With Many Failed Requests | IIS | 20 refused requests for at least 10 addresses from one source within 6 minutes | One per source | S10 |
| Script File Created in a Web Folder | Windows (Sysmon) | a program other than the web server or an installer writes a script below inetpub | One per file | S09 |
| System Discovery From a Web Server Shell | Windows (Sysmon) | a shell of the web server starts whoami, hostname or a similar program within 1 minute | One per sequence | S09 |
| Web Server Process Started a Shell | Windows (Sysmon) | w3wp.exe starts a shell or a similar program | One per start | S09 |
| Web Server Process Wrote a Script or Program | Windows (Sysmon) | w3wp.exe writes a script or program outside the compiler's folders | One per file | S09 |
| SQL Injection Pattern in a Web Request | IIS | typical SQL injection text | One per request | S10 |
| IDS Known Attack Signature | Suricata | a public signature of severity 1 or 2 that is neither a scan nor a web attack | One per source, target and signature | S27 |
| IDS Authorised Scan Recorded | Suricata | any signature with the tag authorised-scanner | One per source and target | S12 S28 |
| IDS One Source Probes Several Hosts | Suricata | one source contacts 4 machines inside the lab within 6 minutes | One per source | S25 |
| IDS Connections to Many Ports | Suricata | 20 ports of one machine within 6 minutes | One per source and target | S11 S24 |
| IDS Many Different Attack Signatures | Suricata | 5 different public signatures between two machines within 6 minutes | One per source and target | S27 |
| IDS Port Scan | Suricata | own signatures for SYN, NULL, XMAS and FIN scans | One per source, target and signature | S11 S24 |
| IDS Service and Port Enumeration | Suricata | a signature with SCAN in its name, apart from named vulnerability scanners | One per source and target | S11 S24 |
| IDS SMB Service Probe | Suricata | own signature for a request that offers only SMB version 1 | One per source and target | S26 |
| IDS Unlisted Machine Contacts a Management Port | Suricata | own signature: a machine outside the known list contacts a management port | One per source and target | S11 S29 |
| IDS Vulnerability Scanner Identified | Suricata | a signature that names Nessus, OpenVAS, Nikto or Acunetix | One per source, target and signature | S10 S23 |
| IDS Web Attack Pattern | Suricata | own or public signatures for web attacks | One per source, target and signature | S10 |

## Open

- **Linux SSH Authentication Failure**, NOT TESTED: scenario S22 was not run: see the test steps
- **Multiple Destination Port Connections**, NOT TESTED: the test step did not run completely (domain_session: open)
- **Windows Failed Logon Event**, NOT TESTED: the test step did not run completely (domain_session: open)
- **Windows Failed Logons by Source**, NOT TESTED: the test step did not run completely (domain_session: open)
- **Windows Account Created**, NOT TESTED: the test step did not run completely (domain_session: open)
- **Windows PowerShell Encoded Command Switch**, NOT TESTED: scenario S20 was not run: see the test steps
- **Windows Security Group Membership Changed**, NOT TESTED: the test step did not run completely (domain_session: open)
- **Windows Service Installation**, NOT TESTED: scenario S21 was not run: see the test steps
- **Defender Exclusion Added**, NOT TESTED: the test step did not run completely (domain_session: open)
- **ASP.NET Compile Followed by Unusual Child Process**, NOT TESTED: the test step did not run completely (web_requests: open)
- **IIS Cookieless Path With Traversal (CVE-2026-105519 Traits)**, NOT TESTED: the test step did not run completely (web_requests: open)
- **IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits)**, NOT TESTED: the test step did not run completely (web_requests: open)
- **ASP.NET Runtime Compiled VB.NET Code**, NOT TESTED: the test step did not run completely (web_requests: open)
- **IIS Request With NemesIIS Traits (CVE-2026-142748)**, NOT TESTED: the test step did not run completely (web_requests: open)
- **SMB Connections to Several Hosts**, NOT TESTED: the test step did not run completely (domain_session: open)
- **Suspicious Scheduled Task Created**, NOT TESTED: the test step did not run completely (domain_session: open)
- **Log4Shell-Style or OGNL Expression in a Web Request**, NOT TESTED: the test step did not run completely (web_requests: open)
- **Path Traversal in a Web Request**, NOT TESTED: the test step did not run completely (web_requests: open)
- **Web Server Scan With Many Failed Requests**, NOT TESTED: the test step did not run completely (web_requests: open)
- **Script File Created in a Web Folder**, NOT TESTED: the test step did not run completely (web_requests: open)
- **System Discovery From a Web Server Shell**, NOT TESTED: the test step did not run completely (web_requests: open)
- **Web Server Process Started a Shell**, NOT TESTED: the test step did not run completely (web_requests: open)
- **Web Server Process Wrote a Script or Program**, NOT TESTED: the test step did not run completely (web_requests: open)
- **SQL Injection Pattern in a Web Request**, NOT TESTED: the test step did not run completely (web_requests: open)
- **IDS Known Attack Signature**, NOT TESTED: scenario S27 was not run: see the test steps
- **IDS Authorised Scan Recorded**, NOT TESTED: the test step did not run completely (scan_authorised: open)
- **IDS One Source Probes Several Hosts**, NOT TESTED: scenario S25 was not run: see the test steps
- **IDS Connections to Many Ports**, NOT TESTED: the test step did not run completely (scan_unauthorised: open)
- **IDS Many Different Attack Signatures**, NOT TESTED: scenario S27 was not run: see the test steps
- **IDS Port Scan**, NOT TESTED: the test step did not run completely (scan_unauthorised: open)
- **IDS Service and Port Enumeration**, NOT TESTED: the test step did not run completely (scan_unauthorised: open)
- **IDS SMB Service Probe**, NOT TESTED: scenario S26 was not run: see the test steps
- **IDS Unlisted Machine Contacts a Management Port**, NOT TESTED: the test step did not run completely (scan_unauthorised: open)
- **IDS Vulnerability Scanner Identified**, NOT TESTED: the test step did not run completely (web_requests: open)
- **IDS Web Attack Pattern**, NOT TESTED: the test step did not run completely (web_requests: open)

## Files

`rules.csv` results, `rule-inventory.csv` all rules, `scenarios.csv` the five checks, `alerts.csv` all alerts, `correlation.csv` alert to source events, `steps.csv` execution, `cleanup.csv` cleanup, `dashboard.ndjson` the dashboard as built from the source.
