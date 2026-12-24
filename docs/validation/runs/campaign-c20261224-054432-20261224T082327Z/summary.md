# Detection campaign c20261224-054432

Started 2026-12-24T05:44:32Z, report of 2026-12-24T08:23:57Z. Controlled, harmless tests in an isolated lab.

**The campaign is not complete: at least one test step did not run.**

- Rules: 36, exercised in this campaign: 26
- 23 PASS, 1 PARTIAL, 2 FAIL, 1 NOT APPLICABLE, 9 NOT TESTED
- Alerts: 132 scheduled (89 unexpected, 0 repetitions), 0 from manual rule runs, not counted

## Test steps

| Step | Status | Start (UTC) | End (UTC) | Events in Elastic |
|---|---|---|---|---|
| Step 0: network IDS on the SIEM | done | 2026-12-24T05:44:32Z | 2026-12-24T05:44:52Z | own test connection seen by the network IDS: 1 |
| Steps 1 to 3: DC-A, Ubuntu listener, Windows 11 tests | done | 2026-12-24T08:06:06Z | 2026-12-24T08:07:35Z | domain controller: 7; Windows 11 security log: 7; Windows 11 network connections: 12 |
| Step 4: temporary web server on Windows 11 | done | 2026-12-24T06:12:52Z | 2026-12-24T06:14:10Z | - |
| Step 4: harmless web requests from the SIEM | done | 2026-12-24T06:14:26Z | 2026-12-24T06:34:55Z | IIS log: 36 |
| Step 5: remove the web server | done | 2026-12-24T06:35:22Z | 2026-12-24T06:38:01Z | - |
| Scenario S20: Encoded PowerShell command | done | 2026-12-24T06:38:14Z | 2026-12-24T06:38:36Z | events for windows_powershell_encoded_command: 1 |
| Scenario S21: Service installation | done | 2026-12-24T06:39:01Z | 2026-12-24T06:39:33Z | events for windows_service_installation: 1 |
| Scenario S22: Failed SSH password | done | 2026-12-24T05:45:16Z | 2026-12-24T05:45:37Z | events for linux_ssh_auth_failure: 2 |
| Scenario S24: Slow port scan of one machine | done | 2026-12-24T05:45:37Z | 2026-12-24T05:46:20Z | events for ids_port_scan: 1; events for ids_many_ports: 27; events for ids_service_enumeration: 2 |
| Step 6a: Kali scans as an unauthorised machine | blocked | - | - | - |
| Step 6b: Kali scans as an authorised scanner | blocked | - | - | - |

## Rules on endpoint telemetry

| Rule | Severity | Test events | Alerts | Result | Reason |
|---|---|---|---|---|---|
| Linux SSH Authentication Failure | low | 2 | 2 | PASS | - |
| Multiple Destination Port Connections | medium | 36 | 3 | PASS | - |
| Windows Failed Logon Event | low | 27 | 27 | PASS | - |
| Windows Failed Logons by Source | medium | 6 | 1 | PASS | - |
| Windows Account Created | medium | 4 | 4 | PASS | - |
| Windows PowerShell Encoded Command Switch | medium | 1 | 1 | PASS | - |
| Windows Security Group Membership Changed | high | 4 | 4 | PASS | - |
| Windows Service Installation | medium | 1 | 1 | PASS | - |
| Defender Exclusion Added | medium | 1 | 1 | PASS | - |
| Script Text in an Outlook on the Web Request | low | 0 | 0 | NOT APPLICABLE | no Exchange Server in the lab; the rule is switched on because its owner wants it |
| ASP.NET Compile Followed by Unusual Child Process | high | 4 | 1 | NOT TESTED | the rule was changed after this test (2026-12-24T06:59Z); the earlier version: PARTIAL |
| IIS Cookieless Path With Traversal (CVE-2026-105519 Traits) | medium | 2 | 1 | NOT TESTED | the rule was changed after this test (2026-12-24T06:59Z); the earlier version: PARTIAL |
| IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits) | medium | 4 | 2 | PASS | - |
| ASP.NET Runtime Compiled VB.NET Code | low | 2 | 2 | PASS | - |
| IIS Request With NemesIIS Traits (CVE-2026-142748) | high | 2 | 2 | PASS | - |
| SMB Connections to Several Hosts | medium | 3 | 1 | PASS | - |
| Suspicious Scheduled Task Created | medium | 1 | 1 | PASS | - |
| Log4Shell-Style or OGNL Expression in a Web Request | medium | 2 | 2 | PASS | - |
| Path Traversal in a Web Request | medium | 2 | 2 | PASS | - |
| Web Server Scan With Many Failed Requests | medium | 58 | 2 | PASS | - |
| Script File Created in a Web Folder | medium | 0 | 0 | FAIL | the test ran, but the rule found none of its events |
| System Discovery From a Web Server Shell | high | 4 | 2 | PASS | - |
| Web Server Process Started a Shell | high | 2 | 2 | PASS | - |
| Web Server Process Wrote a Script or Program | high | 0 | 0 | FAIL | the test ran, but the rule found none of its events |
| SQL Injection Pattern in a Web Request | medium | 2 | 2 | PASS | - |

## Rules on network IDS

| Rule | Severity | Test events | Alerts | Result | Reason |
|---|---|---|---|---|---|
| IDS Known Attack Signature | high | 0 | 0 | NOT TESTED | scenario S23 was not run: it needs a scan with a real vulnerability scanner |
| IDS Authorised Scan Recorded | low | 0 | 0 | NOT TESTED | the test step did not run completely (scan_authorised: blocked) |
| IDS One Source Probes Several Hosts | medium | 0 | 0 | NOT TESTED | it needs a scan of four machines, but only the Ubuntu endpoint may be scanned |
| IDS Connections to Many Ports | medium | 32 | 1 | PASS | - |
| IDS Many Different Attack Signatures | high | 0 | 0 | NOT TESTED | scenario S23 was not run: it needs a scan with a real vulnerability scanner |
| IDS Port Scan | medium | 1 | 1 | PASS | - |
| IDS Service and Port Enumeration | medium | 2 | 1 | NOT TESTED | the rule was changed after this test (2026-12-24T07:34Z); the earlier version: PASS |
| IDS SMB Service Probe | medium | 0 | 0 | NOT TESTED | it needs a scan of a machine with SMB, but only the Ubuntu endpoint may be scanned, and it offers none |
| IDS Unlisted Machine Contacts a Management Port | medium | 0 | 0 | NOT TESTED | the test step did not run completely (scan_unauthorised: blocked) |
| IDS Vulnerability Scanner Identified | medium | 4 | 4 | PARTIAL | tested only with a request that carries a scanner's name; no real scanner was used |
| IDS Web Attack Pattern | medium | 6 | 6 | PASS | - |

## From script to alert

Five separate checks. A later "yes" never follows from an earlier one.

| Scenario | Rule | Script ran | Event stored | Alert raised | Alert traced | Cleanup checked |
|---|---|---|---|---|---|---|
| S01 | Windows Failed Logon Event | yes | yes | yes | yes | yes |
| S02 | Windows Failed Logon Event | yes | yes | yes | yes | yes |
| S02 | Windows Failed Logons by Source | yes | yes | yes | yes | yes |
| S03 | Windows Account Created | yes | yes | yes | yes | yes |
| S03 | Windows Security Group Membership Changed | yes | yes | yes | yes | yes |
| S04 | Windows Account Created | yes | yes | yes | yes | yes |
| S04 | Windows Security Group Membership Changed | yes | yes | yes | yes | yes |
| S05 | Multiple Destination Port Connections | yes | yes | yes | yes | yes |
| S06 | SMB Connections to Several Hosts | yes | yes | yes | yes | yes |
| S07 | Suspicious Scheduled Task Created | yes | yes | yes | yes | yes |
| S08 | Defender Exclusion Added | yes | yes | yes | yes | yes |
| S09 | ASP.NET Runtime Compiled VB.NET Code | yes | yes | yes | yes | yes |
| S09 | ASP.NET Compile Followed by Unusual Child Process | yes | yes | NO | NO | yes |
| S09 | Web Server Process Started a Shell | yes | yes | yes | yes | yes |
| S09 | System Discovery From a Web Server Shell | yes | yes | yes | yes | yes |
| S09 | Web Server Process Wrote a Script or Program | yes | NO | NO | NO | yes |
| S09 | Script File Created in a Web Folder | yes | NO | NO | NO | yes |
| S10 | Path Traversal in a Web Request | yes | yes | yes | yes | yes |
| S10 | SQL Injection Pattern in a Web Request | yes | yes | yes | yes | yes |
| S10 | Log4Shell-Style or OGNL Expression in a Web Request | yes | yes | yes | yes | yes |
| S10 | IIS Request With NemesIIS Traits (CVE-2026-142748) | yes | yes | yes | yes | yes |
| S10 | IIS Cookieless Path With Traversal (CVE-2026-105519 Traits) | yes | yes | NO | NO | yes |
| S10 | IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits) | yes | yes | yes | yes | yes |
| S10 | Web Server Scan With Many Failed Requests | yes | yes | yes | yes | yes |
| S10 | IDS Web Attack Pattern | yes | yes | yes | yes | yes |
| S10 | IDS Vulnerability Scanner Identified | yes | yes | yes | yes | yes |
| S20 | Windows PowerShell Encoded Command Switch | yes | yes | yes | yes | yes |
| S21 | Windows Service Installation | yes | yes | yes | yes | yes |
| S22 | Linux SSH Authentication Failure | yes | yes | yes | yes | yes |
| S24 | IDS Port Scan | yes | yes | yes | yes | yes |
| S24 | IDS Connections to Many Ports | yes | yes | yes | yes | yes |
| S24 | IDS Service and Port Enumeration | yes | yes | yes | yes | yes |
| S11 | ids_port_scan | no | - | - | - | - |
| S11 | ids_many_ports | no | - | - | - | - |
| S11 | ids_unlisted_machine | no | - | - | - | - |
| S11 | ids_service_enumeration | no | - | - | - | - |
| S12 | ids_authorised_scan | no | - | - | - | - |
| S23 | ids_vulnerability_scanner | no | - | - | - | - |
| S23 | ids_attack_signature | no | - | - | - | - |
| S23 | ids_many_signatures | no | - | - | - | - |

## Cleanup

| Where | State | Detail |
|---|---|---|
| AD-SERVER-01 | CLEAN | asked: no test account, group, task, service or firewall rule |
| ENDPOINT-02 | CLEAN | asked: no test account, group, task, service or firewall rule |
| ENDPOINT-03 | CLEAN | asked: no test account, group, task, service or firewall rule |
| Kali | NOT CHECKED | see the private report |
| Web server port of ENDPOINT-02 | CLEAN | port 80 is closed for the SIEM too |
| Scanner authorisations | CLEAN | 0 scanners in the list; live hook: same |

## How to read this

- PASS: a scheduled alert was traced to the stored events of this campaign's test. PARTIAL: only a part was shown. FAIL: the test ran, the expected alert is missing.
- NOT TESTED: no statement in either direction; earlier results are in the rule validation matrix.
- The tests imitate suspicious activity. No result means that a real attack was detected or that a system is vulnerable.
- An alert belongs to one scenario only. An alert that adds no new test event is a repetition and counts nowhere.
- Network IDS visibility: The sensor sees traffic between other machines: 17 pairs that do not include the SIEM
- All hosts and addresses are aliases.
