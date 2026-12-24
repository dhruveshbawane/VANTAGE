# Detection campaign t20261224-070003

Started 2026-12-24T07:00:03Z, report of 2026-12-24T07:23:55Z. Controlled, harmless tests in an isolated lab.

**Small run of S09, S10 only.**

- Rules: 36, exercised in this campaign: 15
- 12 PASS, 1 PARTIAL, 2 FAIL, 1 NOT APPLICABLE, 20 NOT TESTED
- Alerts: 23 scheduled (7 unexpected, 0 repetitions), 0 from manual rule runs, not counted

## Test steps

| Step | Status | Start (UTC) | End (UTC) | Events in Elastic |
|---|---|---|---|---|
| Step 0: network IDS on the SIEM | done | 2026-12-24T07:00:03Z | 2026-12-24T07:00:24Z | own test connection seen by the network IDS: 1 |
| Step 4: temporary web server on Windows 11 | done | 2026-12-24T07:00:49Z | 2026-12-24T07:02:20Z | - |
| Step 4: harmless web requests from the SIEM | done | 2026-12-24T07:02:34Z | 2026-12-24T07:08:02Z | IIS log: 1 |
| Step 5: remove the web server | done | 2026-12-24T07:08:27Z | 2026-12-24T07:11:32Z | - |

## Rules on endpoint telemetry

| Rule | Severity | Test events | Alerts | Result | Reason |
|---|---|---|---|---|---|
| Linux SSH Authentication Failure | low | 0 | 0 | NOT TESTED | scenario S22 was not run: see the test steps |
| Multiple Destination Port Connections | medium | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Windows Failed Logon Event | low | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Windows Failed Logons by Source | medium | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Windows Account Created | medium | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Windows PowerShell Encoded Command Switch | medium | 0 | 0 | NOT TESTED | scenario S20 was not run: see the test steps |
| Windows Security Group Membership Changed | high | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Windows Service Installation | medium | 0 | 0 | NOT TESTED | scenario S21 was not run: see the test steps |
| Defender Exclusion Added | medium | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Script Text in an Outlook on the Web Request | low | 0 | 0 | NOT APPLICABLE | no Exchange Server in the lab; the rule is switched on because its owner wants it |
| ASP.NET Compile Followed by Unusual Child Process | high | 2 | 1 | PASS | - |
| IIS Cookieless Path With Traversal (CVE-2026-105519 Traits) | medium | 1 | 1 | PASS | - |
| IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits) | medium | 2 | 1 | PASS | - |
| ASP.NET Runtime Compiled VB.NET Code | low | 1 | 1 | PASS | - |
| IIS Request With NemesIIS Traits (CVE-2026-142748) | high | 1 | 1 | PASS | - |
| SMB Connections to Several Hosts | medium | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Suspicious Scheduled Task Created | medium | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Log4Shell-Style or OGNL Expression in a Web Request | medium | 1 | 1 | PASS | - |
| Path Traversal in a Web Request | medium | 1 | 1 | PASS | - |
| Web Server Scan With Many Failed Requests | medium | 29 | 1 | PASS | - |
| Script File Created in a Web Folder | medium | 0 | 0 | FAIL | the test ran, but the rule found none of its events |
| System Discovery From a Web Server Shell | high | 2 | 1 | PASS | - |
| Web Server Process Started a Shell | high | 1 | 1 | PASS | - |
| Web Server Process Wrote a Script or Program | high | 0 | 0 | FAIL | the test ran, but the rule found none of its events |
| SQL Injection Pattern in a Web Request | medium | 1 | 1 | PASS | - |

## Rules on network IDS

| Rule | Severity | Test events | Alerts | Result | Reason |
|---|---|---|---|---|---|
| IDS Known Attack Signature | high | 0 | 0 | NOT TESTED | scenario S23 was not run: it needs a scan with a real vulnerability scanner |
| IDS Authorised Scan Recorded | low | 0 | 0 | NOT TESTED | the test step did not run completely (scan_authorised: open) |
| IDS One Source Probes Several Hosts | medium | 0 | 0 | NOT TESTED | it needs a scan of four machines, but only the Ubuntu endpoint may be scanned |
| IDS Connections to Many Ports | medium | 0 | 0 | NOT TESTED | the test step did not run completely (scan_unauthorised: open) |
| IDS Many Different Attack Signatures | high | 0 | 0 | NOT TESTED | scenario S23 was not run: it needs a scan with a real vulnerability scanner |
| IDS Port Scan | medium | 0 | 0 | NOT TESTED | the test step did not run completely (scan_unauthorised: open) |
| IDS Service and Port Enumeration | medium | 0 | 0 | NOT TESTED | the test step did not run completely (scan_unauthorised: open) |
| IDS SMB Service Probe | medium | 0 | 0 | NOT TESTED | it needs a scan of a machine with SMB, but only the Ubuntu endpoint may be scanned, and it offers none |
| IDS Unlisted Machine Contacts a Management Port | medium | 0 | 0 | NOT TESTED | the test step did not run completely (scan_unauthorised: open) |
| IDS Vulnerability Scanner Identified | medium | 2 | 2 | PARTIAL | tested only with a request that carries a scanner's name; no real scanner was used |
| IDS Web Attack Pattern | medium | 3 | 3 | PASS | - |

## From script to alert

Five separate checks. A later "yes" never follows from an earlier one.

| Scenario | Rule | Script ran | Event stored | Alert raised | Alert traced | Cleanup checked |
|---|---|---|---|---|---|---|
| S09 | ASP.NET Runtime Compiled VB.NET Code | yes | yes | yes | yes | yes |
| S09 | ASP.NET Compile Followed by Unusual Child Process | yes | yes | yes | yes | yes |
| S09 | Web Server Process Started a Shell | yes | yes | yes | yes | yes |
| S09 | System Discovery From a Web Server Shell | yes | yes | yes | yes | yes |
| S09 | Web Server Process Wrote a Script or Program | yes | NO | NO | NO | yes |
| S09 | Script File Created in a Web Folder | yes | NO | NO | NO | yes |
| S10 | Path Traversal in a Web Request | yes | yes | yes | yes | yes |
| S10 | SQL Injection Pattern in a Web Request | yes | yes | yes | yes | yes |
| S10 | Log4Shell-Style or OGNL Expression in a Web Request | yes | yes | yes | yes | yes |
| S10 | IIS Request With NemesIIS Traits (CVE-2026-142748) | yes | yes | yes | yes | yes |
| S10 | IIS Cookieless Path With Traversal (CVE-2026-105519 Traits) | yes | yes | yes | yes | yes |
| S10 | IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits) | yes | yes | yes | yes | yes |
| S10 | Web Server Scan With Many Failed Requests | yes | yes | yes | yes | yes |
| S10 | IDS Web Attack Pattern | yes | yes | yes | yes | yes |
| S10 | IDS Vulnerability Scanner Identified | yes | yes | yes | yes | yes |
| S01 | windows_failed_logon | no | - | - | - | - |
| S02 | windows_failed_logon | no | - | - | - | - |
| S02 | windows_failed_logon_threshold | no | - | - | - | - |
| S03 | windows_new_account | no | - | - | - | - |
| S03 | windows_privileged_group_change | no | - | - | - | - |
| S04 | windows_new_account | no | - | - | - | - |
| S04 | windows_privileged_group_change | no | - | - | - | - |
| S05 | network_port_sweep_threshold | no | - | - | - | - |
| S06 | smb_many_targets | no | - | - | - | - |
| S07 | suspicious_scheduled_task | no | - | - | - | - |
| S08 | defender_exclusion | no | - | - | - | - |
| S11 | ids_port_scan | no | - | - | - | - |
| S11 | ids_many_ports | no | - | - | - | - |
| S11 | ids_unlisted_machine | no | - | - | - | - |
| S11 | ids_service_enumeration | no | - | - | - | - |
| S12 | ids_authorised_scan | no | - | - | - | - |
| S20 | windows_powershell_encoded_command | no | - | - | - | - |
| S21 | windows_service_installation | no | - | - | - | - |
| S22 | linux_ssh_auth_failure | no | - | - | - | - |
| S23 | ids_vulnerability_scanner | no | - | - | - | - |
| S23 | ids_attack_signature | no | - | - | - | - |
| S23 | ids_many_signatures | no | - | - | - | - |
| S24 | ids_port_scan | no | - | - | - | - |
| S24 | ids_many_ports | no | - | - | - | - |
| S24 | ids_service_enumeration | no | - | - | - | - |

## Cleanup

| Where | State | Detail |
|---|---|---|
| AD-SERVER-01 | NOT CHECKED | see the private report |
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
- Network IDS visibility: The sensor sees traffic between other machines: 11 pairs that do not include the SIEM
- All hosts and addresses are aliases.
