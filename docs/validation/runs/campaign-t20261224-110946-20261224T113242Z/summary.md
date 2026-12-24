# Detection campaign t20261224-110946

Started 2026-12-24T11:09:46Z, report of 2026-12-24T11:32:42Z. Controlled, harmless tests in an isolated lab.

**Small run of S25, S26, S27, S28 only.**

- Rules: 36, exercised in this campaign: 5
- 4 PASS, 1 FAIL, 1 NOT APPLICABLE, 30 NOT TESTED
- Alerts: 10 scheduled (1 unexpected, 0 repetitions), 0 from manual rule runs, not counted

## Test steps

| Step | Status | Start (UTC) | End (UTC) | Events in Elastic |
|---|---|---|---|---|
| Scenario S25: One connection to each of four machines | done | 2026-12-24T11:09:46Z | 2026-12-24T11:10:11Z | events for ids_host_sweep: 4 |
| Scenario S26: SMB greeting that offers only version 1 | done | 2026-12-24T11:10:11Z | 2026-12-24T11:10:31Z | events for ids_smb_probe: 1 |
| Scenario S27: Harmless text known to public signatures | done | 2026-12-24T11:10:31Z | 2026-12-24T11:10:42Z | events for ids_attack_signature: 6; events for ids_many_signatures: 6 |
| Scenario S28: Slow port scan by an authorised scanner | done | 2026-12-24T11:10:42Z | 2026-12-24T11:16:43Z | events for ids_authorised_scan: 0 |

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
| ASP.NET Compile Followed by Unusual Child Process | high | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| IIS Cookieless Path With Traversal (CVE-2026-105519 Traits) | medium | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits) | medium | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| ASP.NET Runtime Compiled VB.NET Code | low | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| IIS Request With NemesIIS Traits (CVE-2026-142748) | high | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| SMB Connections to Several Hosts | medium | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Suspicious Scheduled Task Created | medium | 0 | 0 | NOT TESTED | the test step did not run completely (domain_session: open) |
| Log4Shell-Style or OGNL Expression in a Web Request | medium | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| Path Traversal in a Web Request | medium | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| Web Server Scan With Many Failed Requests | medium | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| Script File Created in a Web Folder | medium | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| System Discovery From a Web Server Shell | high | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| Web Server Process Started a Shell | high | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| Web Server Process Wrote a Script or Program | high | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| SQL Injection Pattern in a Web Request | medium | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |

## Rules on network IDS

| Rule | Severity | Test events | Alerts | Result | Reason |
|---|---|---|---|---|---|
| IDS Known Attack Signature | high | 6 | 6 | PASS | - |
| IDS Authorised Scan Recorded | low | 0 | 0 | FAIL | S28: the test ran, but none of its events is stored |
| IDS One Source Probes Several Hosts | medium | 7 | 1 | PASS | - |
| IDS Connections to Many Ports | medium | 0 | 0 | NOT TESTED | the test step did not run completely (scan_unauthorised: open) |
| IDS Many Different Attack Signatures | high | 6 | 1 | PASS | - |
| IDS Port Scan | medium | 0 | 0 | NOT TESTED | the test step did not run completely (scan_unauthorised: open) |
| IDS Service and Port Enumeration | medium | 0 | 0 | NOT TESTED | the test step did not run completely (scan_unauthorised: open) |
| IDS SMB Service Probe | medium | 1 | 1 | PASS | - |
| IDS Unlisted Machine Contacts a Management Port | medium | 0 | 0 | NOT TESTED | the test step did not run completely (scan_unauthorised: open) |
| IDS Vulnerability Scanner Identified | medium | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |
| IDS Web Attack Pattern | medium | 0 | 0 | NOT TESTED | the test step did not run completely (web_requests: open) |

## From script to alert

Five separate checks. A later "yes" never follows from an earlier one.

| Scenario | Rule | Script ran | Event stored | Alert raised | Alert traced | Cleanup checked |
|---|---|---|---|---|---|---|
| S25 | IDS One Source Probes Several Hosts | yes | yes | yes | yes | yes |
| S26 | IDS SMB Service Probe | yes | yes | yes | yes | yes |
| S27 | IDS Known Attack Signature | yes | yes | yes | yes | yes |
| S27 | IDS Many Different Attack Signatures | yes | yes | yes | yes | yes |
| S28 | IDS Authorised Scan Recorded | yes | NO | NO | NO | yes |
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
| S09 | iis_vb_compilation | no | - | - | - | - |
| S09 | iis_compile_then_child | no | - | - | - | - |
| S09 | web_server_spawns_shell | no | - | - | - | - |
| S09 | web_server_discovery | no | - | - | - | - |
| S09 | web_server_writes_code | no | - | - | - | - |
| S09 | web_script_created | no | - | - | - | - |
| S10 | web_path_traversal | no | - | - | - | - |
| S10 | web_sql_injection | no | - | - | - | - |
| S10 | web_expression_injection | no | - | - | - | - |
| S10 | nemesiis_request | no | - | - | - | - |
| S10 | iis_cookieless_traversal | no | - | - | - | - |
| S10 | iis_short_name_then_partial | no | - | - | - | - |
| S10 | web_reconnaissance | no | - | - | - | - |
| S10 | ids_web_attack | no | - | - | - | - |
| S10 | ids_vulnerability_scanner | no | - | - | - | - |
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
| S29 | ids_unlisted_machine | no | - | - | - | - |

## Cleanup

| Where | State | Detail |
|---|---|---|
| AD-SERVER-01 | CLEAN | asked: no test account, group, task, service or firewall rule |
| ENDPOINT-02 | CLEAN | asked: no test account, group, task, service or firewall rule |
| ENDPOINT-03 | CLEAN | asked: no test account, group, task, service or firewall rule |
| Kali | NOT CHECKED | see the private report |
| Scanner authorisations | CLEAN | 0 scanners in the list; live hook: same |

## How to read this

- PASS: a scheduled alert was traced to the stored events of this campaign's test. PARTIAL: only a part was shown. FAIL: the test ran, the expected alert is missing.
- NOT TESTED: no statement in either direction; earlier results are in the rule validation matrix.
- The tests imitate suspicious activity. No result means that a real attack was detected or that a system is vulnerable.
- An alert belongs to one scenario only. An alert that adds no new test event is a repetition and counts nowhere.
- Network IDS visibility: not measured
- All hosts and addresses are aliases.
