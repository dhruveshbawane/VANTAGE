# Rule validation matrix

Every rule in the lab. Built by `scripts/build-rule-matrix.py` from the rule files and the newest test results.

**36 rules, 36 enabled: 36 PASS.**

- **PASS:** a controlled test on a real machine, its stored events and the matching alert were traced to each other. If a rule covers several event types, the evidence column names the ones still open.
- **PARTIAL:** the logic works with invented events; live evidence for the running version is missing or incomplete.
- **FAIL:** the live test ran, but the expected alert is missing.

One rule was replaced on 24 December 2026; [retired rules](../rules/retired/README.md) are not counted here.

No result here means that a system is vulnerable or that a real attack was detected. Details: [core rules](detection-validation-matrix.md), [vulnerability coverage](vulnerability-coverage.md), [network IDS](network-ids.md).

## Core rules

| Rule | Severity | ATT&CK | Enabled | Result | Evidence |
|---|---|---|---|---|---|
| [Linux SSH Authentication Failure](../rules/elastic/linux_ssh_auth_failure.json) | Low | T1110.001 | Yes | PASS | [Campaign](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) |
| [Linux Systemd Service Created or Changed](../rules/elastic/linux_systemd_service_persistence.json) | Medium | T1543.002 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md) |
| [Multiple Destination Port Connections](../rules/elastic/network_port_sweep_threshold.json) | Medium | T1046 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |
| [Windows Failed Logon Event](../rules/elastic/windows_failed_logon.json) | Low | T1110 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |
| [Windows Failed Logons by Source](../rules/elastic/windows_failed_logon_threshold.json) | Medium | T1110.001 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-115631-20261224T115958Z/summary.md) |
| [Windows Account Created](../rules/elastic/windows_new_account.json) | Medium | T1136 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |
| [Windows PowerShell Encoded Command Switch](../rules/elastic/windows_powershell_encoded_command.json) | Medium | T1059.001 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-122743-20261224T123001Z/summary.md) |
| [Windows Security Group Membership Changed](../rules/elastic/windows_privileged_group_change.json) | High | T1098 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |
| [Windows Service Installation](../rules/elastic/windows_service_installation.json) | Medium | T1543.003 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-122743-20261224T123001Z/summary.md) |

## Web attacks and vulnerabilities

| Rule | Severity | ATT&CK | Enabled | Result | Evidence |
|---|---|---|---|---|---|
| [Defender Exclusion Added](../rules/exploitation/defender_exclusion.json) | Medium | T1562.001 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |
| [ASP.NET Compile Followed by Unusual Child Process](../rules/exploitation/iis_compile_then_child.json) | High | T1190, T1505.003 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [IIS Cookieless Path With Traversal (CVE-2026-105519 Traits)](../rules/exploitation/iis_cookieless_traversal.json) | Medium | T1190 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits)](../rules/exploitation/iis_short_name_then_partial.json) | Medium | T1190 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [ASP.NET Runtime Compiled VB.NET Code](../rules/exploitation/iis_vb_compilation.json) | Low | T1027.004 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [IIS Request With NemesIIS Traits (CVE-2026-142748)](../rules/exploitation/nemesiis_request.json) | High | T1190 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [SMB Connections to Several Hosts](../rules/exploitation/smb_many_targets.json) | Medium | T1046 | Yes | PASS | [Campaign](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) |
| [Suspicious Scheduled Task Created](../rules/exploitation/suspicious_scheduled_task.json) | Medium | T1053.005 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md) |
| [Log4Shell-Style or OGNL Expression in a Web Request](../rules/exploitation/web_expression_injection.json) | Medium | T1190 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [Path Traversal in a Web Request](../rules/exploitation/web_path_traversal.json) | Medium | T1190 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [Web Server Scan With Many Failed Requests](../rules/exploitation/web_reconnaissance.json) | Medium | T1595 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [Script File Created in a Web Folder](../rules/exploitation/web_script_created.json) | Medium | T1505.003 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [System Discovery From a Web Server Shell](../rules/exploitation/web_server_discovery.json) | High | T1033, T1082, T1505.003 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [Web Server Process Started a Shell](../rules/exploitation/web_server_spawns_shell.json) | High | T1505.003 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [Web Server Process Wrote a Script or Program](../rules/exploitation/web_server_writes_code.json) | High | T1505.003, T1105 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| [SQL Injection Pattern in a Web Request](../rules/exploitation/web_sql_injection.json) | Medium | T1190 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |

## Network IDS

| Rule | Severity | ATT&CK | Enabled | Result | Evidence |
|---|---|---|---|---|---|
| [IDS Known Attack Signature](../rules/ids/ids_attack_signature.json) | High | T1190 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) |
| [IDS Authorised Scan Recorded](../rules/ids/ids_authorised_scan.json) | Low | T1595 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-172953-20261224T173033Z/summary.md) |
| [IDS One Source Probes Several Hosts](../rules/ids/ids_host_sweep.json) | Medium | T1046 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) |
| [IDS Connections to Many Ports](../rules/ids/ids_many_ports.json) | Medium | T1046 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) |
| [IDS Many Different Attack Signatures](../rules/ids/ids_many_signatures.json) | High | T1595 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) |
| [IDS Port Scan](../rules/ids/ids_port_scan.json) | Medium | T1046 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) |
| [IDS Service and Port Enumeration](../rules/ids/ids_service_enumeration.json) | Medium | T1046 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) |
| [IDS SMB Service Probe](../rules/ids/ids_smb_probe.json) | Medium | T1046 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) |
| [IDS Unlisted Machine Contacts a Management Port](../rules/ids/ids_unlisted_machine.json) | Medium | T1021 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md) |
| [IDS Vulnerability Scanner Identified](../rules/ids/ids_vulnerability_scanner.json) | Medium | T1595 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-130132-20261224T130207Z/summary.md) |
| [IDS Web Attack Pattern](../rules/ids/ids_web_attack.json) | Medium | T1190 | Yes | PASS | [Campaign](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
