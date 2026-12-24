# Interface for event scripts

How to add a script that creates real test events. Built by `scripts/build-test-mapping.py` from `ops/campaign/scenarios.yaml`.

**Scripts in place: S20.ps1, S21.ps1, S22.sh, S24.py, S25.py, S26.py, S27.py, S28.py, S30.py, S31.sh.** They are also the best examples for new ones. By hand: S23, S29. All others are built in.

## Rules for every script

1. **Real, harmless activity on the machine.** Never write to Elasticsearch or Kibana, never start a detection rule, never write invented lines to a log.
2. **Name:** `ops/campaign/scenarios/S20.ps1` (Windows PowerShell 5.1, plain ASCII) or `S22.sh` / `S22.py`. One file per scenario. Start from `template.ps1` or `template.sh`.
3. **Call:** Windows `-RunId ID [-Targets IP,IP] [-Cleanup]`, Linux `--run-id ID [--targets IP,IP] [--cleanup]`. No questions, no other required values. Limit: 10 minutes on the SIEM, 15 on the machines.
4. **Marker:** use exactly the test names below. Without the marker the campaign does not recognise the event.
5. **Cleanup:** remove everything at the end, also after an error. The cleanup call must work alone, more than once, and if nothing exists.
6. **Check yourself:** read the local log and fail if the expected event is missing.
7. **Last line**, then exit code 0:

```text
SCENARIO-RESULT {"scenario":"S20","run":"ID","started":"2026-01-01T10:00:00Z","ended":"2026-01-01T10:00:05Z","actions":3,"cleanup":"done"}
```

## How the campaign recognises success

| Question | Answered by |
|---|---|
| Did the script run? | Exit code 0 and a final line with the right scenario and run |
| Did the event arrive? | A stored event on the right host, in the time of the test, with the marker |
| Was an alert raised? | An alert of the rule from a scheduled run; manual runs never count |
| Does it belong to this test? | The alert's source events are the test's events. One alert counts for one scenario; a repetition counts nowhere |
| Is everything removed? | The script's cleanup runs a second time, and the machine is asked for leftovers |

Longest expected time from event to alert: 7 minutes (at most 5 until the next run, plus arrival and run time). The campaign waits 15 minutes before it decides.

## Add or change a script

1. Save it in `ops/campaign/scenarios/`. A new number also needs an entry in `ops/campaign/scenarios.yaml`: machine, marker, hosts and rules. The marker itself is checked by `rules/validation-tests.json` for core rules, by the word `detection-test` for web and endpoint rules, and by the source address for the network IDS.
2. Check and pack it:

```bash
python3 ops/campaign/campaign.py scenarios          # static check
python3 ops/campaign/campaign.py prepare --share    # new setup folder, copied to the VMware share
```

3. Only for scripts that run on another machine: replace them there, `setup-windows.cmd -ScenariosOnly` as administrator or `sudo bash setup-linux.sh --scenarios-only`, for Ubuntu also with `ops/campaign/install-linux-scripts.sh` on the SIEM. The SIEM cannot do this, on purpose: its key may start installed tests, but not bring new code. The campaign refuses a file that differs from yours.
4. Run only this script:

```bash
python3 ops/campaign/campaign.py test S20
```

This starts the script on its machine, waits for its events and for the scheduled rule, checks the cleanup and writes the evidence. It ends as soon as every test event has its alert, at the latest after 15 minutes. `campaign.py run` includes the script later.

For a script that you start by hand: `campaign.py mark S20 start`, run it, `campaign.py mark S20 end`, and 15 minutes later `campaign.py validate`.

## Scenarios

### S01 One failed local logon

| | |
|---|---|
| Kind | built in |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Administrator |
| Activity | Create a disabled local account VANTAGE-TEST-NNNNNN and make one network logon (type 3) with a random password. |
| Events | Security 4625 |
| Data stream | `logs-system.security-*` |
| Fields | winlog.channel, event.code, source.ip, user.name, host.name |
| Marker | user.name is a test account: VANTAGE-TEST-NNNNNN, stored as an alias |
| Rule | Windows Failed Logon Event, `2ac1fe2f-4b5c-4621-bda3-56e90ad6c271`, low |
| Longest delay | 7 minutes |
| Cleanup | Delete the local account. |

### S02 Failed domain logons from one source

| | |
|---|---|
| Kind | built in |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Administrator on Windows 11; the account comes from S03 |
| Activity | At least five, at most six logons for the domain test account with random passwords, all within one minute. Never use a real account. |
| Events | Security 4771 on the domain controller |
| Data stream | `logs-system.security-*` |
| Fields | winlog.channel, event.code, source.ip, user.name, host.name |
| Marker | user.name is a test account |
| Rule | Windows Failed Logon Event, `2ac1fe2f-4b5c-4621-bda3-56e90ad6c271`, low |
| Rule | Windows Failed Logons by Source, `54eaf3b1-0d35-4d28-a41c-6bf6cd1a8a70`, medium |
| Longest delay | 7 minutes |
| Cleanup | None on Windows 11; S03 deletes the account. |

### S03 Domain account and group

| | |
|---|---|
| Kind | built in |
| Machine | Domain controller (AD-SERVER-01) |
| Privileges | SYSTEM or a domain administrator, on the domain controller |
| Activity | Create one account and one global group without rights, add the account to the group, delete both. |
| Events | Security 4720, 4728 |
| Data stream | `logs-system.security-*` |
| Fields | event.code, winlog.channel, user.target.name, group.id, winlog.event_data.MemberSid |
| Marker | user.target.name is a test account; 4728 names the SID of an account that was created less than five minutes before |
| Rule | Windows Account Created, `61e283e1-9536-4a9b-bbe1-f9f7044ee15d`, medium |
| Rule | Windows Security Group Membership Changed, `5c6aeebf-469f-4f99-9a78-02b1f3303548`, high |
| Longest delay | 7 minutes |
| Cleanup | Delete the account and the group, also after an error. |

### S04 Local account in the Administrators group

| | |
|---|---|
| Kind | built in |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Administrator |
| Activity | Create a disabled local account, add it to Administrators, remove it, delete it. |
| Events | Security 4720, 4732 |
| Data stream | `logs-system.security-*` |
| Fields | event.code, winlog.channel, user.target.name, group.id, winlog.event_data.MemberSid |
| Marker | as S03 |
| Rule | Windows Account Created, `61e283e1-9536-4a9b-bbe1-f9f7044ee15d`, medium |
| Rule | Windows Security Group Membership Changed, `5c6aeebf-469f-4f99-9a78-02b1f3303548`, high |
| Longest delay | 7 minutes |
| Cleanup | Remove the membership and the account, also after an error. |

### S05 Connections to 12 ports of one host

| | |
|---|---|
| Kind | built in |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Any user; Administrator to read the Sysmon log |
| Activity | One completed TCP connection from powershell.exe to each of the ports 8081 to 8092 of the Ubuntu endpoint, which must listen. |
| Events | Sysmon 3 |
| Data stream | `logs-windows.sysmon_operational-*` |
| Fields | event.category, event.type, source.ip, destination.ip, destination.port |
| Marker | process.name powershell.exe and destination.port 8081 to 8092 |
| Rule | Multiple Destination Port Connections, `e7b3bb9e-9077-4d07-9909-c679d503668f`, medium |
| Longest delay | 7 minutes |
| Cleanup | Close the listener; delete the temporary firewall rule on Ubuntu. |

### S06 SMB connections to three hosts

| | |
|---|---|
| Kind | built in |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Any user |
| Activity | One completed TCP connection from powershell.exe to port 445 of three lab machines within five minutes. No logon. |
| Events | Sysmon 3 |
| Data stream | `logs-windows.sysmon_operational-*` |
| Fields | host.name, destination.ip, destination.port, network.direction |
| Marker | process.name powershell.exe and destination.port 445 |
| Rule | SMB Connections to Several Hosts, `0de1d901-d288-58ae-98bc-37786537e9a4`, medium |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S07 Scheduled task in ProgramData

| | |
|---|---|
| Kind | built in |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Administrator |
| Activity | schtasks.exe /Create for a task "detection-test" whose program lies in C:\ProgramData and does not exist; delete it at once. |
| Events | Sysmon 1 |
| Data stream | `logs-windows.sysmon_operational-*` |
| Fields | process.name, process.command_line, process.parent.name |
| Marker | process.command_line contains detection-test |
| Rule | Suspicious Scheduled Task Created, `115766ff-1c48-5ac5-9a4d-bb8cbfca5a85`, medium |
| Longest delay | 7 minutes |
| Cleanup | Delete the task. |

### S08 Text of a Defender exclusion command

| | |
|---|---|
| Kind | built in |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Any user |
| Activity | Start powershell.exe with the text of Add-MpPreference -ExclusionPath 'C:\detection-test' inside "if ($false)", so that it never runs. |
| Events | Sysmon 1 |
| Data stream | `logs-windows.sysmon_operational-*` |
| Fields | event.dataset, process.command_line, registry.path |
| Marker | process.command_line contains detection-test |
| Rule | Defender Exclusion Added, `c5faaa12-84e1-5a21-af88-79fb0a12e60e`, medium |
| Longest delay | 7 minutes |
| Cleanup | Check that no exclusion exists. |

### S09 Activity of a web server process

| | |
|---|---|
| Kind | built in |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Administrator to install the temporary IIS site |
| Activity | A page in VB.NET compiles (vbc.exe), starts cmd.exe with whoami and hostname, and writes and deletes one .aspx text file; the setup writes the site's .aspx files. |
| Events | Sysmon 1, Sysmon 11 |
| Data stream | `logs-windows.sysmon_operational-*` |
| Fields | process.parent.name, process.name, process.parent.entity_id, process.entity_id, file.extension, file.path |
| Marker | detection-test in process.command_line or file.path |
| Rule | ASP.NET Runtime Compiled VB.NET Code, `fca826de-ba6c-571c-b2aa-9c4ea355c93d`, low |
| Rule | ASP.NET Compile Followed by Unusual Child Process, `987eae90-45dd-578f-b9ac-a628c189c23d`, high |
| Rule | Web Server Process Started a Shell, `cce89230-da15-5878-a2d3-32393aa72186`, high |
| Rule | System Discovery From a Web Server Shell, `c8afe477-9063-554b-8019-4982226f19fe`, high |
| Rule | Web Server Process Wrote a Script or Program, `1fe94c61-6a39-542d-94eb-46cc8e18bbc9`, high |
| Rule | Script File Created in a Web Folder, `74648ab2-9c00-5b34-aff8-3cea69b92cfc`, medium |
| Longest delay | 7 minutes |
| Cleanup | Remove the site, the Windows features that were added and the firewall rules; port 80 must be closed. |

### S10 Web requests with attack text

| | |
|---|---|
| Kind | built in |
| Machine | SIEM |
| Privileges | Any user on the SIEM; the site of S09 must run |
| Activity | 37 requests to the test site with harmless text patterns, all with the user agent detection-test/1.0 or the word detection-test in it. |
| Events | IIS log; Suricata http and alert records |
| Data stream | `logs-iis.access-*, logs-suricata.eve-*` |
| Fields | url.original, url.query, user_agent.original, source.ip, http.response.status_code, rule.id, rule.category, rule.name |
| Marker | user_agent.original or url contains detection-test |
| Rule | Path Traversal in a Web Request, `99cf3ec1-1f48-5236-8c19-0178b9f0aa3f`, medium |
| Rule | SQL Injection Pattern in a Web Request, `dc839b8d-16f7-5bac-910c-d94f0384a2e9`, medium |
| Rule | Log4Shell-Style or OGNL Expression in a Web Request, `4c94e128-6c31-5ab9-85cd-df85e3aa0900`, medium |
| Rule | IIS Request With NemesIIS Traits (CVE-2026-142748), `953af600-f2c5-5614-9397-94268d320f8b`, high |
| Rule | IIS Cookieless Path With Traversal (CVE-2026-105519 Traits), `c33d93cd-6583-571e-ad32-326f0b664a8f`, medium |
| Rule | IIS Short File Name Probe Then Partial Content (CVE-2026-145705 Traits), `9e5f27d8-d102-5dd9-920c-2fb901ad9d23`, medium |
| Rule | Web Server Scan With Many Failed Requests, `0f7a8b06-9cb1-5437-aa39-a5bd05c2da8d`, medium |
| Rule | IDS Web Attack Pattern, `8b4b05e9-f3f9-53f2-b4f9-34f2fa520963`, medium |
| Rule | IDS Vulnerability Scanner Identified, `7d8b0fe5-2c42-570b-9664-e61aa67279d2`, medium |
| Longest delay | 7 minutes |
| Cleanup | None beyond S09. |

### S11 Scan by an unauthorised machine

| | |
|---|---|
| Kind | built in |
| Machine | Kali |
| Privileges | root on Kali (SYN scan) |
| Activity | Scan of the Ubuntu endpoint only, at most 50 packets a second. SYN scan of 200 ports and three database ports, short NULL, XMAS and FIN scans, port 22 and its version. Kali refuses every other target. |
| Events | Suricata flow and alert records |
| Data stream | `logs-suricata.eve-*` |
| Fields | source.ip, destination.ip, rule.id, rule.name, destination.port |
| Marker | source.ip is the alias of Kali, 203.0.113.254 |
| Rule | IDS Port Scan, `9c18bd08-c39f-5749-9c74-21927551fb41`, medium |
| Rule | IDS Connections to Many Ports, `0eb90316-a918-50fb-8670-4b3ea1460204`, medium |
| Rule | IDS Unlisted Machine Contacts a Management Port, `4dcf725f-2067-5f49-a9cd-605377ff089d`, medium |
| Rule | IDS Service and Port Enumeration, `96df8458-572f-5839-9b0b-9cf7a5fbe95a`, medium |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S12 Scan by an authorised scanner

| | |
|---|---|
| Kind | built in |
| Machine | Kali |
| Privileges | root on Kali; SIEM user for the list |
| Activity | Authorise Kali for a short time (15 minutes at most when started by hand), one SYN scan of 200 ports of the Ubuntu endpoint, remove the authorisation. |
| Events | Suricata alert records with the tag authorised-scanner |
| Data stream | `logs-suricata.eve-*` |
| Fields | tags, suricata.eve.event_type |
| Marker | source.ip is the alias of Kali and the tag authorised-scanner is set |
| Rule | IDS Authorised Scan Recorded, `32e974b7-cb74-5a70-abed-992939ea71ab`, low |
| Longest delay | 7 minutes |
| Cleanup | Remove the authorisation at once. |

### S20 Encoded PowerShell command

| | |
|---|---|
| Kind | own script |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Any user |
| Activity | One process: powershell.exe with the full switch -EncodedCommand (the rule misses -enc). The decoded command is Get-Date -UFormat with a line of text that names the run. Allowed in other versions: Get-Date, Get-Service, Get-Process or Write-Output, followed only by letters, digits, spaces, quotes, "\|" and "-". |
| Events | Sysmon 1 |
| Data stream | `logs-windows.sysmon_operational-*` |
| Fields | event.action, process.name, process.command_line |
| Marker | the decoded command matches the list of allowed commands in rules/validation-tests.json |
| Rule | Windows PowerShell Encoded Command Switch, `1ed45b22-74a7-441e-8613-4de9009612dc`, medium |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S21 Service installation

| | |
|---|---|
| Kind | own script |
| Machine | Windows 11 (ENDPOINT-02) |
| Privileges | Administrator |
| Activity | Create the service "VANTAGE Validation Service": disabled, never started, with a program path in System32 that does not exist. Check event 7045, delete the service. |
| Events | System 7045 |
| Data stream | `logs-system.system-*` |
| Fields | event.code, winlog.channel, winlog.event_data.ServiceName |
| Marker | winlog.event_data.ServiceName is one of the two names |
| Rule | Windows Service Installation, `0d98e6e2-a226-4ae2-8fd9-76086f846214`, medium |
| Longest delay | 7 minutes |
| Cleanup | Delete the service, also after an error; Get-Service must not find it. |

### S22 Failed SSH password

| | |
|---|---|
| Kind | own script |
| Machine | SIEM; target: Ubuntu (ENDPOINT-03) |
| Privileges | Any user on the SIEM |
| Activity | Two SSH logins to the Ubuntu endpoint, six seconds apart, with an account that does not exist (VANTAGE-Test- plus two random digits) and random passwords that are never stored. Every other target is refused. Not more than two attempts: OpenSSH refuses a source for a while after about three. A refused key is not enough: the log line must say "Failed password". |
| Events | /var/log/auth.log, program sshd-session, text Failed password |
| Data stream | `logs-system.auth-*` |
| Fields | process.name, event.category, message, user.name, host.name |
| Marker | user.name is a test account |
| Rule | Linux SSH Authentication Failure, `7fb9bc1b-240f-4fc0-a669-151465c7d0fc`, low |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S23 Scan with a real vulnerability scanner

| | |
|---|---|
| Kind | by hand |
| Machine | SIEM |
| Privileges | Nessus on the SIEM |
| Activity | One limited Nessus scan of four ports of the domain controller (its remote management port answers web requests), safe checks only, without credentials, while the SIEM is not on the list of authorised scanners. Look-alike requests do not count. |
| Events | Suricata alert records |
| Data stream | `logs-suricata.eve-*` |
| Fields | rule.name |
| Marker | source.ip is the alias of the SIEM, 192.0.2.10, and the target is the domain controller |
| Rule | IDS Vulnerability Scanner Identified, `7d8b0fe5-2c42-570b-9664-e61aa67279d2`, medium |
| Longest delay | 7 minutes |
| Cleanup | None; delete the scan result in Nessus if you do not need it. |

### S24 Slow port scan of one machine

| | |
|---|---|
| Kind | own script |
| Machine | SIEM; target: Ubuntu (ENDPOINT-03) |
| Privileges | Any user on the SIEM |
| Activity | One TCP connection attempt per second to 32 ports of the Ubuntu endpoint, among them the database ports 3306 and 5432. No data, no login. Every other target is refused. |
| Events | Suricata flow and alert records |
| Data stream | `logs-suricata.eve-*` |
| Fields | source.ip, destination.ip, rule.id, rule.name, destination.port |
| Marker | source.ip is the alias of the SIEM, 192.0.2.10; destination.ip is the alias of the Ubuntu endpoint, 192.0.2.14; destination.port is one of the 32 ports |
| Rule | IDS Port Scan, `9c18bd08-c39f-5749-9c74-21927551fb41`, medium |
| Rule | IDS Connections to Many Ports, `0eb90316-a918-50fb-8670-4b3ea1460204`, medium |
| Rule | IDS Service and Port Enumeration, `96df8458-572f-5839-9b0b-9cf7a5fbe95a`, medium |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S25 One connection to each of four machines

| | |
|---|---|
| Kind | own script |
| Machine | SIEM; target: Domain controller (AD-SERVER-01), Windows 11 (ENDPOINT-02), Windows 10 (ENDPOINT-01), Ubuntu (ENDPOINT-03) |
| Privileges | Any user on the SIEM |
| Activity | One TCP connection each to the domain controller, Windows 11 and Windows 10 (port 135) and to the Ubuntu endpoint (closed port 20001). No data, no login. The SIEM uses these ports for nothing else. |
| Events | Suricata flow records |
| Data stream | `logs-suricata.eve-*` |
| Fields | source.ip, destination.ip, network.transport, network.direction |
| Marker | source.ip is the alias of the SIEM; destination.ip is one of the four machines; destination.port is 135 or 20001 |
| Rule | IDS One Source Probes Several Hosts, `a8716aaa-7c85-59f7-8a15-196caec92695`, medium |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S26 SMB greeting that offers only version 1

| | |
|---|---|
| Kind | own script |
| Machine | SIEM; target: Windows 10 (ENDPOINT-01) |
| Privileges | Any user on the SIEM |
| Activity | One SMB Negotiate message with the single dialect NT LM 0.12 to port 445 of Windows 10. No session, no login, no share. |
| Events | Suricata alert record of the local signature 1000030 |
| Data stream | `logs-suricata.eve-*` |
| Fields | rule.id |
| Marker | source.ip is the alias of the SIEM; destination.ip is the alias of Windows 10; destination.port is 445 |
| Rule | IDS SMB Service Probe, `f3de012e-f04b-5840-baf3-599b86760d77`, medium |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S27 Harmless text known to public signatures

| | |
|---|---|
| Kind | own script |
| Machine | SIEM; target: Ubuntu (ENDPOINT-03) |
| Privileges | Any user on the SIEM |
| Activity | One line of ordinary command output, such as the answer of "id", to the SSH port of the Ubuntu endpoint, which refuses it as an invalid greeting. Six public signatures match. No command, no exploit, no login. |
| Events | Suricata alert records of six public signatures |
| Data stream | `logs-suricata.eve-*` |
| Fields | suricata.eve.event_type, event.severity, rule.id, rule.name, rule.category, source.ip, destination.ip |
| Marker | source.ip is the alias of the SIEM; destination.ip is the alias of the Ubuntu endpoint; destination.port is 22 |
| Rule | IDS Known Attack Signature, `688b1774-b7e0-5234-8022-7fff416b1510`, high |
| Rule | IDS Many Different Attack Signatures, `d6af7a61-0867-53c9-a1be-c368e14ab58a`, high |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S28 Slow port scan by an authorised scanner

| | |
|---|---|
| Kind | own script |
| Machine | SIEM; target: Ubuntu (ENDPOINT-03) |
| Privileges | Any user on the SIEM |
| Activity | Authorise the SIEM as a scanner, one connection attempt per second to 45 closed ports of the Ubuntu endpoint, remove the authorisation. |
| Events | Suricata alert records with the tag authorised-scanner |
| Data stream | `logs-suricata.eve-*` |
| Fields | tags, suricata.eve.event_type |
| Marker | source.ip is the alias of the SIEM; the tag authorised-scanner is set; destination.port is one of the 45 ports |
| Rule | IDS Authorised Scan Recorded, `32e974b7-cb74-5a70-abed-992939ea71ab`, low |
| Longest delay | 7 minutes |
| Cleanup | Remove the authorisation, also after an error. |

### S29 One connection from an unlisted machine

| | |
|---|---|
| Kind | by hand |
| Machine | Kali |
| Privileges | Any user on Kali |
| Activity | On Kali, one connection to the SSH port of the Ubuntu endpoint: nc -zv ADDRESS 22. No data, no login. |
| Events | Suricata alert record of the local signature 1000005 |
| Data stream | `logs-suricata.eve-*` |
| Fields | rule.id |
| Marker | source.ip is the alias of every unregistered machine, 203.0.113.254; destination.ip is the alias of the Ubuntu endpoint; destination.port is 22 |
| Rule | IDS Unlisted Machine Contacts a Management Port, `4dcf725f-2067-5f49-a9cd-605377ff089d`, medium |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S30 Failed network logons to Windows 10

| | |
|---|---|
| Kind | own script |
| Machine | SIEM; target: Windows 10 (ENDPOINT-01) |
| Privileges | Any user on the SIEM |
| Activity | Six SMB logons (type 3), one a second, with an account that does not exist and random proofs. No password, no lockout. Every other target is refused. |
| Events | Security 4625 on Windows 10 |
| Data stream | `logs-system.security-*` |
| Fields | winlog.channel, event.code, source.ip, user.name, host.name |
| Marker | user.name is the invented account of the test |
| Rule | Windows Failed Logon Event, `2ac1fe2f-4b5c-4621-bda3-56e90ad6c271`, low |
| Rule | Windows Failed Logons by Source, `54eaf3b1-0d35-4d28-a41c-6bf6cd1a8a70`, medium |
| Longest delay | 7 minutes |
| Cleanup | None. |

### S31 New and changed systemd service

| | |
|---|---|
| Kind | own script |
| Machine | Ubuntu (ENDPOINT-03) |
| Privileges | root, through the restricted campaign access |
| Activity | Create a service file vantage-test-NNNNNNNN.service that only runs /bin/true, add a drop-in file that changes its priority, start it once, remove both files. The service is never enabled, so it cannot start after a restart. |
| Events | File integrity events with the action created |
| Data stream | `logs-fim.event-*` |
| Fields | event.dataset, event.action, file.type, file.path, host.name |
| Marker | file.path is a service or drop-in file with the name vantage-test- |
| Rule | Linux Systemd Service Created or Changed, `0eaeb9db-bd2c-5c03-b548-9bcb9b2370ac`, medium |
| Longest delay | 7 minutes |
| Cleanup | Delete both files and the folder of the drop-in file, reload systemd. |
