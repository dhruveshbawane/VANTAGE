# Windows 10 compared with Windows 11

The Windows 10 endpoint was set up with [`setup-win10.ps1`](../ops/campaign/endpoint/setup-win10.ps1). Its check of the machine name was added later, on 25 December 2026. Measured on 24 December 2026, 12:16 to 12:32 UTC, after the setup of the Windows 10 endpoint (ENDPOINT-01) and before its restart. Windows 11 (ENDPOINT-02) was the reference and was not changed. Event counts depend on use, so they are no proof of equal monitoring; the table compares what is recorded and which fields are filled.

| | Windows 10 | Windows 11 |
|---|---|---|
| Elastic Agent | Online, own identity, own policy | Online, own identity, own policy |
| Integrations | System, Windows | System, Windows, IIS |
| Sysmon rules | Same rule list as Windows 11, loaded 24 December | Unchanged |
| Process creation (4688) with command line | 319 of 320 | 5,066 of 5,132 |
| Sysmon process events with command line | 1,002 of 1,007 | 4,737 of 4,757 |
| Sysmon network events with port and direction | 152 of 152; right time since the restart, see below | 2,173 of 2,173 |
| PowerShell script text (4104) | 1,305 of 1,305 | 8,393 of 8,393 |
| Files, registry, DNS (Sysmon 11, 13, 22) | Recorded | Recorded |
| Service installation (7045) | Recorded | Recorded |

Counts since 24 December 00:00 UTC.

## Solved: wrong time in Sysmon network events

Until the restart on 24 December, Sysmon on Windows 10 stamped network connections (event 3) 33 hours and 44 minutes too early. They arrived within seconds, and all other current event types had the right time. The virtual machine had been suspended several times since its start on 21 December, which fits a clock that stood still meanwhile. Rules that look back a few minutes could not find these events. No rule was changed. After a normal restart the events carried the right time and were stored within 4 seconds, and the port test passed.

**After suspending a Windows machine of the lab, restart it before a network test.**

## Tests on Windows 10

| Test | Rule | Events | Alerts | Result |
|---|---|---|---|---|
| S01 Local logon | Windows Failed Logon Event | 7 | 7 | PASS |
| S04 Administrator account | Windows Account Created | 1 | 1 | PASS |
| S04 Administrator account | Windows Security Group Membership Changed | 1 | 1 | PASS |
| S05 Port connections | Multiple Destination Port Connections | 12 | 1 | PASS |
| S07 Scheduled task | Suspicious Scheduled Task Created | 1 | 1 | PASS |
| S08 Text of a Defender exclusion command | Defender Exclusion Added | 1 | 1 | PASS |
| S20 Encoded PowerShell | Windows PowerShell Encoded Command Switch | 1 | 1 | PASS |
| S21 Service installation | Windows Service Installation | 1 | 1 | PASS |
| S30 Failed network logons | Windows Failed Logon Event | 6 | 6 | PASS |
| S30 Failed network logons | Windows Failed Logons by Source | 6 | 1 | PASS |

S08 starts PowerShell with the text of the command, which is never carried out. No Defender setting was changed.

Runs: [S30](validation/runs/campaign-t20261224-115631-20261224T115958Z/summary.md), [S20 and S21](validation/runs/campaign-t20261224-122743-20261224T123001Z/summary.md), [S01, S04, S05, S07 and S08](validation/runs/campaign-t20261224-124459-20261224T124940Z/summary.md). Every alert was traced to the events of its test, and no test object was left. The alerts of S05 and of the source rule in S30 name no host, because these rules group by address; the source events name `ENDPOINT-01`.

Two reports contain alerts that belong to no Windows test. In the second, the status requests of the SIEM opened 20 connections to port 22 within a minute and raised IDS Port Scan: a false alarm. In the third, the 29 other alerts come from the vulnerability scan of the domain controller, which ran at the same time.

## Tests on Windows 11

Windows 11 was not changed by the work on Windows 10. Its results come from the [full campaign](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) and two later runs ([logon, account, group and ports](validation/runs/campaign-t20261224-074317-20261224T074954Z/summary.md), [web](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md)): local logon, administrator account, port connections, SMB connections, scheduled task, Defender exclusion text, web server tests, encoded PowerShell and service installation.

## Not possible on Windows 10

- SMB connections to several hosts (S06): needs three machines with an open port 445; only two are available.
- Web server tests (S09, S10): Windows 10 has no web server, and none was installed for this.

Neither machine sends the event logs of Defender or the task scheduler. The rules for these topics use Sysmon.
