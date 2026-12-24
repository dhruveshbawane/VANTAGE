# Detection validation matrix

This page describes the nine core rules in detail. For a one-page summary, see [detection coverage](detection-coverage.md).

Last reviewed on 24 December 2026. "Validated" means three things: a controlled test on a real endpoint raised an alert in a scheduled run, the alert was traced back to its stored event, and no event of the test was missed. `scripts/validate-detections.py` works this out from the stored evidence; the [generated table](validation/runs/20261224T141556Z/detection-validation-table.md) has the counts for all tests since 21 December.

**Four rules were updated on 23 December 2026, 13:57 UTC:** both failed-logon rules, the group rule and the port rule. Evidence for an earlier version does not count for the new one, so the status below is that of the running version.

For the other rules, see [vulnerability coverage](vulnerability-coverage.md) and [network IDS](network-ids.md). All nine core rules are enabled, search `logs-*`, run every 5 minutes and look back 6 minutes. The rule files are in [rules/elastic/](../rules/elastic/).

| Rule | Data source | Trigger condition | Expected alert | Validation status |
|---|---|---|---|---|
| [PowerShell Encoded Command Switch](#powershell-encoded-command-switch) | Sysmon 1 | Command line contains `EncodedCommand` | One per process, medium | Validated: 6 events, 6 alerts |
| [Failed Logon Event](#failed-logon-event) | Security 4625, 4771, 4776 | Any failed logon | One per event, low | Validated for 4625 and 4771: every event one alert |
| [Failed Logons by Source](#failed-logons-by-source) | Security 4625, 4771 | 5 or more from one source | One per source, medium | Validated for 4625 and 4771: 6 events, 1 alert each |
| [Service Installation](#service-installation) | System 7045 | New service | One per event, medium | Validated: 6 events, 6 alerts |
| [Account Created](#account-created) | Security 4720 | New account | One per event, medium | Validated: 6 events, 6 alerts |
| [Security Group Membership Changed](#security-group-membership-changed) | Security 4728, 4732, 4756 | Member added to a group, except the default group | One per event, high | Validated on 24 December on Windows 11 and Windows 10 |
| [Linux SSH Authentication Failure](#linux-ssh-authentication-failure) | Linux authentication log | Failed SSH password | One per event, low | Validated: 9 events, 9 alerts |
| [Linux Systemd Service Created or Changed](#linux-systemd-service-created-or-changed) | File integrity events of Ubuntu | New or changed service, timer or drop-in file | One per file event, medium | Validated on 24 December: 2 events, 2 alerts |
| [Multiple Destination Port Connections](#multiple-destination-port-connections) | Sysmon 3 | 8 or more connections to 6 or more ports of one host | One per source and destination, medium | Corrected and validated on 24 December: 12 ports, 1 alert, on Windows 11 and Windows 10 |

In the first series, on 22 December, tests ran three times on each endpoint; the source-threshold test ran against Windows 10 only, and was repeated later the same day with the same result. Test accounts and services were removed afterwards. No event raised two alerts from the same rule, even though consecutive searches overlap by one minute.

![The 36 active VANTAGE rules in Kibana](screenshots/detection-rules.png)

*The enabled rules on 24 December 2026. The 37th rule in Kibana is the retired Outlook rule, which is switched off. "Succeeded" means that the search ran, not that the detection is proven. The notice about gaps refers to times when the lab was off.*

## PowerShell Encoded Command Switch

- **Logic:** a process creation event where `powershell.exe` has `EncodedCommand` in its command line.
- **Severity:** medium, 47. ATT&CK T1059.001.
- **Evidence:** 3 alerts each on Windows 10 and Windows 11, from a harmless encoded `Get-Service` command.
- **False positives:** software deployment and administration tools that encode commands.
- **Limitations:** PowerShell accepts shortened switches such as `-enc` and `-e`, and this rule misses them. It also covers only `powershell.exe`, not `pwsh.exe`, and does not decode the command. The [Sigma version](../rules/sigma/windows_suspicious_powershell.yml) covers more of these forms but is not the rule running in Kibana.

## Failed Logon Event

- **Logic since 23 December:** Security event 4625, 4771 or failed 4776. Failures on the domain controller itself count only once, as 4625, because Windows writes up to three events for one mistyped password there.
- **Earlier logic:** any Security event 4625.
- **Severity:** low, 21. ATT&CK T1110.
- **Evidence, new version:** six wrong network logons gave six alerts, without repeats ([record](validation/runs/session-20261223T140445Z/detection-session.md)). Event 4771: six wrong domain logons from Windows 11 gave six alerts on the domain controller on 24 December ([record](validation/runs/session-20261224T082237Z/detection-session.md)). A lone 4776 is not tested.
- **Evidence, earlier version:** 9 alerts on Windows 10 and 3 on Windows 11.
- **False positives:** mistyped passwords and services with an old password.
- **Limitations:** a single failure is a triage signal, not evidence of an attack. It would be too noisy for a large network. The rule names the domain controller by its alias, so change it for another lab. One mistyped domain password on a workstation can raise an alert on both machines: the events share no common ID, and leaving one out could hide a real failure.
- **Domain controller test, 23 December:** one wrong password for a test account gave 4625 and 4776; the earlier version raised one alert, for 4625.

## Failed Logons by Source

- **Logic since 23 December:** 5 or more 4625 or 4771 events with the same `source.ip`, without loopback addresses. Event 4776 has no source address and cannot be counted.
- **Earlier logic:** 5 or more 4625 events with the same `source.ip` in the 6-minute window.
- **Severity:** medium, 47. ATT&CK T1110.001.
- **Evidence, new version:** one burst of six failures raised one alert ([record](validation/runs/session-20261223T140445Z/detection-session.md)). The same for event 4771 on 24 December: six failures, one alert ([record](validation/runs/session-20261224T082237Z/detection-session.md)).
- **Evidence, earlier version:** two controlled bursts of network logons on Windows 10 raised one alert each. A third alert was rejected as evidence: it had added up local failures from two machines, because both used the address `::1`.
- **False positives:** a service or mapped drive retrying an old password.
- **Limitations:** the alert shows only the source address and count. Search the 4625 events for that address to find the host and account. Local logon failures often have no source address and are not counted. An attacker who stays below 5 failures per window or uses many sources is missed.

To repeat the test on a Windows machine you own:

```bash
python3 ops/validation/detection/failed-network-logon-test.py TARGET_PRIVATE_IP
```

It sends six logons for an invented account that does not exist, so no real account can be locked out.

## Service Installation

- **Logic:** System event 7045.
- **Severity:** medium, 47. ATT&CK T1543.003.
- **Evidence:** 3 alerts each on Windows 10 and Windows 11, from a test service.
- **False positives:** normal software and driver installation.
- **Limitations:** it does not judge whether the service is malicious, and it does not detect changes to an existing service.

## Account Created

- **Logic:** Security event 4720.
- **Severity:** medium, 47. ATT&CK T1136.
- **Evidence:** 3 alerts each on Windows 10 and Windows 11, from a test account.
- **False positives:** approved account creation.
- **Limitations:** domain accounts are recorded on the domain controller. It is monitored since 23 December 2026, and a controlled test there raised the expected alert. Linux accounts are not covered.

## Security Group Membership Changed

Until 23 December this rule was called "Privileged Group Membership Changed". Older alerts keep that name.

- **Logic since 23 December:** Security events 4728, 4732 or 4756 for any group except the default group (RID 513: `None`, or `Domain Users` in a domain).
- **Earlier logic:** the same events for any group.
- **Severity:** high, 73. ATT&CK T1098.
- **Evidence, new version:** [live test](validation/runs/campaign-t20261224-074317-20261224T074954Z/summary.md) on Windows 11, 24 December: a test account was added to Administrators, one alert. On stored events since 21 December it matches 16 instead of 31 events.
- **Evidence, earlier version:** 6 alerts each on Windows 10 and Windows 11, and one on the domain controller. Half of the workstation alerts were for Administrators, which was the test.
- **False positives:** approved changes. The earlier version was noisy: Windows adds each new local account to a built-in default group, shown as `None`, and records event 4728. Of 34 stored group events, only 14 concerned Administrators.
- **Limitations:** the rule does not judge whether a group is privileged. A fixed list was rejected, because custom groups with delegated rights would be missed. Check `group.name` first during triage. The event names the new member only by SID; the validation links it to the account-created event with the same SID on the same host.

## Linux SSH Authentication Failure

- **Logic:** an authentication event from `sshd-session` that contains "Failed password".
- **Severity:** low, 21. ATT&CK T1110.001.
- **Evidence:** 9 alerts on Ubuntu. Those tests ran on the machine itself, so their source is `127.0.0.1`. Two later attempts came over the network from `192.0.2.10`.
- **False positives:** mistyped passwords.
- **Limitations:** failed key logins are not covered, and there is no threshold rule for repeated SSH failures.

## Linux Systemd Service Created or Changed

- **Logic:** a service, timer or drop-in file below `/etc/systemd/system` is created or changed, seen by File Integrity Monitoring. The first inventory of the folder, removed files and links of enabled services raise nothing.
- **Severity:** medium, 47. ATT&CK T1543.002, Persistence.
- **Evidence:** [live test](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md) S31 on 24 December: a service file and a drop-in file were created on Ubuntu, and each raised one scheduled alert within three minutes ([EV-27](evidence-register.md#ev-27), [investigation](investigation-linux-service.md)). The logic also passed 8 checks with invented events.
- **False positives:** software installation and updates, for example of snap packages or the Elastic Agent, and planned changes by an administrator.
- **Limitations:** the event names the file, not the user or program that wrote it. The live test changed the service with a new drop-in file; editing an existing file in place was tested only with invented events. Services of a single user and files below `/usr/lib/systemd` are not covered. A change while the agent is stopped may be missed. Switching on a service that already exists only creates a link and raises nothing.

## Multiple Destination Port Connections

- **Logic since 23 December:** 8 or more connections from one `source.ip` to at least 6 different ports of one `destination.ip` within 6 minutes. 16 ports that domain members use all the time are not counted. Since 14:35 UTC it also ignores the connection records of the network IDS, so that it stays an endpoint rule.
- **Earlier logic:** the same count over all destinations and ports.
- **Severity:** medium, 47. ATT&CK T1046.
- **Evidence, new version:** [live test](validation/runs/campaign-t20261224-074317-20261224T074954Z/summary.md) on 24 December: 12 ports of the Ubuntu endpoint from Windows 11, one alert.
- **Correction of 24 December:** the version of 23 December raised six false alerts in one campaign. Windows records answers of LDAP (389) and LLMNR (5355) as if the server had opened the connection, with a new client port each time. This looks like a port scan. Connections from the source ports 389, 1900 and 5355 are now left out. Replay over all events since 20 December: 9 false windows before, none after.
- **Evidence, earlier version:** it raised 3 alerts during the test window, all from normal Windows 11 traffic, mainly DNS and domain services. No controlled scan was run.
- **False positives:** frequent in the earlier version. A domain-joined workstation reaches this threshold in ordinary use.
- **Limitations:** the alert shows only the source address and counts, so the host and process must be found in the events. A scan of only the 16 ignored ports, or one spread thinly over many hosts, is missed. The events come from Windows 11, from the domain controller since 23 December, and from Windows 10 since 24 December. The normal traffic of the domain controller raised two alerts within ten minutes.
- **Replay:** over 10,691 stored events, the earlier logic fires in 70 windows of normal traffic and the new one in none.
- **Repeat the test:** see [endpoint tests](validation/endpoint-tests.md#1-port-rule).

## ATT&CK mapping

Techniques are recorded in the rule tags, the [mapping file](../rules/mitre-attack-mapping.csv) and the ATT&CK fields of the rule files. The running rules have only the tags until the files are applied.
