# Detection coverage

Checked on 24 December 2026 against stored alerts and events, without running any rule manually. The [validation matrix](detection-validation-matrix.md) describes each rule and its limits.

This page covers the nine core rules. The 16 rules for web attacks and vulnerabilities have [their own page](vulnerability-coverage.md), and so have the eleven rules of the [network IDS](network-ids.md). The [rule validation matrix](rule-validation-matrix.md) lists all of them.

**All nine core rules are validated.** Four rules were updated on 23 December 2026, 13:57 UTC. Evidence for an old version does not count for a new one, so each update needs its own test. The versions before the update reached 7 of 8.

An alert alone is not proof: it counts only if it can be traced to a controlled test.

| Rule | Running version | Traced to a test | Main false positives |
|---|---|---|---|
| PowerShell Encoded Command Switch | Validated | 22 of 22 alerts, Windows 10 and 11 | Management tools that encode commands |
| Service Installation | Validated | 16 of 18, Windows 10 and 11; the other two are the Sysmon installation | Software and driver installs |
| Account Created | Validated | 16 of 16, Windows 10, Windows 11, domain controller | Approved account creation |
| Linux SSH Authentication Failure | Validated | 18 of 18, Ubuntu | Mistyped passwords |
| Linux Systemd Service Created or Changed | Validated 24 December | 2 of 2, Ubuntu ([live test](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md)) | Software installation and updates |
| Failed Logon Event | Validated for 4625 and 4771 | 6 of 6 each: Windows 10, domain controller | Mistyped passwords |
| Failed Logons by Source | Validated for 4625 and 4771 | 1 of 1 each: Windows 10, domain controller | Services with an old password |
| Security Group Membership Changed | Validated 24 December | [Live test](validation/runs/campaign-t20261224-074317-20261224T074954Z/summary.md), Windows 11, and [Windows 10](windows-10-integration.md) | Approved group changes |
| Multiple Destination Port Connections | Corrected and validated 24 December | [Live test](validation/runs/campaign-t20261224-074317-20261224T074954Z/summary.md), Windows 11, and [Windows 10](windows-10-integration.md): 12 ports of one host | Software that uses many ports of one server |

The [first test after the update](validation/runs/session-20261223T140445Z/detection-session.md) lists every alert. Alerts from manual runs are ignored.

## What the update changed

- **Failed logons:** also covers 4771 and 4776, which a domain controller records for logons on other machines. Event 4771 passed on 24 December: six logons from Windows 11, six alerts ([record](validation/runs/session-20261224T082237Z/detection-session.md)). A lone 4776 is not tested.
- **Failed logons by source:** also covers 4771 (one alert for the same six logons) and ignores loopback addresses.
- **Group membership:** renamed from "Privileged Group Membership Changed", because it reports every security group. Ignores the default group that every new account joins.
- **Port connections:** counts per destination and ignores 16 common domain ports. Since 24 December, 07:35 UTC, also answers from the source ports 389, 1900 and 5355.

**Recalculated on 24 December 2026, 14:15 UTC,** after the last live test: the current versions raised 97 alerts, 79 of them traced to tests ([table](validation/runs/20261224T141559Z/detection-validation-table.md)). All versions since 21 December raised 279, 226 of them traced ([table](validation/runs/20261224T141556Z/detection-validation-table.md)). The [results on Windows 10](windows-10-integration.md) have their own page.

Pictures of real alerts with their source events: [evidence register](evidence-register.md).

## Still missing

- A test of a lone event 4776. All other events of the core rules are tested; the steps are in [endpoint tests](validation/endpoint-tests.md).
- Kerberos ticket requests (4768, 4769) and directory changes (5136) have no rule.
