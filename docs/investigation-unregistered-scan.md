# Investigation: a scan from an unregistered machine

A controlled test on 24 December 2026. Kali Linux scanned the Ubuntu endpoint for eight seconds, without login or exploit. The lab does not know Kali, so the rules must report it. This case also shows how a stored alias was tied to one real machine. Addresses are aliases; times are UTC.

## Alerts

Seven medium alerts of four rules, all raised by their normal five-minute schedule, about three and a half minutes after the scan. All name the source `203.0.113.254` and the target `192.0.2.14`, ENDPOINT-03.

| Alert | Rule | Raised | Source events |
|---|---|---|---|
| `1e757ed4da4c` | IDS Service and Port Enumeration | 16:39:12 | 3: ports 1433, 3306 and 5432 |
| `122b54622264` | IDS Unlisted Machine Contacts a Management Port | 16:39:18 | 1: port 22 |
| `767d4d261126` | IDS Connections to Many Ports | 16:39:21 | 259 connection records to 216 ports |
| `3aeff84e8b72` | IDS Port Scan | 16:39:21 | 1: SYN scan |
| `3d6cfd4ed4aa` | IDS Port Scan | 16:39:21 | 1: NULL scan |
| `8a3a64146c8a` | IDS Port Scan | 16:39:21 | 1: XMAS scan |
| `edfe3dbf890d` | IDS Port Scan | 16:39:21 | 1: FIN scan |

Each alert was compared with the stored events: the query of its rule, for the same source, target and period, finds exactly the number of events that the alert states.

## Timeline

| Time | Source | Event |
|---|---|---|
| 16:35:36 | Report of Kali | S11 begins |
| 16:35:38.527 | Network IDS | First contact with a management port, port 22 |
| 16:35:38.998 | Network IDS | The SYN scan reaches 20 attempts within a minute |
| 16:35:42.887 to 16:35:42.918 | Network IDS | Three database ports |
| 16:35:43.130 to 16:35:44.414 | Network IDS | NULL, XMAS and FIN packets |
| 16:35:44 | Report of Kali | S11 ends |
| 16:36:24 | Network IDS | The last connection record of the scan is written |
| 16:39:12 to 16:39:21 | Elastic | Seven alerts |

## Analysis

1. **What happened?** One machine tried 223 ports of one other machine in eight seconds, in four different ways. NULL, XMAS and FIN packets never start a normal connection; they are typical of a scanner.
2. **Is the source known?** No. `203.0.113.254` is the alias of every machine that is not registered. This alone is a reason to look closer, but it does not name a machine.
3. **Which machine was it?** `VANTAGE-KALI-01`, the Kali machine of the operator, account `lab-redteam`. The stored events do not contain this name. It rests on a report that Kali signed with a one-time key: name, account, address, hardware address and the times of the scan. The SIEM accepted it only because every value was as expected and it saw the same hardware address on the network itself.
4. **Was it allowed?** Not on the list of authorised scanners: none of the 274 stored events carries the mark `authorised-scanner`. That was the purpose of the test.
5. **Conclusion:** expected test activity, closed as benign. In a real case: find and disconnect the machine, then check the target for logins from it.

## What this case taught

- **An alias needs a second source.** Without the report of Kali, the honest answer to "which machine?" would be "an unregistered one".
- **Late records:** connection records arrive up to 40 seconds after the scan. A program that checks too early sees only a part.
- **A fault in the test program:** right after S11, S12 was to follow in the same session. The program looked for the target by its name, but events hold its address. It found nothing, authorised nothing, and ended without S12. S11 was not affected.

## The same machine, authorised

At 17:18:09 Kali scanned 200 ports of the same endpoint again, as test S12. Before that the SIEM had put it on the list of authorised scanners, for at most 15 minutes, and removed it at 17:19:57.

| | S11, not authorised | S12, authorised |
|---|---|---|
| Stored records of the scan | 274, none marked | 202, all marked `authorised-scanner` |
| Alerts | 7 medium, from four rules | 1 low: IDS Authorised Scan Recorded, 17:19:05 |
| The four scan rules | All alerted | All silent |

The signatures of the sensor matched both times. Only the mark differs, and it decides whether an analyst gets seven alerts or one record. That makes the list itself worth protecting: whoever can change it can hide a scan from these rules.

Evidence: [summary](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md), [alert to source events](validation/runs/campaign-t20261224-170056-20261224T170131Z/correlation.csv), [report of Kali](validation/kali-session.json), [summary of S12](validation/runs/campaign-t20261224-172953-20261224T173033Z/summary.md). Method: [adversary simulation](adversary-simulation.md).
