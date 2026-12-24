# Detection test session

Session since 2026-12-23T13:57:57Z. Only scheduled alerts raised by the rule files in this repository.

## Scenarios

| Scenario | Rule | Event | Host | Test events | Alerts | Result |
|---|---|---|---|---|---|---|
| One failed local logon | Windows Failed Logon Event | 4625 | ENDPOINT-02 | 0 | 0 | NO EVENTS |
| Failed domain logon seen by the domain controller | Windows Failed Logon Event | 4771 | AD-SERVER-01 | 0 | 0 | NO EVENTS |
| Six failed network logons from one source | Windows Failed Logons by Source | 4625 | ENDPOINT-01 | 6 | 1 | PASS |
| Six failed domain logons from one source | Windows Failed Logons by Source | 4771 | AD-SERVER-01 | 0 | 0 | NO EVENTS |
| Test account added to local Administrators | Windows Security Group Membership Changed | 4732 | ENDPOINT-02 | 0 | 0 | NO EVENTS |
| Test account added to a domain group | Windows Security Group Membership Changed | 4728 | AD-SERVER-01 | 0 | 0 | NO EVENTS |
| Connections to 12 ports of one host | Multiple Destination Port Connections | 3 | ENDPOINT-02 | 0 | 0 | NO EVENTS |
| Default group of a new local account stays quiet | Windows Security Group Membership Changed | 4728 | any | 0 | 0 | NO EVENTS |

## Alerts

| Alert time (UTC) | Rule | Events | Host | First to last event | Origin |
|---|---|---|---|---|---|
| 2026-12-23T14:03:10.297Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-01 | 2026-12-23T13:58:39.043Z to 2026-12-23T13:58:39.043Z | test |
| 2026-12-23T14:03:10.299Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-01 | 2026-12-23T13:58:40.051Z to 2026-12-23T13:58:40.051Z | test |
| 2026-12-23T14:03:10.300Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-01 | 2026-12-23T13:58:41.055Z to 2026-12-23T13:58:41.055Z | test |
| 2026-12-23T14:03:10.301Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-01 | 2026-12-23T13:58:42.058Z to 2026-12-23T13:58:42.058Z | test |
| 2026-12-23T14:03:10.302Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-01 | 2026-12-23T13:58:43.064Z to 2026-12-23T13:58:43.064Z | test |
| 2026-12-23T14:03:10.354Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-01 | 2026-12-23T13:58:44.069Z to 2026-12-23T13:58:44.069Z | test |
| 2026-12-23T14:03:07.106Z | Windows Failed Logons by Source | 6 x 4625 | ENDPOINT-01 | 2026-12-23T13:58:39.043Z to 2026-12-23T13:58:44.069Z | test |

- Alerts not caused by the test (review as possible false positives): 0
- Test events used by more than one alert of the same rule: 0
- Alerts missing in Kibana: 0
- Alerts of older rule versions, not counted: 0
