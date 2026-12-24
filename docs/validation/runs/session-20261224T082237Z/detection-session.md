# Detection test session

Session since 2026-12-24T05:44:32Z. Only scheduled alerts raised by the rule files in this repository.

## Scenarios

| Scenario | Rule | Event | Host | Test events | Alerts | Result |
|---|---|---|---|---|---|---|
| One failed local logon | Windows Failed Logon Event | 4625 | ENDPOINT-02 | 21 | 21 | PASS |
| Failed domain logon seen by the domain controller | Windows Failed Logon Event | 4771 | AD-SERVER-01 | 6 | 6 | PASS |
| Six failed network logons from one source | Windows Failed Logons by Source | 4625 | ENDPOINT-01 | 0 | 0 | NO EVENTS |
| Six failed domain logons from one source | Windows Failed Logons by Source | 4771 | AD-SERVER-01 | 6 | 1 | PASS |
| Test account added to local Administrators | Windows Security Group Membership Changed | 4732 | ENDPOINT-02 | 3 | 3 | PASS |
| Test account added to a domain group | Windows Security Group Membership Changed | 4728 | AD-SERVER-01 | 1 | 1 | PASS |
| Connections to 12 ports of one host | Multiple Destination Port Connections | 3 | ENDPOINT-02 | 36 | 3 | PASS |
| Default group of a new local account stays quiet | Windows Security Group Membership Changed | 4728 | any | 3 | 0 | PASS |

## Alerts

| Alert time (UTC) | Rule | Events | Host | First to last event | Origin |
|---|---|---|---|---|---|
| 2026-12-24T07:44:00.658Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:40:33.553Z to 2026-12-24T07:40:33.553Z | test |
| 2026-12-24T07:44:00.691Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:40:34.474Z to 2026-12-24T07:40:34.474Z | test |
| 2026-12-24T07:44:00.706Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:40:36.202Z to 2026-12-24T07:40:36.202Z | test |
| 2026-12-24T07:44:00.708Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:40:37.948Z to 2026-12-24T07:40:37.948Z | test |
| 2026-12-24T07:44:00.709Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:40:39.682Z to 2026-12-24T07:40:39.682Z | test |
| 2026-12-24T07:44:00.710Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:40:41.419Z to 2026-12-24T07:40:41.419Z | test |
| 2026-12-24T07:44:00.712Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:40:43.153Z to 2026-12-24T07:40:43.153Z | test |
| 2026-12-24T07:44:00.717Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:43:54.301Z to 2026-12-24T07:43:54.301Z | test |
| 2026-12-24T07:44:00.722Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:43:55.065Z to 2026-12-24T07:43:55.065Z | test |
| 2026-12-24T07:48:55.470Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:43:56.808Z to 2026-12-24T07:43:56.808Z | test |
| 2026-12-24T07:48:55.471Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:43:58.537Z to 2026-12-24T07:43:58.537Z | test |
| 2026-12-24T07:48:55.472Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:44:00.268Z to 2026-12-24T07:44:00.268Z | test |
| 2026-12-24T07:48:55.473Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:44:02.011Z to 2026-12-24T07:44:02.011Z | test |
| 2026-12-24T07:48:55.474Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T07:44:03.738Z to 2026-12-24T07:44:03.738Z | test |
| 2026-12-24T08:08:55.672Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T08:06:27.593Z to 2026-12-24T08:06:27.593Z | test |
| 2026-12-24T08:08:55.674Z | Windows Failed Logon Event | 1 x 4771 | AD-SERVER-01 | 2026-12-24T08:06:27.666Z to 2026-12-24T08:06:27.666Z | test |
| 2026-12-24T08:08:55.674Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T08:06:27.679Z to 2026-12-24T08:06:27.679Z | test |
| 2026-12-24T08:08:55.675Z | Windows Failed Logon Event | 1 x 4771 | AD-SERVER-01 | 2026-12-24T08:06:28.702Z to 2026-12-24T08:06:28.702Z | test |
| 2026-12-24T08:08:55.676Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T08:06:28.707Z to 2026-12-24T08:06:28.707Z | test |
| 2026-12-24T08:08:55.677Z | Windows Failed Logon Event | 1 x 4771 | AD-SERVER-01 | 2026-12-24T08:06:29.730Z to 2026-12-24T08:06:29.730Z | test |
| 2026-12-24T08:08:55.679Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T08:06:29.736Z to 2026-12-24T08:06:29.736Z | test |
| 2026-12-24T08:08:55.679Z | Windows Failed Logon Event | 1 x 4771 | AD-SERVER-01 | 2026-12-24T08:06:30.761Z to 2026-12-24T08:06:30.761Z | test |
| 2026-12-24T08:08:55.680Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T08:06:30.767Z to 2026-12-24T08:06:30.767Z | test |
| 2026-12-24T08:08:55.681Z | Windows Failed Logon Event | 1 x 4771 | AD-SERVER-01 | 2026-12-24T08:06:31.789Z to 2026-12-24T08:06:31.789Z | test |
| 2026-12-24T08:08:55.682Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T08:06:31.794Z to 2026-12-24T08:06:31.794Z | test |
| 2026-12-24T08:08:55.683Z | Windows Failed Logon Event | 1 x 4771 | AD-SERVER-01 | 2026-12-24T08:06:32.831Z to 2026-12-24T08:06:32.831Z | test |
| 2026-12-24T08:08:55.684Z | Windows Failed Logon Event | 1 x 4625 | ENDPOINT-02 | 2026-12-24T08:06:32.836Z to 2026-12-24T08:06:32.836Z | test |
| 2026-12-24T08:09:07.632Z | Windows Failed Logons by Source | 6 x 4771 | AD-SERVER-01 | 2026-12-24T08:06:27.666Z to 2026-12-24T08:06:32.831Z | test |
| 2026-12-24T07:43:47.381Z | Windows Security Group Membership Changed | 1 x 4732 | ENDPOINT-02 | 2026-12-24T07:40:33.563Z to 2026-12-24T07:40:33.563Z | test |
| 2026-12-24T07:48:46.434Z | Windows Security Group Membership Changed | 1 x 4732 | ENDPOINT-02 | 2026-12-24T07:43:54.310Z to 2026-12-24T07:43:54.310Z | test |
| 2026-12-24T08:08:46.572Z | Windows Security Group Membership Changed | 1 x 4728 | AD-SERVER-01 | 2026-12-24T08:06:08.768Z to 2026-12-24T08:06:08.768Z | test |
| 2026-12-24T08:08:46.573Z | Windows Security Group Membership Changed | 1 x 4732 | ENDPOINT-02 | 2026-12-24T08:06:27.602Z to 2026-12-24T08:06:27.602Z | test |
| 2026-12-24T07:44:06.990Z | Multiple Destination Port Connections | 12 x 3 | ENDPOINT-02 | 2026-12-24T07:40:44.429Z to 2026-12-24T07:40:44.463Z | test |
| 2026-12-24T07:49:07.470Z | Multiple Destination Port Connections | 12 x 3 | ENDPOINT-02 | 2026-12-24T07:44:04.893Z to 2026-12-24T07:44:04.917Z | test |
| 2026-12-24T08:09:07.631Z | Multiple Destination Port Connections | 12 x 3 | ENDPOINT-02 | 2026-12-24T08:06:34.075Z to 2026-12-24T08:06:34.097Z | test |

- Alerts not caused by the test (review as possible false positives): 0
- Test events used by more than one alert of the same rule: 0
- Alerts missing in Kibana: 0
- Alerts of older rule versions, not counted: 9
