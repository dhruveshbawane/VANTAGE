# Sanitised alert records

8 original alert documents, selected from different log sources and rule types. They come from the private campaign reports ([EV-21](evidence-register.md#archived-and-controlled-records)) and are reduced to the fields that explain the detection. They complement the pictures: a picture shows the alert in Kibana, a record shows the stored data.

Built by `scripts/extract-alert-records.py`, which reads the originals without changing them and copies only a fixed list of fields. Rule, time, severity and test are compared with the public report of the run.

## What is left out

| Class | Examples | Handling |
|---|---|---|
| Endpoint identity metadata | Agent and device identifiers, account identifiers | Agent and device identifiers replaced by a label, account identifiers left out |
| Infrastructure identifiers | Hardware addresses, internal index names | Hardware addresses replaced by a label, the rest left out |
| Raw security telemetry | Complete event messages, process hashes and handles | Left out |
| Operational security data | Rule parameters, agent and pipeline settings | Left out. The rules themselves are published in [`rules/`](../rules/) |

Host names, accounts and addresses are the public [aliases](telemetry-anonymization.md), already set when the events were stored.

The other alerts are in the test reports and, one for each rule, in the [evidence register](evidence-register.md).

## AR-01

**Linux SSH Authentication Failure** (query rule, low)

| | |
|---|---|
| First source event | 2026-12-24T05:45:18.697Z |
| Alert | 2026-12-24T05:48:51.059Z, `b1b0240a2372` |
| Test | S22, run [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) |
| Outcome | Scheduled alert, traced to the test. The rule is PASS |
| Picture | [EV-12](evidence-register.md#ev-12) |

The rule matches every authentication message of `sshd-session` that reports a failed password. One refused password is enough, so the severity is low.

```json
{
  "event.dataset": "system.auth",
  "event.category": "authentication",
  "event.action": "ssh_login",
  "event.outcome": "failure",
  "host.name": "ENDPOINT-03",
  "user.name": "LAB-TEST-USER-09",
  "source.ip": "192.0.2.10",
  "process.name": "sshd-session",
  "system.auth.ssh.method": "password",
  "agent.id": "[REDACTED — AGENT IDENTIFIER]",
  "host.id": "[REDACTED — DEVICE IDENTIFIER]",
  "host.mac": "[REDACTED — INFRASTRUCTURE IDENTIFIER]"
}
```

*9 of 153 fields of the original are shown.*

## AR-02

**Windows Failed Logons by Source** (threshold rule, medium)

| | |
|---|---|
| First source event | 2026-12-24T08:06:27.666Z |
| Alert | 2026-12-24T08:09:07.632Z, `8d6e9d8efc3d` |
| Test | S02, run [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) |
| Outcome | Scheduled alert, traced to the test. The rule is PASS |
| Picture | [EV-06](evidence-register.md#ev-06) |

The rule counts failed logons for each `source.ip`. Six came from one address within its time window; five are needed.

```json
{
  "source.ip": "192.0.2.12",
  "kibana.alert.threshold_result.count": 6,
  "kibana.alert.threshold_result.from": "2026-12-24T08:06:27.666Z"
}
```

*3 of 106 fields of the original are shown.*

## AR-03

**Windows Security Group Membership Changed** (query rule, high)

| | |
|---|---|
| First source event | 2026-12-24T08:06:08.768Z |
| Alert | 2026-12-24T08:08:46.572Z, `a66171eff6b3` |
| Test | S03, run [c20261224-054432](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) |
| Outcome | Scheduled alert, traced to the test. The rule is PASS |
| Picture | [EV-08](evidence-register.md#ev-08) |

Windows event 4728: the account in `user.target.name` was added to the group in `group.name`. The rule matches each new member of a security group, except in the default group of all domain users.

```json
{
  "event.dataset": "system.security",
  "event.code": "4728",
  "event.action": "added-member-to-group",
  "event.outcome": "success",
  "host.name": "AD-SERVER-01",
  "user.name": "AD-SERVER-01$",
  "user.target.name": "LAB-TEST-USER-09",
  "group.name": "LAB-TEST-USER-09-grp",
  "agent.id": "[REDACTED — AGENT IDENTIFIER]",
  "host.id": "[REDACTED — DEVICE IDENTIFIER]",
  "host.mac": "[REDACTED — INFRASTRUCTURE IDENTIFIER]"
}
```

*8 of 182 fields of the original are shown.*

## AR-04

**SQL Injection Pattern in a Web Request** (eql rule, medium)

| | |
|---|---|
| First source event | 2026-12-24T08:26:48.000Z |
| Alert | 2026-12-24T08:28:37.686Z, `7ab4e0149463` |
| Test | S10, run [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| Outcome | Scheduled alert, traced to the test. The rule is PASS |
| Picture | [EV-16](evidence-register.md#ev-16) |

The rule searches `url.query` for typical SQL injection text. Here it found `' or 1=1--`.

```json
{
  "event.dataset": "iis.access",
  "host.name": "ENDPOINT-02",
  "source.ip": "192.0.2.10",
  "destination.ip": "192.0.2.12",
  "destination.port": 80,
  "http.request.method": "GET",
  "http.response.status_code": 200,
  "url.path": "/default.aspx",
  "url.query": "id=1' or 1=1--",
  "user_agent.original": "detection-test/1.0",
  "agent.id": "[REDACTED — AGENT IDENTIFIER]",
  "host.id": "[REDACTED — DEVICE IDENTIFIER]",
  "host.mac": "[REDACTED — INFRASTRUCTURE IDENTIFIER]"
}
```

*10 of 170 fields of the original are shown.*

## AR-05

**Web Server Process Started a Shell** (eql rule, high)

| | |
|---|---|
| First source event | 2026-12-24T08:26:48.520Z |
| Alert | 2026-12-24T08:28:46.709Z, `3c81a11ac1ca` |
| Test | S09, run [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| Outcome | Scheduled alert, traced to the test. The rule is PASS |
| Picture | [EV-18](evidence-register.md#ev-18) |

The rule matches a shell whose parent is a web server process: `process.parent.name` is `w3wp.exe` and `process.name` is `cmd.exe`.

```json
{
  "event.dataset": "windows.sysmon_operational",
  "event.code": "1",
  "event.action": "Process creation",
  "host.name": "ENDPOINT-02",
  "user.name": "detection-test",
  "process.parent.name": "w3wp.exe",
  "process.name": "cmd.exe",
  "process.command_line": "\"cmd.exe\" /c echo detection-test & whoami & hostname",
  "winlog.event_data.IntegrityLevel": "High",
  "agent.id": "[REDACTED — AGENT IDENTIFIER]",
  "host.id": "[REDACTED — DEVICE IDENTIFIER]",
  "host.mac": "[REDACTED — INFRASTRUCTURE IDENTIFIER]"
}
```

*9 of 205 fields of the original are shown.*

## AR-06

**System Discovery From a Web Server Shell** (eql rule, high)

| | |
|---|---|
| First source event | 2026-12-24T08:26:48.520Z |
| Alert | 2026-12-24T08:28:37.682Z, `cb36ea91ff72` |
| Test | S09, run [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| Outcome | Scheduled alert, traced to the test. The rule is PASS |
| Picture | [EV-42](evidence-register.md#ev-42) |

The rule needs two events in order within one minute: a web server process starts a shell, and that shell starts a discovery command, here `whoami`. The document keeps only the values that both events share, so it names no single process.

```json
{
  "event.dataset": "windows.sysmon_operational",
  "event.code": "1",
  "event.action": "Process creation",
  "host.name": "ENDPOINT-02",
  "user.name": "detection-test",
  "process.args": "whoami",
  "agent.id": "[REDACTED — AGENT IDENTIFIER]",
  "host.id": "[REDACTED — DEVICE IDENTIFIER]",
  "host.mac": "[REDACTED — INFRASTRUCTURE IDENTIFIER]"
}
```

*6 of 187 fields of the original are shown.*

## AR-07

**Web Server Process Wrote a Script or Program** (eql rule, high)

| | |
|---|---|
| First source event | 2026-12-24T08:26:48.640Z |
| Alert | 2026-12-24T08:28:43.643Z, `e8b110af6841` |
| Test | S09, run [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| Outcome | Scheduled alert, traced to the test. The rule is PASS |
| Picture | [EV-19](evidence-register.md#ev-19) |

The rule matches a script or program file written by a web server process: `process.name` is `w3wp.exe` and `file.extension` is `aspx`.

```json
{
  "event.dataset": "windows.sysmon_operational",
  "event.code": "11",
  "event.action": "FileCreate",
  "host.name": "ENDPOINT-02",
  "user.name": "detection-test",
  "process.name": "w3wp.exe",
  "file.path": "C:\\inetpub\\detection-test\\uploads\\detection-test-upload.aspx",
  "file.extension": "aspx",
  "agent.id": "[REDACTED — AGENT IDENTIFIER]",
  "host.id": "[REDACTED — DEVICE IDENTIFIER]",
  "host.mac": "[REDACTED — INFRASTRUCTURE IDENTIFIER]"
}
```

*8 of 184 fields of the original are shown.*

## AR-08

**IDS Web Attack Pattern** (threshold rule, medium)

| | |
|---|---|
| First source event | 2026-12-24T08:26:48.767Z |
| Alert | 2026-12-24T08:29:04.721Z, `f578c9f262a2` |
| Test | S10, run [t20261224-082358](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| Outcome | Scheduled alert, traced to the test. The rule is PASS |
| Picture | [EV-17](evidence-register.md#ev-17) |

The network IDS matched its signature for Log4Shell text in a web address. The rule raises one alert for each source, target and signature.

```json
{
  "source.ip": "192.0.2.10",
  "destination.ip": "192.0.2.12",
  "rule.name": "Lab IDS Log4Shell lookup in a web request address",
  "kibana.alert.threshold_result.count": 1,
  "kibana.alert.threshold_result.from": "2026-12-24T08:26:48.767Z"
}
```

*5 of 105 fields of the original are shown.*
