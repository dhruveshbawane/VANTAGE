# Threat hunting queries

Queries for Kibana Discover. Choose a time range and the right data view first.

A hit is a starting point, not proof of an attack. An empty result can also mean that the log is missing. Always open the event and check where it came from before you draw a conclusion. The queries use ECS field names.

## Failed Windows logons

KQL:

```text
event.code:"4625" and winlog.channel:"Security"
```

Look at `source.ip`, `user.name`, `host.name`, `winlog.event_data.LogonType` and `@timestamp`. To count the failures for each address and account, use ES|QL:

```text
FROM logs-*
| WHERE event.code == "4625" AND winlog.channel == "Security"
| STATS failures = COUNT(*) BY source.ip, user.name
| SORT failures DESC
```

## PowerShell activity

```text
event.category:process and (process.name:"powershell.exe" or process.name:"pwsh.exe")
```

Check `process.command_line`, `process.parent.name`, `user.name` and `host.name`, and the script text in PowerShell event 4104. Command lines can contain passwords, so be careful with screenshots and exports.

## New Windows services

```text
event.code:"7045" and winlog.channel:"System"
```

Check the service name, program path, account, host, signature or hash, and the processes that started shortly before. Separate normal software and driver installations from services that nobody expected.

## Failed SSH logins on Linux

```text
process.name:(sshd or "sshd-session") and event.category:authentication and event.outcome:failure
```

Check `source.ip`, `user.name`, `host.name` and the reason. Group the events by source and account, and compare them with successful logins. One mistyped password is not a brute-force attack.

## Possible port scan

```text
event.category:network and event.type:connection and source.ip:*
```

To count connections and different target ports for each source, use ES|QL:

```text
FROM logs-*
| WHERE event.category == "network" AND event.type == "connection"
| STATS connections = COUNT(*), ports = COUNT_DISTINCT(destination.port) BY source.ip
| WHERE connections >= 8 AND ports >= 6
| SORT connections DESC
```

This needs a source that records connections with `source.ip` and `destination.port`, for example Sysmon or Suricata. Normal traffic of a domain member also reaches these numbers. The running rule therefore counts for each target and leaves out common domain ports ([details](detection-validation-matrix.md#multiple-destination-port-connections)).

## Timeline over several machines

```text
host.name:("ENDPOINT-01" or "ENDPOINT-02" or "ENDPOINT-03")
```

Add the process, account or hash from an alert and choose a short time range in UTC. Note the IDs of the source events. Do not export passwords or data of people who are not part of the case.
