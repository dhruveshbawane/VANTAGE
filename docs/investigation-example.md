# Investigation example: repeated failed logons

This walkthrough follows one real alert from the lab. The activity was a controlled test, but the steps are those an analyst would take before knowing that. Host names, accounts and addresses are aliases. Times are UTC on 22 December 2026.

## 1. The alert

| Field | Value |
|---|---|
| Rule | VANTAGE Windows Failed Logons by Source |
| Raised | 14:53:12 |
| Severity | Medium, risk score 47 |
| Source | `192.0.2.10` |
| Count | 6 failed logons |

**Question:** is someone guessing passwords, or is this a mistake or a misconfigured service?

## 2. Find the events

A threshold alert stores the source and the count, not the host or account. The analyst goes back to the events:

```text
event.code: "4625" and source.ip: "192.0.2.10"
```

| Observation | Evidence | Meaning |
|---|---|---|
| One target | All six events are on `ENDPOINT-01` | Not spread across hosts |
| Network logon | Logon type 3 | The attempts came over the network |
| One account | `LAB-TEST-USER-08` each time | Not password spraying, which tries many accounts |
| Steady pace | Six attempts in five seconds, 14:50:26 to 14:50:31 | A script, not a person typing |

## 3. Did it succeed?

This is the most important question. The analyst searches for any other Windows Security event from the same source:

```text
data_stream.dataset: "system.security" and source.ip: "192.0.2.10" and not event.code: "4625"
```

There were none after the first attempt, so no successful logon (4624) was recorded from this source.

## 4. Who is the source?

`192.0.2.10` is the SIEM host. In a real network, a monitoring server attempting logons to a workstation would be alarming: it could mean the server was compromised. Here the times match an authorised run of the [test script](../ops/validation/detection/failed-network-logon-test.py), and the account is the invented one that the script uses.

## 5. Conclusion

**Authorised test, no compromise.** The evidence is the matching script run, the nonexistent account and the absence of any successful logon. The behaviour maps to ATT&CK T1110.001, Password Guessing.

## If it had been real

| Finding | Response |
|---|---|
| Failures only, unknown source | Block or isolate the source, then look for the same source on other hosts |
| A successful logon followed | Treat the account as compromised: disable it, reset its credentials, isolate the target and review what ran after the logon |
| Source is a known server | Look for a stale service password before assuming an attack |

These are options, not automated actions. VANTAGE does not perform response.

## What this case taught

An earlier test raised no alert, and the rule looked broken. The cause was the test. It used local logons, which Windows recorded without a source address, so a rule grouped by `source.ip` could not count them. There were also only three failures per machine. The test was corrected and the rule was left unchanged.
