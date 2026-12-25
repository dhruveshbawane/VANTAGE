# Telemetry anonymisation

VANTAGE replaces private names and addresses before it stores an event. This is called pseudonymisation: the same machine always gets the same alias, so events can still be compared. Whoever holds the private mapping could reverse it, so the mapping is not published.

Ten `@custom` hooks, one for each integration or data type, call one shared ingest pipeline, `vantage-public-anonymization`. An example with placeholder mappings is in [elasticsearch/](../elasticsearch/).

## What is replaced

| Data | Replacement |
|---|---|
| Private and link-local IPv4 | Address from `192.0.2.0/24`, `198.51.100.0/24` or `203.0.113.0/24` |
| Unique-local and link-local IPv6 | Address from `2001:db8::/32` |
| Hostnames | `ENDPOINT-01`, `FLEET-SERVER-01` and similar |
| Known accounts and their SIDs | `USER-01`, `ADMIN-01`, `ANALYST-01` and similar |
| Invented accounts used by the lab tests | `LAB-TEST-USER-01` and similar |
| Domain names | `DOMAIN-01` |
| Passwords, tokens and API keys in common formats | `[REDACTED]` |

Every string in the event is processed, including nested fields, messages, command lines, registry paths and DNS names. Built-in accounts such as SYSTEM and public IP addresses stay readable.

**Loopback addresses stay readable on purpose.** `127.0.0.1` and `::1` are the same on every machine, so they identify nobody. They also tell the analyst that activity came from the machine itself. Replacing them with an alias would make a local event look like a remote one.

## Aliases in this repository

Most aliases were set by the pipeline, before the event was stored. A few names never went through the pipeline or were missed by it. They were replaced later, only in the public copy. The private originals are unchanged.

| Alias | Stands for | Replaced |
|---|---|---|
| `ENDPOINT-01` to `ENDPOINT-03`, `AD-SERVER-01`, `192.0.2.x` | Lab machines and their addresses | During ingest |
| `203.0.113.254` | Every machine that is not registered, among them Kali | During ingest |
| `VANTAGE-KALI-01`, `lab-redteam` | Name and account of the Kali machine, as given in its signed reports | In the public documents and [test record](validation/kali-session.json). Stored events never contained these names |
| `lab-user-01`, `lab-user-02` | Two invented test accounts that the pipeline did not know | In three table cells of the picture [SOC operations dashboard](evidence-register.md#ev-03), on 25 December 2026 |

Results, times, rule names and alert IDs were not changed. The names matter in one place only: that S11 and S12 came from Kali is proven by its reports, not by the stored events ([what is known about Kali](adversary-simulation.md#kali-what-is-known)).

## Why a registry replaced hashing

The first version derived aliases from a 32-bit hash. Different addresses could receive the same alias, and some generated IPv6 values were invalid. Aliases now come from a private registry that assigns each address once, under a file lock. The registry is never published.

Unknown private addresses are never stored. The pipeline stores a fixed alias instead, `203.0.113.254` or `2001:db8::ffff:ffff`, and keeps the event. A search for these two aliases shows that a registration is missing. Machines without a registration share the alias, so they cannot be told apart. Until 23 December 2026 the pipeline rejected the whole event instead.

## Tools

| Command | Purpose |
|---|---|
| `scripts/register-anonymization-ip.py ADDRESS` | Assign an unused alias to a private address |
| `scripts/register-anonymization-identity.py ACCOUNTS.csv` | Give directory accounts and their SIDs aliases, from a private export |
| `scripts/audit-unmapped-identities.py` | Count accounts and SIDs still stored without an alias |
| `scripts/check-pipeline-rejects.py` | Count rejected events by reason |
| `tests/test_anonymization_tools.py --simulate` | Test the tools and the example pipeline with invented data |
| `scripts/deploy-anonymization-pipeline.py --check` | Simulate the pipeline without publishing it |
| `scripts/deploy-anonymization-pipeline.py` | Simulate, back up, then publish |
| `scripts/scan-public-evidence.py` | Scan every document in the sanitised dataset and confirm none was skipped |
| `scripts/verify-live-anonymization.py now-30m` | Check newly indexed events and alerts |
| `scripts/check-public-repo.py` | Check the files Git would publish |

## Results, 2026-12-22

These results describe the state of that day. The next sections show what changed afterwards.

- **Simulation:** 62 of 62 pipeline cases passed, including rejection of unregistered addresses. All seven hooks anonymised a test event.
- **Stored data:** a scan of all 2,725,133 documents in the private sanitised dataset found no original private IPs, mapped identities, mapped SIDs or credentials.
- **Live events:** 5,805 events indexed after deployment had no findings and no rejects.
- **Tests on each endpoint:** Windows 10, Windows 11 and Ubuntu produced real test events and alerts. All 3,229 log events and 55 alerts in the test window had no findings, and no event was rejected.

An earlier scan checked only IP addresses and secrets. A stricter scan then found original SIDs in 20,172 documents and names inside longer strings in 353. The pipeline was corrected, and the affected copies were rebuilt from the originals.

## Test account repair, 2026-12-22

A review of exported alerts found readable account names. They were invented test accounts, not real people, but they showed a gap: the pipeline replaces only accounts it knows.

| Finding | Cause | Action |
|---|---|---|
| Test account names in events and alerts | The names were not in the mapping | Seven aliases added; existing aliases unchanged |
| A new random name in every logon test | The test script generated it | The script now uses one fixed, mapped name |
| Numbered test names such as `prefix-205338` | An exact mapping cannot cover them | A mapping key ending in `*` matches a prefix followed by digits |
| Linux account names began with a space | The name arrives in this form from the integration | The pipeline trims it, so one account has one alias on every system |

New failed logons on Windows 10 and Ubuntu then showed only aliases, in the events and in the alerts.

## Unmapped SIDs, 2026-12-23

A review found machine and domain SIDs without a mapping in group and account events. The pipeline now shortens every such SID to `S-1-5-21-UNMAPPED-` plus its last number. That number still shows built-in roles, such as 500 for Administrator, but the same number from two machines can no longer be told apart. Events stored before the change was deployed on 23 December still contain these SIDs.

One day of data had 74 values without an alias. The names among them were invented test accounts, one standard Linux entry, and a hostname stored before the repair of 22 December. The rest were SIDs, which this change covers.

Unknown account names have no such fallback, because nothing in a name shows that it is private. They must be registered.

## Domain controller registration, 2026-12-23

The accounts and addresses of the domain controller were registered before it sends any event, and the pipeline with masked SIDs and addresses was deployed.

| Check | Type | Result |
|---|---|---|
| Built-in pipeline cases | Simulated | 67 of 67 passed |
| Events built from the private inventory | Simulated | 27 of 27 without an original value; processing them twice changes nothing |
| 1,500 recent stored events, old and new version compared | Simulated | No difference |
| Running pipeline compared with the tested one | Live | Identical |
| Failed logon test on Windows 10 after deployment | Live | Six failed logons raised six alerts and one threshold alert; no original value among 16,594 new documents and 7 alerts, no event rejected |

The self-test refused the first candidate. A display name contained the project name, which the pipeline replaces first, so the full name could never match. The registration tool now reports such names.

## Alerts copy what they read

Kibana builds an alert, including its reason text, from stored events. The ingest pipeline does not process alerts. If a rule is run manually over events stored before anonymisation began, the new alerts contain the original values again. This happened on 22 December 2026, when manual runs covered three weeks of older events. The runs were cancelled, but the alerts they had already created keep the original values.

Do not run rules manually over a period before the pipeline was active, and check the alert index with `scripts/verify-live-anonymization.py` before exporting anything.

## Repository check

`scripts/check-public-repo.py` examines the text files Git would publish for private addresses, MAC addresses, SIDs, private names, personal paths, credentials and broken links. A clean result does not cover everything:

- It cannot read images. Review every screenshot by eye.
- It finds names only if they are in the private mapping or word list.
- It finds credentials only in common formats.
- It does not check Git history, commit author details or files that Git ignores.
- The full check needs the private registry and a running stack, so it works only on the lab host. With `--offline` it checks patterns only and finds no unknown names.

## Limits

- Accounts that are not in the mapping are not replaced. Their SIDs are shortened. Names that are very short, common words or part of another mapped name cannot be registered safely and stay readable. A failed logon can record whatever a person typed, including a real name or a password typed into the wrong field, so review account fields before publishing.
- Only integrations with a hook call the pipeline: in this lab System, Windows, Elastic Agent, Fleet Server, IIS, Suricata and File Integrity Monitoring. Any other integration stores original values until it gets its own hook.
- MAC addresses and opaque agent and host IDs are not replaced.
- Credential redaction covers common patterns only. It can also remove harmless words: "Failed password for" is stored as "Failed password [REDACTED]".
- Rejected events are lost unless the sender retries. About 124,000 metric events were rejected during one hour of the migration to the registry.
- Fleet management pages in Kibana show original hostnames. A public screenshot must hide them, as [EV-31](evidence-register.md#ev-31) does.
- Values stored under the old hash scheme may contain collisions that cannot be undone.
