# Project report

VANTAGE, a self-hosted security monitoring lab. State of 24 December 2026. A longer illustrated version is the [PDF report](../VANTAGE-Project-Report.pdf).

## Summary

VANTAGE collects events from Windows, Linux and the network in an Elastic SIEM, replaces private identifiers before storage, and raises alerts with 36 detection rules. A program performs harmless tests on the lab machines and traces every alert back to the event that caused it.

**All 36 rules passed a live test.** The most useful result is the method: a rule counts as working only with proof, and simulated results are kept apart from real ones.

![SOC operations dashboard](screenshots/soc-operations.png)

*Stored lab data. Most activity comes from controlled tests; names and private addresses are aliases.*

## Why it was built

Security monitoring is often learned in pieces: a rule here, a dashboard there. The aim was to build and understand the whole chain, from an event on a machine to the conclusion of an analyst. It was also to answer a question that a list of rules cannot answer: **would this detection really fire?**

A second question came with the first. Logs contain names, accounts and addresses. How can evidence be shown without exposing them?

## Design decisions

| Decision | Reason | Price |
|---|---|---|
| Endpoints send to Logstash with client certificates, never to Elasticsearch | A compromised endpoint cannot reach the database | One more service |
| Private data is replaced during ingest | Rules, alerts, dashboards and pictures all inherit it | Originals cannot be recovered from the SIEM |
| Stable aliases from a registry instead of hashes | A first version with short hashes gave different addresses the same alias | A private mapping must be protected |
| An unknown private address becomes one fixed alias | Nothing leaks, the event is kept, and the gap is visible | Unknown machines cannot be told apart |
| Test machines accept only a fixed list of tests | The SIEM can start tests, but has no shell on the machines | New tests must be installed by hand |
| Every scan needs a named, approved target | Limits the risk of the tests | IDS rules were tested with a few small scans |

More in [architecture](architecture.md#key-decisions-and-trade-offs).

## Implementation

| Part | What was built |
|---|---|
| Platform | Elastic Stack 9.6.0 in Docker Compose with TLS between all services, health checks and memory limits |
| Machines | Domain controller, Windows 10, Windows 11 and Ubuntu, with Elastic Agent; Sysmon on Windows |
| Network IDS | Suricata with local signatures and about 10,000 public ones |
| Anonymisation | Ingest pipeline, private registry, deployment tool with self-test and rollback |
| Detections | 36 Elastic rules, 7 Sigma rules, 4 YARA demonstrations, all with ATT&CK techniques or purpose |
| Automation | Campaign program with 24 test scenarios (all have run live), tracing, cleanup check and reports |
| Operation | Dashboards, health report, snapshots, encrypted backup |

## Detection engineering and validation

Each rule went through the same steps: find the log that records the behaviour, write the rule, test it with invented events, replay it on stored events, run a live test, and trace the alert. A changed rule must be tested again.

An alert alone was never accepted as proof. One threshold alert was rejected as evidence, because it had added up failures from two machines that both used the address `::1`.

See [detection engineering](detection-engineering.md).

## Results

| Group | Rules | PASS | PARTIAL | NOT APPLICABLE |
|---|---|---|---|---|
| Accounts, logons, hosts | 9 | 9 | 0 | 0 |
| Web attacks and vulnerabilities | 16 | 16 | 0 | 0 |
| Network IDS | 11 | 11 | 0 | 0 |
| **Total** | **36** | **36** | **0** | **0** |

| Other result | Value |
|---|---|
| Evidence pictures | One alert with its source events for each of the 36 rules ([register](evidence-register.md)) |
| Privacy scan of stored data | 2,725,133 documents of the private dataset without a finding in the checked categories |
| Recovery | One index of 124,342 documents restored and compared by sample; no full restore |

## Problems and what they taught

| Problem | Cause | Solution |
|---|---|---|
| A threshold rule raised no alert | The test used local logons, which have no source address | Test corrected, rule unchanged |
| Two web rules passed all simulated tests but not the live test | IIS removes a token from its log; a real compilation takes longer than assumed | One rule also reads the network IDS, the other has a longer window |
| Two file rules found nothing | Sysmon did not record new files in the web folder | One entry added, with check and rollback |
| The port rule fired on normal traffic | Windows records answers of LDAP and LLMNR as new connections of the server | These answers are left out: 9 false windows before, none after |
| One mistyped password would have raised three alerts | A domain controller writes three events for it | Found by replay before deployment; counted once |
| The converted Sigma rule for SSH found nothing | It searched for text without naming a field | Rule corrected; it now finds all 18 stored events |
| 1,404 events were rejected | After a pause of the lab, Elasticsearch did not yet accept the new time range | Only metrics were lost; Windows record numbers proved that logs were complete |
| A test script passed in simulation and stopped on Windows | Windows PowerShell 5.1 treats redirected error text differently from version 7 | Script corrected; a check now finds this pattern |

**Lessons**

1. An enabled rule is not a working detection.
2. Simulation proves logic. Only a live test shows missing telemetry.
3. When a test fails, suspect the test, the telemetry and the rule, in that order.
4. Look for missing events, not only for errors.
5. Privacy is easier to build in than to add later.

## Limitations

One vulnerability scanner was tested once, no real exploit was used, and neither a full restore nor a clean installation has been tested. The SIEM is a single server. See [all limitations](limitations.md).

## Next steps

1. Test a second scanner, and one that hides its name.
2. Rebuild everything on a clean machine and correct the setup guide.
3. Correlate related alerts, for example "account created" and "made administrator".
4. Measure detection against activity that tries to avoid the rules.

## Skills shown

| Area | Evidence in this repository |
|---|---|
| Detection engineering | [Rules](../rules/) with documented logic, false positives and weaknesses |
| Security analysis | [Six investigations](investigation-vulnerability-scan.md) from alert to conclusion |
| Security architecture | [Trust boundaries](architecture.md#trust-boundaries), mutual TLS, limited credentials |
| Network monitoring | [Suricata](network-ids.md) with local signatures |
| Software and automation | [Campaign program](../ops/campaign/README.md) and its [tests](../tests/) |
| Data protection | [Pseudonymisation during ingest](telemetry-anonymization.md) |
| Scientific method | Separate results for simulated and live tests, documented errors and limits |
