# Adversary simulation and detection validation

VANTAGE imitates single steps of an attacker, records what the lab sees of them, and checks which rules raise an alert. The [dashboard](../dashboard/) shows the results on its page "Adversary Simulation".

**This was not a red team engagement.** Every test is harmless and known in advance. No exploit was run, no password was guessed, and nobody tried to stay hidden. Addresses and machine names of the lab are [aliases](telemetry-anonymization.md).

## How a test works

```mermaid
flowchart LR
  O[Operator] --> P[Campaign program on the SIEM]
  O -->|by hand| K[Kali]
  P --> S[Test starts on its source machine]
  K --> S
  S --> T[Target machine]
  S --> E[Sysmon, Windows and Linux logs]
  T --> E
  S -.->|network traffic| I[Suricata]
  E --> X[Elasticsearch, aliases only]
  I --> X
  X --> R[Rules, every 5 minutes]
  R --> A[Alert]
  A --> C{Traced to events of this test?}
  C -->|yes| V[Rule alerted]
  C -->|no| N[Listed as not from a test]
```

- The operator is the person who starts a test. The source is the machine that sends the activity. They are not the same: most tests are started on the SIEM and run on another machine.
- The catalogue of all tests is [`ops/campaign/scenarios.yaml`](../ops/campaign/scenarios.yaml). The [test mapping](detection-test-mapping.md) shows which rule each one is for.
- A script that ends without an error proves nothing. A rule counts only if its scheduled alert is traced to stored events of the test.

## Machines

| Machine | Part in the tests | Tests that started here |
|---|---|---|
| `SIEM` | Runs the campaign program, Suricata and the Nessus scanner; source of most network tests | S10 S22 S23 S24 S25 S26 S27 S28 S30 |
| `ENDPOINT-02` | Source and target of tests on Windows 11 | S01 S02 S04 S05 S06 S07 S08 S09 S20 S21 |
| `ENDPOINT-01` | Source and target of tests on Windows 10; target of S30 | S01 S04 S05 S07 S08 S20 S21 |
| `AD-SERVER-01` | Source of the domain account test; target of failed logons and of the Nessus scan | S03 |
| `ENDPOINT-03` | Source of the Linux service test; target of the port scans | S31 |
| `VANTAGE-KALI-01` | Kali Linux red team operator machine; no agent, not registered | S11 S12 S29 |

S23, the Nessus scan, and the tests on Kali, S11, S12 and S29, were started by hand. The campaign program started all others.

## Kali: what is known

`VANTAGE-KALI-01` is an alias, like the account name `lab-redteam`. The machine is not registered on purpose: a rule must report unknown machines. The pipeline gives every unregistered machine the same alias, `203.0.113.254`, so the alias alone does not name a machine.

| Fact | Status | Basis |
|---|---|---|
| Kali's address appears as `203.0.113.254` | Verified | On 24 December, 12:08 UTC, the login log of the SIEM and the network IDS recorded the same connection, with source port 50386. The log holds the address that the operator set for Kali; the IDS record holds the alias |
| S11 and S12 came from `VANTAGE-KALI-01`, account `lab-redteam` | Verified | Kali signed a report of each test with a one-time key: name, account, address, hardware address and the times of the test. The SIEM compared every value with the expected one and saw the same hardware address on the network. The stored events of these times fit ([record](validation/kali-session.json), [case](investigation-unregistered-scan.md)) |
| S29 came from Kali | Operator's note | The operator ran it there and noted the time. The stored events hold only the alias |
| Name and account in stored events | Not available | No stored event contains them, because Kali has no agent |
| Three more alerts with the alias (A-041, A-171, A-172) | Not attributed | They belong to no documented test |

## S11 and S12

Both are scans of the Ubuntu endpoint from Kali: S11 as an unknown machine, S12 as an authorised scanner.

| Test | State | Result |
|---|---|---|
| S11 | Ran once, by hand, 24 December, 16:35:36 to 16:35:44 UTC | All four expected rules alerted, seven alerts, each traced to its stored events ([report](validation/runs/campaign-t20261224-170056-20261224T170131Z/summary.md), [case](investigation-unregistered-scan.md)) |
| S12 | Ran once, by hand, 24 December, 17:18:09 to 17:18:14 UTC | The rule for authorised scans alerted once. All 202 stored connection and signature records carry the mark, and the four rules of S11 stayed silent ([report](validation/runs/campaign-t20261224-172953-20261224T173033Z/summary.md)) |

- **Full campaign, blocked:** the campaign had no address for Kali and has no access to it, so it marked both as blocked. No packet was sent. That record stays.
- **S12, first attempt, not authorised:** S12 was to follow S11 in the same session. The program on the SIEM looked for the target by its name, while events hold its address. It found no events, authorised nothing and ended, so no scan was sent. The fault was corrected, and S12 ran later with its own program.

How both run by hand, without access from the SIEM to Kali:

1. The two programs are separate: S11 with [`kali-session.py`](../ops/validation/detection/kali-session.py) and [`kali_session.py`](../ops/campaign/kali_session.py), S12 alone with [`kali-s12.py`](../ops/validation/detection/kali-s12.py) and [`kali_s12.py`](../ops/campaign/kali_s12.py). The first of each runs on Kali, the second on the SIEM.
2. Kali refuses to start unless exactly one network adapter is active, without any route out of the lab, and the SIEM and the target answer with their known hardware addresses. The targets are fixed. Each test can start once.
3. Both sides prove themselves with a one-time key. The SIEM checks name, account, address and hardware address.
4. For S12 the SIEM first checks that S11 is stored and its rules have finished. It then authorises this one address for at most 15 minutes, asks the live pipeline whether it marks exactly this machine, and only then permits the scan. It removes the authorisation as soon as the last records have arrived, also after an error.

Both pairs were tested without a real scan ([S11](../tests/test_kali_session.py), [S12](../tests/test_kali_s12.py)).

## Incomplete results

Three of the 18 runs are incomplete: 4 of 5, 13 of 15 and 25 of 29 tested rules alerted. Together they hold seven results in which a tested rule raised no alert, for five different rules. Each cause was found and corrected, and each rule alerted in a later run and is PASS today. The old results stay as they were.

| Kind | Meaning |
|---|---|
| Rule gap | The events were stored, but the rule did not find them. A real detection failure at that time |
| Telemetry gap | The events were never recorded, so no rule could find them. Also a real detection failure at that time |
| Test design | The rule worked as designed. The test did not produce what the rule looks for |


| Run | Test | Rule | Kind | Cause | Correction | Alerted in |
|---|---|---|---|---|---|---|
| c20261224-054432 | S09 | iis_compile_then_child | Rule gap | The events were stored, but 25 seconds apart. The rule allowed 10 seconds between them | The rule allows 45 seconds | t20261224-070003 |
| c20261224-054432 | S10 | iis_cookieless_traversal | Rule gap | IIS removes the session token before it writes its log, and the rule read only that log. The network IDS had stored the full address | The rule also reads the HTTP records of the network IDS | t20261224-070003 |
| c20261224-054432 | S09 | web_server_writes_code | Telemetry gap | Sysmon did not record new files in the web folder, so no event existed | Sysmon on Windows 11 records the web folder | t20261224-082358 |
| c20261224-054432 | S09 | web_script_created | Telemetry gap | Sysmon did not record new files in the web folder, so no event existed | Sysmon on Windows 11 records the web folder | t20261224-082358 |
| t20261224-070003 | S09 | web_server_writes_code | Telemetry gap | Same gap. This run was made to test the two corrected rules; Sysmon was changed after it | Sysmon on Windows 11 records the web folder | t20261224-082358 |
| t20261224-070003 | S09 | web_script_created | Telemetry gap | Same gap. This run was made to test the two corrected rules; Sysmon was changed after it | Sysmon on Windows 11 records the web folder | t20261224-082358 |
| t20261224-110946 | S28 | ids_authorised_scan | Test design | All 25 connections were stored and marked as authorised. The port scan signature counts 20 attempts within a fixed 60 seconds, and the 25 fell into two such periods, so it never matched and the rule had nothing to report | The test sends 45 attempts | t20261224-113412 |

How the causes were checked, on 24 December, with stored data only:

- **S09, compile rule:** the two process events of the full campaign are stored at 06:14:29 and 06:14:54.
- **S09, web folder:** the runs at 06:12 and 07:00 have no file event below the web folder; the run at 08:24 has 270.
- **S10, session token:** the network IDS stored the full address at 06:14:55, the web server log holds none. The corrected rule finds this old event.
- **S28:** the report says that no event was stored. It means the signature record that the rule needs; the 25 connection records are stored. The connection times of both runs were replayed through Suricata with the original signature. The first gives no alert. The second gives one at 11:34:29.826 on port 20118, exactly like the live run.

S28 also shows a real limit: a scan of fewer than 20 ports a minute between two machines does not match this signature. The rule for many ports covers part of that.

Reports of S10 also call "IDS Vulnerability Scanner Identified" PARTIAL, although it raised its alerts. A request that only carries a scanner's name was not accepted as proof. The Nessus scan S23 settled it.

## Limits

- Each test is simple. The results show that a rule fires, not that it resists evasion.
- Most network tests start on the SIEM, which every machine knows. Only S11, S12 and S29 came from Kali.
- Kali has no agent. What happens on it is not recorded, only its network traffic.
- Three earlier reports are not in this repository: a campaign of 23 December that ran only S22, a single run of S22 and S24, and an intermediate report of the full campaign. None contains a failure that is missing here.

More: [limitations](limitations.md), [network IDS](network-ids.md), [campaign program](../ops/campaign/README.md).
