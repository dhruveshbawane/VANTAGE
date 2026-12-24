# Investigation: a port scan, from packet to alert

A controlled test on 24 December 2026. The SIEM opened one TCP connection per second to 32 ports of the Ubuntu endpoint, without data or login. It shows every stage of the network IDS pipeline and what an analyst can conclude. Addresses are aliases; times are UTC.

## The five stages

| Stage | Evidence | Time |
|---|---|---|
| 1. Packet captured | 32 connection records, each with one packet to the endpoint and one back (a refusal). Their packet counts come from the sensor on the lab adapter | from 05:25:00 |
| 2. Signature matched | 1000001 "Port scan with SYN packets" at the 18th port of the range; public signatures 2010937 (MySQL, port 3306) and 2010939 (PostgreSQL, port 5432) | 05:25:17, 05:25:30, 05:25:31 |
| 3. EVE event written | Every stored record names its source file, `eve.json`, and its position in it | same second |
| 4. Indexed in Elasticsearch | 32 connection records and 3 signature records in `logs-suricata.eve-*` | 2 to 5 seconds later |
| 5. Kibana alert | Three rules, each in its normal five-minute schedule. No rule was started by hand | 05:28:50 to 05:28:56 |

## Alerts

| Rule | Severity | Source events | Why it fired |
|---|---|---|---|
| IDS Port Scan | Medium | 1 | The local signature counts 20 SYN packets in a minute between two machines. It fired at the 18th port, because SSH connections of the SIEM to the same machine shortly before count too. The 32 ports alone are also above the limit |
| IDS Connections to Many Ports | Medium | 32 | At least 20 different ports of one machine; independent of any signature |
| IDS Service and Port Enumeration | Medium | 2 | Public scanner signatures for database ports |

## Analysis

1. **Who and what:** 192.0.2.10 contacted 192.0.2.14. Nearly all ports lie in one block, 20001 to 20030, and follow each other at one per second. A program did this, not a person or a normal service.
2. **Did it succeed?** No. Every connection was refused and no data was sent. A scan alone does not show that a machine is vulnerable.
3. **Is the source known?** Yes, it is the SIEM, and the time matches the recorded test S24. In a real case the next step is to find the process on the source machine and its other targets.
4. **Conclusion:** expected test activity, closed as benign.

## What this case taught

- **Noise:** in the same minutes the SIEM asked other machines over SSH whether they were ready. A public signature calls this a "Potential SSH Scan" and raised further alerts. The first run of the test counted two of them by mistake. Tests now count only on their own target and ports, and the test was repeated.
- **Timing:** Suricata writes a connection record only when the connection is over. A quiet minute does not mean that the sensor is blind.

Evidence: [summary](validation/runs/campaign-t20261224-052500-20261224T052921Z/summary.md), [alert to source events](validation/runs/campaign-t20261224-052500-20261224T052921Z/correlation.csv). Design: [network IDS](network-ids.md).
