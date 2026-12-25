# Network IDS

Suricata adds a view of the network to the endpoint logs. It reads packets, compares them with signatures and sends its findings to Elastic. It only detects; it never blocks.

**Status on 24 December 2026: installed, running, and all eleven rules validated with live tests.** The sensor also sees traffic between other machines.

| Rules | Proven by |
|---|---|
| IDS Web Attack Pattern | [Web test](validation/runs/campaign-t20261224-082358-20261224T083540Z/summary.md) |
| Three rules for port scans | [Slow port scan](validation/runs/campaign-t20261224-052500-20261224T052921Z/summary.md) |
| Four rules | [Single harmless connections](validation/runs/campaign-t20261224-110946-20261224T113242Z/summary.md) from the SIEM |
| IDS Authorised Scan Recorded | [Scan by an authorised scanner](validation/runs/campaign-t20261224-113412-20261224T113944Z/summary.md) |
| IDS Unlisted Machine Contacts a Management Port | [Connection from an unlisted Kali machine](validation/runs/campaign-t20261224-113336-20261224T113410Z/summary.md) |
| IDS Vulnerability Scanner Identified | [Real Nessus scan](validation/runs/campaign-t20261224-130132-20261224T130207Z/summary.md) |

## Data path

```mermaid
flowchart LR
  N[Lab network] --> S[Suricata on the SIEM host]
  S -->|EVE JSON file| A[Agent of the Fleet Server]
  A --> P[Suricata integration and anonymisation]
  P --> E[(Elasticsearch)]
  E --> R[Detection rules and dashboard]
```

- Suricata runs as the system service `vantage-suricata`, on the lab interface only. The service that the Ubuntu package brings is switched off, because its example settings name an adapter that does not exist here. It opens no port and changes no firewall rule.
- Its log folder lies inside a folder that the Fleet Server's agent already shares with the host. So no new agent, enrolment or container restart is needed.
- The log holds alerts, HTTP requests and connection records. Packet contents, DNS queries and user names are switched off.
- The anonymisation pipeline replaces addresses before storage. The community ID is removed, because this hash of the addresses could be reversed by trying all private addresses.

## Detections

| Question | Elastic rule | Based on | Severity | ATT&CK |
|---|---|---|---|---|
| Port scan, SYN scan | IDS Port Scan | Local signatures: 20 SYN packets in a minute between two machines, or NULL, XMAS or FIN packets | Medium | T1046 |
| | IDS Connections to Many Ports | Connection records: 20 different TCP ports between two machines in one rule run | Medium | T1046 |
| One source, many machines | IDS One Source Probes Several Hosts | Connection records: 4 different lab machines in one rule run | Medium | T1046 |
| Services and ports | IDS Service and Port Enumeration | Public scanner signatures (for example Nmap), and a local one for Nmap service detection | Medium | T1046 |
| SMB | IDS SMB Service Probe | Local signature: a request that offers only SMB version 1 | Medium | T1046 |
| Vulnerability scanner | IDS Vulnerability Scanner Identified | Public signatures for Nessus, OpenVAS, Nikto and Acunetix, and tools that name themselves in a web request | Medium | T1595 |
| | IDS Many Different Attack Signatures | 5 different attack signatures between two machines; finds scanners that hide their name | High | T1595 |
| Unauthorised source | IDS Unlisted Machine Contacts a Management Port | Local signature with a list of known lab machines | Medium | T1021 |
| Authorised source | IDS Authorised Scan Recorded | Signatures caused by a scanner on the private list, during its approved time | Low | T1595 |
| Web attack | IDS Web Attack Pattern | Local signatures for path traversal, SQL injection and Log4Shell, and public web signatures | Medium | T1190 |
| Other known attacks | IDS Known Attack Signature | About 10,000 public Emerging Threats signatures, priority 1 or 2 | High | T1190 as a general label |

Every alert has source, target and time; the matching events add ports, protocol and signature. For a scanner that gives its name, the signature name in the alert is the scanner identity.

**No duplicates by design:** a signature belongs to one rule only, and alerts are grouped by source and target. The older rule [Multiple Destination Port Connections](detection-validation-matrix.md#multiple-destination-port-connections) stays an endpoint rule based on Sysmon and ignores IDS data. A large scan still raises several alerts, because it does several things: many ports, several machines, service questions.

## The SIEM's own connections

The campaign program manages the lab machines by SSH. In the full campaign of 24 December, 27 alerts belonged to no test:

| Alerts | Cause | What was done |
|---|---|---|
| 18, IDS Service and Port Enumeration | Public signature "Potential SSH Scan" on the SIEM's own SSH connections | Exactly this signature, from the SIEM to port 22, is left out. All other signatures from the SIEM, and this one from any other machine, still alert. The program also asks a missing machine less often |
| 6, Multiple Destination Port Connections | Answers of LDAP and LLMNR look like connections of the server | [Rule corrected](detection-validation-matrix.md#multiple-destination-port-connections) |
| 1, IDS One Source Probes Several Hosts | The SIEM really contacts all machines | Nothing: the alert is right, and the rule text names management servers |
| 1 Account Created, 1 Service Installation | The setup on the domain controller created its account and the SSH service | Nothing: correct detections |

Replay over all stored events: 38 five-minute windows would alert before, 5 after, and these 5 are tests. Since the correction, the SIEM's SSH connections have raised no alert. The [repeated S24](validation/runs/campaign-t20261224-073512-20261224T073956Z/summary.md) passed with the new version and no unexpected alert.

The final report of the [full campaign](validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) counts 89 unexpected alerts, because it covers the whole period from 05:44 to 08:23 UTC. Each one has a known cause:

| Alerts | Cause |
|---|---|
| 39 | Other controlled tests in the same period, with their own reports or stopped early |
| 29 | IDS Service and Port Enumeration, before its correction at 07:34 |
| 9 | Multiple Destination Port Connections, before its correction at 07:35 |
| 7 | IDS One Source Probes Several Hosts: the SIEM contacts all machines. This noise remains |
| 5 | Setup on the domain controller: account and services created. Correct detections |

## Authorised and unauthorised scans

Before a planned scan, the scanner is authorised for a limited time:

```bash
python3 scripts/authorised-scanners.py --add SCANNER_IP HOURS
```

Its events then get the tag `authorised-scanner`. The other IDS rules stay silent for it, and one rule of low severity records the scan. After the time is over, the same machine counts as unauthorised again. Without an entry, every scan is treated as unauthorised.

The list goes by address. A machine that takes over the address of an authorised scanner during that time is not noticed, so keep the time short.

**A scan does not show that a server is vulnerable.** VANTAGE reports that somebody is scanning. Analysing the findings of a scanner is a separate task and not part of this project.

## The Nessus scan

On 24 December 2026 the operator started one scan by hand, with safe checks and without credentials. The only target was the domain controller, and the policy named the ports 22, 135, 445 and 5985.

| Observation | Value |
|---|---|
| Traffic seen by the sensor | 12:47 to 12:55 UTC, about 3,300 records, 95% of them to port 5985 |
| Result in Nessus, read through its API | Completed, 12:47:07 to 12:55:32 UTC, 1 host, safe checks, no credentials. 32 findings, all of the level "Info" ([pictures](evidence-register.md#ev-26), EV-26; the result files stay private) |
| Scanner recognised by name | Signatures "ET SCAN Nessus User Agent" and a local one for names in web requests |
| Alerts of IDS Vulnerability Scanner Identified | 4, all traced to the scan ([report](validation/runs/campaign-t20261224-130132-20261224T130207Z/summary.md)) |
| Other alerts in the same minutes | 81: known attack signatures, web attack patterns and port scan, all caused by the scan's own test requests, and 2 for one refused logon on the domain controller, whose user name was a Nessus test text |
| Other ports | One to three connections each to about 20 further ports of the same machine. Host discovery and service checks go beyond the port list of the policy |

The report lists the 81 alerts as unexpected, because the test asks only for the scanner's name. They show what an unannounced scan looks like: many alerts from one source to one target. Whether the target is vulnerable is not part of this result. Step by step: [investigation](investigation-vulnerability-scan.md).

## What it can and cannot see

- **Virtual switches do not normally copy traffic to other machines.** The sensor certainly sees packets to and from the SIEM. Whether it sees traffic between other machines depends on VMware, and `scripts/record-ids-test.py` measures it: it looks for connections in which the SIEM takes no part.
- If other traffic is not visible, network-wide detection stays with the endpoints: Sysmon connection events feed the rules for [many ports](detection-validation-matrix.md#multiple-destination-port-connections) and SMB. That is endpoint telemetry, not an IDS.
- Encrypted content (HTTPS, SMB 3, the agents' own connections) is not readable.
- Searches for machines by ping or ARP are not counted, only TCP. A machine that scans itself or a target on the same virtual host adapter may stay unseen.
- Scanners that use only HTTPS, or a login on the target, show little more than their connections.
- A slow scan with fewer than 20 packets a minute, spread over many targets or limited to common ports, is missed.
- SSH from the SIEM to the lab machines is left out of IDS Service and Port Enumeration ([reason](#the-siems-own-connections)). An SSH scan that starts on the SIEM is missed by this rule.
- An unlisted machine that takes over the address of a known machine is not noticed.

## Install, test, remove

```bash
sudo ops/ids/install-suricata.sh --check   INTERFACE LAB_NETWORK KNOWN_MACHINES
sudo ops/ids/install-suricata.sh --install INTERFACE LAB_NETWORK KNOWN_MACHINES
sudo ops/ids/install-suricata.sh --verify  INTERFACE LAB_NETWORK KNOWN_MACHINES
sudo ops/ids/install-suricata.sh --remove
```

`--verify`, and the end of `--install`, open one connection to a lab machine and look for exactly this connection in the records. Waiting for other traffic would prove nothing: Suricata writes a connection record when the connection is over, and it keeps a UDP exchange open for five minutes.

It needs about 1.2 GB of free memory and is limited to 1 GB and one processor. Public signatures are downloaded, tested, and only then used. Before the first event, Elastic needs the Suricata integration on the agent and the ingest hook `logs-suricata.integration@custom`; otherwise real addresses are stored.

Live test, inside the isolated lab only: scan only the Ubuntu endpoint, with `sudo ops/validation/detection/ids-scan-test.sh TARGET` on Kali, and use `web-request-test.py` for the web patterns and scanner names. Fifteen minutes later:

```bash
python3 scripts/record-ids-test.py --since START_TIME --write
```

### Expected alerts

| Test step | Expected alert | Observed |
|---|---|---|
| S11: SYN scan of 200 ports of the Ubuntu endpoint from Kali, at most 50 packets a second | IDS Port Scan, IDS Connections to Many Ports, IDS Service and Port Enumeration, IDS Unlisted Machine Contacts a Management Port | **Yes**, on 24 December |
| S11: NULL, XMAS and FIN scan | IDS Port Scan, one per scan type | **Yes**, on 24 December |
| S29: port 22 of the Ubuntu endpoint from Kali, which is not on the list | IDS Unlisted Machine Contacts a Management Port | **Yes**, on 24 December |
| S25: one connection to each of four machines; S26: one SMB greeting that offers only version 1 | IDS One Source Probes Several Hosts; IDS SMB Service Probe | **Yes**, on 24 December |
| S27: harmless text that six public signatures know | IDS Known Attack Signature, IDS Many Different Attack Signatures | **Yes**, on 24 December |
| Web requests with scanner names and Nmap text | IDS Vulnerability Scanner Identified, IDS Service and Port Enumeration | Yes, but a request that only carries a scanner's name does not count as proof |
| Web requests with attack text | IDS Web Attack Pattern | **Yes**, on 24 December |
| S24: 32 slow connection attempts from the SIEM to the Ubuntu endpoint | IDS Port Scan, IDS Connections to Many Ports, IDS Service and Port Enumeration | **Yes**, on 24 December |
| S28: slow scan from the SIEM as authorised scanner; S12: scan from Kali as authorised scanner | IDS Authorised Scan Recorded, and none of the others | **Yes**, on 24 December |
| S23: real scan with Nessus | IDS Vulnerability Scanner Identified | **Yes**, on 24 December ([details](#the-nessus-scan)) |

All expected alerts were also observed with invented packets. The scan from Kali as an unknown machine (S11) raised all four expected rules. The same machine as an authorised scanner (S12) raised only the record of an authorised scan ([both](adversary-simulation.md#s11-and-s12)). S27 and the Nessus scan show that the public signatures work, not that they recognise every attack.

If the sensor sees only its own traffic, the search over several machines and the scans of other machines cannot be confirmed. The labelled alternative is then endpoint telemetry: Sysmon with the rules Multiple Destination Port Connections and SMB Connections to Several Hosts. It covers scans that start on a Windows machine with Sysmon, not scans from Kali.

Test without a network (invented packets, real Suricata, simulated ingest): `python3 tests/test_ids_rules.py`.
