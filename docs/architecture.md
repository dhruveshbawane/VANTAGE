# Architecture

VANTAGE is a single-server SIEM for an isolated virtual lab. Addresses here are aliases from documentation ranges, not real lab addresses.

| Section | Question |
|---|---|
| [Components](#components), [network](#network-topology) | What runs where? |
| [Trust boundaries](#trust-boundaries), [access](#access) | Who may talk to whom? |
| [Event flow](#event-flow), [telemetry sources](#telemetry-sources), [network IDS](#network-ids) | How does an event reach a rule? |
| [Detection and validation](#detection-and-validation), [evidence](#evidence-collection) | How is a rule proven? |
| [Failure handling](#failure-handling), [decisions](#key-decisions-and-trade-offs) | What can go wrong, and why was it built this way? |

## Components

| System | Role | Alias |
|---|---|---|
| SIEM host, Ubuntu Server | Elasticsearch, Kibana, Logstash and Fleet Server in Docker; Suricata and the campaign program on the host | `192.0.2.10` |
| `AD-SERVER-01`, Windows Server 2022 | Domain controller and DNS; Elastic Agent and Sysmon | `192.0.2.11` |
| `ENDPOINT-02`, Windows 11 | Elastic Agent, Sysmon; temporary IIS site during web tests | `192.0.2.12` |
| `ENDPOINT-01`, Windows 10 | Elastic Agent, Sysmon | `192.0.2.13` |
| `ENDPOINT-03`, Ubuntu | Elastic Agent | `192.0.2.14` |

`VANTAGE-KALI-01`, a Kali machine without an agent, is the operator machine for tests by hand. It is not registered, so its traffic appears as `203.0.113.254`, the alias of every unknown machine. Its adapters are not checked by the project. It made three network tests: S11, S12 and S29. [Adversary simulation](adversary-simulation.md) shows which machine started which test.

## Network topology

```mermaid
flowchart TB
  ADM[Administrator] --- M[Management network]
  UP[Internet, updates only] --- N[NAT network]
  M --- SIEM
  N --- SIEM[SIEM host: three adapters]
  SIEM --- LAB[Isolated lab network]
  LAB --- DC[Domain controller]
  LAB --- W11[Windows 11]
  LAB --- W10[Windows 10]
  LAB --- U[Ubuntu]
  LAB --- K[Kali: no agent, not registered]
```

The domain controller and the three endpoints have one adapter each, on the isolated lab network. **The SIEM host is the exception:** it also has a management adapter and a NAT adapter for updates and container images. So the lab is isolated, but its SIEM host can reach the internet. No machine is bridged to a physical network.

## Trust boundaries

```mermaid
flowchart LR
  subgraph B1[Lab network: untrusted endpoints]
    EP[Elastic Agents]
  end
  subgraph B2[SIEM host]
    FS[Fleet Server :8220]
    LS[Logstash :5044]
    KB[Kibana :5601]
    subgraph B3[Private Docker network]
      ES[(Elasticsearch :9200)]
    end
  end
  subgraph B4[Analyst]
    AN[Browser]
  end
  EP -->|1. TLS and enrollment key| FS
  EP -->|2. mutual TLS| LS
  AN -->|3. TLS and password| KB
  LS -->|4. TLS and API key| ES
  FS --> ES
  KB --> ES
```

| Boundary | Control | Remaining risk |
|---|---|---|
| 1. Endpoint to Fleet Server | TLS; enrollment key | A stolen enrollment key could register a rogue agent |
| 2. Endpoint to Logstash | Both sides present certificates from the lab CA | A compromised endpoint can send false events |
| 3. Analyst to Kibana | TLS and login | Kibana also listens on the lab network, so endpoints can reach its login page |
| 4. Services to Elasticsearch | Private network, TLS, separate credentials | An administrator of the SIEM host can read everything |

Endpoints are treated as untrusted: they hold no Elasticsearch credential and have no route to it.

## Event flow

```mermaid
sequenceDiagram
  participant A as Elastic Agent
  participant L as Logstash
  participant I as Integration pipeline
  participant P as Anonymisation pipeline
  participant E as Elasticsearch
  participant R as Detection rules
  A->>L: Event over mutual TLS
  L->>I: Write request
  I->>I: Parse into ECS fields
  I->>P: Call through @custom hook
  P->>P: Replace private values, mask unknown private IPs
  P->>E: Store anonymised event
  R->>E: Every 5 minutes, search the last 6 minutes
  R->>E: Write alert
```

An unknown private address is stored as one fixed alias, so a missing registration is visible without exposing the address. Until 23 December 2026 the pipeline rejected such events instead.

The integration, anonymisation pipeline and storage are all inside Elasticsearch. Original values therefore exist on the endpoint, in transit under TLS, and in memory on the SIEM host, but are not written to an index. Rules read anonymised events, so alerts contain aliases too.

## Telemetry sources

| Source | Used for |
|---|---|
| Windows Security log | Logons, accounts and groups |
| Windows System log | Service installation |
| Sysmon | Process, network, file, registry and DNS activity |
| IIS access and HTTP.sys error logs | Web requests to a temporary test site on Windows 11; only during a test |
| Suricata on the SIEM host | Port scans, web requests and connections on the lab network; see [network IDS](network-ids.md) |
| PowerShell logs | Script and command activity |
| Linux authentication and system logs | SSH and system activity |
| File Integrity Monitoring on Ubuntu | New and changed files in `/etc/systemd/system` |
| Host metrics | Endpoint health context |

Network connection events of endpoints come from Sysmon on Windows 11, Windows 10 and the domain controller. Suricata adds connections that its adapter on the lab network can see.

## Detection and validation

36 rules run on their own schedule in Kibana: 9 core rules, 16 for web attacks and vulnerabilities, 11 for the network IDS. The [campaign program](../ops/campaign/README.md) tests them:

```mermaid
flowchart LR
  C[Campaign program on the SIEM] -->|SSH, one key, listed tests only| T[Test on a lab machine]
  T --> EV[Real events in Elasticsearch]
  EV --> R[Rules on their schedule]
  R --> A[Alerts]
  A --> X{Traced to the events of the test?}
  EV --> X
  X --> PR[Private report: raw evidence]
  X --> PU[Public report: aliases only]
  PU --> MX[Rule validation matrix]
  A --> D[SOC dashboard]
```

- The key works only from the SIEM and opens no shell: a dispatcher accepts a fixed list of tests. On Windows, a scheduled task without a schedule runs them.
- A rule passes only if a scheduled alert is traced to the test's own events. Manual rule runs never count, and a test does not count for a rule that was changed later.
- After each test, the program asks the machines whether accounts, groups, tasks, services or firewall rules are left.
- Private reports stay outside Git. The public copy holds fixed fields with aliases and passes a privacy check, or it is withheld.

## Network IDS

Suricata listens on the lab adapter of the SIEM. It writes alerts, HTTP requests and connection records to a file, the agent of the Fleet Server reads it, and the events pass the same anonymisation pipeline as all others. It only observes and never blocks. What it can see depends on the virtual switch and on encryption: [network IDS](network-ids.md).

## Evidence collection

```mermaid
flowchart LR
  CR[Campaign report with aliases] --> RG[Evidence register]
  KB[Stored alert and source event in Kibana] --> OR[Private original picture]
  OR --> PC[Public copy: cropped, identifiers covered]
  PC --> RG
  RG --> CK{Rule is PASS and alert is traced?}
  CK -->|yes| PUB[Published]
  CK -->|no| REF[Refused]
```

Pictures come from alerts that were already stored; nothing is created for a picture. Originals stay private and unchanged. The [evidence register](evidence-register.md) explains the method and names every gap.

## Failure handling

| Failure | What happens |
|---|---|
| Logstash is down | Agents hold events in a limited local queue and retry |
| Elasticsearch rejects an event, for example metrics just after the lab was paused | Logstash logs the error and drops the event; there is no dead-letter queue. A check every 15 minutes writes a warning to the system journal |
| SIEM host is off | Rules do not run. Events older than the 6-minute window are not evaluated later |
| Logstash runs out of memory | Docker restarts it. This happened once, on 22 December 2026, and its heap was raised from 512 MB to 1 GB |
| Disk or server is lost | Recovery needs the encrypted off-host copy, which is made by hand. See [backup and recovery](backup-and-recovery.md) |

## Storage and retention

Data streams roll over after 30 days or 50 GB, but nothing deletes old data. Storage grows until it is cleaned up manually. A snapshot is taken every day on the same disk, and seven are kept. For real personal data, a retention limit would be required.

## Access

The SIEM's firewall refuses every incoming connection that is not listed. Checked against the running rules on 24 December 2026, 13:28 UTC, 15 rules:

| Service | Allowed from |
|---|---|
| SSH, Nessus | One management address |
| Kibana | Two management addresses; the Windows 11 and Ubuntu endpoints |
| Fleet Server, Logstash | The four registered lab machines, nobody else |
| Time service | The lab network |
| Elasticsearch | Nobody; it has no published port |

A 16th rule, SSH from the Kali machine, had been opened by hand on the same day for a test. It was removed at 13:28 UTC; a comparison of the lists before and after shows that the other 15 rules are unchanged.

- Passwords, keys and certificates stay outside Git in files only the owner can read.
- Logstash writes with its own API key instead of the administrator account.
- Administration uses one built-in administrator account. A shared system would need named users with separate analyst and administrator roles.

## Key decisions and trade-offs

| Decision | Benefit | Cost |
|---|---|---|
| Logstash between agents and Elasticsearch | Endpoints never reach the database | One more service to run and size |
| Anonymise during ingest | One control covers every integration, rule and dashboard | Original values cannot be recovered from the SIEM |
| Use stable aliases | Events can still be correlated by host, user and address | Aliases are pseudonyms: whoever holds the mapping can reverse them |
| Mask unknown private IPs with one alias | A new address cannot leak, and the event is kept | Machines without a registration cannot be told apart |
| Extend `@custom` hooks | Vendor pipelines stay unmodified and upgradeable | Each new integration needs its own hook |
| Single node | Fits a small lab | No redundancy; cluster health stays yellow |

Because original values are gone, this design suits a lab or a shared dataset. A working SOC would normally keep the originals under strict access control and anonymise only what it shares.
