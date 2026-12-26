# VANTAGE

**A self-hosted security monitoring lab where every detection rule has to prove that it works.**

**Live dashboard:** [dhruveshbawane.github.io/VANTAGE/dashboard](https://dhruveshbawane.github.io/VANTAGE/dashboard/)

| Detection rules | Tested end to end | Test scenarios run live | Published test runs | Investigations |
|:-:|:-:|:-:|:-:|:-:|
| **36** | **36 PASS** | **24** | **18** | **6** |

[![VANTAGE dashboard: 522 alerts, 125 of high severity, 36 of 36 rules alerted, 36 of 36 validated](dashboard/preview.png)](dashboard/)

| Start here | |
|---|---|
| [Project report (PDF)](VANTAGE-Project-Report.pdf) | The full report, 38 pages: architecture, detection rules, test results, investigations and limitations. The [evidence register](docs/evidence-register.md) has the records behind it |
| [Dashboard](dashboard/) | Clone the repository and open `dashboard/index.html` in a browser. It is a static page and needs no server |
| [Setup guide](docs/setup.md) | How the lab was built |
| [All documents](docs/README.md) | Architecture, detections, evidence and operation |

## What is VANTAGE?

VANTAGE is a small SIEM lab built with the Elastic Stack. It collects events from Windows, Linux and the network, raises alerts with 36 detection rules, and tests these rules with real but harmless activity on lab machines.

It is a personal lab for learning and research. It is not a production SOC, and it has never been used in a company.

## Why I built it

Installing a SIEM and enabling rules is easy. Knowing that a rule will really fire is harder. A rule can stay silent because a log source is missing, a field has another name, or the test was wrong. All three happened in this project.

VANTAGE helps with two questions:

1. **Does this detection work?** A rule counts as working only after a real event on a lab machine raised its alert.
2. **How can I show the evidence safely?** Logs contain names, accounts and addresses. VANTAGE replaces private values with aliases before it stores an event.

## Architecture

```mermaid
flowchart LR
  subgraph EP[Isolated lab network]
    M[Windows 10, Windows 11, Ubuntu, domain controller]
  end
  subgraph SIEM[SIEM host]
    F[Fleet Server]
    L[Logstash]
    S[Suricata network IDS]
    P[Anonymisation pipeline]
    E[(Elasticsearch)]
    K[Kibana, 36 rules]
    C[Campaign program]
  end
  M -->|agent policy, TLS| F
  M -->|events, mutual TLS| L
  L --> P --> E
  M -.->|lab traffic| S --> P
  K <--> E
  C -.->|harmless tests| M
  A[Analyst] -->|HTTPS| K
```

**How events reach the SIEM**

1. Elastic Agent collects the logs on each machine. Sysmon adds process, network and file events on Windows.
2. The agent sends the events to Logstash. Both sides use certificates. Endpoints have no connection to the database.
3. Suricata reads the network traffic of the lab on the SIEM host.
4. An ingest pipeline replaces private names and addresses, and Elasticsearch stores the event.
5. The rules search the stored events every five minutes and raise alerts in Kibana.

More: [architecture](docs/architecture.md), [anonymisation](docs/telemetry-anonymization.md).

| Area | Tools |
|---|---|
| SIEM | Elasticsearch, Kibana, Logstash and Fleet Server 9.6.0 in Docker Compose |
| Endpoint logs | Elastic Agent, Sysmon, Windows event logs, Linux logs, File Integrity Monitoring, IIS logs |
| Network | Suricata 8 with local and public signatures |
| Detection | Elastic rules (KQL, EQL, threshold), Sigma, YARA, MITRE ATT&CK |
| Testing | Python, PowerShell, Bash, Kali Linux, one Nessus Essentials scan |
| Lab machines | VMware: Windows Server 2022 with Active Directory, Windows 10, Windows 11, Ubuntu, Kali |

## What it detects

| Group | Rules | Examples | Main data |
|---|:-:|---|---|
| [Accounts, logons and hosts](docs/detection-validation-matrix.md) | 9 | Failed logons, new accounts, group changes, encoded PowerShell, new services | Windows Security 4625, 4720, 4732, 4771; System 7045; Sysmon; Linux logs |
| [Web attacks and vulnerabilities](docs/vulnerability-coverage.md) | 16 | SQL injection, path traversal, web shell activity, scheduled tasks | IIS logs, Sysmon 1, 3, 11, 13 |
| [Network IDS](docs/network-ids.md) | 11 | Port scans, SMB probes, vulnerability scanners, unknown machines | Suricata |

Seven [Sigma rules](rules/sigma/) and four [YARA rules](rules/yara/) are also included. They are not counted in the 36.

## How the rules were tested

A [campaign program](ops/campaign/README.md) starts harmless tests on the lab machines, for example a wrong password or a slow port scan. It then checks each step:

`test ran` → `event stored` → `scheduled rule raised an alert` → `alert belongs to this test` → `test objects removed`

A rule gets **PASS** only if its alert is traced to the event of the test. Tests with invented data are listed separately and never count as proof. See [detection engineering](docs/detection-engineering.md) and [adversary simulation](docs/adversary-simulation.md).

## Results

**All 36 rules have the result PASS** (24 December 2026). Each rule counts with the newest test of its current version. The number is not the result of one single run.

- The [full campaign](docs/validation/runs/campaign-c20261224-054432-20261224T082327Z/summary.md) was incomplete: 23 PASS, 1 PARTIAL, 2 FAIL, 1 not applicable and 9 not tested. The failed rules were corrected and passed later runs on the same day.
- Three of the 18 runs have tested rules without an alert. These results stay as they were, with [cause and correction](docs/adversary-simulation.md#incomplete-results).
- One rule for Outlook on the web could not be tested, because the lab has no Exchange Server. It is [retired](rules/retired/README.md) and not counted.

| Alert | Event that caused it |
|---|---|
| <img src="docs/screenshots/ev-18-web-server-shell-alert.png" alt="Kibana alert: web server process started a shell" width="330"> | ![Sysmon event: w3wp.exe started cmd.exe](docs/screenshots/ev-18-web-server-shell-event.png) |

- [Rule validation matrix](docs/rule-validation-matrix.md): the result of every rule
- [Evidence register](docs/evidence-register.md): one real alert with its source events for each of the 36 rules
- [Sanitised alert records](docs/alert-records.md): eight original alert documents without identifiers
- Investigations: [failed logons](docs/investigation-example.md), [new administrator](docs/investigation-admin-account.md), [port scan](docs/investigation-network-scan.md), [Nessus scan](docs/investigation-vulnerability-scan.md), [new Linux service](docs/investigation-linux-service.md), [scan from an unregistered machine](docs/investigation-unregistered-scan.md)

## Known limitations

- The tests are simple. They show that a rule fires, not that it stops a skilled attacker. No real exploit was used.
- Most rules were proven by only one or a few live tests.
- One vulnerability scanner was tested once. Kali made one connection and two short scans of one machine.
- The SIEM is one server without redundancy.
- A clean installation with the setup guide and a full restore have not been tested.

More: [all limitations](docs/limitations.md).

## Build your own lab

You need an isolated virtual network, a Linux host with Docker (about 10 GB RAM, 4 CPU cores, 100 GB disk) and at least one endpoint that you own.

1. Read the [configuration](docs/configuration.md). It lists the values that you must change.
2. Follow the [setup guide](docs/setup.md).
3. On Linux, run the tests that need no lab:

   ```bash
   pip install -r requirements.txt
   python3 tests/run-all.py
   ```

| Folder | Contents |
|---|---|
| [`docs/`](docs/) | Documentation, evidence, test reports, exercises |
| [`rules/`](rules/) | Elastic, Suricata, Sigma and YARA rules; ATT&CK mapping |
| [`dashboard/`](dashboard/) | Static dashboard and its [source](dashboard/app/README.md) |
| [`docker/`](docker/elastic-stack/), [`operator-package/`](operator-package/), [`deployment/`](deployment/) | Stack, Logstash and Sysmon configuration; preparation scripts for the machines |
| [`elasticsearch/`](elasticsearch/), [`kibana/`](kibana/) | Example anonymisation pipeline; Kibana dashboards |
| [`ops/`](ops/) | Campaign program, IDS installer, backup, monitoring |
| [`scripts/`](scripts/), [`tests/`](tests/) | Rule deployment, evidence and privacy tools; automated tests |

## Security and privacy

- Machine names, accounts and private addresses are aliases. Addresses such as `192.0.2.x` and `203.0.113.x` are reserved for documentation. [What was replaced, and where](docs/telemetry-anonymization.md#aliases-in-this-repository).
- The repository contains no passwords, keys, certificates, raw logs or private mappings.
- Run the tests only on isolated machines that you own or may test. Some scripts create accounts, services or a temporary web server, and remove them afterwards.
- To report a problem, see the [security policy](SECURITY.md).

## Author and licence

Built by **Dhruvesh Bawane**: [portfolio](https://dhruveshbawane.vercel.app/), [GitHub](https://github.com/dhruveshbawane), [LinkedIn](https://www.linkedin.com/in/dhruvesh-bawane/).

The content is available under the [MIT licence](LICENSE). [Third-party software](docs/third-party.md) is not included, except for the fonts and components of the built dashboard, and keeps its own licences. This project is not affiliated with the companies named here.
