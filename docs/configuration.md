# Configuration

What to prepare and change before you use this repository in your own lab.

**All addresses, names and domains here are examples.** `192.0.2.x` and `corp.example` do not work in a real network and must be replaced.

## Network

| Network | Connected | Purpose |
|---|---|---|
| Isolated lab network | All machines | Events, tests and scans; no way to the internet |
| Management network | SIEM only | Browser access to Kibana, SSH |
| Update network | SIEM only | Container images, updates and IDS signatures |

Do not bridge the lab network to a home or company network.

## Machines

| Alias | Role | System | Example address |
|---|---|---|---|
| SIEM | Elastic Stack, Suricata, campaign program | Ubuntu Server | `192.0.2.10` |
| `AD-SERVER-01` | Domain controller and DNS | Windows Server 2022 | `192.0.2.11` |
| `ENDPOINT-02` | Domain member, main test machine | Windows 11 | `192.0.2.12` |
| `ENDPOINT-01` | Second test machine, target for logon tests | Windows 10 | `192.0.2.13` |
| `ENDPOINT-03` | SSH and port scan target | Ubuntu | `192.0.2.14` |
| - | Source of three tests from an unregistered machine; optional | Kali | - |

The aliases are the same in all documents, pictures and reports. Some preparation scripts are restricted on purpose: they run only on a VMware guest, and only if you give its exact name, with `-ExpectedHostName` on Windows or as the argument on Ubuntu. Use your own names there; the aliases above are examples.

| Resource | SIEM host in this lab |
|---|---|
| Memory | About 10 GB. Container limits: Elasticsearch 5 GB, Kibana 2 GB, Fleet Server 2 GB, Logstash 1.5 GB; Suricata up to 1 GB. The sum is above 10 GB because not all limits are reached; 16 GB is more comfortable |
| Processor | 4 cores |
| Disk | About 100 GB. Nothing deletes old events by default |

The endpoints have no special requirements beyond those of their operating systems. A small setup needs only the SIEM and one endpoint.

## Ready to run, or template?

| File | State | What to do |
|---|---|---|
| `docker/elastic-stack/compose.yml` | Ready, needs `.env` and certificates | Set the passwords and keys in `.env` |
| `docker/elastic-stack/compose.*.example.yml` | Template | Copy without `.example`; the values come from `.env` and the files in `secrets/` |
| `.env.example`, `logstash.env.example` | Template | Copy, fill in, mode 0600, never commit |
| `operator-package/logstash/vantage-elastic-agent.conf.template` | Ready | Mounted by the Logstash overlay; the key comes from the environment |
| `operator-package/windows/*.xml.template` (Sysmon) | Template | Replace `SCHEMA_VERSION` with the output of `Sysmon64.exe -s` |
| `ops/ids/vantage-suricata.yaml.template` | Filled in by the installer | Pass interface, network and known machines to `install-suricata.sh` |
| `ops/campaign/config.example.yaml` | Template | Copy to `secrets/campaign.yaml` and enter the addresses |
| `ops/monitoring/vantage-host-health.service.example` | Template | Set account and path |
| `elasticsearch/vantage-public-anonymization.example.json` | Template | Replace the example names, SIDs and addresses with your own |
| `deployment/windows/*.ps1`, `deployment/linux/*.sh` | Ready, for lab machines only | Read first; pass your names and addresses as parameters. Several support `-WhatIf` |
| `deployment/fleet/agent-enrollment.ps1.template` | Checklist | Take the real command from Kibana |
| `rules/elastic`, `rules/exploitation`, `rules/ids` | Ready, imported switched off | Check against your events, then enable |
| `rules/sigma` | Portable source | Convert with the Sigma CLI |
| `rules/yara` | Ready, for the sample files only | Nothing |
| `kibana/exports/*.ndjson` | Ready | Import in Kibana |

## Values to change

| Value | Where |
|---|---|
| Passwords and encryption keys | `.env`; long, random and different from each other |
| Lab and management address of the SIEM | `VANTAGE_LAB_IP`, `VANTAGE_MANAGEMENT_IP` in `.env` |
| Fleet policy ID and service token | `secrets/fleet.env`: `FLEET_SERVER_POLICY_ID`, `FLEET_SERVER_TOKEN_FILE` |
| Logstash API key and server key | `secrets/logstash.env` |
| Domain name | Parameter `-DomainName` of the scripts in `deployment/windows/` (example: `corp.example`) |
| Names, accounts and addresses to anonymise | Example pipeline, then the registry tools ([anonymisation](telemetry-anonymization.md#tools)) |
| Addresses, interface and policies for tests | `secrets/campaign.yaml` |

The tools look for private files in `secrets/` inside the repository folder. Git ignores that folder.

## Rules to adapt

| Rule | Value that fits only this lab |
|---|---|
| Windows Failed Logon Event | Names the domain controller by its alias, `AD-SERVER-01` |
| Multiple Destination Port Connections | List of 16 common domain ports |
| SMB Connections to Several Hosts | Limit of three targets; a larger network needs more |
| Script File Created in a Web Folder | Web folder `C:\inetpub` |
| IDS One Source Probes Several Hosts | Limit of four machines; management servers trigger it |
| IDS Unlisted Machine Contacts a Management Port | List of known machines in the Suricata configuration |
| IDS Service and Port Enumeration | Address of the SIEM, whose own SSH connections are left out |

## Firewall

Firewall rules are not part of this repository, because they describe a real network. You need these openings to the SIEM and nothing else:

| Port | From | Purpose |
|---|---|---|
| 5044 TCP | Endpoints | Events to Logstash |
| 8220 TCP | Endpoints | Fleet Server |
| 5601 TCP | Management network | Kibana |
| 22 TCP | Management network | Administration |

Docker publishes ports past the usual `INPUT` rules. Restrict them in the `DOCKER-USER` chain and check the result from an endpoint. Port 9200 (Elasticsearch) must stay unpublished. The health report looks for the firewall hook of this lab and warns if it is missing; ignore that line or adapt the check in `ops/monitoring/vantage-health-report.py`.
