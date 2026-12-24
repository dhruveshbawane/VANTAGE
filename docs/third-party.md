# Third-party software

The [MIT licence](../LICENSE) of this repository covers only its own content: scripts, rules, configuration, documents and pictures. The products in this table are not included. Each has its own licence; check it before you use or redistribute it.

| Product | Used for |
|---|---|
| Elasticsearch, Kibana, Logstash, Elastic Agent and Fleet Server (Elastic) | SIEM and collection |
| Sysmon (Microsoft Sysinternals) | Windows telemetry |
| Windows, Windows Server, IIS (Microsoft) | Lab machines |
| Suricata (OISF) | Network IDS |
| Emerging Threats Open signatures | Downloaded by the IDS installer |
| OpenSSH for Windows | Downloaded by the campaign setup, checked by its hash |
| Sigma CLI and its Elasticsearch backend | Conversion of Sigma rules |
| YARA | File scanning |
| Docker, PowerShell container image | Running the stack and tests |
| PyYAML | Reading configuration files |

The built dashboard in `dashboard/` includes these components. Their licence texts are in `dashboard/licences/`.

| Component | Licence |
|---|---|
| React | MIT |
| Lucide icons | ISC |
| GitHub and LinkedIn symbols from Tabler Icons | MIT |
| IBM Plex Sans and IBM Plex Mono | SIL Open Font License 1.1 |

The pictures show the user interface of Kibana with lab data. Product names and trademarks belong to their owners. This project is not affiliated with or endorsed by them.

MITRE ATT&CK technique numbers refer to the public knowledge base of The MITRE Corporation.
