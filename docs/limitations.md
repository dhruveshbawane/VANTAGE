# Limitations

What VANTAGE does not show, has not tested, or does badly. State of 24 December 2026.

## The most important points

1. **All 36 rules are proven by live tests, but most by only one or a few.** Proven means a simple test on lab machines, not full coverage.
2. **Tests were simple and harmless.** They show that rules fire, not that they resist evasion. No real exploit was ever run.
3. **One scanner was tested, once.** A Nessus scan with safe checks of a single machine. Other scanners, and one that hides its name, were not tried.
4. **A full restore and a clean installation have never been tested.**
5. **This is a small lab.** Alert numbers say nothing about a real network.

## Validation

| Open point | Effect | Reason |
|---|---|---|
| Tests from Kali | One connection (S29) and two scans of one machine, eight and five seconds long ([S11 and S12](adversary-simulation.md#s11-and-s12)). This was not a full red team exercise | Only harmless, approved tests are run |
| Which machine is `203.0.113.254` | Every unregistered machine has this alias. S11 and S12 are tied to Kali by its signed reports; that S29 came from Kali is a note of the operator | Kali has no agent and is unregistered on purpose ([details](adversary-simulation.md#kali-what-is-known)) |
| Known attack signatures | Tested with harmless text and seen during the Nessus scan, not with a real attack | No real exploit is used in this lab |
| Windows 10 | Ten rule results passed. SMB connections to several hosts and the web tests ran only on Windows 11 | Too few machines with an open port 445; Windows 10 has no web server |
| Exchange | Not covered. The rule for Outlook on the web is [retired](../rules/retired/README.md) | The lab has no Exchange Server |
| Linux services | The systemd rule watches one folder, `/etc/systemd/system`, on one machine. Services of a single user and files below `/usr/lib` are not covered. The live test created and removed a service and a drop-in file; editing an existing service file in place was not tested live | Kept small on purpose; packages write to the other folders all the time |
| Failed logon with event 4776 alone | Covered by the rule; seen once together with 4625, never alone | No test creates it |
| Sigma rules as live alerts | Converted queries were only compared on stored events | The running rules are written separately |

The PASS of the full set comes from several test runs: a rule counts with its newest test of the current version. No single run covered all 36.

## Detection

**Core rules**
- The PowerShell rule misses shortened switches such as `-enc`, and `pwsh.exe`.
- The group rule reports every security group, not only privileged ones.
- The port rule ignores 16 common domain ports and answers from the ports 389, 1900 and 5355. A scan limited to them is missed on the endpoint, but not necessarily by the network IDS.
- One refused NTLM logon sent directly to the domain controller raises two alerts, for 4625 and 4776 ([example](investigation-vulnerability-scan.md)).
- Threshold alerts show only the field they count by. The analyst finds host, account and process in the events.
- Kerberos ticket requests (4768, 4769) and directory changes (5136) have no rule.

**Web rules**
- They find traits from public reports. They do not prove a break-in or a vulnerable server.
- Text in a request body is never logged, and IIS cleans some addresses before it writes its log.
- New files in the web folder are recorded only on Windows 11. IIS runs only during a test.

**Network IDS**
- It cannot read encrypted traffic. What it sees between other machines depends on the virtual switch.
- Slow scans, or scans spread over many targets, are missed.
- The SIEM's own management connections trigger the rule for one source and several machines. One signature is left out for the SIEM's SSH connections, so an SSH scan starting there would be missed by that rule.

**YARA**
- The rules match harmless markers. They are not malware signatures.

Details: [core rules](detection-validation-matrix.md), [web rules](vulnerability-coverage.md), [network IDS](network-ids.md).

## Operation

- One Elasticsearch node: no redundancy.
- After a virtual machine was suspended, Sysmon on Windows 10 stamped network events more than a day too early, so rules missed them until a restart ([details](windows-10-integration.md)).
- Rules do not evaluate events from times when the SIEM was off.
- Old data is never deleted automatically.
- Daily snapshots are on the same disk as the data. The encrypted copy to another disk is started by hand. One index was restored as a test, never the whole system.
- Events that Elasticsearch rejects are dropped. A check writes a warning to the system journal; nobody is notified.
- Logstash ran out of memory once, on 22 December 2026. Its memory was doubled; long-term stability has not been measured.
- The host has about 10 GB of memory and uses its swap space.
- Kibana can be reached from the lab network, not only from the management network.
- Firewall rules were checked on the SIEM host, but not from every network.

## Isolation

The endpoints and the domain controller are connected only to the lab network. The SIEM also has a management and an update adapter, so it can reach the internet. The lab is isolated, but not physically separate.

## Privacy

- Aliases are pseudonyms. Whoever holds the private mapping can reverse them.
- MAC addresses, unknown account names and internal host IDs are not replaced.
- Events and some alerts from before 20 December 2026 still contain original values. They stay in the lab and are not published.

Details: [limits of the anonymisation](telemetry-anonymization.md#limits).
