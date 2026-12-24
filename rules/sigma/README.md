# Sigma rules

Seven portable rules cover failed Windows logons, repeated failures from one source, account creation, group changes, encoded PowerShell, service installation and failed SSH logins.

They keep `status: test`. All seven convert with the Sigma CLI. On 23 December 2026 the converted queries ran on stored lab events (`tests/test_sigma_and_yara.py`): the six single-event rules find every event that the running rules find, and the correlation finds three bursts. They have never run as live alerts. The rules running in Kibana are in [rules/elastic/](../elastic/) and differ in places:

- The Sigma PowerShell rule also matches `-enc`, `-e` and `pwsh.exe`, and Windows process events (4688) as well as Sysmon. Its nine extra matches in the stored events are not extra activity: each is the 4688 record of a process that Sysmon also logged, with the same host, process ID and command.
- The Sigma failed-logon correlation is rated high; the live threshold rule is medium.
- There is no Sigma version of the port connection rule.

Converted queries are in [rules/elastic/sigma-converted/](../elastic/sigma-converted/).
