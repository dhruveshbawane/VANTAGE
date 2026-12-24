# Detection campaign

One command runs all harmless tests on the lab machines in the right order, waits for the events, traces the alerts, checks the cleanup and writes the evidence.

```bash
python3 ops/campaign/campaign.py run
```

Run all commands from the root of the repository.

**Status:** tested with invented machines and a fast clock, over a real SSH connection to a Linux container, and in a simulation of the Windows part. In the lab, the full campaign ran on 24 December 2026 on the domain controller, Windows 11, Ubuntu and the SIEM. Single tests on Windows 10 (`--on win10`), one connection from Kali, one Nessus scan and two short scans from Kali (S11 and S12) followed the same day.

## Setup, once

1. Copy `config.example.yaml` to `secrets/campaign.yaml` and enter the lab addresses.
2. `campaign.py prepare --share` builds `secrets/campaign/setup` and a CD image with everything the machines need, and copies both to the VMware shared folder named in the configuration.
3. Check first that you are on the right machine: `setup-windows` and `setup-linux.sh` check the platform, but not the name of the machine. Then run the setup: `setup-windows.cmd` as administrator on the domain controller and on Windows 11, `sudo bash setup-linux.sh` on the Ubuntu endpoint and on Kali.
4. On Windows 10, start `setup-win10.cmd` instead and type the exact name of the machine. If the name is wrong, the setup stops and changes nothing. It also switches on auditing and loads the Sysmon rules. `setup-win10.cmd undo` restores the earlier state.
5. For Kali, also run the command that its setup shows: `campaign.py prepare --kali ADDRESS`.

## Commands

| Command | Purpose |
|---|---|
| `run` | Start a campaign, or continue the open one |
| `resume` | Continue, and try failed steps again |
| `status [ID]` | The full campaign as it was at its last change, and the result of every targeted test. `preflight` shows what is missing now |
| `preflight` | Read-only check of Elastic, rules, agents, sensor and machines |
| `validate`, `report` | Check the alerts now; write the evidence again |
| `finalise` | Close the campaign although steps are missing |
| `cleanup-check [--remove]` | Ask every machine for leftovers |
| `test S20 S21 S22` | Run only these scripts, wait for their alerts, write the evidence. Ends as soon as every test event has its alert, at the latest after 15 minutes. Leaves an open campaign as it is |
| `test S09 S10` | The web test alone |
| `test S01 S06` | The Windows 11 tests S01, S04, S05 and S06 to S08 without the domain controller |
| `scenarios` | List all scenarios and check your scripts in `scenarios/` |
| `kali_session.py` (own program) | S11 and S12 by hand: waits for `kali-session.py` on Kali, authorises the scanner for S12 only, records both |
| `kali_s12.py` (own program) | S12 alone by hand, after a finished S11: waits for `kali-s12.py` on Kali, proves the authorisation with the live pipeline, checks every stored event, records S12 |
| `mark S23 start`, `mark S23 end` | Note the time of a scenario that you run by hand, for example the scan with a real Nessus |

## Steps

1. Network IDS: installs Suricata if it is missing, then opens a connection to a lab machine and waits until its record is in Elastic. This is the only step that asks for a password (sudo).
2. Domain controller, Ubuntu listener and Windows 11 tests, as one session. If one part fails, the session is repeated once as a whole.
3. Temporary IIS site on Windows 11, requests from the SIEM, 20 minutes of detection time, removal, check of port 80.
4. The scripts in `scenarios/`: encoded PowerShell and service installation on Windows 11, failed SSH passwords and a slow port scan from the SIEM to Ubuntu ([interface](../../docs/event-script-interface.md)).
5. Kali scans as an unauthorised machine; 10 minutes later a short scan as an authorised one. The authorisation is removed right afterwards. **Both scans have one target, the Ubuntu endpoint,** at most 50 packets a second. The setup writes this target on Kali, and Kali refuses every other one.
6. 15 minutes for the last alerts, then validation, cleanup check, dashboard and reports.

Fixed waiting times add up to about 45 minutes. The state is saved after every step, so the program can be stopped with Ctrl+C at any time. If a machine is missing or its agent is offline, all other steps run; then the campaign waits up to one hour and continues by itself when the machine is ready.

## How a rule gets its result

A script that ends well proves only that the test was sent. A rule passes only if a scheduled alert is traced to the stored events of this campaign. The tracing is done twice: by the recorders in `scripts/` and by `correlation.py`. If they disagree, the rule does not pass. `scenarios.csv` answers five questions separately: script ran, event stored, alert raised, alert traced, cleanup checked.

| Result | Meaning |
|---|---|
| PASS | Every tested event type has its alert |
| PARTIAL | Only a part has. Also the most that a scanner rule can reach without a real scanner |
| FAIL | The test ran, but the expected alert is missing. The report names the likely cause |
| NOT APPLICABLE | The lab has no such system |
| NOT TESTED | No test, the step did not run, or the sensor could not see the traffic |

Alerts from manual rule runs are listed but never counted. A domain controller that runs an ended evaluation version is off before the campaign ends. It is therefore asked for leftovers right after its only test, and the report shows the time of that answer.

An alert belongs to one scenario only, and a repetition for the same events counts nowhere. Alerts outside the test steps are listed as unexpected.

## Access to the machines

- The SIEM logs in with one SSH key as `labcampaign`, an account without rights and without a usable password.
- The SSH server starts one fixed program, whatever is asked. It accepts a short list of tests, with digits and lab addresses as the only values.
- On Windows, port 22 is blocked for everyone except the SIEM. The tests run through a task that has no schedule. The setup tests the whole path and undoes everything if that fails.
- On Linux, one sudo rule allows this program only.
- Whoever controls the SIEM account can start these tests, and nothing else, on the machines. If restarts were allowed, that includes restarting Windows 11.

### Remove the access

1. `campaign.py cleanup-check` must report CLEAN for every machine.
2. Windows, as administrator: `setup-windows.cmd -Remove`. It deletes the account, the task, the firewall rules and the program folder, and OpenSSH if the setup installed it.
3. Ubuntu and Kali: `sudo bash setup-linux.sh --remove`.
4. On the SIEM: delete `secrets/campaign/id_ed25519` and its `.pub` file. A key without an account opens nothing, but it is no longer needed.
5. Check: `campaign.py preflight` must show the machines as MISSING.

If the uninstallation of OpenSSH fails, the account is still removed and port 22 stays blocked; the script says so.

### First login

The first login from the SIEM stores the identity of each machine. The setup raises an alert for a new account and possibly for a new service; that happens before the campaign and is correct.

## Evidence

Every report gets a new folder with its time; none is overwritten.

| File | Content |
|---|---|
| `summary.md`, `report.md` | Results; method, rules and open points |
| `rule-inventory.csv`, `rules.csv` | All rules as they are in Kibana; validation matrix |
| `scenarios.csv`, `correlation.csv` | The five questions per scenario; every alert with its source events |
| `alerts.csv`, `steps.csv`, `cleanup.csv` | Alerts, execution, cleanup |
| `dashboard.ndjson` (public), `dashboard-before.json`, `dashboard.png` (private) | Dashboard export and picture |

- Private: `evidence/campaign/ID/report-TIME/`, plus the state, the history and the output of every script in `evidence/campaign/ID/`.
- Public: `docs/validation/runs/campaign-ID-TIME/`, aliases only. If the publication check finds a problem, this copy is moved to the private folder.
- New dashboard panels are added only if every one of them has data. The old version is saved first. Look at the picture before you publish it.

### Export the dashboard by hand

1. `python3 scripts/build-operations-dashboard.py --check` tests every panel with stored data.
2. `python3 scripts/build-operations-dashboard.py` writes `kibana/exports/vantage-soc-operations.ndjson`. Add `--web` or `--ids` only if their check passed.
3. `python3 scripts/check-public-repo.py` must report 0 problems.
4. Import elsewhere: Kibana, Stack Management, Saved Objects, Import. The data views must exist there.

An export from the Kibana menu shows the live version, but may contain typed names or addresses. Keep it private until the check has read it.

## Troubleshooting

| Message | What to do |
|---|---|
| the one-time setup has not been run | Run the setup on that machine |
| sudo did not accept the password | Use the password of your own account on the SIEM; start `run` again |
| its Windows licence has expired | Restart the domain controller; the domain test then has enough time |
| its SSH identity has changed | If the setup was repeated: delete the line of that machine in `secrets/campaign/known_hosts` |
| a step is `failed` | Read `evidence/campaign/ID/output/`, then `campaign.py resume` |
| cleanup says LEFTOVER | `campaign.py cleanup-check --remove`; for IIS: `campaign.py resume` |

**Rollback of the network IDS:** `sudo ops/ids/install-suricata.sh --remove`
