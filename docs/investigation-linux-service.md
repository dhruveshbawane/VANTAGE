# Investigation: a new service on the Linux endpoint

A controlled test on 24 December 2026. A systemd service was created on the Ubuntu endpoint, changed, started once and removed. The alert names the file, but not who wrote it. This case shows how to find that out. Names and addresses are aliases; times are UTC.

## Alerts

Two medium alerts of the rule [Linux Systemd Service Created or Changed](detection-validation-matrix.md#linux-systemd-service-created-or-changed) (T1543.002), both raised by its normal five-minute schedule at 14:14:36.

| Alert | File on ENDPOINT-03 | Event | Delay |
|---|---|---|---|
| `bde9f9cf03ef` | `/etc/systemd/system/vantage-test-ea0d37bc.service` | 14:11:49.936, created | 2 min 47 s |
| `be430ed311af` | `/etc/systemd/system/vantage-test-ea0d37bc.service.d/override.conf` | 14:11:57.957, created | 2 min 39 s |

## Timeline

| Time | Source | Event |
|---|---|---|
| 14:11:49.668 | Authentication log | The account `labcampaign` logs in over SSH with a key, from 192.0.2.10 |
| 14:11:49.825 | Authentication log | It runs `job.py start t20261224-141147-s31-1 scenario number=31` as root through `sudo` |
| 14:11:49.936 | File monitoring | The service file is created, owner root |
| 14:11:53.952 | File monitoring | The folder for its settings is created |
| 14:11:57.957 | File monitoring | The settings file is created |
| 14:12:01.969 | System log | systemd reloads its configuration, on request of `systemctl` |
| 14:12:02.635 | System log | The service starts and finishes within 16 milliseconds |
| 14:12:06.699 to 14:12:06.712 | File monitoring | Settings file, folder and service file are deleted |
| 14:12:13.055 | Authentication log | The campaign program starts its second cleanup. It causes no further file event |

## Analysis

1. **What changed?** A service file and a drop-in file, which changes the settings of a service. Both lie in the folder for services of the administrator, a common place to start malware again after a restart.
2. **Who did it?** The file event does not say. The authentication log does: a login from the SIEM and a root command came 0.1 seconds before the file. The command contains the ID of the test. This is a link in time, not a recorded cause.
3. **What does the service run?** The log shows only that it ran for a moment. The event has a SHA-256 of the file but not its text. Here the hash equals that of the text in the [test script](../ops/campaign/scenarios/S31.sh), whose only command is `/bin/true`. In a real case, save a copy of the file before anybody deletes it.
4. **Would it survive a restart?** No sign of it. A service that starts by itself needs a link in a `.wants` folder, and no such link was created. Both files were gone 17 seconds after the first one appeared.
5. **Conclusion:** expected test activity, closed as benign.

In a real case the next steps are to isolate the machine, keep the file and the logs, and look for the same hash, account and source address on other machines.

## What this case taught

- **One source is not enough.** File monitoring shows what changed, the authentication log who was active, the system log what ran.
- **Deletions raise no alert, but they are stored.** An attacker who cleans up still leaves these events.
- **The cleanup line of the report is not the proof here.** On Linux, the final check of the campaign program looks for leftover firewall rules only. That the files are gone is shown by the three deletion events.
- **Not tested:** the change was a new drop-in file. Editing an existing service file in place was tested only with invented events, never with live telemetry.

Evidence: [all six file events](validation/s31-file-events.csv), [summary](validation/runs/campaign-t20261224-141147-20261224T141521Z/summary.md), [alert to source events](validation/runs/campaign-t20261224-141147-20261224T141521Z/correlation.csv), [pictures](evidence-register.md#ev-27).
