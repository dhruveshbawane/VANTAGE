# Endpoint tests by hand

This page explains how to run the tests by hand. In this lab they have already run on 24 December 2026: sections 1 to 4 with the [campaign program](../../ops/campaign/README.md), and section 5 with two small programs of its own ([results](../rule-validation-matrix.md)).

For the manual way, a person must sit at the lab machine. The tests use only harmless actions. Run them only on machines that you own. After each test, wait about 10 minutes and run this on the SIEM:

```bash
python3 scripts/validate-detections.py
```

A rule becomes `VALIDATED` only if the tool traces a scheduled alert to the test.

## 1. Port rule

This test needs the Windows 11 and the Ubuntu endpoint. It also passed on Windows 10. The test makes one normal connection to each of 12 ports; the rule needs 8.

1. On Ubuntu, in the folder with the script. The first command is needed only if UFW is active; the last one removes the temporary rule again:

   ```bash
   sudo ufw allow from WINDOWS_11_IP to any port 8081:8092 proto tcp comment 'temporary port test'
   python3 port-test-listener.py UBUNTU_IP WINDOWS_11_IP
   sudo ufw delete allow from WINDOWS_11_IP to any port 8081:8092 proto tcp
   ```

2. Within five minutes after the listener starts, on Windows 11 in an elevated Windows PowerShell:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\Test-VantagePortRule.ps1 -Target UBUNTU_IP
   ```

   It must report `connected ports: 12 of 12` and `PASS: Sysmon recorded`.

3. Leave both machines and the SIEM on for 10 minutes. Then, on the SIEM, with the start time that the script printed:

   ```bash
   python3 scripts/validate-detections.py --since START_TIME
   ```

   The port rule must show `VALIDATED`. An alert alone is not enough: the script finds the alert's own events again and requires at least 8 of them to be this test's connections, made by `powershell.exe` to these ports.

The scripts are in `ops/validation/detection/`. Section 3 combines this test with those of the other updated rules.

## 2. Domain controller

The domain controller must already send events. On the domain controller, elevated:

```powershell
.\Test-VantageDCRules.ps1 -ExpectedHostName DC_NAME -WhatIf
.\Test-VantageDCRules.ps1 -ExpectedHostName DC_NAME
```

It creates one test account and one group without rights, adds the account to the group, makes two failed logons for that account, and deletes both. Expected alerts: account created and group membership changed. The failed logons also raise alerts: the current rules cover 4625, 4771 and refused 4776.

If it reports no 4771, use a domain-joined client. Create a test account named `VANTAGE-TEST-` plus digits, run `runas /user:DOMAIN\TEST_ACCOUNT cmd` on the client with a wrong password, then delete the account. Check the lockout policy first and stop after two attempts.

## 3. Repeat after a rule change

One session covers the four rules that were changed on 23 December: `Start-VantageDomainTest.ps1` on the domain controller, `port-test-listener.py` on Ubuntu, `Start-VantageEndpointTest.ps1` on Windows 11 and `failed-network-logon-test.py` on the SIEM. Then record it:

```bash
python3 scripts/record-detection-test.py --since START_TIME --write
```

It lists every alert with its source events, missing and repeated alerts, and alerts from other activity. The single steps below also work.

After a rule is changed, its earlier evidence belongs to the old version. Repeat one test for each changed rule: failed logon, failed logons by source (`failed-network-logon-test.py`), group membership and the port rule. Then count only the new versions:

```bash
python3 scripts/validate-detections.py --current --since TIME_OF_DEPLOYMENT --write
```

The result is saved in a new folder under `docs/validation/runs/`. Earlier evidence is not overwritten.

## 4. Exploitation rules

Harmless look-alikes for the [web attack and vulnerability rules](../vulnerability-coverage.md). No step uses an exploit, malware or a real password.

| Step | Machine | What happens | Cleanup |
|---|---|---|---|
| `Install-VantageIISLab.ps1 -SiemAddress SIEM_IP` | Windows 11 | Blocks ports 80 and 443 for everyone except the SIEM, then adds IIS, ASP.NET 4.8 and a small test site | `Install-VantageIISLab.ps1 -Remove` |
| `web-request-test.py WINDOWS_11_IP` | SIEM | 34 requests with attack-like text; one page runs `whoami` and `hostname` and writes and deletes one text file | None needed |
| `Start-VantageHostTest.ps1 -SmbTargets A, B, C` | Windows 11 | Creates and deletes a task that never runs, starts PowerShell with an exclusion command that is never executed, opens three SMB connections | Done by the script |

Three machines must accept port 445. `port-test-listener.py ... --smb` opens it on Ubuntu for up to ten minutes. Both Windows scripts have `-WhatIf`, which changes nothing.

Run the test before `-Remove`, and leave the machine on for 20 minutes so that all logs arrive. IIS had critical flaws in December 2026, so do not keep the site.

```bash
python3 scripts/record-exploitation-test.py --since START_TIME --write
```

The result is PASS, PARTIAL, FAIL or NOT APPLICABLE for each rule. If a real IIS rejects a request before it is logged, the matching rule shows FAIL.

## 5. Network IDS

The campaign program has no access to Kali, so it marked both scans as blocked. They ran later on 24 December as S11 and S12, in a [guided way](../adversary-simulation.md#s11-and-s12) with one command on each machine. The steps below are the manual way for the same purpose; these exact commands were not run for the published results. After Suricata is installed ([steps](../network-ids.md#install-test-remove)), run this on Kali.

```bash
sudo ./ids-scan-test.sh UBUNTU_IP
```

The script accepts one target, the only machine that may be scanned. Then test the difference between unauthorised and authorised scans. On the SIEM, then on Kali, then on the SIEM again:

```bash
python3 scripts/authorised-scanners.py --add KALI_IP 1
sudo ./ids-scan-test.sh --short UBUNTU_IP
python3 scripts/authorised-scanners.py --remove KALI_IP
```

The scans log in nowhere and change nothing on the targets. The [expected alerts](../network-ids.md#expected-alerts) are listed with the design.
