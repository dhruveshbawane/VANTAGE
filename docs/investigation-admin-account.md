# Investigation example: a new administrator account

Seven alerts on one workstation in 80 seconds. The activity was a controlled test, but the steps are those an analyst would take before knowing that. Hosts and accounts are aliases. Times are UTC on 22 December 2026.

## 1. The alerts

All on `ENDPOINT-02`, raised by the scheduled run at 16:13:

| Event time | Rule | Severity | Detail |
|---|---|---|---|
| 16:09:13 | Failed Logon Event | Low | `ADMIN-01`, wrong password, at the keyboard |
| 16:10:21 | PowerShell Encoded Command Switch | Medium | Hidden command, see below |
| 16:10:27 | Failed Logon Event | Low | `LAB-TEST-USER-03`, an account that does not exist |
| 16:10:30 | Service Installation | Medium | New service that runs `cmd.exe` |
| 16:10:33 | Group Membership Changed | High | Group `None` |
| 16:10:33 | Account Created | Medium | `LAB-TEST-USER-04` |
| 16:10:33 | Group Membership Changed | High | Group `Administrators` |

**Question:** each alert has harmless explanations. Do they form one attack: run a hidden command, install a service, create an administrator?

## 2. Connect them

The group event names its new member only by SID. The account-created event has the same SID on the same host, so the new account is the new administrator. The account and group events have the same actor, `ADMIN-01`, and the same logon session.

| Time | Event | Meaning |
|---|---|---|
| 16:10:33.436 | 4728 | Added to `None`, the default group of every local account: **noise** |
| 16:10:33.438 | 4720 | Account created |
| 16:10:33.571 | 4732 | Added to Administrators, 0.1 seconds later: **a script, not a person** |
| 16:10:38.620 | 4733 | Removed from Administrators |
| 16:10:38.632 | 4726 | Account deleted, 5 seconds after its creation |

Creating and quickly deleting an administrator can be a test, or an attacker cleaning up. The timing alone does not decide it.

## 3. Check the dangerous parts

| Check | Result |
|---|---|
| What did the encoded command do? | Decoded, it is `Get-Service`: it lists services and changes nothing |
| Did the new account log on? | No successful logon (4624) for it up to the last event stored from this host that day, at 16:26 |
| Did the failed logons succeed later? | The invented account cannot. For `ADMIN-01`, one mistyped password before a working session is ordinary |
| Is the service dangerous? | It starts only on demand and its name says "Evidence Validation Service". A name proves nothing, but a program that is not a real service stops at once |

## 4. Conclusion

**Authorised test, no compromise.** The sequence matches a run of the lab's detection tests, the accounts are the registered test accounts, and the account was deleted without being used.

## If it had been real

1. Isolate the workstation and disable `ADMIN-01`: its session performed every account change.
2. Search every host for the same service name, encoded command and actor.
3. Find out how the `ADMIN-01` session began, because the attacker already had administrator rights before the first alert.

These are options, not automated actions. VANTAGE does not perform response.

## What this case taught

- **The strongest signal is the combination.** Each rule alone is medium or noisy. An account created and made administrator within a second is much rarer, and would be a good correlation rule.
- **One of the two high-severity alerts was noise.** The group rule was changed on 23 December and now leaves out the default group.
- **Deleting the account did not hide it.** The events were already stored on the SIEM.
