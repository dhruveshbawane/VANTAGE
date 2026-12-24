# Exercise 4: repeated failed logons on Windows

**Goal:** test the rule for a single failed logon and the rule for several failures from one source, with only a few attempts.

**You need**

- the domain controller (AD-SERVER-01) and the Windows 11 endpoint (ENDPOINT-02)
- the Windows Security logs in the SIEM, with `source.ip` and `event.code` filled
- a lockout policy of the lab domain that allows at least 10 attempts
- a test account that is used for nothing else

**Steps**

1. Look up the current lockout policy and write it down. Stop if you do not know it, or if it allows fewer attempts than you plan.
2. Make five failed logons over the network. Logons at the console do not work here, because Windows usually records no source address for them.
   - Easy way: `ops/validation/detection/failed-network-logon-test.py`. It uses an account that does not exist, so nothing can be locked.
   - By hand: from another lab machine, with the test account. Never use the account of a real person, and stop after five attempts.
3. Check that event 4625 arrives from the right machine, with source address and user name. Check the alert for the single failure and the threshold alert.
4. If the threshold rule does not alert, look for missing events or fields, and check the time window of the rule. Do not simply make more attempts.
5. Search for a successful logon and for an account lockout. If the test account is locked, unlock only this account.
6. Write down the event IDs, the time in UTC, the rule and its version, the machine and the source address. Then delete the test account.

**Expected events:** Windows Security 4625, and 4740 only if an account is locked. Event 4624, a successful logon, should not appear.

**Stop at once** if you do not know the lockout policy, if a real account appears, or if a connection leaves the lab network. Do not use password spraying tools.
