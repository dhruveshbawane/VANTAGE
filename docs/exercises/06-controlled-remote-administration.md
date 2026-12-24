# Exercise 6: a permitted remote session

**Goal:** see which events a permitted remote session leaves, and how to tell it from an attacker who moves between machines.

**Where:** only on the Windows endpoint of the lab. Nothing is exploited, and nothing stays on the machine.

1. The endpoint must be a domain member, up to date and enrolled. Use a test account that has only the rights needed for remote management. Do not make it a domain administrator.
2. Open one permitted remote session to the endpoint and run only `Write-Output 'VANTAGE-SIMULATION-REMOTE-ADMIN'`.
3. Close the session at once. Do not copy files, create services or tasks, change accounts or connect to the domain controller.
4. On the target, check Security event 4624 (the logon type depends on the method), the new processes and PowerShell event 4104 if it exists. Check account, source address and order of events.
5. Confirm that the events show the test account and the right source machine. Write down which fields would show you an unexpected session.
6. Save your evidence. Then remove the remote management rights, if you added them only for this exercise.
