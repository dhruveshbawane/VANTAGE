# Exercise 1: PowerShell logging on Windows

**Goal:** check that PowerShell activity is recorded, and test the rule for encoded commands with a harmless command.

**Where:** only on a Windows endpoint of the lab. The test only prints a line of text.

1. Check that PowerShell Operational logging is on and that the agent is healthy in Fleet.
2. Run `Write-Output 'VANTAGE-SIMULATION-POWERSHELL-AUDIT'` in a normal PowerShell window. Check that the event arrives in the SIEM.
3. Run the encoded command. Decoded, it is only a `Write-Output` with a marker text:

   ```powershell
   powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFYAQQBOAFQAQQBHAEUALQBTAEkATQBVAEwAQQBUAEkATwBOAC0ARQBOAEMATwBEAEUARAAtAEMATwBNAE0AQQBOAEQAJwA=
   ```

4. Find event 4104 or the process event. Search for `host.name` and the marker text. Check user, process, parent process, command line and time.
5. Check that the rule for encoded commands raised an alert. Write down which fields were filled and which normal programs could cause the same alert.

Do not use any other encoded command in this exercise.
