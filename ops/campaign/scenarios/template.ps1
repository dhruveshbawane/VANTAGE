# Template for a Windows scenario. Copy it to S20.ps1 or S21.ps1 and replace the part between the lines. Windows PowerShell 5.1, plain ASCII.
# Contract: docs/event-script-interface.md. Real, harmless activity only. Never writes to Elastic, never touches objects that it did not create.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-z0-9-]{4,60}$')][string]$RunId, [string[]]$Targets = @(), [switch]$Cleanup)
$ErrorActionPreference = 'Stop'
$scenario = 'S00'                       # the number of the scenario
if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'VMware') { throw 'Restricted to a VMware guest of the lab.' }
$started = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); $actions = 0

function Remove-TestObjects {
    # Delete only objects with the fixed test names. Must also work if nothing exists. Then check that nothing is left.
    return $true
}
try {
    if (-not $Cleanup) {
        # ---- the activity, for example: ----
        # & powershell.exe -NoProfile -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Get-Date')))
        # $actions++
        # Afterwards check in the local event log that Windows wrote the expected event, and throw if not.
        # ------------------------------------
    }
}
finally { $clean = Remove-TestObjects }
$state = if ($clean) { 'done' } else { 'open' }
Write-Output ('SCENARIO-RESULT ' + (@{ scenario = $scenario; run = $RunId; started = $started; ended = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); actions = $actions; cleanup = $state } | ConvertTo-Json -Compress))
if (-not $clean) { exit 1 }
