# Scenario S20: start one harmless encoded PowerShell command and check that Sysmon recorded it. Windows PowerShell 5.1.
# Contract: docs/event-script-interface.md. The command only prints a line of text with this run's ID. Nothing is changed, so nothing must be removed.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-z0-9-]{4,60}$')][string]$RunId, [string[]]$Targets = @(), [switch]$Cleanup)
$ErrorActionPreference = 'Stop'
$scenario = 'S20'
if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'VMware') { throw 'Restricted to a VMware guest of the lab.' }
$started = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); $actions = 0

if (-not $Cleanup) {
    if (@(Get-Service 'Sysmon*' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running').Count -eq 0) { throw 'Sysmon is not running, so the event would not be recorded.' }
    $text = "VANTAGE-S20 $RunId"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Get-Date -UFormat '$text'"))
    $begin = (Get-Date).AddSeconds(-2)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $info.Arguments = "-NoProfile -NonInteractive -EncodedCommand $encoded"
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true; $info.RedirectStandardOutput = $true
    $child = [System.Diagnostics.Process]::Start($info)
    $output = $child.StandardOutput.ReadToEndAsync()
    if (-not $child.WaitForExit(60000)) { $child.Kill(); throw 'The encoded command did not end within 60 seconds.' }
    if ($child.ExitCode -ne 0 -or $output.Result.Trim() -ne $text) { throw "The encoded command ended with code $($child.ExitCode)." }
    $actions = 1
    Write-Output "Process $($child.Id) printed the expected text."

    # Sysmon event 1 of exactly this process, with the field that the rule searches.
    $record = $null
    for ($try = 0; $try -lt 15 -and -not $record; $try++) {
        $record = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $begin } -ErrorAction SilentlyContinue |
            Where-Object { $_.ToXml().Contains("-EncodedCommand $encoded") -and $_.ToXml() -match ">$($child.Id)<" } | Select-Object -First 1
        if (-not $record) { Start-Sleep -Seconds 2 }
    }
    if (-not $record) { throw 'The command ran, but Sysmon wrote no event 1 for it.' }
    Write-Output "Sysmon event 1, record $($record.RecordId), contains the command line."
}
Write-Output ('SCENARIO-RESULT ' + (@{ scenario = $scenario; run = $RunId; started = $started; ended = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); actions = $actions; cleanup = 'done' } | ConvertTo-Json -Compress))
