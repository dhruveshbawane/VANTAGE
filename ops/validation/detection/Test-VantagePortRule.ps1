# Test for the rule "VANTAGE Multiple Destination Port Connections". Run on a Windows lab endpoint with Sysmon
# network events, in Windows PowerShell (powershell.exe), while port-test-listener.py runs on the target.
# Makes exactly one ordinary TCP connection to each of 12 fixed ports; the rule needs 8. Sends no data and changes nothing.
# Run it elevated, so that it can also check that Sysmon recorded the connections.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Target)
$ErrorActionPreference = 'Stop'
if ($Target -notmatch '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)\d{1,3}(\.\d{1,3}){0,2}$') { throw 'The target must be a private lab address.' }
if ((Get-Process -Id $PID).ProcessName -ne 'powershell') { throw 'Use powershell.exe, not pwsh.exe or ISE: the validation looks for that process name.' }
if (-not (Get-Service 'Sysmon*' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')) { throw 'Sysmon is not running, so no network events would be recorded.' }

$start = [DateTime]::UtcNow
$connected = 0
foreach ($port in 8081..8092) {
    $client = New-Object Net.Sockets.TcpClient
    try { if ($client.ConnectAsync($Target, $port).Wait(2000)) { $connected++ } } catch { } finally { $client.Close() }
}
Write-Output ("Start (UTC): {0:yyyy-MM-ddTHH:mm:ssZ}; connected ports: {1} of 12" -f $start, $connected)
if ($connected -lt 12) { Write-Warning 'Sysmon records only completed connections. Start the listener again and repeat the test.' }
Start-Sleep -Seconds 5
try {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 3; StartTime = $start.ToLocalTime().AddSeconds(-2) } -ErrorAction Stop
    $recorded = @($events | ForEach-Object { if ($_.ToXml() -match "<Data Name='DestinationPort'>(80(8[1-9]|9[0-2]))</Data>") { $Matches[1] } } | Select-Object -Unique).Count
} catch { $recorded = -1 }
if ($recorded -ge 8) { Write-Output "PASS: Sysmon recorded $recorded of 12 ports. Leave this machine on for 10 minutes." }
elseif ($recorded -ge 0) { Write-Output "FAILURE: Sysmon recorded only $recorded of 12 ports; the rule needs 8." }
else { Write-Output 'FAILURE: no Sysmon network events found. Run this in an elevated window, and check that Sysmon records network connections.' }
