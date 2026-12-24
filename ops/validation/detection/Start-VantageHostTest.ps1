# Harmless host tests for the scheduled task, Defender and SMB rules. Run elevated in Windows PowerShell on a lab workstation.
# 1. creates one scheduled task that never runs and points to a file that does not exist, then deletes it
# 2. starts PowerShell with the TEXT of a Defender exclusion command inside "if ($false)": the command never runs
# 3. opens one TCP connection to port 445 of three lab machines and closes it: no logon, no data
[CmdletBinding(SupportsShouldProcess = $true)]
param([Parameter(Mandatory=$true)][string[]]$SmbTargets)
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'VMware' -or (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) { throw 'Restricted to a lab workstation running as a VMware guest.' }
if ($SmbTargets.Count -lt 3) { throw 'The SMB rule needs three targets.' }
foreach ($target in $SmbTargets) { if ($target -notmatch '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)\d{1,3}(\.\d{1,3}){0,2}$') { throw 'Targets must be private lab addresses.' } }
$task = 'detection-test'
$ErrorActionPreference = 'Continue'   # Windows PowerShell 5.1 ends the script otherwise when a program writes to 2>, here the wanted answer "no such task"
& schtasks.exe /Query /TN $task 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { throw "A scheduled task named $task already exists; nothing changed." }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Create and delete one task, start one harmless PowerShell process, open three connections')) { Write-Output 'All checks passed. Nothing changed.'; return }

Write-Output ('Start (UTC): {0:yyyy-MM-ddTHH:mm:ssZ}' -f [DateTime]::UtcNow)
& schtasks.exe /Create /TN $task /TR 'C:\ProgramData\detection-test\nothing.cmd' /SC ONCE /ST 23:59 /SD 01/01/2099 /F 2>$null | Out-Null
$created = $LASTEXITCODE -eq 0
if (-not $created) { & schtasks.exe /Create /TN $task /TR 'C:\ProgramData\detection-test\nothing.cmd' /SC ONCE /ST 23:59 /F 2>$null | Out-Null; $created = $LASTEXITCODE -eq 0 }   # date format of other languages
& schtasks.exe /Delete /TN $task /F 2>$null | Out-Null
& schtasks.exe /Query /TN $task 2>$null | Out-Null
$gone = $LASTEXITCODE -ne 0
Write-Output "scheduled task created: $created, deleted: $gone"

& powershell.exe -NoProfile -Command "if (`$false) { Add-MpPreference -ExclusionPath 'C:\detection-test' }"
$excluded = $false
try { $excluded = @((Get-MpPreference).ExclusionPath) -contains 'C:\detection-test' } catch { }
Write-Output "Defender exclusion exists: $excluded (must be False)"

$connected = 0
foreach ($target in $SmbTargets) {
    $client = New-Object Net.Sockets.TcpClient
    try { if ($client.ConnectAsync($target, 445).Wait(3000)) { $connected++ } } catch { } finally { $client.Close() }
}
Write-Output "SMB connections: $connected of $($SmbTargets.Count)"
if (-not $gone -or $excluded) { throw 'FAILURE: cleanup is not complete; see the lines above.' }
if (-not $created -or $connected -lt 3) { throw 'FAILURE: not every test action worked; see the lines above.' }
Write-Output 'PASS: all three host tests are done and cleaned up.'
