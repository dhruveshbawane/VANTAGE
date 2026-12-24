# Brings the Windows 10 lab machine to the monitoring standard of Windows 11. Run elevated in Windows PowerShell, best through setup-win10.cmd.
#   -ExpectedHostName NAME: the exact name of this machine. Required, also for -Undo. On any other machine the script stops and changes nothing.
#   -Undo: load the saved Sysmon rules, restore the saved audit policy and logging values, remove the test access
# 1. saves the present state   2. auditing with command lines, PowerShell script block and module logging
# 3. the Sysmon rules of Windows 11, proven with one own connection   4. the restricted test access of the campaign (setup-windows.ps1)
# Does not touch: Elastic Agent and its identity, Defender, firewall profiles, domain membership, users.
# The result is also written to the Application log (events 910 and 911), so that the SIEM shows it.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [switch]$Undo
)
$ErrorActionPreference = 'Stop'
if ($ExpectedHostName -cne $env:COMPUTERNAME) { throw '-ExpectedHostName must be the exact name of the Windows 10 lab machine, in the same upper and lower case. This machine has another name. Nothing changed.' }
$source = $PSScriptRoot
$folder = Join-Path $env:ProgramData 'VANTAGE'
$beforeXml, $beforeReg, $newXml = "$folder\sysmon-before-win10.xml", "$folder\sysmon-before-win10.reg", "$folder\vantage-sysmon-workstation.xml"

if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'VMware') { throw 'Restricted to a VMware guest of the lab.' }
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -ge 22000 -or [int]$os.BuildNumber -lt 10240) { throw 'Only for the Windows 10 workstation. Nothing changed.' }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated ("Run as administrator").' }
$conf = @{}; Get-Content "$source\campaign-setup.conf" | ForEach-Object { if ($_ -match '^(\w+)="([^"]+)"$') { $conf[$Matches[1]] = $Matches[2] } }

$script:done = @()
function Note([string]$Text) { $script:done += $Text; Write-Output $Text }
function Report([int]$Id, [string]$Text, [string]$Kind) {
    try {
        if (-not [Diagnostics.EventLog]::SourceExists('VANTAGE Windows 10 setup')) { [Diagnostics.EventLog]::CreateEventSource('VANTAGE Windows 10 setup', 'Application') }
        if ($Text.Length -gt 30000) { $Text = $Text.Substring(0, 30000) }
        [Diagnostics.EventLog]::WriteEntry('VANTAGE Windows 10 setup', $Text, $Kind, $Id)
    } catch { Write-Warning "event log: $($_.Exception.Message)" }
}
function Native([scriptblock]$Command) {
    # Windows PowerShell 5.1 turns text on 2> into an error; this keeps text and exit code instead.
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $text = & $Command 2>&1 | ForEach-Object { "$_" -replace '\x00', '' } | Out-String } finally { $ErrorActionPreference = $old }
    return $text
}
function Get-SysmonProgram {
    $service = Get-CimInstance Win32_Service | Where-Object { $_.Name -match '^Sysmon(64)?$' -and $_.State -eq 'Running' } | Select-Object -First 1
    if (-not $service) { throw 'Sysmon is not running.' }
    return $service.PathName.Trim('"')
}
function Set-SysmonRules([string]$File) {
    $text = Native { & $sysmon -accepteula -c $File }
    if ($LASTEXITCODE -ne 0) { throw "Sysmon refused $File (code $LASTEXITCODE): $text" }
}

if ($Undo) {
    $sysmon = Get-SysmonProgram; $open = @()
    if (Test-Path $beforeXml) { Set-SysmonRules $beforeXml; Note 'Sysmon: the earlier rules are loaded again.' }
    elseif (Test-Path $beforeReg) { $open += "Sysmon: the earlier file was not found. Import $beforeReg and restart Windows" }
    $audit = Get-ChildItem "$folder\audit-policy-*.csv" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 1
    if ($audit) { $null = Native { & auditpol.exe /restore "/file:$($audit.FullName)" }; if ($LASTEXITCODE -eq 0) { Note 'Audit policy: restored.' } else { $open += 'Audit policy: not restored' } }
    $values = Get-ChildItem "$folder\registry-before-*.json" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 1
    if ($values) {
        foreach ($v in @(Get-Content -Raw $values.FullName | ConvertFrom-Json | ForEach-Object { $_ })) {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(($v.Path -replace '^HKLM:\\', ''), $true)
            if ($key) { if ($v.Existed) { $key.SetValue($v.Name, $v.Value) } else { $key.DeleteValue($v.Name, $false) }; $key.Close() }
        }
        Note 'Logging values: restored.'
    }
    $text = Native { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$source\setup-windows.ps1" -Remove }
    if ($LASTEXITCODE -eq 0) { Note 'Test access: removed.' } else { $open += "Test access: $text" }
    Report 910 (($script:done + $open) -join "`r`n") 'Information'
    if ($open) { throw ($open -join '; ') }
    Write-Output 'PASS: the earlier state is back.'; return
}

try {
    New-Item -ItemType Directory $folder -Force | Out-Null
    # 1. Checks and present state. Nothing is changed before this part is complete.
    $sysmon = Get-SysmonProgram
    if (-not (Get-Service 'Elastic Agent' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')) { throw 'Elastic Agent is not running. Nothing changed.' }
    if (-not (Get-Service SysmonDrv -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')) { throw 'The driver SysmonDrv is not running. Nothing changed.' }
    $report = Native { & $sysmon -accepteula -c }
    $usedFile = if ($report -match '(?im)Config file:[ \t]*(\S[^\r\n]*)') { $Matches[1].Trim() } else { '' }
    $usedHash = if ($report -match '(?im)Config hash:[^\r\n]*SHA256=([0-9A-F]{64})') { $Matches[1] } else { '' }
    $wantedHash = (Get-FileHash "$source\windows\VANTAGE-Sysmon-Workstation.xml" -Algorithm SHA256).Hash
    if ($usedHash -ne $wantedHash -and -not (Test-Path $beforeReg)) {
        $null = Native { & reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters' $beforeReg /y }
        if ($LASTEXITCODE -ne 0) { throw 'The present Sysmon rules could not be saved. Nothing changed.' }
        $old = @($usedFile, "$source\windows\sysmonconfig-export.xml") | Where-Object { $_ -and (Test-Path -LiteralPath $_) -and (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash -eq $usedHash } | Select-Object -First 1
        if ($old) { Copy-Item -LiteralPath $old $beforeXml -Force; Note 'Saved: the present Sysmon rules as a file.' } else { Note 'Saved: the present Sysmon rules as a registry export (their file was not found).' }
    }
    Set-Content "$folder\win10-before-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt" ($report + (Native { & auditpol.exe /get /category:* }))

    # 2. Windows auditing and PowerShell logging: the same script as on Windows 11. It saves the earlier values itself.
    & "$source\windows\Configure-VantageWindowsTelemetry.ps1" -ExpectedHostName $ExpectedHostName | Out-Null
    # A domain policy could win over the local setting, so only an event counts.
    $start = (Get-Date).AddSeconds(-1); $seen = 0
    $child = Start-Process "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/c rem VANTAGE setup check' -WindowStyle Hidden -PassThru
    for ($i = 0; $i -lt 15 -and -not $seen; $i++) {
        Start-Sleep -Seconds 1
        $seen = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $start } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'VANTAGE setup check' }).Count
    }
    if (-not $seen) { throw 'Windows wrote no event 4688 with a command line, although it was switched on. Look for a domain policy that overrides it' }
    Note 'Auditing: logons, lockouts and process creation are on; a new process was recorded as event 4688 with its command line. PowerShell: script block and module logging are on.'

    # 3. Sysmon
    if ($usedHash -ne $wantedHash) {
        Copy-Item "$source\windows\VANTAGE-Sysmon-Workstation.xml" $newXml -Force
        Set-SysmonRules $newXml
    }
    $start = (Get-Date).AddSeconds(-2); $seen = 0
    $client = New-Object Net.Sockets.TcpClient
    try { $reached = $client.ConnectAsync($conf.SIEM, 8220).Wait(5000) } catch { $reached = $false } finally { $client.Close() }
    for ($i = 0; $i -lt 20 -and -not $seen; $i++) {
        Start-Sleep -Seconds 1
        $seen = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 3; StartTime = $start } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match "ProcessId: $PID\b" }).Count
    }
    if (-not $reached -or -not $seen) {
        if ($usedHash -ne $wantedHash -and (Test-Path $beforeXml)) { Set-SysmonRules $beforeXml }
        throw "Sysmon did not record an own network connection (Fleet Server reached: $reached). The earlier Sysmon rules are loaded again if their file was found"
    }
    Note "Sysmon: the workstation rules are loaded; an own network connection was recorded as event 3."
    Report 911 (Native { & $sysmon -accepteula -c }) 'Information'

    # 4. Test access: the same setup as on Windows 11, without the permission to restart
    $text = Native { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$source\setup-windows.ps1" }
    if ($LASTEXITCODE -ne 0 -or $text -notmatch 'PASS: this machine is ready') { throw "auditing and Sysmon are done, but the test access failed: $text" }
    Note 'Test access: ready. Only the SIEM can connect, and only to start the listed tests.'
    Report 910 (($script:done + 'PASS') -join "`r`n") 'Information'
    Write-Output 'PASS: this Windows 10 machine is set up. You can close this window.'
} catch {
    $problem = $_.Exception.Message
    Report 910 (($script:done + "FAILURE: $problem") -join "`r`n") 'Warning'
    Write-Warning "FAILURE: $problem"
    exit 1
}
