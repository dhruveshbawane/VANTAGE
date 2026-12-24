# Test setup-win10.ps1 and Configure-VantageWindowsTelemetry.ps1 with stand-ins for Windows and Sysmon. Proves nothing about real Windows.
# usage: pwsh Test-Win10Setup.ps1 REPOSITORY     (PowerShell 7 on Linux, in a container without network)
param([Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference = 'Stop'; $results = @()
function Check($name, $ok, $detail) { $script:results += [bool]$ok; "$(if ($ok) {'PASS'} else {'FAIL'}) $name$(if (-not $ok) {"  $detail"})" }
foreach ($file in 'ops/campaign/endpoint/setup-win10.ps1', 'deployment/windows/Configure-VantageWindowsTelemetry.ps1', 'ops/validation/detection/Start-VantageHostTest.ps1') {
    $text = Get-Content -Raw "$Root/$file"; $errors = $null
    [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors); Check "$file has no syntax errors" ($errors.Count -eq 0) $errors
    Check "$file is plain ASCII" ($text -notmatch '[^\x00-\x7F]')
}
$rules = [xml](Get-Content -Raw "$Root/operator-package/windows/VANTAGE-Sysmon-Workstation.xml")
Check 'Sysmon rules: valid XML, network connections on, web folder in' ($rules.SelectSingleNode('//NetworkConnect[@onmatch="exclude"]') -and -not $rules.SelectSingleNode('//NetworkConnect').HasChildNodes -and $rules.SelectSingleNode('//TargetFilename[@name="WebFolder"]').InnerText -eq 'C:\inetpub\')

$work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N')); $env:WORK = $work
New-Item -ItemType Directory "$work/pkg/windows", "$work/data", "$work/bin" -Force | Out-Null
Copy-Item "$Root/operator-package/windows/VANTAGE-Sysmon-Workstation.xml" "$work/pkg/windows/"
Set-Content "$work/pkg/windows/Configure-VantageWindowsTelemetry.ps1" 'param($ExpectedHostName) if ($ExpectedHostName -cne "ENDPOINT-01") { throw "wrong name" }; if (Test-Path "$env:WORK/no-audit") { throw "auditpol failed" }; Set-Content "$env:WORK/audited" yes'
Set-Content "$work/pkg/campaign-setup.conf" 'SIEM="192.0.2.10"'
Set-Content "$work/pkg/setup-windows.ps1" 'x'
$env:ProgramData = "$work/data"; $env:COMPUTERNAME = 'ENDPOINT-01'; $env:SystemRoot = '/windows'
Set-Content "$work/bin/Sysmon64" "#!/bin/sh`nif [ -z `"`$3`" ]; then echo `" - Config file:   `$(cat $work/used)`"; echo `" - Config hash:   SHA256=`$(cat $work/hash)`"; exit 0; fi`ncase `"`$3`" in *workstation*) [ -e $work/refuse ] && { echo refused; exit 1; };; esac`necho `"`$3`" > $work/used; sha256sum `"`$3`" | cut -c1-64 | tr a-f A-F > $work/hash"
Set-Content "$work/bin/reg.exe" "#!/bin/sh`ntouch `"`$3`""
Set-Content "$work/bin/auditpol.exe" "#!/bin/sh`nexit 0"
Set-Content "$work/bin/powershell.exe" "#!/bin/sh`n[ -e $work/no-access ] && { echo broken; exit 1; }`necho `"`$@`" > $work/access; echo 'PASS: this machine is ready for the campaign.'"
& chmod +x "$work/bin/Sysmon64" "$work/bin/reg.exe" "$work/bin/auditpol.exe" "$work/bin/powershell.exe"
$env:PATH = "$work/bin:$env:PATH"
$global:build = 19045; $global:network = $true; $global:audit = $true; $global:named = 'ENDPOINT-01'
function Get-CimInstance($Class) { switch ($Class) { 'Win32_ComputerSystem' { [pscustomobject]@{Manufacturer='VMware, Inc.'} } 'Win32_OperatingSystem' { [pscustomobject]@{ProductType=1; BuildNumber="$global:build"} } default { [pscustomobject]@{Name='Sysmon64'; State='Running'; PathName="`"$work/bin/Sysmon64`""} } } }
function Get-Service($Name) { [pscustomobject]@{Status='Running'} }
function Start-Process { }
function Start-Sleep { }
function Get-WinEvent($FilterHashtable) { if ($FilterHashtable.Id -eq 4688 -and $global:audit) { [pscustomobject]@{Message='cmd.exe /c rem VANTAGE setup check'} }; if ($FilterHashtable.Id -eq 3 -and $global:network) { [pscustomobject]@{Message="ProcessId: $PID`n"} } }
# Left out of the copy that is tested: the check for administrator rights, the event log, and the real connection
$code = (Get-Content -Raw "$Root/ops/campaign/endpoint/setup-win10.ps1") -replace '(?m)^\$principal = .*$', '' -replace '(?m)^if \(-not \$principal.*$', '' -replace '(?m)^function Report\(.*$', 'function Report([int]$Id, [string]$Text, [string]$Kind) { Add-Content "$env:WORK/events" "$Id $Text"; return' `
    -replace '\$client\.ConnectAsync\([^)]*\)\.Wait\(5000\)', '$true' -replace '(?m)^    exit 1$', '    throw "setup ended with 1"' -replace '\\', '/'  -replace "'\^HKLM:/'", "'x'"
$code = $code -replace '/S\[', '\S[' -replace '\(\?im\)Config file:\[ /t\]\*\(/S\[\^/r/n\]\*\)', '(?im)Config file:[ \t]*(\S[^\r\n]*)' -replace '\(\?im\)Config file:\[ /t\]\*\(\\S\[\^/r/n\]\*\)', '(?im)Config file:[ \t]*(\S[^\r\n]*)' -replace '\[\^/r/n\]\*SHA256', '[^\r\n]*SHA256' -replace "'\^\(/w\+\)", "'^(\w+)" -replace '/x00', '\x00' -replace 'PID/b', 'PID\b'
[IO.File]::WriteAllText("$work/pkg/run.ps1", $code)
function Reset { Remove-Item "$work/data/*", "$work/refuse", "$work/no-audit", "$work/no-access", "$work/access", "$work/audited", "$work/events" -Recurse -Force -ErrorAction SilentlyContinue; Set-Content "$work/old.xml" '<Sysmon schemaversion="4.50"/>'; & "$work/bin/Sysmon64" -accepteula -c "$work/old.xml"; $global:build = 19045; $global:network = $global:audit = $true; $global:named = 'ENDPOINT-01' }
function Run([hashtable]$More = @{}) { $script:failure = ''; try { $script:output = (& "$work/pkg/run.ps1" -ExpectedHostName $global:named @More *>&1 | Out-String) } catch { $script:failure = "$_"; $script:output = '' } }
function Events { if (Test-Path "$work/events") { Get-Content -Raw "$work/events" } else { '' } }
function Used { (Get-Content -Raw "$work/used").Trim() }
Reset; Run
Check 'a complete run ends with PASS and leaves a report for the SIEM' ($output -match 'PASS: this Windows 10' -and (Events) -match 'PASS' -and (Used) -match 'workstation' -and (Test-Path "$work/audited") -and (Get-Content "$work/access") -match 'setup-windows.ps1') "$failure $output"
Check 'the permission to restart is not given' ((Get-Content "$work/access") -notmatch 'AllowRestart')
Check 'the earlier Sysmon rules are saved' ((Get-Content -Raw "$work/data/VANTAGE/sysmon-before-win10.xml") -match '4.50')
Run; Check 'a second run keeps the first backup' ($output -match 'PASS: this' -and (Get-Content -Raw "$work/data/VANTAGE/sysmon-before-win10.xml") -match '4.50') "$failure"
Run @{Undo=$true}; Check '-Undo loads the earlier rules' ($output -match 'PASS: the earlier state' -and (Used) -match 'before-win10' -and (Get-Content "$work/access") -match '-Remove') "$failure $output"
foreach ($name in 'ENDPOINT-02', 'endpoint-01', 'ENDPOINT-1') { foreach ($more in @{}, @{Undo=$true}) {
    Reset; $global:named = $name; Run $more; Check "wrong name $name is refused, nothing changed (undo: $($more.Count))" ($failure -match 'exact name' -and (Used) -match 'old.xml' -and -not (Test-Path "$work/audited") -and -not (Test-Path "$work/access") -and -not (Test-Path "$work/data/VANTAGE") -and -not (Events)) "$failure"
} }
Reset; $global:build = 26100; Run; Check 'Windows 11 is refused, nothing changed' ($failure -match 'Only for the Windows 10' -and (Used) -match 'old.xml' -and -not (Test-Path "$work/audited")) "$failure"
Reset; $global:audit = $false; Run; Check 'no event 4688: stops before Sysmon' ($failure -and (Events) -match 'FAILURE: Windows wrote no event 4688' -and (Used) -match 'old.xml') "$failure"
Reset; $global:network = $false; Run; Check 'no event 3: the earlier rules come back' ($failure -and (Events) -match 'FAILURE: Sysmon did not record' -and (Used) -match 'before-win10' -and -not (Test-Path "$work/access")) "$failure"
Reset; New-Item "$work/refuse" | Out-Null; Run; Check 'refused rules are reported' ((Events) -match 'Sysmon refused') "$failure"
Reset; New-Item "$work/no-access" | Out-Null; Run; Check 'a failed test access is reported, telemetry stays' ((Events) -match 'test access failed' -and (Used) -match 'workstation') "$failure"
"$(@($results -eq $true).Count)/$($results.Count) passed"; if ($results -contains $false) { exit 1 }
