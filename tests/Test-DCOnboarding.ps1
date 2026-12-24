# Test Complete-VantageDCOnboarding.ps1 with fake Windows commands. Changes no real system and proves nothing about real Windows.
# usage: pwsh Test-DCOnboarding.ps1 FOLDER_WITH_THE_SCRIPT     (PowerShell 7 on Linux, for example in a container without network)
param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $root | Out-Null
$env:ProgramFiles = "$root/pf"; $env:ProgramData = "$root/pd"; $env:SystemRoot = "$root/win"; $env:COMPUTERNAME = 'LAB-DC'; $env:FAKE = $root
$global:root = $root; $global:results = @()
function Check($name, $ok, $detail) { $global:results += [bool]$ok; "$(if ($ok) {'PASS'} else {'FAIL'}) $name$(if (-not $ok) {"  $detail"})" }
function Script($path, $text) { New-Item -ItemType Directory (Split-Path $path) -Force | Out-Null; Set-Content $path $text -NoNewline; chmod +x $path }

$text = Get-Content -Raw "$Source/Complete-VantageDCOnboarding.ps1"
$errors = $null; [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors); Check 'no syntax errors' ($errors.Count -eq 0) $errors
$real = Get-Content -Raw "$Source/Configure-VantageDCTelemetry.ps1"
$names = [regex]::Matches($real, "(?m)^    '([^']+)'\s+= '(both|success)'") | ForEach-Object { "$($_.Groups[1].Value)=$($_.Groups[2].Value)" }
$checked = [regex]::Matches($text, "'([^']+)' = '(both|success)'") | ForEach-Object { "$($_.Groups[1].Value)=$($_.Groups[2].Value)" }
Check 'both scripts use the same 12 audit categories' ($names.Count -eq 12 -and -not (Compare-Object $names $checked)) "$names / $checked"
$text = $text -replace '(?m)^\$principal = .*$', '' -replace '(?m)^if \(-not \$principal.*$', '' -replace 'Start-Sleep -Seconds \d+', 'Start-Sleep -Milliseconds 5' -replace '\$env:SystemRoot\\System32\\cmd.exe', '$env:SystemRoot/cmd.exe'
$folder = "$root/pkg"

# State files: audit (on/off), gpo (a policy turns auditing off again), sysmon (installed), works (Sysmon records events), fleet
function Get-CimInstance($Class, $Filter) { switch ($Class) { Win32_ComputerSystem { [pscustomobject]@{Manufacturer='VMware'} } Win32_OperatingSystem { [pscustomobject]@{ProductType=2} } Win32_SystemDriver { if (Test-Path "$root/driver") { [pscustomobject]@{Name='SysmonDrv'; State='Running'} } } } }
function Get-Service($Name) { if ($Name -eq 'Elastic Agent') { [pscustomobject]@{Name=$Name; Status=$(if (Test-Path "$root/stopped") { 'Stopped' } else { 'Running' })} } elseif (Test-Path "$root/sysmon") { [pscustomobject]@{Name='Sysmon64'; Status='Running'} } }
function Import-Module { if (Test-Path "$root/nomodule") { throw 'no ActiveDirectory module' } }
function Restart-Service { Add-Content "$root/log" 'restart agent' }
function Get-AuthenticodeSignature { [pscustomobject]@{Status=$global:signature; SignerCertificate=[pscustomobject]@{Subject='CN=Microsoft Windows Publisher, O=Microsoft Corporation, C=US'}} }
function Get-ItemProperty($Path, $Name) { [pscustomobject]@{ $Name = $(if (Test-Path "$root/audit") { 1 } else { 0 }) } }
function auditpol.exe {
    'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting'
    foreach ($n in $names) { "LAB-DC,System,$($n.Split('=')[0]),{0},$(if (Test-Path "$root/audit") { 'Success and Failure' } else { 'No Auditing' })," }
}
function gpupdate.exe { Add-Content "$root/log" 'gpupdate'; if (Test-Path "$root/gpo") { Remove-Item "$root/audit" } }
function Get-WinEvent($FilterHashtable) {
    $on = if ($FilterHashtable.Id -eq 4688) { (Test-Path "$root/audit") -and -not (Test-Path "$root/noevents") } else { (Test-Path "$root/sysmon") -and (Test-Path "$root/works") }
    if ($on) { $o = [pscustomobject]@{}; $o | Add-Member ScriptMethod ToXml { (Get-Content "$root/commands" -Raw) } -PassThru }
}
$sysmonFake = @'
#!/bin/sh
echo "banner" >&2
case "$*" in
  *-s) [ -f $FAKE/noschema ] || echo '<manifest schemaversion="4.99" binaryversion="1.0">' ;;
  *-i*) for last; do :; done; echo "sysmon install" >> $FAKE/log; cp "$last" $FAKE/config.xml; [ -f $FAKE/broken ] && exit 5; touch $FAKE/sysmon ;;
  *-u*) echo "sysmon remove" >> $FAKE/log; rm -f $FAKE/sysmon ;;
esac
'@
function Reset([string[]]$State = @(), [string]$Signature = 'Valid') {
    Get-ChildItem $root | Remove-Item -Recurse -Force; $global:signature = $Signature
    Script "$root/pf/Elastic/Agent/elastic-agent.exe" "#!/bin/sh`necho noise >&2`nprintf '{`"state`":2,`"FleetState`":%s}' `$([ -f `$FAKE/offline ] && echo 6 || echo 2)"
    Script "$root/win/cmd.exe" "#!/bin/sh`necho `"`$*`" >> `$FAKE/commands"
    Script "$folder/Sysmon64.exe" $sysmonFake; Script "$folder/Complete.ps1" $text
    Copy-Item "$Source/VANTAGE-Sysmon-DC.xml.template" $folder
    Set-Content "$folder/Configure-VantageDCTelemetry.ps1" 'param($ExpectedHostName, $UndoStamp) if ($UndoStamp) { Add-Content "$env:FAKE/log" "undo $UndoStamp"; Remove-Item "$env:FAKE/audit" -ErrorAction SilentlyContinue } else { Add-Content "$env:FAKE/log" configure; New-Item -ItemType Directory "$env:ProgramData/VANTAGE" -Force | Out-Null; Set-Content "$env:ProgramData/VANTAGE/audit-policy-20260101-000000.csv" x; Set-Content "$env:FAKE/audit" 1 }'
    Set-Content "$folder/Test-VantageDCRules.ps1" 'param($ExpectedHostName) Add-Content "$env:FAKE/log" "rule test"; if (Test-Path "$env:FAKE/testfails") { throw "Windows did not write all expected events" }'
    Get-ChildItem $folder -File | Where-Object Name -ne 'Complete.ps1' | ForEach-Object { "$((Get-FileHash $_).Hash.ToLower())  $($_.Name)" } | Set-Content "$folder/SHA256SUMS"
    foreach ($f in $State) { Set-Content "$root/$f" 1 }
}
function Run([string]$Stage = 'All', [switch]$WhatIf) {
    $global:output = (& { try { & "$folder/Complete.ps1" -ExpectedHostName 'LAB-DC' -Stage $Stage -WhatIf:$WhatIf } catch { "THROWN: $($_.Exception.Message)" } } *>&1 | Out-String)
    $global:log = @(if (Test-Path "$root/log") { Get-Content "$root/log" }) -join ', '
}

Reset 'works'; Run
Check 'full run in the right order' ($output -match 'SUCCESS' -and $log -eq 'configure, gpupdate, sysmon install, restart agent, rule test') "$log $output"
Check 'template gets the schema version of the program' ((Get-Content "$root/config.xml" -Raw) -match '<Sysmon schemaversion="4.99">') (Get-Content "$root/config.xml" -Raw)
Reset 'works'; Run -WhatIf; Check '-WhatIf changes nothing' ($output -match 'All checks passed' -and $log -eq '') "$log $output"
Reset 'works', 'gpo'; Run; Check 'a group policy that turns auditing off: undone, stopped before Sysmon' ($output -match 'FAILURE in stage Telemetry' -and $output -match 'THROWN: Auditing did not stay on' -and $log -eq 'configure, gpupdate, undo 20260101-000000') "$log $output"
Reset 'works', 'noevents'; Run; Check 'no process events: undone, stopped before Sysmon' ($output -match 'THROWN: .*no 4688' -and $log -match 'undo' -and $log -notmatch 'sysmon') "$log $output"
Reset 'works', 'audit'; Run; Check 'existing auditing is left alone' ($output -match 'already configured' -and $log -eq 'sysmon install, restart agent, rule test') "$log $output"
Reset 'works', 'sysmon'; Run; Check 'an existing Sysmon service is not changed' ($output -match 'already installed: service Sysmon64' -and $log -eq 'configure, gpupdate, rule test') "$log $output"
Reset 'works', 'driver'; Run; Check 'an existing Sysmon driver is not changed' ($output -match 'already installed: driver SysmonDrv' -and $log -notmatch 'sysmon') "$log $output"
Reset; Run; Check 'Sysmon without events is removed again' ($output -match 'THROWN: Sysmon did not record' -and $log -eq 'configure, gpupdate, sysmon install, sysmon remove') "$log $output"
Reset 'works', 'broken'; Run; Check 'a failed Sysmon installation is cleaned up' ($output -match 'exit code 5' -and $log -match 'sysmon remove' -and $log -notmatch 'rule test') "$log $output"
Reset 'works'; Run 'Sysmon'; Check 'Sysmon stage needs auditing first' ($output -match 'THROWN: Auditing is not complete' -and $log -eq '') "$log $output"
Reset 'works', 'audit' 'HashMismatch'; Run; Check 'a bad signature is refused' ($output -match 'no valid Microsoft signature' -and $log -eq '') "$log $output"
foreach ($file in 'Sysmon64.exe', 'Configure-VantageDCTelemetry.ps1', 'Test-VantageDCRules.ps1', 'VANTAGE-Sysmon-DC.xml.template') {
    Reset 'works'; Add-Content "$folder/$file" ' '; Run; Check "changed file is refused: $file" ($output -match 'does not match SHA256SUMS; nothing changed' -and $log -eq '') "$log $output"
    Reset 'works'; Remove-Item "$folder/$file"; Run; Check "missing file is refused: $file" ($output -match 'is missing from the install folder; nothing changed' -and $log -eq '') "$log $output"
}
Reset 'works', 'testfails'; Run; Check 'a failed rule test is reported as FAILURE' ($output -match 'FAILURE in stage Test' -and $output -notmatch 'SUCCESS' -and $log -notmatch 'undo|remove') "$log $output"
Reset 'works', 'noschema'; Run; Check 'schema version has a fallback' ($output -match 'SUCCESS' -and (Get-Content "$root/config.xml" -Raw) -match 'schemaversion="4.90"') $output
Reset 'works', 'stopped'; Run; Check 'a stopped Elastic Agent is refused before any change' ($output -match 'THROWN: The Elastic Agent service is not running; nothing changed' -and $log -eq '') "$log $output"
Reset 'works', 'nomodule'; Run; Check 'a missing ActiveDirectory module is refused before any change' ($output -match 'THROWN: no ActiveDirectory' -and $log -eq '') "$log $output"
Reset 'works', 'offline'; Run; Check 'the rule test waits for a healthy agent' ($output -match 'THROWN: Elastic Agent was not healthy' -and $log -notmatch 'rule test') "$log $output"
Reset 'works', 'audit', 'sysmon'; Run 'Test' -WhatIf; Check 'resume preview changes nothing' ($output -match 'All checks passed' -and $log -eq '') "$log $output"
Reset 'works', 'audit', 'sysmon'; Run 'Test'; Check 'resume with -Stage Test runs only the rule test' ($output -match 'SUCCESS: finished stages Test' -and $log -eq 'rule test') "$log $output"
Reset 'works'; Run 'Telemetry'; Check 'one stage only' ($output -match 'SUCCESS' -and $log -eq 'configure, gpupdate') "$log $output"
Remove-Item $root -Recurse -Force
"$(@($results | Where-Object { $_ }).Count)/$($results.Count) passed"
if ($results -contains $false) { exit 1 }
