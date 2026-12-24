# Test Add-VantageWebFolderTelemetry.ps1 with a stand-in for Sysmon. Proves nothing about the real Sysmon.
# usage: pwsh Test-SysmonWebFolder.ps1 REPOSITORY     (PowerShell 7 on Linux, in a container without network)
param([Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference = 'Stop'; $results = @()
function Check($name, $ok, $detail) { $script:results += [bool]$ok; "$(if ($ok) {'PASS'} else {'FAIL'}) $name$(if (-not $ok) {"  $detail"})" }
$work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N')); New-Item -ItemType Directory "$work/c", "$work/data" -Force | Out-Null
$null = New-PSDrive -Name C -PSProvider FileSystem -Root "$work/c" -Scope Global
$env:ProgramData = "$work/data"
# The stand-in remembers the loaded file, reports it like Sysmon, and refuses a file with the word BAD.
Set-Content "$work/Sysmon64" "#!/bin/sh`nif [ -z `"`$3`" ]; then echo `" - Config file:   `$(cat $work/used)`"; echo `" - Config hash:   SHA256=`$(cat $work/hash)`"; exit 0; fi`nif grep -q BAD `"`$3`" || [ -e $work/refuse -a `"`$(basename `$3)`" = sysmon-web-folder.xml ]; then echo refused; exit 1; fi`necho `"`$3`" > $work/used; sha256sum `"`$3`" | cut -c1-64 | tr a-f A-F > $work/hash; cp `"`$3`" $work/loaded"
& chmod +x "$work/Sysmon64"
function Get-CimInstance($Class) { switch ($Class) { 'Win32_ComputerSystem' { [pscustomobject]@{Manufacturer='VMware'} } 'Win32_OperatingSystem' { [pscustomobject]@{ProductType=1} } default { [pscustomobject]@{Name='Sysmon64'; State='Running'; PathName="`"$work/Sysmon64`""} } } }
function Get-WinEvent($FilterHashtable) { if ($global:records) { [pscustomobject]@{Message="File created: $global:probe"} } }
function Set-Content { param($LiteralPath, $Value) $global:probe = $LiteralPath; Microsoft.PowerShell.Management\Set-Content -LiteralPath $LiteralPath $Value }
function Start-Sleep { }
$code = (Get-Content -Raw "$Root/ops/campaign/endpoint/Add-VantageWebFolderTelemetry.ps1") -replace '(?m)^\$principal = .*$', '' -replace '(?m)^if \(-not \$principal.*$', ''
[IO.File]::WriteAllText("$work/run.ps1", $code)
$good = '<Sysmon schemaversion="4.50"><EventFiltering><RuleGroup name="" groupRelation="or"><FileCreate onmatch="include"><TargetFilename condition="end with">.exe</TargetFilename></FileCreate></RuleGroup><RuleGroup groupRelation="or"><FileCreate onmatch="exclude"><Image condition="is">x</Image></FileCreate></RuleGroup></EventFiltering></Sysmon>'
function Reset($Text) { [IO.File]::WriteAllText("$work/config.xml", $Text); & "$work/Sysmon64" -accepteula -c "$work/config.xml"; Remove-Item "$work/refuse", "$work/data/VANTAGE" -Recurse -Force -ErrorAction SilentlyContinue; $global:records = $true }
function Run([hashtable]$More = @{}) { try { $script:output = (& "$work/run.ps1" @More *>&1 | Out-String); $script:failure = '' } catch { $script:failure = "$_"; $script:output = '' } }
function Loaded { [xml](Get-Content -Raw "$work/loaded") }
Reset $good; Run; $now = Loaded
Check 'adds one line to the include list and loads it' ($output -match 'PASS: Sysmon now' -and @($now.SelectNodes('//FileCreate[@onmatch="include"]/TargetFilename')).Count -eq 2 -and $now.SelectSingleNode('//TargetFilename[@name="WebFolder"]').InnerText -eq 'C:\inetpub\' -and @($now.SelectNodes('//FileCreate[@onmatch="exclude"]/*')).Count -eq 1) "$failure $output"
Check 'leaves no test file or folder' (-not (Test-Path 'C:\inetpub'))
Run; Check 'a second run changes nothing' ($output -match 'already') "$failure $output"
Run @{Undo=$true}; Check '-Undo loads the earlier configuration' ($output -match 'PASS' -and (Get-Content -Raw "$work/loaded") -eq $good) "$failure"
Reset $good; New-Item "$work/refuse" | Out-Null; Run; Check 'a refused configuration is taken back' ($failure -match 'FAILURE' -and (Get-Content -Raw "$work/loaded") -eq $good) "$failure"
Reset $good; $global:records = $false; Run; Check 'without a recorded test file it is taken back' ($failure -match 'did not record' -and (Get-Content -Raw "$work/loaded") -eq $good) "$failure"
Reset $good; [IO.File]::AppendAllText("$work/config.xml", ' '); Run; Check 'a file that is not the running configuration is refused' ($failure -match 'hash differs' -and (Get-Content -Raw "$work/loaded") -eq $good) "$failure"
Reset ($good -replace 'onmatch="include"', 'onmatch="exclude"'); Run; Check 'a configuration without an include list stays as it is' ($failure -match 'Nothing changed') "$failure"
"$(@($results -eq $true).Count)/$($results.Count) passed"; if ($results -contains $false) { exit 1 }
