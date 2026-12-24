# Test Start-VantageDomainTest.ps1 and Start-VantageEndpointTest.ps1 with fake Windows commands. Proves nothing about real Windows.
# usage: pwsh Test-DetectionSession.ps1 FOLDER_WITH_THE_SCRIPTS     (PowerShell 7 on Linux, for example in a container without network)
param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference = 'Stop'
$global:results = @()
function Check($name, $ok, $detail) { $global:results += [bool]$ok; "$(if ($ok) {'PASS'} else {'FAIL'}) $name$(if (-not $ok) {"  $detail"})" }
$folder = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $folder | Out-Null
$env:COMPUTERNAME = 'LAB-PC'
foreach ($file in 'Start-VantageDomainTest.ps1', 'Start-VantageEndpointTest.ps1') {
    $text = Get-Content -Raw "$Source/$file"; $errors = $null
    [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors); Check "$file has no syntax errors" ($errors.Count -eq 0) $errors
    Check "$file is plain ASCII" ($text -notmatch '[^\x00-\x7F]')
    $text = $text -replace '(?m)^\$principal = .*$', '' -replace '(?m)^if \(-not \$principal.*$', '' -replace 'Start-Sleep -\w+ \d+', '' -replace '\[Console\]::KeyAvailable', '$true' -replace '\[Console\]::ReadKey\(\$true\)\.Key', "'Enter'"
    Set-Content "$folder/$file" $text
}
Set-Content "$folder/Test-VantagePortRule.ps1" 'param($Target) $global:log += "ports $Target"; "connected ports: 12 of 12"'

class FakeNative { static [bool] LogonUserW([string]$u, [string]$d, [string]$p, [int]$t, [int]$v, [ref]$k) { $global:log += "logon $u at $d"; $global:events += "4625 $u"; return $global:open } }
function Add-Type { [FakeNative] }
function Get-CimInstance($Class) { if ($Class -eq 'Win32_ComputerSystem') { [pscustomobject]@{Manufacturer=$global:maker; PartOfDomain=$global:joined; Domain='lab.example'} } else { [pscustomobject]@{ProductType=$global:type} } }
function Import-Module { }
function Get-ADDefaultDomainPasswordPolicy { [pscustomobject]@{LockoutThreshold=10} }
function Get-ADObject($Filter) { foreach ($o in @($global:objects)) { if ($Filter -match "'$([regex]::Escape($o))'") { $o } } }
function New-ADUser($Name, $SamAccountName, $AccountPassword, $Enabled) { $global:objects += $Name; $global:events += "4720 $Name"; $global:events += @(1..$global:kerberos | Where-Object { $global:kerberos } | ForEach-Object { "4771 $Name" }) }
function New-ADGroup($Name, $SamAccountName, $GroupScope) { $global:objects += $Name }
function Add-ADGroupMember($Identity, $Members) { if ($global:break) { throw 'directory error' }; $global:events += "4728 $Members" }
function Remove-ADObject { param([Parameter(ValueFromPipeline=$true)]$o, [switch]$Confirm) process { if (-not $global:stuck) { $global:objects = @($global:objects | Where-Object { $_ -ne $o }) } } }
function Get-LocalUser($Name) { if ($global:objects -contains $Name) { $Name } }
function New-LocalUser($Name, $Password, [switch]$Disabled) { $global:log += "create disabled=$Disabled"; $global:objects += $Name; $global:events += "4720 $Name"; [pscustomobject]@{SID=[pscustomobject]@{Value='SID-OF-TEST-ACCOUNT'}} }
function Add-LocalGroupMember($SID, $Member) { $global:log += "add $SID"; if ($global:break) { throw 'group error' }; $global:events += '4732 SID-OF-TEST-ACCOUNT' }
function Remove-LocalGroupMember($SID, $Member) { $global:log += "remove $SID" }
function Remove-LocalUser($Name) { $global:objects = @($global:objects | Where-Object { $_ -ne $Name }) }
function Get-WinEvent($FilterHashtable) { foreach ($e in $global:events) { $id, $who = $e -split ' ', 2; if ($id -eq $FilterHashtable.Id) { $x = [pscustomobject]@{Who=$who}; $x | Add-Member ScriptMethod ToXml { $this.Who } -PassThru } } }
function Reset([int]$Type) { $global:type = $Type; $global:maker = 'VMware'; $global:joined = $true; $global:objects = @(); $global:events = @(); $global:log = @(); $global:kerberos = 6; $global:break = $false; $global:stuck = $false; $global:open = $false }
function Run([scriptblock]$Call) { try { $global:output = (& $Call *>&1 | Out-String); $global:failure = '' } catch { $global:failure = "$_"; $global:output = '' } }
$account = 'VANTAGE-TEST-' + '000001'   # invented
$dc = { & "$folder/Start-VantageDomainTest.ps1" -ExpectedHostName LAB-PC }
$pc = { & "$folder/Start-VantageEndpointTest.ps1" -LinuxTarget 198.51.100.9 -DomainAccount $account }

Reset 2; Run $dc; Check 'domain: normal run passes and cleans up' ($output -match 'PASS: all expected' -and $objects.Count -eq 0) "$failure $output"
Check 'domain: shows the account name' ($output -match 'Test account for Windows 11: VANTAGE-TEST-\d{6}')
Reset 2; Run { & "$folder/Start-VantageDomainTest.ps1" -ExpectedHostName LAB-PC -WhatIf }; Check 'domain: preview changes nothing' ($objects.Count -eq 0 -and $events.Count -eq 0 -and $output -match 'Nothing changed') "$failure $output"
Reset 2; $global:kerberos = 4; Run $dc; Check 'domain: too few Kerberos failures is a FAILURE' ($failure -match 'FAILURE: only 4' -and $objects.Count -eq 0) $failure
Reset 2; $global:break = $true; Run $dc; Check 'domain: an error still cleans up' ($failure -match 'directory error' -and $objects.Count -eq 0) $failure
Reset 2; $global:stuck = $true; Run $dc; Check 'domain: leftover objects are named' ($failure -match 'remove these test objects by hand: VANTAGE') $failure
Reset 1; Run $dc; Check 'domain: refuses a workstation' ($failure -match 'Restricted') $failure
Reset 1; Run $pc; Check 'endpoint: normal run passes and cleans up' ($output -match 'PASS: local events' -and $objects.Count -eq 0) "$failure $output"
Check 'endpoint: one local and six domain logons, account disabled' (@($log -match '^logon VANTAGE-TEST-\d{6} at \.$').Count -eq 1 -and @($log -match "^logon $account at lab.example$").Count -eq 6 -and $log -contains 'create disabled=True') "$log"
Check 'endpoint: removed from Administrators again, port test ran' ($log -contains 'remove S-1-5-32-544' -and $log -contains 'ports 198.51.100.9') "$log"
Reset 1; Run { & "$folder/Start-VantageEndpointTest.ps1" -LinuxTarget 198.51.100.9 -DomainAccount $account -WhatIf }; Check 'endpoint: preview changes nothing' ($log.Count -eq 0 -and $output -match 'Nothing changed') "$log $failure"
Reset 1; Run { & "$folder/Start-VantageEndpointTest.ps1" -LinuxTarget 198.51.100.9 -DomainAccount Administrator }; Check 'endpoint: refuses a real account' ($failure -match 'real accounts are refused' -and $log.Count -eq 0) $failure
Reset 1; $global:break = $true; Run $pc; Check 'endpoint: an error still deletes the account' ($failure -match 'group error' -and $objects.Count -eq 0) $failure
Reset 1; $global:open = $true; Run $pc; Check 'endpoint: stops if a logon ever succeeds' ($failure -match 'Unexpected successful' -and $objects.Count -eq 0) $failure
Reset 1; $global:joined = $false; Run $pc; Check 'endpoint: refuses a machine outside the domain' ($failure -match 'not joined' -and $log.Count -eq 0) $failure
Reset 2; Run $pc; Check 'endpoint: refuses a domain controller' ($failure -match 'Restricted' -and $log.Count -eq 0) $failure
"$(@($results | Where-Object { $_ }).Count)/$($results.Count) passed"
if ($results -contains $false) { exit 1 }
