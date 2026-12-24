# Test Install-VantageIISLab.ps1 and Start-VantageHostTest.ps1 with fake Windows commands. Proves nothing about real Windows.
# usage: pwsh Test-WebLabScripts.ps1 FOLDER_WITH_THE_SCRIPTS     (PowerShell 7 on Linux, for example in a container without network)
param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference = 'Stop'
$global:results = @()
function Check($name, $ok, $detail) { $global:results += [bool]$ok; "$(if ($ok) {'PASS'} else {'FAIL'}) $name$(if (-not $ok) {"  $detail"})" }
$folder = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $folder | Out-Null
$env:COMPUTERNAME = 'LAB-PC'; $env:ProgramData = "$folder/data"; $env:SystemRoot = "$folder/windows"
foreach ($file in 'Install-VantageIISLab.ps1', 'Start-VantageHostTest.ps1') {
    $text = Get-Content -Raw "$Source/$file"; $errors = $null
    [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors); Check "$file has no syntax errors" ($errors.Count -eq 0) $errors
    Check "$file is plain ASCII" ($text -notmatch '[^\x00-\x7F]')
    $text = $text -replace '(?m)^\$principal = .*$', '' -replace '(?m)^if \(-not \$principal.*$', '' -replace 'Start-Sleep -\w+ \d+', '' -replace '"C:\\inetpub\\\$site"', "'$folder/site'" -replace '(?m)^\$appcmd = .*$', '$appcmd = "appcmd"' -replace '(?m)^\s+try \{ if \(\$client.*$', '    if ($global:smb) { $connected++ }'
    Set-Content "$folder/$file" $text
}
function Get-CimInstance($Class) { if ($Class -eq 'Win32_ComputerSystem') { [pscustomobject]@{Manufacturer=$global:maker} } else { [pscustomobject]@{ProductType=$global:type} } }
function Get-Service($Name) { if ($Name -like 'Sysmon*') { [pscustomobject]@{Status='Running'} } elseif ($global:iis) { [pscustomobject]@{Status='Running'} } }
function Start-Service { }
function Get-WindowsOptionalFeature([switch]$Online, $FeatureName) { [pscustomobject]@{State=$(if ($global:enabled -contains $FeatureName) {'Enabled'} else {'Disabled'})} }
function Enable-WindowsOptionalFeature([switch]$Online, $FeatureName, [switch]$All, [switch]$NoRestart) { $global:log += "features added with $(@($global:rules).Count) firewall rules"; $global:enabled += $FeatureName; $global:iis = $true; [pscustomobject]@{RestartNeeded=$false} }
function Disable-WindowsOptionalFeature([switch]$Online, $FeatureName, [switch]$NoRestart) { $global:enabled = @($global:enabled | Where-Object { $FeatureName -notcontains $_ }); $global:iis = $global:pending }
function Get-HotFix { [pscustomobject]@{HotFixID='KB0'; InstalledOn=$global:patched} }
function Get-ItemProperty { [pscustomobject]@{UBR=1} }
function New-NetFirewallRule($DisplayName, $Direction, $Action, $Protocol, $LocalPort, $RemoteAddress) { $global:rules += [pscustomobject]@{DisplayName=$DisplayName; Enabled='True'; Action=$Action; Protocol=$Protocol; Port=$LocalPort; Remote=$RemoteAddress} }
function Get-NetFirewallRule($DisplayName) { $global:rules | Where-Object { $DisplayName -contains $_.DisplayName } }
function Remove-NetFirewallRule { param([Parameter(ValueFromPipeline=$true)]$r) process { $global:rules = @($global:rules | Where-Object { $_ -ne $r }) } }
function Get-NetFirewallProfile { [pscustomobject]@{Enabled=$global:firewall} }
function appcmd { $line = "$args"; $global:log += "appcmd $line"; $global:LASTEXITCODE = $(if ($line -eq 'list site detection-test') { 1 } else { 0 }) }
function icacls.exe { }
function Invoke-WebRequest { [pscustomobject]@{Content=$global:answer} }
function schtasks.exe { $line = "$args"; $global:log += $line; $global:LASTEXITCODE = 0
    if ($line -match '/Create') { if ($line -match '/SD' -and $global:dateFormat) { $global:LASTEXITCODE = 1 } else { $global:task = $true } }
    elseif ($line -match '/Delete') { if (-not $global:stuck) { $global:task = $false } } elseif (-not $global:task) { $global:LASTEXITCODE = 1 } }
function powershell.exe { $global:log += "$args" }
function Get-MpPreference { [pscustomobject]@{ExclusionPath=$global:excluded} }
function Reset { $global:type = 1; $global:maker = 'VMware'; $global:iis = $false; $global:enabled = @(); $global:rules = @(); $global:log = @(); $global:patched = [DateTime]'2026-12-10'; $global:firewall = 'True'; $global:pending = $false
    $global:answer = 'detection-test sample '; $global:task = $false; $global:stuck = $false; $global:excluded = @(); $global:smb = $true; $global:dateFormat = $false; Remove-Item "$folder/data", "$folder/site" -Recurse -Force -ErrorAction SilentlyContinue }
function Run([scriptblock]$Call) { $global:failure = ''; $global:output = ''; try { $global:output = (& $Call *>&1 | Out-String) } catch { $global:failure = "$_" } }
$net = '10.0' + '.0'   # invented
$install = { & "$folder/Install-VantageIISLab.ps1" -SiemAddress "$net.10" }
$away = { & "$folder/Install-VantageIISLab.ps1" -Remove }
$hostTest = { & "$folder/Start-VantageHostTest.ps1" -SmbTargets "$net.1", "$net.2", "$net.3" }

Reset; Run $install; Check 'IIS: normal run passes' ($output -match 'PASS: the test site is ready') "$failure $output"
Check 'IIS: all four firewall rules exist before the features' ($log -contains 'features added with 4 firewall rules') "$log"
$v4 = @($rules | Where-Object { $_.Action -eq 'Block' -and "$($_.Remote)" -match '0\.0\.0\.0' }).Remote
Check 'IIS: everything around the SIEM address is blocked' ("$v4" -eq "0.0.0.0-$net.9 $net.11-255.255.255.255") "$v4"
Check 'IIS: IPv6 and UDP 443 are blocked' (@($rules | Where-Object { "$($_.Remote)" -match 'fe80' }).Count -eq 1 -and @($rules | Where-Object { $_.Protocol -eq 'UDP' -and $_.Action -eq 'Block' }).Count -eq 1)
Check 'IIS: the only allow rule names the SIEM' ("$(@($rules | Where-Object Action -eq 'Allow').Remote)" -eq "$net.10")
Check 'IIS: the default website is stopped' ($log -contains 'appcmd stop site Default Web Site') "$log"
Run $away; Check 'remove: features, site and firewall rules are gone' ($output -match 'PASS: test site' -and $enabled.Count -eq 0 -and $rules.Count -eq 0 -and -not (Test-Path "$folder/site")) "$failure $output"
Reset; Run $install; $global:pending = $true; Run $away; Check 'remove: firewall rules stay until IIS is gone' ($output -match 'Restart Windows' -and $rules.Count -eq 4) "$failure $output"
$global:iis = $false; $global:pending = $false; Run $away; Check 'remove: the second run finishes' ($output -match 'PASS' -and $rules.Count -eq 0) "$failure $output"
Reset; Run $away; Check 'remove: refuses without saved state' ($failure -match 'No saved state') $failure
Reset; Run { & "$folder/Install-VantageIISLab.ps1" -SiemAddress "$net.10" -WhatIf }; Check 'IIS: preview changes nothing' ($output -match 'Nothing changed' -and $rules.Count -eq 0 -and $enabled.Count -eq 0) "$failure $output"
Reset; $global:firewall = 'False'; Run $install; Check 'IIS: no installation while the firewall is off' ($failure -match 'IIS was not installed' -and $enabled.Count -eq 0) $failure
Reset; $global:iis = $true; Run $install; Check 'IIS: leaves a foreign IIS alone' ($failure -match 'not installed by this script' -and $rules.Count -eq 0) $failure
Reset; $global:patched = [DateTime]'2026-11-11'; Run $install; Check 'IIS: warns about missing updates' ($output -match 'updates seem to be missing') "$failure"
Reset; $global:type = 2; Run $install; Check 'IIS: refuses a domain controller' ($failure -match 'Restricted') $failure
Reset; Run { & "$folder/Install-VantageIISLab.ps1" -SiemAddress 8.8.8.8 }; Check 'IIS: refuses a public address' ($failure -match 'private address') $failure
Reset; $global:answer = 'other'; Run $install; Check 'IIS: a dead site is a FAILURE' ($failure -match 'does not answer') $failure
Reset; Run $hostTest; Check 'host: normal run passes and cleans up' ($output -match 'PASS: all three' -and -not $task) "$failure $output"
Check 'host: the exclusion command can never run' (@($log -match '^-NoProfile -Command if \(\$false\) \{ Add-MpPreference').Count -eq 1) "$log"
Reset; $global:dateFormat = $true; Run $hostTest; Check 'host: works with other date formats' ($output -match 'PASS: all three') "$failure $output"
Reset; $global:stuck = $true; Run $hostTest; Check 'host: a leftover task is a FAILURE' ($failure -match 'cleanup is not complete') $failure
Reset; $global:smb = $false; Run $hostTest; Check 'host: missing connections are a FAILURE' ($failure -match 'not every test action') $failure
Reset; $global:task = $true; Run $hostTest; Check 'host: does not touch an existing task' ($failure -match 'already exists' -and $task) $failure
Reset; Run { & "$folder/Start-VantageHostTest.ps1" -SmbTargets "$net.1", "$net.2", "$net.3" -WhatIf }; Check 'host: preview changes nothing' ($output -match 'Nothing changed' -and -not $task) "$failure $output"
"$(@($results | Where-Object { $_ }).Count)/$($results.Count) passed"
if ($results -contains $false) { exit 1 }
