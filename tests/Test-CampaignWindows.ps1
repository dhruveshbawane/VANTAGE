# Test the Windows side of ops/campaign: dispatch.ps1 and worker.ps1 really run; Windows commands are fakes. Proves nothing about real Windows.
# usage: pwsh Test-CampaignWindows.ps1 REPOSITORY     (PowerShell 7 on Linux, in a container without network)
param([Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference = 'Stop'
$global:results = @()
function Check($name, $ok, $detail) { $global:results += [bool]$ok; "$(if ($ok) {'PASS'} else {'FAIL'}) $name$(if (-not $ok) {"  $detail"})" }
$source = "$Root/ops/campaign/endpoint"
$work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$base = "$work/base"; New-Item -ItemType Directory "$base/tests", "$base/jobs", "$base/inbox", "$work/bin" -Force | Out-Null
foreach ($file in 'dispatch.ps1', 'worker.ps1', 'setup-windows.ps1') {
    $text = Get-Content -Raw "$source/$file"; $errors = $null
    [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors); Check "$file has no syntax errors" ($errors.Count -eq 0) $errors
    Check "$file is plain ASCII" ($text -notmatch '[^\x00-\x7F]')
}
Copy-Item "$source/dispatch.ps1" $base
'{"siem":"192.0.2.10","allow_restart":true}' | Set-Content "$base/settings.json"

# Fakes: Windows commands in a file that the worker loads, "powershell.exe" and "schtasks.exe" as small programs.
Set-Content "$work/fakes.ps1" @'
function Get-CimInstance($Class, $Filter) {
    if ($Class -eq 'Win32_Service') { if (Test-Path "$env:WORK/service") { [pscustomobject]@{Name='VANTAGE Validation Service'; PathName=(Get-Content -Raw "$env:WORK/service").Trim()} }; return }
    if ($Class -eq 'SoftwareLicensingProduct') { if (Test-Path "$env:WORK/licensed") { [pscustomobject]@{LicenseStatus=1} }; return }
    [pscustomobject]@{ProductType=[int](Get-Content "$env:WORK/type"); LastBootUpTime=(Get-Date).AddMinutes(-42)}
}
function Get-Service($Name) { if ("$Name" -match 'Sysmon|Elastic') { [pscustomobject]@{Status='Running'} } }
function Import-Module { }
function Invoke-CimMethod($InputObject, $MethodName) { if ($MethodName -eq 'Delete') { Remove-Item "$env:WORK/service" } }
function Objects { @(Get-Content "$env:WORK/objects" -ErrorAction SilentlyContinue | Where-Object { $_ }) }
function Drop($Name) { Set-Content "$env:WORK/objects" @(Objects | Where-Object { $_ -ne $Name }) }
function Get-ADObject($Filter, $Properties) { Objects | ForEach-Object { [pscustomobject]@{SamAccountName=$_} } }
function Remove-ADObject($Item, [switch]$Confirm) { Drop $Item.SamAccountName }
function Get-LocalUser { Objects | ForEach-Object { [pscustomobject]@{Name=$_} } }
function Remove-LocalUser($Name) { Drop $Name }
function Get-ScheduledTask { }
function Get-MpPreference { [pscustomobject]@{ExclusionPath=@()} }
function Get-NetFirewallRule { }
'@
"$('. "' + "$work/fakes.ps1" + '"')`n" + (Get-Content -Raw "$source/worker.ps1") -replace '\$base = \$PSScriptRoot', "`$base = '$base'" | Set-Content "$base/worker.ps1"
Set-Content "$work/bin/powershell.exe" "#!/bin/sh`nn=0; for a in `"`$@`"; do case `"`$a`" in -ExecutionPolicy) shift;; esac; done`nwhile [ `"`$1`" != -File ]; do shift; done; shift; f=`$(echo `"`$1`" | tr -d '`"'); exec pwsh -NoProfile -File `"`$f`""
Set-Content "$work/bin/schtasks.exe" "#!/bin/sh`n[ -e $work/no-task ] && exit 1`nsetsid pwsh -NoProfile -File $base/worker.ps1 >$work/worker.out 2>&1 &`nexit 0"
Set-Content "$work/bin/shutdown.exe" "#!/bin/sh`necho `"`$@`" > $work/shutdown"
& chmod +x "$work/bin/powershell.exe" "$work/bin/schtasks.exe" "$work/bin/shutdown.exe"
$env:PATH = "$work/bin:$env:PATH"; $env:WORK = $work; $env:COMPUTERNAME = 'LAB-PC'; $env:ProgramData = "$work/programdata"
# Fake test scripts: they print what they were given.
Set-Content "$base/tests/Start-VantageDomainTest.ps1" 'param($ExpectedHostName, $Number, $ReleaseFile) "Test account for Windows 11: X-$Number on $ExpectedHostName"; for ($i = 0; $i -lt 100 -and -not (Test-Path $ReleaseFile); $i++) { Start-Sleep -Milliseconds 200 }; Write-Warning "a warning"; "PASS: all expected"'
Set-Content "$base/tests/Start-VantageEndpointTest.ps1" 'param($LinuxTarget, $DomainAccount) "$LinuxTarget $DomainAccount"; throw "FAILURE: invented"'
Set-Content "$base/tests/Start-VantageHostTest.ps1" 'param([string[]]$SmbTargets) "targets $($SmbTargets.Count): $($SmbTargets -join "+")"; "PASS"'
New-Item -ItemType Directory "$base/scenarios" | Out-Null
Set-Content "$base/scenarios/S20.ps1" 'param([string]$RunId, [string[]]$Targets, [switch]$Cleanup) "run=$RunId targets=$($Targets.Count) cleanup=$Cleanup"'
Set-Content "$base/tests/Install-VantageIISLab.ps1" '[CmdletBinding(SupportsShouldProcess=$true)] param([string]$SiemAddress, [switch]$Remove) "siem=$SiemAddress whatif=$WhatIfPreference remove=$Remove"'

function Ask([string]$Text) { $env:SSH_ORIGINAL_COMMAND = $Text; $answer = & pwsh -NoProfile -File "$base/dispatch.ps1" 2>&1 | Out-String; try { $answer | ConvertFrom-Json } catch { [pscustomobject]@{state='no JSON'; log=$answer} } }
function Finish([string]$Id) { for ($i = 0; $i -lt 25; $i++) { $a = Ask "status $Id"; if ($a.state -ne 'running') { return $a }; Start-Sleep -Milliseconds 400 }; return $a }

Set-Content "$work/type" 2
$bad = 'whoami', 'start abcd check; whoami', 'start ../x check', 'start abcd check a=$(x)', 'start abcd check x=y', 'status ../../x', 'start ABCD check', 'release abcd', ''
$wrong = @($bad | Where-Object { (Ask $_).state -ne 'refused' }); Check 'dispatcher refuses everything outside the pattern' ($wrong.Count -eq 0) "$wrong"
Check 'nothing was queued by refused requests' (@(Get-ChildItem "$base/inbox").Count -eq 0)
Set-Content "$work/objects" ('VANTAGE-TEST-' + '000001'), ('VANTAGE-TEST-' + '000001-grp'), 'VANTAGE-TEST-admin', 'Administrator'
$a = Ask 'start check-0001 check'; if ($a.state -eq 'running') { $a = Finish 'check-0001' }
$r = ($a.log -split "`n" | Where-Object { $_ -match '^RESULT ' }) -replace '^RESULT ', '' | ConvertFrom-Json
Check 'check: role, uptime, expired licence' ($r.role -eq 'dc' -and $r.uptime_minutes -eq 42 -and -not $r.licence_valid -and $r.sysmon) "$($a | ConvertTo-Json) $(Get-Content "$work/worker.out")"
Check 'check: only the fixed test names are leftovers' ($r.leftovers.Count -eq 2) "$($r.leftovers)"
$null = Ask 'start clean-0001 cleanup'; $a = Finish 'clean-0001'
Check 'cleanup removes only the fixed test names' ((Get-Content "$work/objects") -join ' ' -eq 'VANTAGE-TEST-admin Administrator') "$(Get-Content "$work/objects") $($a.log)"
$null = Ask 'start domain-0001 domain-test number=123456'
for ($i = 0; $i -lt 25; $i++) { $a = Ask 'status domain-0001'; if ($a.log -match 'Test account') { break }; Start-Sleep -Milliseconds 300 }
Check 'domain test: output is visible while it waits' ($a.state -eq 'running' -and $a.log -match 'X-123456 on LAB-PC') "$($a | ConvertTo-Json)"
$null = Ask 'start domain-0001 domain-test number=123456'; Check 'the same job ID does not run twice' (@(Get-ChildItem "$base/jobs" -Filter 'domain-*').Count -eq 1 -and @(Get-ChildItem "$base/inbox" -Filter '*.req').Count -eq 0)
$null = Ask 'release domain-0001'; $a = Finish 'domain-0001'
Check 'domain test: release ends it, exit code 0, warnings kept' ($a.state -eq 'finished' -and $a.exit -eq 0 -and $a.log -match 'PASS' -and $a.log -match 'a warning') "$($a | ConvertTo-Json)"
$null = Ask 'start wrong-0001 host-test smb=192.0.2.1'; $a = Finish 'wrong-0001'; Check 'DC-A accepts no workstation actions' ($a.exit -eq 1 -and $a.log -match 'not allowed') "$($a.log)"
$null = Ask 'start wrong-0002 domain-test number=12'; $a = Finish 'wrong-0002'; Check 'a wrong number is refused' ($a.exit -eq 1 -and $a.log -match 'six digits') "$($a.log)"
$null = Ask 'start wrong-0003 domain-test'; $a = Finish 'wrong-0003'; Check 'missing values are refused' ($a.exit -eq 1 -and $a.log -match 'wrong values') "$($a.log)"

Set-Content "$work/type" 1; Set-Content "$work/licensed" 1
$null = Ask 'start host-0001 host-test smb=192.0.2.1,192.0.2.2,192.0.2.3'; $a = Finish 'host-0001'; Check 'host test receives three separate targets' ($a.exit -eq 0 -and $a.log -match 'targets 3: 192.0.2.1\+192.0.2.2') "$($a.log)"
$null = Ask 'start end-0001 endpoint-test linux=192.0.2.4 number=123456'; $a = Finish 'end-0001'; Check 'a failing test gives exit code 1 and its message' ($a.exit -eq 1 -and $a.log -match ('VANTAGE-TEST-' + '123456') -and $a.log -match 'FAILURE: invented') "$($a | ConvertTo-Json)"
$null = Ask 'start out-0001 host-test smb=198.51.100.1,192.0.2.2,192.0.2.3'; $a = Finish 'out-0001'; Check 'addresses outside the lab are refused' ($a.exit -eq 1 -and $a.log -match 'lab network') "$($a.log)"
$null = Ask 'start scen-0001 scenario number=20 targets=192.0.2.4,192.0.2.5'; $a = Finish 'scen-0001'; Check 'an installed scenario gets run ID and targets' ($a.exit -eq 0 -and $a.log -match 'run=scen-0001 targets=2 cleanup=False') "$($a.log)"
$null = Ask 'start scen-0002 scenario-cleanup number=20'; $a = Finish 'scen-0002'; Check 'its cleanup runs without targets' ($a.exit -eq 0 -and $a.log -match 'targets=0 cleanup=True') "$($a.log)"
$null = Ask 'start scen-0003 scenario number=21'; $a = Finish 'scen-0003'; Check 'a scenario that is not installed is refused' ($a.exit -eq 1 -and $a.log -match 'not installed') "$($a.log)"
$null = Ask 'start scen-0004 scenario number=20 targets=198.51.100.1'; $a = Finish 'scen-0004'; Check 'scenario targets outside the lab are refused' ($a.exit -eq 1 -and $a.log -match 'lab network') "$($a.log)"
$null = Ask 'start check-0009 check'; $a = Finish 'check-0009'; Check 'check names the installed scenarios with their hash' ($a.log -match ('"S20":"' + (Get-FileHash "$base/scenarios/S20.ps1").Hash.ToLower())) "$($a.log)"
$own = "$env:SystemRoot\System32\vantage-validation-no-program.exe"
Set-Content "$work/service" $own; $null = Ask 'start check-0021 check'; $a = Finish 'check-0021'; Check 'a forgotten test service is a leftover' ($a.log -match 'service VANTAGE Validation Service') "$($a.log)"
$null = Ask 'start clean-0021 cleanup'; $a = Finish 'clean-0021'; Check 'cleanup deletes the test service' (-not (Test-Path "$work/service") -and $a.log -match 'removed the service') "$($a.log)"
Set-Content "$work/service" 'C:\other.exe'; $null = Ask 'start clean-0022 cleanup'; $a = Finish 'clean-0022'; Check 'cleanup keeps a service with another program and reports it' ((Test-Path "$work/service") -and $a.log -match '"leftovers":\["service') "$($a.log)"
Remove-Item "$work/service"
foreach ($pair in @('iis-check', 'siem=192.0.2.10 whatif=True remove=False'), @('iis-install', 'siem=192.0.2.10 whatif=False remove=False'), @('iis-remove', 'whatif=False remove=True')) {
    $null = Ask "start $($pair[0])-0001 $($pair[0])"; $a = Finish "$($pair[0])-0001"; Check "$($pair[0]) calls the script correctly" ($a.log -match $pair[1]) "$($a.log)"
}
$null = Ask 'start boot-0001 restart'; $a = Finish 'boot-0001'; Check 'restart runs only with permission: allowed' ((Test-Path "$work/shutdown") -and $a.exit -eq 0) "$($a.log)"
Remove-Item "$work/shutdown"; '{"siem":"192.0.2.10","allow_restart":false}' | Set-Content "$base/settings.json"
$null = Ask 'start boot-0002 restart'; $a = Finish 'boot-0002'; Check 'restart runs only with permission: refused' (-not (Test-Path "$work/shutdown") -and $a.exit -eq 1) "$($a.log)"
Set-Content "$base/inbox/evil-0001.req" 'start evil-0001 check & calc'; Set-Content "$base/inbox/evil-0002.req" 'start other-0001 check'; & "$work/bin/schtasks.exe"; Start-Sleep 3
Check 'worker checks files in the inbox again' ((Ask 'status evil-0001').log -match 'request refused' -and (Ask 'status evil-0002').log -match 'request refused')
(Get-Content -Raw "$base/jobs/host-0001/state.json") -replace 'finished', 'running' | Set-Content "$base/jobs/host-0001/state.json"; (Get-Item "$base/jobs/host-0001/beat").LastWriteTimeUtc = [DateTime]::UtcNow.AddMinutes(-5)
Check 'a job that died is reported as interrupted' ((Ask 'status host-0001').state -eq 'interrupted')
Set-Content "$work/no-task" 1; $a = Ask 'start none-0001 check'
Check 'a worker that does not start is reported with both reasons' ($a.state -eq 'refused' -and $a.error -match 'task service: ' -and $a.error -match 'schtasks\.exe: code 1' -and @(Get-ChildItem "$base/inbox" -Filter 'none*').Count -eq 0) "$($a | ConvertTo-Json)"
# Like Windows Server: schtasks.exe may not be started at all, the task service answers
$plain = Get-Content -Raw "$base/dispatch.ps1"; & chmod 000 "$work/bin/schtasks.exe"; Remove-Item "$work/no-task"
Check 'a forbidden schtasks.exe alone is reported' ((Ask 'start none-0002 check').error -match 'schtasks\.exe: ')
$fake = 'function New-Object { [CmdletBinding(PositionalBinding=$false)] param([Parameter(Position=0)]$TypeName, $ComObject, [Parameter(Position=1)]$Rest) if ($ComObject) { $o = [pscustomobject]@{}; $o | Add-Member ScriptMethod Connect { }; $o | Add-Member ScriptMethod GetFolder { $this }; $o | Add-Member ScriptMethod GetTask { $this }; $o | Add-Member ScriptMethod Run { & /bin/sh -c "setsid pwsh -NoProfile -File BASE/worker.ps1 >/dev/null 2>&1 &" }; $o } else { Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName -ArgumentList $Rest } }'
Set-Content "$base/dispatch.ps1" ($fake.Replace('BASE', $base) + "`n" + $plain)
$null = Ask 'start com-0001 check'; $a = Finish 'com-0001'; Check 'the task service starts the worker without schtasks.exe' ($a.state -eq 'finished' -and $a.log -match 'RESULT') "$($a | ConvertTo-Json)"
Set-Content "$base/dispatch.ps1" $plain; & chmod 755 "$work/bin/schtasks.exe"

# The domain test script without a keyboard
$text = Get-Content -Raw "$Root/ops/validation/detection/Start-VantageDomainTest.ps1"
Check 'domain test script uses the release file instead of the keyboard' ($text -match 'if \(\$ReleaseFile\) \{ if \(Test-Path -LiteralPath \$ReleaseFile\) \{ break \} \}')

# Setup with fakes: order, undo, removal
$setup = "$work/setup"; New-Item -ItemType Directory "$setup/windows", "$setup/tests" -Force | Out-Null
Copy-Item "$source/dispatch.ps1", "$source/worker.ps1" "$setup/windows"; Copy-Item "$base/tests/*.ps1" "$setup/tests"; Set-Content "$setup/OpenSSH.msi" 'fake'
$siem = '10.' + '0.0.10'; $hash = (Get-FileHash "$setup/OpenSSH.msi" -Algorithm SHA256).Hash
"SIEM=`"$siem`"", 'KEY="ssh-ed25519 AAAA"', "MSI_SHA256=`"$hash`"" | Set-Content "$setup/campaign-setup.conf"
$env:ProgramFiles = "$work/pf"; $env:SystemRoot = $work; New-Item -ItemType Directory "$work/pf/OpenSSH" -Force | Out-Null
$code = (Get-Content -Raw "$source/setup-windows.ps1") -replace '(?m)^\$principal = .*$', '' -replace '(?m)^if \(-not \$principal.*$', ''
foreach ($pair in @('\ssh-keygen.exe', '/ssh-keygen.exe'), @('\ssh.exe', '/ssh.exe'), @('$source\windows\', '$source/windows/'), @('$source\tests\', '$source/tests/'), @('$source\', '$source/'), @('"$source\setup-error.txt"', '"$source/setup-error.txt"'), @('$base\$name', '$base/$name'), @('$source\$name', '$source/$name'), @('$base\', '$base/'), @('$ssh\', '$ssh/')) { $code = $code.Replace($pair[0], $pair[1]) }
Set-Content "$setup/setup-windows.ps1" $code
Set-Content "$work/pf/OpenSSH/ssh-keygen.exe" "#!/bin/sh`nfor a; do f=`$a; done; echo k > `"`$f`"; echo 'ssh-ed25519 BBBB selftest' > `"`$f.pub`""
Set-Content "$work/pf/OpenSSH/ssh.exe" "#!/bin/sh`nfor a; do l=`$a; done; case `"`$l`" in whoami) cat $work/whoami;; *) cat $work/answer;; esac"
& chmod +x "$work/pf/OpenSSH/ssh-keygen.exe" "$work/pf/OpenSSH/ssh.exe"
$global:log = @(); $global:server = $false; $global:users = @(); $global:rules = @()
function Remove-CimInstance { param([Parameter(ValueFromPipeline=$true)]$i) process { $global:log += "profile removed $($i.LocalPath)" } }
function Get-CimInstance($Class) { if ($Class -eq 'Win32_UserProfile') { 'D:\p\labcampaign', 'D:\p\labcampaign.LAB', 'D:\p\labcampaigner', 'D:\p\other' | Where-Object { $global:profiles } | ForEach-Object { [pscustomobject]@{LocalPath=$_} }; return }; if ($Class -eq 'SoftwareLicensingProduct') { if ($global:licensed) { [pscustomobject]@{LicenseStatus=1} }; return }; [pscustomobject]@{Manufacturer='VMware'; ProductType=$global:type; LastBootUpTime=(Get-Date).AddMinutes(-$global:minutes)} }
function Get-NetIPAddress($AddressFamily) { [pscustomobject]@{IPAddress=$global:own} }
function Get-AuthenticodeSignature($File) { [pscustomobject]@{Status=$global:signed; SignerCertificate=[pscustomobject]@{Subject='CN=x, O=Microsoft Corporation, C=US'}} }
function Get-NetFirewallProfile { [pscustomobject]@{Enabled='True'} }
function New-NetFirewallRule { param($DisplayName, $Direction, $Action, $Protocol, $LocalPort, $RemoteAddress) $global:log += "firewall $Action $RemoteAddress"; $global:rules += $DisplayName }
function Get-NetFirewallRule($DisplayName) { $global:rules | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{Name=$_} } }
function Remove-NetFirewallRule { param([Parameter(ValueFromPipeline=$true)]$i) process { $global:rules = @(); $global:log += 'firewall removed' } }
function New-LocalUser([ValidateLength(1, 20)][string]$Name, $Password, [switch]$PasswordNeverExpires, [switch]$UserMayNotChangePassword, [ValidateLength(0, 48)][string]$Description) { if ($global:users -contains $Name) { throw 'account exists' }; $global:users += $Name; $global:log += 'account' }
function New-ADUser($Name, $SamAccountName, $AccountPassword, $Enabled, $PasswordNeverExpires, $CannotChangePassword, $Description) { $global:users += $Name; $global:log += 'domain account' }
function Import-Module { }
function Get-ADUser($Filter, $Identity) { if ($global:users) { [pscustomobject]@{SID=[pscustomobject]@{Value='S-TEST'}} } }
function Remove-ADUser { param([Parameter(ValueFromPipeline=$true)]$i, [switch]$Confirm) process { $global:users = @() } }
function Add-LocalGroupMember($SID, $Member) { $global:log += "group $SID" }
function Get-LocalUser($Name) { if ($global:users -contains $Name) { [pscustomobject]@{SID=[pscustomobject]@{Value='S-TEST'}} } }
function Remove-LocalUser($Name) { $global:users = @() }
function icacls.exe { $global:LASTEXITCODE = 0 }
function New-ScheduledTaskAction { 'a' }; function New-ScheduledTaskPrincipal($UserId, $LogonType, $RunLevel) { $global:log += "principal $UserId $LogonType" }; function New-ScheduledTaskSettingsSet { 's' }; function Register-ScheduledTask { $global:log += 'task' }; function Unregister-ScheduledTask { }
function New-Object { param($TypeName, $ComObject, $ArgumentList) if ($ComObject) { $e = [pscustomobject]@{}; $e | Add-Member ScriptMethod Connect { }; $e | Add-Member ScriptMethod GetFolder { $this }; $e | Add-Member ScriptMethod GetTask { $this }; $e | Add-Member ScriptMethod SetSecurityDescriptor { $global:log += "task rights $($args[0])" }; $e } else { Microsoft.PowerShell.Utility\New-Object $TypeName $ArgumentList } }
function Start-Process($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru) { $global:log += "msi $($ArgumentList[0])"; $global:server = $ArgumentList[0] -eq '/i'; [pscustomobject]@{ExitCode=$global:msi} }
function Get-Service($Name) { if ($global:server) { [pscustomobject]@{Status='Running'} } }
function Stop-Service { }; function Set-Service { }; function Start-Service { $global:log += 'service started' }
function Reset([int]$Type) { Remove-Item "$work/programdata" -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory "$work/programdata" | Out-Null; $global:type = $Type; $global:own = '10.' + '0.0.30'; $global:signed = 'Valid'; $global:msi = 0; $global:log = @(); $global:server = $false; $global:users = @(); $global:rules = @(); $global:licensed = $true; $global:minutes = 10
    '{"state":"finished","log":"RESULT {\"licence_valid\":true}"}' | Set-Content "$work/answer"; '{"state":"refused"}' | Set-Content "$work/whoami" }
function Run([hashtable]$More = @{}) { try { $global:output = (& "$setup/setup-windows.ps1" @More *>&1 | Out-String); $global:failure = '' } catch { $global:failure = "$_" } }
$data = "$work/programdata"
Reset 1; Run @{AllowRestart=$true}
Check 'setup, workstation: PASS' ($output -match 'PASS: this machine is ready' -and -not $failure) "$failure $output"
Check 'setup: firewall before the SSH server' ([Array]::IndexOf($log, ($log -match '^firewall Block')[0]) -lt [Array]::IndexOf($log, 'msi /i') -and @($log -match '^firewall Block').Count -eq 2) "$log"
$keys = Get-Content "$data/ssh/campaign_keys"; $config = Get-Content -Raw "$data/ssh/sshd_config"
Check 'setup: only the SIEM key stays, bound to its address' (@($keys).Count -eq 1 -and $keys -match "^restrict,from=`"$([regex]::Escape($siem))`" ssh-ed25519 AAAA") "$keys"
Check 'setup: keys only, one fixed command, one account' ($config -match 'PasswordAuthentication no' -and $config -match 'ForceCommand .*dispatch.ps1' -and $config -match 'AllowUsers labcampaign') $config
Check 'setup: the temporary key is deleted' (-not (Test-Path "$data/VANTAGE-campaign/selftest"))
Check 'setup: account may only read and start the task' (($log -match 'task rights') -match 'GRGX;;;S-TEST') "$log"
Check 'setup: restart permission is stored' ((Get-Content -Raw "$data/VANTAGE-campaign/settings.json") -match '"allow_restart":true')
New-Item -ItemType Directory "$setup/scenarios" -Force | Out-Null; Set-Content "$setup/scenarios/S21.ps1" 'x'; $global:log = @()
Run @{ScenariosOnly=$true}; Check 'setup -ScenariosOnly replaces scripts and nothing else' ($output -match 'S21' -and (Test-Path "$data/VANTAGE-campaign/scenarios/S21.ps1") -and (Test-Path "$data/VANTAGE-campaign/tests/Start-VantageHostTest.ps1") -and $log.Count -eq 0) "$failure $output $log"
$again = $global:users; Run @{AllowRestart=$true}; Check 'setup can be repeated' ($output -match 'PASS: this machine is ready') "$failure"
$global:profiles = $true; $global:log = @(); Run @{Remove=$true}; $global:profiles = $false
Check 'setup -Remove deletes only the Windows profiles of its own account' ((@($log -match '^profile') -join ',') -eq 'profile removed D:\p\labcampaign,profile removed D:\p\labcampaign.LAB') "$log"
Check 'setup -Remove takes everything away' ($output -match 'PASS' -and -not $users -and -not $rules -and -not $server -and -not (Test-Path "$data/VANTAGE-campaign") -and -not (Test-Path "$data/ssh/sshd_config")) "$failure $output $users $rules"
Reset 2; Run @{AllowRestart=$true}; Check 'setup, domain controller: domain account, never a restart' ($output -match 'PASS' -and $log -contains 'domain account' -and (Get-Content -Raw "$data/VANTAGE-campaign/settings.json") -match '"allow_restart":false') "$failure $log"
Reset 2; '{"state":"finished","log":"RESULT {\"licence_valid\":false}"}' | Set-Content "$work/answer"; Run; Check 'setup warns about the expired licence' ($output -match 'shuts down every hour') $output
Reset 1; Run @{ScenariosOnly=$true}; Check 'setup -ScenariosOnly needs a finished setup' ($failure -match 'No finished setup') $failure
Reset 1; $global:users = @('labcampaign'); $global:rules = @('x'); Run; Check 'the rest of an interrupted setup is cleared first' ($output -match 'PASS: this machine is ready') "$failure"
Reset 2; $global:licensed = $false; $global:minutes = 55; Run; Check 'domain controller shortly before its shutdown: refused, nothing changed' ($failure -match 'Restart it' -and $log.Count -eq 0) "$failure $log"
foreach ($case in @('test job refused', { '{"state":"refused","error":"reason-42"}' | Set-Content "$work/answer" }), @('self-test fails', { 'no connection' | Set-Content "$work/answer" }), @('foreign command is not refused', { 'lab\user' | Set-Content "$work/whoami" }), @('installer fails', { $global:msi = 1603 })) {
    Reset 1; & $case[1]; Run; if ($case[0] -eq 'installer fails') { $global:msi = 0 }
    if ($case[0] -eq 'installer fails') { Check 'setup: port 22 stays blocked while the server could not be removed' ($rules.Count -eq 3) "$rules" }
    if ($case[0] -eq 'self-test fails') { Check 'setup keeps the facts of a failed self-test' ((Get-Content -Raw "$setup/setup-error.txt") -match 'no connection' -and (Get-Content -Raw "$setup/setup-error.txt") -match 'waiting requests: ') }
    if ($case[0] -eq 'test job refused') { Check 'setup shows why the test job was refused' ($failure -match 'reason-42') "$failure" }
    Check "setup: $($case[0]): FAILURE and undone" ($failure -match 'FAILURE' -and -not $users) "$failure users=$users rules=$rules"
}
foreach ($case in @('other network', { $global:own = '198.51.100.7' }), @('bad signature', { $global:signed = 'HashMismatch' }), @('foreign SSH server', { $global:server = $true }), @('member server', { $global:type = 3 })) {
    Reset 1; & $case[1]; Run; Check "setup refuses: $($case[0]), nothing changed" ($failure -and $log.Count -eq 0) "$failure $log"
}

# Scenarios S20 and S21: the real scripts with stand-ins for Windows. S20 really starts an encoded command, in PowerShell 7.
$scen = "$work/scen"; New-Item -ItemType Directory $scen -Force | Out-Null
Set-Content "$scen/fakes.ps1" @'
$global:gone = 0
function Get-CimInstance($Class, $Filter) {
    if ($Class -eq 'Win32_ComputerSystem') { return [pscustomobject]@{Manufacturer=$(if ($env:CASE -eq 'physical') { 'Other' } else { 'VMware, Inc.' })} }
    if (Test-Path "$env:SCEN/service") { [pscustomobject]@{Name='x'; PathName=(Get-Content -Raw "$env:SCEN/service").Trim(); StartMode='Disabled'; State=$(if ($env:CASE -eq 'running') { 'Running' } else { 'Stopped' })} }
}
function Get-Service { if ($env:CASE -ne 'no-sysmon') { [pscustomobject]@{Status='Running'} } }
function Invoke-CimMethod($InputObject, $MethodName) { if ($env:CASE -ne 'stuck') { Remove-Item "$env:SCEN/service" } }
function New-Service($Name, $BinaryPathName, $DisplayName, $StartupType) { Set-Content "$env:SCEN/service" $BinaryPathName; Set-Content "$env:SCEN/created" "$Name|$StartupType|$BinaryPathName" }
function Start-Sleep { }
function Get-WinEvent($FilterHashtable) {
    if ($env:CASE -eq 'no-event') { return }
    if ($FilterHashtable.Id -eq 7045) { $c = (Get-Content -Raw "$env:SCEN/created").Trim() -split '\|'; return [pscustomobject]@{RecordId=7; Properties=@(@{Value=$c[0]}, @{Value=$c[2]})} }
    $x = "<Data>powershell.exe $($info.Arguments)</Data><Data>$($child.Id)</Data>"
    [pscustomobject]@{RecordId=8} | Add-Member -MemberType ScriptMethod -Name ToXml -Value ([scriptblock]::Create("'$x'")) -PassThru
}
'@
$env:SCEN = $scen; $env:SystemRoot = 'C:\Windows'; $own = 'C:\Windows\System32\vantage-validation-no-program.exe'; $pwshPath = (Get-Process -Id $PID).Path
foreach ($n in 'S20', 'S21') {
    $file = "$Root/ops/campaign/scenarios/$n.ps1"; $text = Get-Content -Raw $file; $errors = $null
    [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors); Check "$n has no syntax errors and is plain ASCII" ($errors.Count -eq 0 -and $text -notmatch '[^\x00-\x7F]') $errors
    $text = $text.Replace('$info.FileName = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"', "`$info.FileName = '$pwshPath'")
    $text = $text -replace '(?m)^\$identity = .*$', '' -replace '(?m)^if \(-not \(\[Security.*$', 'if ($env:CASE -eq "user") { throw "Administrator rights are required." }'
    Set-Content "$scen/$n.ps1" ($text -replace "(?m)^\`$ErrorActionPreference = 'Stop'\r?`$", "`$ErrorActionPreference = 'Stop'; . '$scen/fakes.ps1'")
}
function Scen($n, $case, [string[]]$more) { $env:CASE = $case; $out = & pwsh -NoProfile -File "$scen/$n.ps1" -RunId 'unit-0001' @more 2>&1 | Out-String; [pscustomobject]@{code=$LASTEXITCODE; out=$out; json=$(try { ($out -split "`n" | Where-Object { $_ -like 'SCENARIO-RESULT *' }) -replace '^SCENARIO-RESULT ', '' | ConvertFrom-Json } catch { })} }
$r = Scen 'S20' ''; Check 'S20: encoded command runs, event found, final line' ($r.code -eq 0 -and $r.json.scenario -eq 'S20' -and $r.json.run -eq 'unit-0001' -and $r.json.actions -eq 1 -and $r.json.cleanup -eq 'done') $r.out
$r = Scen 'S20' '' @('-Cleanup'); Check 'S20: cleanup alone starts nothing' ($r.code -eq 0 -and $r.json.actions -eq 0) $r.out
foreach ($p in @(@('no-event', 'no event 1'), @('no-sysmon', 'Sysmon is not running'), @('physical', 'VMware guest'))) { $r = Scen 'S20' $p[0]; Check "S20 fails without a final line: $($p[0])" ($r.code -ne 0 -and $r.out -match $p[1] -and -not $r.json) $r.out }
$r = Scen 'S21' ''; Check 'S21: disabled service, event found, service deleted' ($r.code -eq 0 -and $r.json.actions -eq 1 -and $r.json.cleanup -eq 'done' -and -not (Test-Path "$scen/service") -and (Get-Content "$scen/created") -eq "VANTAGE Validation Service|Disabled|$own") $r.out
$r = Scen 'S21' 'no-event'; Check 'S21: no event 7045: failure, and the service is deleted anyway' ($r.code -ne 0 -and $r.out -match 'no event 7045' -and -not (Test-Path "$scen/service") -and -not $r.json) $r.out
$r = Scen 'S21' 'running'; Check 'S21: wrong state: failure, service deleted' ($r.code -ne 0 -and -not (Test-Path "$scen/service")) $r.out
Set-Content "$scen/service" $own; $r = Scen 'S21' '' @('-Cleanup'); Check 'S21: cleanup alone removes an old test service' ($r.code -eq 0 -and $r.json.actions -eq 0 -and -not (Test-Path "$scen/service")) $r.out
Set-Content "$scen/service" $own; $r = Scen 'S21' 'stuck' @('-Cleanup'); Check 'S21: a service that stays is reported as open' ($r.code -ne 0 -and $r.json.cleanup -eq 'open') $r.out
Set-Content "$scen/service" 'C:\other.exe'; Remove-Item "$scen/created"; $r = Scen 'S21' ''; Check 'S21: a service of someone else is never touched' ($r.code -ne 0 -and (Get-Content "$scen/service") -eq 'C:\other.exe' -and -not (Test-Path "$scen/created")) $r.out
Remove-Item "$scen/service"; $r = Scen 'S21' 'user'; Check 'S21 needs administrator rights' ($r.code -ne 0 -and -not (Test-Path "$scen/created")) $r.out
"$(@($results | Where-Object { $_ }).Count)/$($results.Count) passed"
if ($results -contains $false) { exit 1 }
