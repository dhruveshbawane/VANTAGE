# Test Install-VantageDCAgent.ps1 with a fake agent, replaced Windows commands and invented tokens. Changes no real system.
# usage: pwsh Test-DCInstaller.ps1 FOLDER_WITH_THE_INSTALLER     (PowerShell 7 on Linux, for example in a container without network)
param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $root | Out-Null
$env:ProgramFiles = "$root/pf"; $env:ProgramData = "$root/pd"; $env:TEMP = $root; $env:COMPUTERNAME = 'LAB-DC'; $env:FAKE = $root
$global:results = @()
function Check($name, $ok, $detail) { $global:results += [bool]$ok; "$(if ($ok) {'PASS'} else {'FAIL'}) $name$(if (-not $ok) {"  $detail"})" }

# The installer without the Windows-only administrator check.
$text = Get-Content -Raw "$Source/Install-VantageDCAgent.ps1"
$errors = $null; [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors); Check 'no syntax errors' ($errors.Count -eq 0) $errors
$copy = "$root/installer.ps1"; $text -replace '(?m)^\$principal = .*$', '' -replace '(?m)^if \(-not \$principal.*$', '' -replace 'Start-Sleep -Seconds 5', 'Start-Sleep -Milliseconds 50' -replace 'Wait-FleetConnection \$installed 120', 'Wait-FleetConnection $installed 1' -replace 'WaitForExit\(180000\)', 'WaitForExit(1500)' | Set-Content $copy

$fake = @'
#!/bin/sh
case "$1" in
  status) printf '{"state":2,"message":"Running","FleetState":%s,"FleetMessage":"%s"}' "$(cat $FAKE/state)" "$(cat $FAKE/message)"; echo noise >&2 ;;
  *) echo "$*" >> $FAKE/calls; r=$(cat $FAKE/result)
     [ "$r" = hang ] && exec sleep 30
     [ "$r" = ok ] && { echo 2 > $FAKE/state; echo Connected > $FAKE/message; }
     if [ "$1" = install ]; then mkdir -p "$FAKE/pf/Elastic/Agent"; cp "$0" "$FAKE/pf/Elastic/Agent/elastic-agent.exe"; touch $FAKE/service; fi
     [ "$r" = fail ] && exit 1; exit 0 ;;
esac
'@
$key = [Security.Cryptography.RSA]::Create(2048)
$request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Test CA', $key, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
$certificate = $request.CreateSelfSigned([DateTimeOffset]::Now, [DateTimeOffset]::Now.AddDays(1))
[IO.File]::WriteAllBytes("$root/ca.crt", $certificate.RawData); Set-Content "$root/agent.zip" 'package'
$p = @{ ExpectedHostName = 'LAB-DC'; PackageZip = "$root/agent.zip"; PackageSha512 = (Get-FileHash "$root/agent.zip" -Algorithm SHA512).Hash; CaPath = "$root/ca.crt"
        CaSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData)); FleetUrl = 'https://siem.example:8220' }

function Get-CimInstance($Class, $Filter) { switch ($Class) { Win32_ComputerSystem { [pscustomobject]@{Manufacturer='VMware'} } Win32_OperatingSystem { [pscustomobject]@{ProductType=2} } Win32_Process { [pscustomobject]@{CommandLine=$global:commandLine} } } }
function Get-Service { if (Microsoft.PowerShell.Management\Test-Path "$root/service") { [pscustomobject]@{Status='Running'} } }
function Test-NetConnection { [pscustomobject]@{TcpTestSucceeded=$true} }
function Get-AuthenticodeSignature { [pscustomobject]@{Status='Valid'; SignerCertificate=[pscustomobject]@{Subject='Elastic'}} }
function Import-Certificate { Set-Content "$root/trusted" 1 }
function Test-Path { param($Path, $LiteralPath) if ("$Path" -like 'Cert:*') { Microsoft.PowerShell.Management\Test-Path "$root/trusted" } else { Microsoft.PowerShell.Management\Test-Path "$Path$LiteralPath" } }
function Expand-Archive($LiteralPath, $DestinationPath) { New-Item -ItemType Directory "$DestinationPath/x" -Force | Out-Null; Set-Content "$DestinationPath/x/elastic-agent.exe" $fake -NoNewline; chmod +x "$DestinationPath/x/elastic-agent.exe" }
function Get-Clipboard([switch]$Raw) { $global:clipReads++; if (-not $Raw) { throw 'not raw' }; if ($global:clipMode -eq 'unreadable') { throw 'locked' }; $global:clip }
function Set-Clipboard($Value) { if ($global:clipMode -eq 'locked' -or ($global:clipMode -eq 'busy' -and $global:clipTries++ -lt 2)) { throw 'locked' }; $global:clip = $Value }
function Read-Host { $global:asked++; $s = [Security.SecureString]::new(); foreach ($c in $global:answers[[Math]::Min($global:asked, $global:answers.Count) - 1].ToCharArray()) { $s.AppendChar($c) }; $s }

$token = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('invented-id-for-test:invented-key-for-tests'))
function Reset($installed, $result) {
    foreach ($f in 'pf', 'pd', 'calls', 'service', 'trusted') { Remove-Item "$root/$f" -Recurse -Force -ErrorAction SilentlyContinue }
    Set-Content "$root/state" 6; Set-Content "$root/message" 'Not enrolled into Fleet'; Set-Content "$root/result" $result; $global:asked = 0; $global:clip = $null; $global:clipMode = ''; $global:clipReads = 0; $global:clipTries = 0; $global:commandLine = 'elastic-agent.exe run'
    if ($installed) {
        New-Item -ItemType Directory "$root/pf/Elastic/Agent", "$root/pd/Vantage/certs" | Out-Null; Set-Content "$root/pf/Elastic/Agent/elastic-agent.exe" $fake -NoNewline; chmod +x "$root/pf/Elastic/Agent/elastic-agent.exe"
        Copy-Item "$root/ca.crt" "$root/pd/Vantage/certs/vantage-ca.crt"; Set-Content "$root/service" 1; Set-Content "$root/trusted" 1
    }
}
function Run([string[]]$Answers, [hashtable]$Extra = @{}) {
    $global:answers = $Answers
    $global:output = (& { try { & $copy @p @Extra } catch { "THROWN: $($_.Exception.Message)" } } *>&1 | Out-String)
    $global:calls = @(if (Microsoft.PowerShell.Management\Test-Path "$root/calls") { Get-Content "$root/calls" })
}
function Quiet { -not $output.Contains($token) -and -not $output.Contains($token.Substring(4, 20)) }

$only = @{ EnrolOnly = $true }
foreach ($mode in @{ name = 'install'; installed = $false; extra = @{}; verb = 'install ' }, @{ name = 'enrol only'; installed = $true; extra = $only; verb = 'enroll --force ' }) {
    $n = $mode.name
    foreach ($case in @{ n = 'clean token'; v = $token }, @{ n = 'spaces, tab and line break around it'; v = " `t$token `r`n" }) {
        Reset $mode.installed 'ok'; Run $case.v $mode.extra
        Check "${n}: $($case.n) enrols" ($output -match 'SUCCESS' -and $calls.Count -eq 1 -and $calls[0].StartsWith($mode.verb) -and $calls[0].Contains("--enrollment-token=$token ") -and (Quiet)) $output
    }
    foreach ($case in @{ n = 'only Ctrl+V'; v = "$([char]0x16)" }, @{ n = 'Ctrl+V before the token'; v = "$([char]0x16)$token" }, @{ n = 'line break inside'; v = $token.Insert(9, "`n") }, @{ n = 'zero byte'; v = $token.Insert(9, "`0") },
                       @{ n = 'delete character'; v = "$token$([char]0x7f)" }, @{ n = 'space inside'; v = $token.Insert(9, ' ') }, @{ n = 'quotes'; v = "'$token'" }, @{ n = 'non-breaking space'; v = "$token$([char]0xa0)" },
                       @{ n = 'cut token'; v = $token.Substring(0, 24) }, @{ n = 'other text'; v = 'https://siem.example:8220' }, @{ n = 'empty'; v = '' }) {
        Reset $mode.installed 'ok'; Run $case.v $mode.extra
        Check "${n}: $($case.n) is refused before any change" ($output -match 'THROWN: No valid enrolment token.*nothing changed' -and $asked -eq 3 -and $calls.Count -eq 0 -and $output -notmatch 'SUCCESS' -and (Quiet) -and ($mode.installed -or -not (Microsoft.PowerShell.Management\Test-Path "$root/pd"))) $output
    }
    Reset $mode.installed 'ok'; Run "$([char]0x16)", $token $mode.extra; Check "${n}: a second, correct paste works" ($output -match 'Ctrl\+V' -and $output -match 'SUCCESS' -and $asked -eq 2) $output
    Reset $mode.installed 'fail'; Run $token $mode.extra; Check "${n}: a failing agent command is a failure" ($output -match 'THROWN' -and $output -match 'NOT ENROLLED' -and $output -notmatch 'SUCCESS' -and (Quiet)) $output
    Reset $mode.installed 'lies'; Run $token $mode.extra; Check "${n}: exit code 0 without enrolment is a failure" ($output -match 'THROWN: The command finished, but' -and $output -match 'NOT ENROLLED' -and $output -notmatch 'SUCCESS') $output
    Reset $mode.installed 'ok'; Run $token ($mode.extra + @{ WhatIf = $true }); Check "${n}: -WhatIf asks for no token and changes nothing" ($output -match 'All checks passed' -and $asked -eq 0 -and $calls.Count -eq 0) $output
}
Reset $true 'hang'; Run $token $only; Check 'enrol only: endless retries are stopped' ($output -match 'THROWN: The enrolment did not finish' -and $output -match 'NOT ENROLLED') $output
Reset $true 'ok'; Run $token; Check 'install: refused when the agent is already installed' ($output -match 'already installed; nothing changed' -and $calls.Count -eq 0) $output
Reset $false 'ok'; Run $token $only; Check 'enrol only: refused without an installed agent' ($output -match 'not installed and running' -and $calls.Count -eq 0) $output
Reset $true 'ok'; Set-Content "$root/state" 2; Run $token $only; Check 'enrol only: refused for an enrolled agent' ($output -match 'nothing changed' -and $calls.Count -eq 0) $output
Reset $true 'ok'; $global:commandLine = 'elastic-agent.exe install --url=x'; Run $token $only; Check 'enrol only: refused while an earlier attempt runs' ($output -match 'still running' -and $calls.Count -eq 0) $output
Reset $true 'ok'; Remove-Item "$root/trusted"; Run $token $only; Check 'enrol only: refused without the trusted CA' ($output -match 'root store; nothing changed' -and $calls.Count -eq 0) $output

# -FromClipboard. The prompt must never appear, and the answer below must never be used.
$clipOnly = @{ EnrolOnly = $true; FromClipboard = $true }
function RunClip($Text, [string]$Result = 'ok', [string]$Mode = '', [hashtable]$More = @{}) { Reset $true $Result; $global:clip = $Text; $global:clipMode = $Mode; Run 'not used' ($clipOnly + $More) }
function Unshown { (Quiet) -and -not (Get-ChildItem Env: | Where-Object { $_.Value.Contains($token) }) -and -not (Get-ChildItem $root -Recurse -File | Where-Object { $_.Name -ne 'calls' -and (Get-Content -Raw $_.FullName) -and (Get-Content -Raw $_.FullName).Contains($token) }) }
foreach ($case in @{ n = 'clean token'; v = $token }, @{ n = 'spaces, tab and line breaks around it'; v = "`r`n `t$token `r`n`r`n" }) {
    RunClip $case.v
    Check "clipboard: $($case.n) enrols without a prompt" ($output -match 'SUCCESS' -and $asked -eq 0 -and $calls.Count -eq 1 -and $calls[0].StartsWith('enroll --force ') -and $calls[0].Contains("--enrollment-token=$token ")) $output
    Check "clipboard: $($case.n): cleared, and token not in output, environment or files" ($null -eq $clip -and (Unshown)) $output
}
foreach ($case in @{ n = 'empty'; v = $null }, @{ n = 'only whitespace'; v = " `r`n`t" }, @{ n = 'Ctrl+V character'; v = "$([char]0x16)$token" }, @{ n = 'line break inside'; v = $token.Insert(9, "`r`n") }, @{ n = 'zero byte'; v = $token.Insert(9, "`0") },
                   @{ n = 'escape character'; v = "$([char]27)[200~$token" }, @{ n = 'delete character'; v = "$token$([char]0x7f)" }, @{ n = 'space inside'; v = $token.Insert(9, ' ') }, @{ n = 'zero-width space'; v = "$token$([char]0x200b)" },
                   @{ n = 'quotes'; v = "'$token'" }, @{ n = 'cut token'; v = $token.Substring(0, 24) }, @{ n = 'cut by one character'; v = $token.Substring(1) }, @{ n = 'cut by four characters at the end'; v = $token.Substring(0, $token.Length - 4) }, @{ n = 'cut by four characters at the start'; v = $token.Substring(4) }, @{ n = 'token pasted twice'; v = "$token$token" }, @{ n = 'a pasted command'; v = '.\Install-VantageDCAgent.ps1 @p -EnrolOnly' }, @{ n = 'very long text'; v = 'A' * 5000 }) {
    RunClip $case.v
    Check "clipboard: $($case.n) is refused, nothing changed" ($output -match 'THROWN: .*nothing changed' -and $calls.Count -eq 0 -and $asked -eq 0 -and $output -notmatch 'SUCCESS|right-click' -and $clip -ceq $case.v -and (Quiet)) $output
}
RunClip $token 'ok' 'unreadable'; Check 'clipboard: unreadable clipboard is refused' ($output -match 'could not be read; nothing changed' -and $calls.Count -eq 0) $output
RunClip $token 'ok' 'locked'; Check 'clipboard: stops if it cannot be cleared' ($output -match 'could not be cleared; nothing changed' -and $calls.Count -eq 0 -and (Quiet)) $output
RunClip $token 'ok' 'busy'; Check 'clipboard: clearing is tried again' ($output -match 'SUCCESS' -and $null -eq $clip) $output
foreach ($case in @{ r = 'fail'; m = 'THROWN: The enrolment failed with exit code 1' }, @{ r = 'lies'; m = 'THROWN: The command finished, but' }, @{ r = 'hang'; m = 'THROWN: The enrolment did not finish' }) {
    RunClip $token $case.r; Check "clipboard: agent result '$($case.r)' is a failure" ($output -match $case.m -and $output -match 'NOT ENROLLED' -and $output -notmatch 'SUCCESS' -and $null -eq $clip -and (Quiet)) $output
}
RunClip $token 'ok' '' @{ WhatIf = $true }; Check 'clipboard: -WhatIf does not read or clear it' ($output -match 'All checks passed' -and $clipReads -eq 0 -and $clip -eq $token -and $calls.Count -eq 0) $output
Reset $false 'ok'; $global:clip = $token; Run 'not used' @{ FromClipboard = $true }; Check 'clipboard: refused without -EnrolOnly' ($output -match 'only together with -EnrolOnly; nothing changed' -and $clipReads -eq 0 -and $calls.Count -eq 0) $output
Reset $true 'ok'; Set-Content "$root/state" 2; $global:clip = $token; Run 'not used' $clipOnly; Check 'clipboard: an enrolled agent is refused before reading it' ($output -match 'nothing changed' -and $clipReads -eq 0 -and $calls.Count -eq 0) $output
Reset $true 'ok'; $global:clip = 'other text'; Run $token $only; Check 'default mode still asks and never touches the clipboard' ($output -match 'SUCCESS' -and $asked -eq 1 -and $clipReads -eq 0 -and $clip -eq 'other text') $output
Remove-Item $root -Recurse -Force
"$(@($results | Where-Object { $_ }).Count)/$($results.Count) passed"; if ($results -contains $false) { exit 1 }
