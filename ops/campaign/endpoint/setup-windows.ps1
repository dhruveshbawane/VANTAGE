# One-time setup of a Windows lab machine (DC-A or Windows 11) for the detection campaign. Run elevated in Windows PowerShell:
#   powershell -ExecutionPolicy Bypass -File .\setup-windows.ps1 [-AllowRestart]      -Remove takes everything away again
#   -ScenariosOnly: only replace the test scripts and scenario scripts of a finished setup
# -AllowRestart: the campaign may restart this workstation if Windows asks for it during the IIS test. Ignored on DC-A.
# 1. blocks port 22 for everyone except the SIEM   2. creates the account "labcampaign" without rights, password unknown to everyone
# 3. registers a task without a schedule that runs the allow-listed tests   4. installs Microsoft's OpenSSH server, keys only
# 5. tests the whole path with a temporary key. If anything fails, all changes are undone.
[CmdletBinding()]
param([switch]$AllowRestart, [switch]$ScenariosOnly, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$source = $PSScriptRoot
$base = Join-Path $env:ProgramData 'VANTAGE-campaign'
$ssh = Join-Path $env:ProgramData 'ssh'
$program = Join-Path $env:ProgramFiles 'OpenSSH'
$user = 'labcampaign'; $task = 'VANTAGE Campaign Worker'
$block, $allow = 'VANTAGE campaign SSH block all except SIEM', 'VANTAGE campaign SSH allow SIEM'
$worker = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$mark = Join-Path $base 'installed.txt'                     # exists only if this setup installed the SSH server

if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'VMware') { throw 'Restricted to a VMware guest of the lab.' }
$type = (Get-CimInstance Win32_OperatingSystem).ProductType
if ($type -notin 1, 2) { throw 'Only for the domain controller and the Windows 11 workstation.' }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated ("Run as administrator").' }

function Installer([string]$Switch, [string]$File) {
    $done = Start-Process msiexec.exe -ArgumentList $Switch, "`"$File`"", '/qn', '/norestart' -Wait -PassThru
    if ($done.ExitCode -notin 0, 3010, 1605) { throw "the OpenSSH installer ended with code $($done.ExitCode)" }
}
function Undo {
    # Every part may be missing. Port 22 stays blocked until the server is gone.
    $open = ''
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $mark) {
        Stop-Service sshd -Force -ErrorAction SilentlyContinue
        try { Installer '/x' "$base\OpenSSH.msi" } catch { $open = $_.Exception.Message }
        Remove-Item "$ssh\sshd_config", "$ssh\campaign_keys" -Force -ErrorAction SilentlyContinue
    }
    if ($type -eq 2) { Import-Module ActiveDirectory; Get-ADUser -Filter "SamAccountName -eq '$user'" | Remove-ADUser -Confirm:$false }
    elseif (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $user }
    # The Windows profile that the first login of this account created. Without its account it is of no use.
    Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.LocalPath -match "\\$user(\.[^\\]+)?$" } | Remove-CimInstance -ErrorAction SilentlyContinue
    if ($open) { throw "$open. The account is gone and port 22 stays blocked; run this script with -Remove again" }
    if (Test-Path $base) { Remove-Item $base -Recurse -Force }
    Get-NetFirewallRule -DisplayName $block, $allow -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}
function Evidence([string]$Problem) {
    # Facts about a failed self-test, before they are undone. Also as event 900 in the Application log, so that the SIEM shows them.
    $lines = @("VANTAGE campaign setup failed: $Problem")
    $lines += try { "task: " + (Get-ScheduledTask -TaskName $task -ErrorAction Stop).State } catch { "task: $($_.Exception.Message)" }
    $lines += "waiting requests: " + (@(Get-ChildItem "$base\inbox" -ErrorAction SilentlyContinue | ForEach-Object Name) -join ', ') + "; jobs: " + (@(Get-ChildItem "$base\jobs" -ErrorAction SilentlyContinue | ForEach-Object Name) -join ', ')
    foreach ($path in "$base\inbox", "$env:SystemRoot\System32\schtasks.exe") { $lines += try { "rights: $path " + ((& icacls.exe $path 2>&1 | Out-String) -replace '\s+', ' ') } catch { "rights: $path $($_.Exception.Message)" } }
    $text = $lines -join "`r`n"
    try { Set-Content "$source\setup-error.txt" $text } catch { }
    try {
        if (-not [Diagnostics.EventLog]::SourceExists('VANTAGE campaign setup')) { [Diagnostics.EventLog]::CreateEventSource('VANTAGE campaign setup', 'Application') }
        [Diagnostics.EventLog]::WriteEntry('VANTAGE campaign setup', $text, 'Warning', 900)
    } catch { }
}
function CopyTests {
    # The account of the SIEM can read these files, but not change them.
    foreach ($name in 'tests', 'scenarios') {
        if (Test-Path "$base\$name") { Remove-Item "$base\$name" -Recurse -Force }
        New-Item -ItemType Directory "$base\$name" -Force | Out-Null
        if (Test-Path "$source\$name") { Get-ChildItem "$source\$name" -Filter '*.ps1' -File | Copy-Item -Destination "$base\$name" }
    }
}
if ($Remove) { Undo; Write-Output 'PASS: the campaign access is removed.'; return }

if ($ScenariosOnly) {
    if (-not (Test-Path $mark)) { throw 'No finished setup found. Run the setup without -ScenariosOnly first.' }
    CopyTests
    Write-Output "PASS: scripts replaced. Scenarios installed: $((Get-ChildItem "$base\scenarios" -File | ForEach-Object BaseName) -join ', ')"
    return
}

# Checks. Nothing is changed before all of them have passed.
$conf = @{}; Get-Content "$source\campaign-setup.conf" | ForEach-Object { if ($_ -match '^(\w+)="([^"]+)"$') { $conf[$Matches[1]] = $Matches[2] } }
if ($conf.SIEM -notmatch '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)\d{1,3}(\.\d{1,3}){0,2}$' -or $conf.KEY -notmatch '^ssh-ed25519 [A-Za-z0-9+/=]+$') { throw 'campaign-setup.conf is not valid.' }
$prefix = ($conf.SIEM -split '\.')[0..2] -join '.'
if (-not (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress.StartsWith("$prefix.") })) { throw 'This machine has no address in the lab network.' }
if ((Get-FileHash "$source\OpenSSH.msi" -Algorithm SHA256).Hash -ne $conf.MSI_SHA256) { throw 'OpenSSH.msi is not the expected file.' }
$signature = Get-AuthenticodeSignature "$source\OpenSSH.msi"
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'OpenSSH.msi has no valid Microsoft signature.' }
if ((Get-Service sshd -ErrorAction SilentlyContinue) -and -not (Test-Path $mark)) { throw 'An SSH server is already installed and was not set up by this script. Nothing changed.' }
if (@(Get-NetFirewallProfile | Where-Object { $_.Enabled -ne 'True' }).Count -gt 0) { throw 'The Windows firewall is not fully active. Nothing changed.' }
if ($type -eq 2) {
    $licensed = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" | Where-Object LicenseStatus -eq 1).Count -gt 0
    if (-not $licensed -and ((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalMinutes -gt 50) { throw 'The Windows licence has expired and this machine shuts down within 10 minutes. Restart it, then run the setup again. Nothing changed.' }
}
Undo          # an earlier setup, or the rest of an interrupted one; every part may be missing

try {
    # 1. Firewall first. A block rule wins over every allow rule, also over the one that the OpenSSH installer adds.
    $bytes = [Net.IPAddress]::Parse($conf.SIEM).GetAddressBytes(); [Array]::Reverse($bytes); $number = [BitConverter]::ToUInt32($bytes, 0)
    function Address([uint32]$Value) { $b = [BitConverter]::GetBytes($Value); [Array]::Reverse($b); ([Net.IPAddress]::new($b)).ToString() }
    $others = "0.0.0.0-$(Address ($number - 1))", "$(Address ($number + 1))-255.255.255.255"
    New-NetFirewallRule -DisplayName $block -Direction Inbound -Action Block -Protocol TCP -LocalPort 22 -RemoteAddress $others | Out-Null
    New-NetFirewallRule -DisplayName $block -Direction Inbound -Action Block -Protocol TCP -LocalPort 22 -RemoteAddress '2000::/3', 'fc00::/7', 'fe80::/10' | Out-Null
    New-NetFirewallRule -DisplayName $allow -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 -RemoteAddress $conf.SIEM | Out-Null

    # 2. Account
    $secret = ConvertTo-SecureString ('Aa1!' + [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $about = 'VANTAGE campaign: key login from the SIEM only'     # Windows allows 48 characters
    if ($type -eq 2) {
        Import-Module ActiveDirectory
        New-ADUser -Name $user -SamAccountName $user -AccountPassword $secret -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true -Description $about
        $sid = (Get-ADUser -Identity $user).SID.Value
    } else {
        New-LocalUser -Name $user -Password $secret -PasswordNeverExpires -UserMayNotChangePassword -Description $about | Out-Null
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user          # Users
        $sid = (Get-LocalUser -Name $user).SID.Value
    }

    # 3. Files and task. The account may read, and write only to "inbox"; the worker checks everything it finds there.
    New-Item -ItemType Directory $base, "$base\jobs", "$base\inbox" -Force | Out-Null
    & icacls.exe $base /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${sid}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'the folder permissions could not be set' }
    & icacls.exe "$base\inbox" /grant "*${sid}:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'the inbox permissions could not be set' }
    Copy-Item "$source\windows\dispatch.ps1", "$source\windows\worker.ps1" $base
    CopyTests
    Copy-Item "$source\OpenSSH.msi" $base
    @{ siem = $conf.SIEM; allow_restart = [bool]($AllowRestart -and $type -eq 1) } | ConvertTo-Json -Compress | Set-Content "$base\settings.json" -Encoding ASCII
    $action = New-ScheduledTaskAction -Execute $worker -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$base\worker.ps1`""
    $options = New-ScheduledTaskSettingsSet -MultipleInstances Parallel -ExecutionTimeLimit (New-TimeSpan -Hours 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $task -Action $action -Settings $options -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest) -Force | Out-Null
    $service = New-Object -ComObject Schedule.Service; $service.Connect()
    $entry = $service.GetFolder('\').GetTask($task)
    $entry.SetSecurityDescriptor("D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;$sid)", 0)      # the account may only read and start it

    # 4. SSH server
    Set-Content $mark (Get-Date -Format s)
    Installer '/i' "$base\OpenSSH.msi"
    Stop-Service sshd -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $ssh -Force | Out-Null
    Set-Content "$ssh\sshd_config" -Encoding ASCII @"
# written by the VANTAGE campaign setup
Port 22
PubkeyAuthentication yes
PasswordAuthentication no
PermitEmptyPasswords no
AllowTcpForwarding no
AllowAgentForwarding no
PermitTTY no
AuthorizedKeysFile __PROGRAMDATA__/ssh/campaign_keys
AllowUsers $user *?$user
ForceCommand powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $base\dispatch.ps1
"@
    $line = "restrict,from=`"$($conf.SIEM)`" $($conf.KEY) vantage-campaign"
    & "$program\ssh-keygen.exe" -q -t ed25519 -N '""' -C selftest -f "$base\selftest"
    $temporary = 'restrict,from="127.0.0.1,::1" ' + (Get-Content "$base\selftest.pub")
    Set-Content "$ssh\campaign_keys" $line, $temporary -Encoding ASCII
    & icacls.exe "$ssh\campaign_keys" /inheritance:r /grant '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe "$base\selftest" /inheritance:r /grant '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    Set-Service sshd -StartupType Automatic; Start-Service sshd

    # 5. The same way that the SIEM will use, from this machine to itself
    $id = 'selftest-{0}' -f (Get-Date -Format 'yyyyMMddHHmmss')
    function Ask([string]$Text) {
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $answer = & "$program\ssh.exe" -i "$base\selftest" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o LogLevel=ERROR "$user@127.0.0.1" $Text 2>&1 | ForEach-Object { "$_" } | Out-String
        $ErrorActionPreference = $old
        return $answer
    }
    $answer = Ask "start $id check"
    if ($answer -match '"state":"refused"') { throw "the test job was refused. Answer: $answer" }      # the reason is only in this first answer
    for ($i = 0; $i -lt 20 -and $answer -notmatch '"state":"finished"'; $i++) { Start-Sleep -Seconds 2; $answer = Ask "status $id" }
    if ($answer -notmatch '"state":"finished"' -or $answer -notmatch 'RESULT') { throw "the self-test did not finish. Answer: $answer" }
    $refused = Ask 'whoami'
    if ($refused -notmatch '"state":"refused"') { throw "a command outside the list was not refused. Answer: $refused" }
    Set-Content "$ssh\campaign_keys" $line -Encoding ASCII
    Remove-Item "$base\selftest", "$base\selftest.pub" -Force
} catch {
    $problem = $_.Exception.Message
    Write-Warning "Setup failed: $problem"
    Evidence $problem
    try { Undo; Write-Output 'All changes were undone.' } catch { Write-Warning "Undo is not complete: $($_.Exception.Message). Run this script with -Remove." }
    throw "FAILURE: $problem"
}
$answer -split '\\n' | Where-Object { $_ -match 'licence_valid\\*":false' } | Select-Object -First 1 | ForEach-Object { Write-Warning 'The Windows licence has expired: this machine shuts down every hour. See START-HERE.txt.' }
Write-Output 'PASS: this machine is ready for the campaign. Only the SIEM can connect, and only to start the listed tests.'
