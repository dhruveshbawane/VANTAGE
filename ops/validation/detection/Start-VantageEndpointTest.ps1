# Windows 11 part of the detection test session. Run elevated in Windows PowerShell on the domain-joined lab endpoint,
# while Start-VantageDomainTest.ps1 waits on the domain controller and port-test-listener.py runs on the Linux endpoint.
# 1. creates a DISABLED local account, makes one failed logon with it, adds it to Administrators, removes it, deletes it
# 2. makes six failed logons for the domain test account with random passwords   3. connects to 12 ports of the Linux endpoint
# Uses no real account and no real password. Changes nothing permanently.
[CmdletBinding(SupportsShouldProcess = $true)]
param([Parameter(Mandatory=$true)][string]$LinuxTarget, [Parameter(Mandatory=$true)][string]$DomainAccount)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($computer.Manufacturer -notmatch 'VMware' -or (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) { throw 'Restricted to a lab workstation running as a VMware guest.' }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
if (-not $computer.PartOfDomain) { throw 'This machine is not joined to the lab domain; nothing changed.' }
if ($DomainAccount -cnotmatch '^VANTAGE-TEST-\d{6}$') { throw 'Use the test account name shown on the domain controller; real accounts are refused.' }
$portTest = Join-Path $PSScriptRoot 'Test-VantagePortRule.ps1'
if (-not (Test-Path $portTest)) { throw 'Test-VantagePortRule.ps1 is missing from this folder; nothing changed.' }
$name = 'VANTAGE-TEST-{0}' -f (Get-Date -Format 'HHmmss')
if ($name -eq $DomainAccount -or (Get-LocalUser -Name $name -ErrorAction SilentlyContinue)) { throw 'The name is in use; run the script again.' }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Create, use and delete the disabled local account $name; six failed logons for $DomainAccount; 12 connections to $LinuxTarget")) { Write-Output 'All checks passed. Nothing changed.'; return }

$native = Add-Type -Name Native -Namespace VantageTest -PassThru -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool LogonUserW(string user, string domain, string password, int type, int provider, out IntPtr token);
'@
function Invoke-WrongLogon([string]$User, [string]$Domain) {
    $token = [IntPtr]::Zero
    if ($native::LogonUserW($User, $Domain, [Guid]::NewGuid().ToString(), 3, 0, [ref]$token)) { throw 'Unexpected successful logon; stopping.' }
}

$since = Get-Date
Write-Output ('Start (UTC): {0:yyyy-MM-ddTHH:mm:ssZ}' -f $since.ToUniversalTime())
$administrators = 'S-1-5-32-544'
$sid = ''
try {
    $secret = ConvertTo-SecureString ('Aa1!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $sid = (New-LocalUser -Name $name -Password $secret -Disabled).SID.Value   # 4720, and 4728 for the default group
    Invoke-WrongLogon $name '.'                                                # one 4625
    Add-LocalGroupMember -SID $administrators -Member $name                    # 4732; the account stays disabled
}
finally {
    if ($sid) {
        try { Remove-LocalGroupMember -SID $administrators -Member $name } catch { Write-Warning "Group cleanup: $($_.Exception.Message)" }
        try { Remove-LocalUser -Name $name } catch { Write-Warning "Account cleanup: $($_.Exception.Message)" }
    }
}
if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw "FAILURE: delete the local account $name by hand." }
Write-Output 'Cleanup: the local test account is deleted.'
foreach ($number in 1..6) { Invoke-WrongLogon $DomainAccount $computer.Domain; Start-Sleep -Seconds 1 }
Write-Output "Six failed logons made for $DomainAccount."
& $portTest -Target $LinuxTarget

$failures = @()
foreach ($expected in @(@(4720, $name), @(4625, $name), @(4732, $sid))) {
    $count = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$expected[0]; StartTime=$since.AddSeconds(-2)} -ErrorAction SilentlyContinue |
        Where-Object { $_.ToXml() -match [regex]::Escape($expected[1]) }).Count
    Write-Output "event $($expected[0]): $count for the local test account"
    if ($count -eq 0) { $failures += $expected[0] }
}
if ($failures.Count -gt 0) { throw "FAILURE: Windows did not write: $($failures -join ', ')." }
Write-Output 'PASS: local events were written. Now press Enter on the domain controller, and leave this machine on for 10 minutes.'
