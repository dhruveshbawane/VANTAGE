# Configure the dedicated VANTAGE lab domain's default lockout policy.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [string]$DomainName = 'corp.example'
)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $ExpectedHostName -cne $env:COMPUTERNAME -or $os.ProductType -ne 2) {
    throw 'This script is restricted to the dedicated VANTAGE Windows Server VMware guest, and -ExpectedHostName must be its exact name.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
Import-Module ActiveDirectory
$domain = Get-ADDomain
if ($domain.DNSRoot -ne $DomainName) { throw "Current domain $($domain.DNSRoot) does not match expected $DomainName." }
$policy = Get-ADDefaultDomainPasswordPolicy
$backupDir = Join-Path $env:ProgramData 'VANTAGE\AD'
if ($PSCmdlet.ShouldProcess($DomainName, 'Set lab account lockout threshold to 10 attempts for 15 minutes')) {
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    $policy | Select-Object LockoutThreshold,LockoutDuration,LockoutObservationWindow,MinPasswordLength,ComplexityEnabled |
        ConvertTo-Json | Set-Content (Join-Path $backupDir ("default-password-policy-before-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')) -Encoding UTF8
    Set-ADDefaultDomainPasswordPolicy -Identity $domain.DistinguishedName -LockoutThreshold 10 -LockoutDuration '00:15:00' -LockoutObservationWindow '00:15:00'
    Get-ADDefaultDomainPasswordPolicy | Select-Object LockoutThreshold,LockoutDuration,LockoutObservationWindow
}
