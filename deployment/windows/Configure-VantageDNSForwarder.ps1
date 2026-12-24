# Optional DNS forwarding configuration for the dedicated VANTAGE domain controller.
# Leave it out in an isolated lab: a forwarder gives the domain controller a way to resolve external names.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [Parameter(Mandatory=$true)][System.Net.IPAddress]$ForwarderIP,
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
Import-Module DnsServer
Import-Module ActiveDirectory
$domain = Get-ADDomain
if ($domain.DNSRoot -ne $DomainName) { throw "Current domain $($domain.DNSRoot) does not match expected $DomainName." }
$existing = Get-DnsServerForwarder
if ($existing.IPAddress -contains $ForwarderIP) {
    Write-Host "Forwarder $ForwarderIP is already configured; no change made."
    return
}

if ($PSCmdlet.ShouldProcess($DomainName, "Set DNS forwarder to $ForwarderIP")) {
    $backupDir = Join-Path $env:ProgramData 'VANTAGE\DNS'
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $before = $existing
    $before | Select-Object IPAddress,Timeout,UseRootHint | ConvertTo-Json | Set-Content (Join-Path $backupDir "forwarders-before-$stamp.json") -Encoding UTF8
    Set-DnsServerForwarder -IPAddress $ForwarderIP -UseRootHint $true -PassThru | Out-Null
    Get-DnsServerForwarder | Select-Object IPAddress,UseRootHint
}
