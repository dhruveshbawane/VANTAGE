# Run only on a newly provisioned, isolated Windows Server lab VM.
# Creates a new forest; promotion is a high impact operation and requires a typed confirmation.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [string]$DomainName = 'corp.example',
    [string]$NetBIOSName = 'CORP',
    [string]$OuName = 'VANTAGE-Lab',
    [switch]$CreateLabStructure
)
$ErrorActionPreference = 'Stop'

$computer = Get-CimInstance Win32_ComputerSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $computer.Model -notmatch 'VMware') {
    throw 'This script is restricted to a VMware guest; refusing to modify a host or other platform.'
}
if ($ExpectedHostName -cne $env:COMPUTERNAME) {
    throw '-ExpectedHostName must be the exact name of this new dedicated guest, for example AD-SERVER-01.'
}
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -ne 2) { throw 'This procedure requires Windows Server; refusing to run on a workstation.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated administrator PowerShell session.'
}

if ($CreateLabStructure) {
    Import-Module ActiveDirectory
    if (-not $computer.PartOfDomain) { throw 'Lab structure can be added only after forest promotion and reboot.' }
    $domain = Get-ADDomain
    if ($domain.DNSRoot -ne $DomainName) { throw "Current domain $($domain.DNSRoot) does not match expected $DomainName." }
    $base = $domain.DistinguishedName
    if (-not $PSCmdlet.ShouldProcess($DomainName, "Create lab OU and security groups under $base")) { return }
    $ouDn = "OU=$OuName,$base"
    if (-not (Get-ADOrganizationalUnit -LDAPFilter "(ou=$OuName)" -SearchBase $base -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $OuName -Path $base -ProtectedFromAccidentalDeletion $true | Out-Null
    }
    foreach ($group in 'VANTAGE-Lab-Analysts','VANTAGE-Lab-Endpoints') {
        if (-not (Get-ADGroup -Filter "Name -eq '$group'" -SearchBase $ouDn -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $group -SamAccountName $group -GroupScope Global -GroupCategory Security -Path $ouDn
        }
    }
    Write-Host "Created lab OU/groups under $base. Add only disposable lab identities using your approved process."
    exit 0
}

if ($computer.PartOfDomain) { throw 'This server is already domain joined; refusing forest creation.' }
if (Get-WindowsFeature AD-Domain-Services | Where-Object Installed) { throw 'AD DS role is already installed; inspect manually before proceeding.' }
if ($DomainName -notmatch '^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$') { throw "Invalid DNS domain: $DomainName" }
if ($NetBIOSName -notmatch '^[A-Za-z0-9]{1,15}$') { throw 'NetBIOS name must be 1-15 letters or digits.' }

Write-Host "Host: $env:COMPUTERNAME | New forest: $DomainName | NetBIOS: $NetBIOSName"
Write-Host 'This creates a new AD forest on this server and reboots it. Use a disposable lab VM only.' -ForegroundColor Yellow
if (-not $PSCmdlet.ShouldProcess($DomainName, 'Create new AD DS forest and reboot')) { return }
$confirmation = Read-Host "Type CREATE-NEW-LAB-FOREST to continue"
if ($confirmation -cne 'CREATE-NEW-LAB-FOREST') { throw 'Confirmation did not match; no changes made.' }

Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Out-Null
$safeModePassword = Read-Host 'Enter a unique DSRM password (store it in your approved password manager)' -AsSecureString
Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $NetBIOSName `
    -InstallDNS -SafeModeAdministratorPassword $safeModePassword -Force

