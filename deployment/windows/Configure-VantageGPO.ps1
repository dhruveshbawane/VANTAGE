# Run elevated on the domain controller after Deploy-VantageAD.ps1 -CreateLabStructure.
# Creates/updates VANTAGE-Lab-Audit GPO and links it only to the lab OU.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [string]$DomainName = 'corp.example',
    [string]$OuName = 'VANTAGE-Lab',
    [string]$GpoName = 'VANTAGE-Lab-Audit'
)
$ErrorActionPreference = 'Stop'

$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $computer.Model -notmatch 'VMware' -or
    $ExpectedHostName -cne $env:COMPUTERNAME -or $os.ProductType -ne 2) {
    throw 'This script is restricted to the dedicated VANTAGE Windows Server VMware guest, and -ExpectedHostName must be its exact name.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated domain administrator session.'
}

Import-Module ActiveDirectory
Import-Module GroupPolicy
$domain = Get-ADDomain
if ($domain.DNSRoot -ne $DomainName) { throw "Current domain $($domain.DNSRoot) does not match expected $DomainName." }
$ouDn = "OU=$OuName,$($domain.DistinguishedName)"
if (-not (Get-ADOrganizationalUnit -Identity $ouDn -ErrorAction SilentlyContinue)) {
    throw "Expected lab OU is missing: $ouDn. Run Deploy-VantageAD.ps1 -CreateLabStructure first."
}

$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $PSCmdlet.ShouldProcess($GpoName, "Configure endpoint telemetry and link only to $ouDn")) { return }
$backupDir = Join-Path $env:ProgramData 'VANTAGE\GPO'
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
if ($gpo) {
    $backupPath = Join-Path $backupDir (Get-Date -Format 'yyyyMMdd-HHmmss')
    New-Item -ItemType Directory -Path $backupPath -Force | Out-Null
    Backup-GPO -Guid $gpo.Id -Path $backupPath | Out-Null
} else {
    $gpo = New-GPO -Name $GpoName -Comment 'VANTAGE lab endpoint audit telemetry only'
}

$settings = @(
    @{ Key='HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name='EnableScriptBlockLogging'; Value=1 },
    @{ Key='HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name='ProcessCreationIncludeCmdLine_Enabled'; Value=1 }
)
foreach ($setting in $settings) {
    Set-GPRegistryValue -Name $GpoName -Key $setting.Key -ValueName $setting.Name -Type DWord -Value $setting.Value | Out-Null
}

$inheritance = Get-GPInheritance -Target $ouDn
if ($inheritance.GpoLinks.DisplayName -notcontains $GpoName) {
    New-GPLink -Name $GpoName -Target $ouDn -LinkEnabled Yes | Out-Null
}
Write-Host "Configured $GpoName and linked it to $ouDn only. Run gpupdate /force on the new endpoint and verify resultant policy."
