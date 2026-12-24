# Run elevated on a newly provisioned Windows 11 guest after AD/DNS are healthy.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [string]$DomainName = 'corp.example',
    [Parameter(Mandatory=$true)][string]$DomainControllerIP,
    [Parameter(Mandatory=$true)][string]$ExpectedHostIP,
    [string]$OuName = 'VANTAGE-Lab'
)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $computer.Model -notmatch 'VMware' -or $os.ProductType -ne 1) {
    throw 'This script is restricted to a Windows client VMware guest.'
}
if ($ExpectedHostName -cne $env:COMPUTERNAME -or [int]$os.BuildNumber -lt 10240) {
    throw '-ExpectedHostName must be the exact name of this machine, and it must run Windows 10 or 11.'
}
if ($computer.PartOfDomain) { throw 'This endpoint is already domain joined; refusing to change its domain.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }

$adapter = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $ExpectedHostIP -ErrorAction SilentlyContinue |
    Select-Object -First 1 -ExpandProperty InterfaceAlias
if (-not $adapter) { throw "Expected VANTAGE-LAB address $ExpectedHostIP is not configured. Verify no address conflict before joining." }
$dnsBefore = (Get-DnsClientServerAddress -InterfaceAlias $adapter -AddressFamily IPv4).ServerAddresses
$record = Resolve-DnsName -Server $DomainControllerIP -Name "_ldap._tcp.dc._msdcs.$DomainName" -Type SRV
if (-not $record) { throw 'The domain controller SRV record could not be resolved.' }
$ouDn = "OU=$OuName,DC=" + ($DomainName.Split('.') -join ',DC=')
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Set lab DNS server, join $DomainName, and restart")) { return }
$credential = Get-Credential -UserName 'CORP\Administrator' -Message 'Enter the lab domain administrator credential'
$backupDir = Join-Path $env:ProgramData 'VANTAGE\DNS'
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
$backupFile = Join-Path $backupDir ("client-dns-before-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
[pscustomobject]@{ InterfaceAlias=$adapter; ServerAddresses=$dnsBefore } | ConvertTo-Json | Set-Content $backupFile -Encoding UTF8

try {
    Set-DnsClientServerAddress -InterfaceAlias $adapter -ServerAddresses $DomainControllerIP
    Add-Computer -DomainName $DomainName -OUPath $ouDn -Credential $credential -Force -ErrorAction Stop
}
catch {
    if ($dnsBefore) { Set-DnsClientServerAddress -InterfaceAlias $adapter -ServerAddresses $dnsBefore }
    else { Set-DnsClientServerAddress -InterfaceAlias $adapter -ResetServerAddresses }
    throw
}
Restart-Computer -Force
