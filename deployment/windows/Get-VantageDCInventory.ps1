# Read-only inventory of the lab domain controller. Run elevated on the DC, before anything is installed.
# Changes no setting. Writes addresses.csv, accounts.csv and report.txt to a new folder that only administrators can read.
# These files contain original names and addresses: keep them private.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [Parameter(Mandatory=$true)][string]$SiemAddress,
    [string]$OutputFolder = 'C:\VANTAGE\inventory'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $os.ProductType -ne 2 -or $ExpectedHostName -ne $env:COMPUTERNAME) {
    throw 'Restricted to the named lab domain controller.'
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
if (Test-Path -LiteralPath $OutputFolder) { throw "$OutputFolder already exists; remove or rename it first." }
New-Item -ItemType Directory -Path $OutputFolder | Out-Null
& icacls.exe $OutputFolder /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict access to the output folder.' }

Get-NetIPAddress | Where-Object { $_.IPAddress -notin '127.0.0.1', '::1' } |
    Select-Object IPAddress, InterfaceAlias, @{n='State';e={"$($_.AddressState)"}} |
    Export-Csv -LiteralPath (Join-Path $OutputFolder 'addresses.csv') -NoTypeInformation -Encoding UTF8

Import-Module ActiveDirectory
@(Get-ADUser -Filter * -Properties DisplayName) + @(Get-ADComputer -Filter * -Properties DisplayName) |
    Select-Object SamAccountName, @{n='SID';e={$_.SID.Value}}, ObjectClass, DisplayName |
    Export-Csv -LiteralPath (Join-Path $OutputFolder 'accounts.csv') -NoTypeInformation -Encoding UTF8

# Each check is separate, so that one failure does not hide the others.
$checks = [ordered]@{
    'Windows and PowerShell version' = { "$($os.Caption) $($os.Version), PowerShell $($PSVersionTable.PSVersion)" }
    'Free space on C: in GB'         = { [math]::Round((Get-PSDrive C).Free / 1GB, 1) }
    'Free memory in GB'              = { [math]::Round($os.FreePhysicalMemory / 1MB, 1) }
    'UTC time'                       = { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    'Time source'                    = { & w32tm.exe /query /source }
    'Fleet Server, TCP 8220'         = { (Test-NetConnection $SiemAddress -Port 8220 -WarningAction SilentlyContinue).TcpTestSucceeded }
    'Logstash, TCP 5044'             = { (Test-NetConnection $SiemAddress -Port 5044 -WarningAction SilentlyContinue).TcpTestSucceeded }
    'Existing agent or Sysmon'       = { $found = @(Get-Service 'Elastic Agent', 'Sysmon*' -ErrorAction SilentlyContinue); if ($found) { $found.Name -join ', ' } else { 'none' } }
    'Account lockout threshold'      = { (Get-ADDefaultDomainPasswordPolicy).LockoutThreshold }
    'Security log size in MB'        = { [math]::Round((Get-WinEvent -ListLog Security).MaximumSizeInBytes / 1MB) }
    'Defender mode'                  = { (Get-MpComputerStatus).AMRunningMode }
}
$report = foreach ($name in $checks.Keys) {
    try { $value = (& $checks[$name]) -join '; ' } catch { $value = "check failed: $($_.Exception.Message)" }
    '{0}: {1}' -f $name, $value
}
$report += '', 'Audit policy:'
$report += & auditpol.exe /get /category:*
$report | Set-Content -LiteralPath (Join-Path $OutputFolder 'report.txt') -Encoding UTF8
$report | Select-Object -First $checks.Count
Write-Output "Saved to $OutputFolder. Nothing was installed or changed."
