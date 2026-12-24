# Run only on a newly provisioned, dedicated VANTAGE Windows endpoint VM.
# Enables useful audit telemetry; does not weaken policy or disable controls.
[CmdletBinding(SupportsShouldProcess = $true)]
param([Parameter(Mandatory=$true)][string]$ExpectedHostName)
$ErrorActionPreference = 'Stop'

$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $computer.Model -notmatch 'VMware') {
    throw 'This script is restricted to a VMware guest; refusing to modify a host or other platform.'
}
if ($os.ProductType -ne 1) { throw 'This procedure requires a Windows client endpoint.' }
if ($ExpectedHostName -cne $env:COMPUTERNAME -or [int]$os.BuildNumber -lt 10240) {
    throw '-ExpectedHostName must be the exact name of this machine, and it must run Windows 10 or 11.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated administrator PowerShell session.'
}
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Enable VANTAGE audit telemetry')) { return }

$root = Join-Path $env:ProgramData 'VANTAGE'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
New-Item -ItemType Directory -Path $root -Force | Out-Null
$auditBackup = Join-Path $root "audit-policy-$stamp.csv"
& auditpol.exe /backup /file:$auditBackup | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not back up existing audit policy; no audit settings changed.' }

# Enable success/failure auditing for logons and process creation.
foreach ($subcategory in @('Logon','Process Creation','Account Lockout')) {
    & auditpol.exe /set "/subcategory:$subcategory" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $subcategory. Restore from $auditBackup if required." }
}

# Preserve prior values before enabling command line and PowerShell script logging.
$settings = @(
    @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name='ProcessCreationIncludeCmdLine_Enabled'; Value=1 },
    @{ Path='HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name='EnableScriptBlockLogging'; Value=1 }
)
$previous = foreach ($setting in $settings) {
    $key = Get-Item -Path $setting.Path -ErrorAction SilentlyContinue
    [pscustomobject]@{
        Path = $setting.Path
        Name = $setting.Name
        Existed = [bool]($key -and $key.GetValueNames() -contains $setting.Name)
        Value = if ($key -and $key.GetValueNames() -contains $setting.Name) { $key.GetValue($setting.Name) } else { $null }
    }
}
$previous | ConvertTo-Json | Set-Content -Path (Join-Path $root "registry-before-$stamp.json") -Encoding UTF8
foreach ($setting in $settings) {
    New-Item -Path $setting.Path -Force | Out-Null
    New-ItemProperty -Path $setting.Path -Name $setting.Name -PropertyType DWord -Value $setting.Value -Force | Out-Null
}

# Enable the built-in PowerShell Operational channel if present.
wevtutil.exe sl Microsoft-Windows-PowerShell/Operational /e:true
if ($LASTEXITCODE -ne 0) { Write-Warning 'Could not enable the PowerShell Operational channel; inspect channel state manually.' }
Write-Host "Telemetry enabled. Audit policy backup: $auditBackup"
