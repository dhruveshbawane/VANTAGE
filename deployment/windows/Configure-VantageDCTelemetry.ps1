# Run elevated on the lab domain controller. Adds audit settings; never turns existing auditing off.
# Every run saves the previous state under %ProgramData%\VANTAGE. Undo with -UndoStamp <stamp>.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [ValidatePattern('^\d{8}-\d{6}$')][string]$UndoStamp
)
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
$computer = Get-CimInstance Win32_ComputerSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $os.ProductType -ne 2 -or $ExpectedHostName -ne $env:COMPUTERNAME) {
    throw 'This script is restricted to the named lab domain controller running as a VMware guest.'
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }

$root = Join-Path $env:ProgramData 'VANTAGE'
if ($UndoStamp) {
    $audit = Join-Path $root "audit-policy-$UndoStamp.csv"
    $registry = Join-Path $root "registry-before-$UndoStamp.json"
    if (-not (Test-Path $audit) -or -not (Test-Path $registry)) { throw "No saved state for $UndoStamp." }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Restore the state saved at $UndoStamp")) { return }
    & auditpol.exe /restore "/file:$audit" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'auditpol could not restore the saved policy.' }
    foreach ($item in (Get-Content -Raw $registry | ConvertFrom-Json)) {
        if ($item.Existed) { Set-ItemProperty -Path $item.Path -Name $item.Name -Value $item.Value }
        else { Remove-ItemProperty -Path $item.Path -Name $item.Name -ErrorAction SilentlyContinue }
    }
    Write-Host "Restored the state saved at $UndoStamp."
    return
}

# Success and failure for sign-in activity; success only where failures add little.
$subcategories = [ordered]@{
    'Kerberos Authentication Service'    = 'both'     # 4768, 4771
    'Kerberos Service Ticket Operations' = 'both'     # 4769
    'Credential Validation'              = 'both'     # 4776
    'Logon'                              = 'both'     # 4624, 4625
    'Account Lockout'                    = 'both'
    'Special Logon'                      = 'success'  # 4672
    'User Account Management'            = 'both'     # 4720, 4724, 4740
    'Computer Account Management'        = 'success'  # 4741
    'Security Group Management'          = 'success'  # 4728, 4732, 4756
    'Directory Service Changes'          = 'success'  # 5136, 5137
    'Audit Policy Change'                = 'success'  # 4719
    'Process Creation'                   = 'success'  # 4688
}
$settings = @(
    @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name='ProcessCreationIncludeCmdLine_Enabled'; Value=1 },
    @{ Path='HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name='EnableScriptBlockLogging'; Value=1 }
)
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Enable auditing for: $($subcategories.Keys -join ', ')")) { return }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
New-Item -ItemType Directory -Path $root -Force | Out-Null
& auditpol.exe /backup "/file:$(Join-Path $root "audit-policy-$stamp.csv")" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not back up the audit policy; nothing changed.' }
$previous = foreach ($setting in $settings) {
    $key = Get-Item -Path $setting.Path -ErrorAction SilentlyContinue
    $existed = [bool]($key -and $key.GetValueNames() -contains $setting.Name)
    [pscustomobject]@{ Path = $setting.Path; Name = $setting.Name; Existed = $existed; Value = $(if ($existed) { $key.GetValue($setting.Name) }) }
}
ConvertTo-Json @($previous) | Set-Content -Path (Join-Path $root "registry-before-$stamp.json") -Encoding UTF8
Write-Host "Saved the previous state. Undo with: -UndoStamp $stamp"

foreach ($name in $subcategories.Keys) {
    $arguments = @('/set', "/subcategory:$name", '/success:enable')
    if ($subcategories[$name] -eq 'both') { $arguments += '/failure:enable' }
    & auditpol.exe $arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for '$name'. Undo with -UndoStamp $stamp." }
}
foreach ($setting in $settings) {
    if (-not (Test-Path $setting.Path)) { New-Item -Path $setting.Path -Force | Out-Null }
    New-ItemProperty -Path $setting.Path -Name $setting.Name -PropertyType DWord -Value $setting.Value -Force | Out-Null
}
Write-Host 'Done. Run gpupdate /force, then auditpol /get /category:* to confirm that no GPO overrides these settings.'
