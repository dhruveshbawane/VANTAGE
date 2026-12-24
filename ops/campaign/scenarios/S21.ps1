# Scenario S21: create one disabled service without a program, check that Windows recorded it, delete it. Windows PowerShell 5.1, administrator.
# Contract: docs/event-script-interface.md. The service cannot run: it is disabled, it is never started, and its program does not exist.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-z0-9-]{4,60}$')][string]$RunId, [string[]]$Targets = @(), [switch]$Cleanup)
$ErrorActionPreference = 'Stop'
$scenario = 'S21'
if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'VMware') { throw 'Restricted to a VMware guest of the lab.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator rights are required.' }
$name = 'VANTAGE Validation Service'
$program = "$env:SystemRoot\System32\vantage-validation-no-program.exe"      # only administrators can write there, and the file must not exist
$started = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); $actions = 0

function Find-TestService { Get-CimInstance Win32_Service -Filter "Name='$name'" }
function Remove-TestService {
    # True if the service is gone. A service with the same name but another program is not ours and stays.
    for ($try = 0; $try -lt 15; $try++) {
        $service = Find-TestService
        if (-not $service) { return $true }
        if ($service.PathName -ne $program) { Write-Warning 'A service with the test name has another program. It was not created by this script and stays.'; return $false }
        $null = Invoke-CimMethod -InputObject $service -MethodName Delete
        Start-Sleep -Seconds 1
    }
    return $false
}
$clean = $false
try {
    if (-not $Cleanup) {
        if (Test-Path $program) { throw 'The program path of the test service exists. Nothing was changed.' }
        if (-not (Remove-TestService)) { throw 'A service with the test name already exists and could not be removed.' }
        $begin = (Get-Date).AddSeconds(-2)
        $null = New-Service -Name $name -BinaryPathName $program -DisplayName $name -StartupType Disabled
        $actions = 1
        $service = Find-TestService
        if (-not $service -or $service.StartMode -ne 'Disabled' -or $service.State -ne 'Stopped') { throw 'The test service is not in the expected state (disabled and stopped).' }
        Write-Output 'Test service created: disabled, stopped, no program.'

        # Event 7045 with exactly this name and program.
        $record = $null
        for ($try = 0; $try -lt 15 -and -not $record; $try++) {
            $record = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7045; StartTime = $begin } -ErrorAction SilentlyContinue |
                Where-Object { $_.Properties[0].Value -eq $name -and $_.Properties[1].Value -eq $program } | Select-Object -First 1
            if (-not $record) { Start-Sleep -Seconds 2 }
        }
        if (-not $record) { throw 'The service was created, but Windows wrote no event 7045 for it.' }
        Write-Output "System event 7045, record $($record.RecordId), names the test service."
    }
}
finally { $clean = Remove-TestService }
if ($clean) { Write-Output 'The test service does not exist any more.' }
$state = if ($clean) { 'done' } else { 'open' }
Write-Output ('SCENARIO-RESULT ' + (@{ scenario = $scenario; run = $RunId; started = $started; ended = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); actions = $actions; cleanup = $state } | ConvertTo-Json -Compress))
if (-not $clean) { throw 'The test service is still there. Run this script again with -Cleanup.' }
