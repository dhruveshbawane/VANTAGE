# Runs the requested, allow-listed campaign actions. Started only by the task "VANTAGE Campaign Worker" (SYSTEM, no schedule).
# Every request is checked again here, because the folder "inbox" is writable for the account without rights.
$ErrorActionPreference = 'Stop'
$base = $PSScriptRoot
$settings = Get-Content -Raw "$base/settings.json" | ConvertFrom-Json          # siem, allow_restart; written by the setup
$prefix = ($settings.siem -split '\.')[0..2] -join '.'
$type = (Get-CimInstance Win32_OperatingSystem).ProductType
$role = if ($type -eq 2) { 'dc' } elseif ($type -eq 1) { 'workstation' } else { 'none' }
$allowed = @{
    dc          = @{ 'check' = @(); 'cleanup' = @(); 'domain-test' = @('number'); 'scenario' = @('number'); 'scenario-cleanup' = @('number') }
    workstation = @{ 'check' = @(); 'cleanup' = @(); 'endpoint-test' = @('linux', 'number'); 'host-test' = @('smb'); 'iis-check' = @(); 'iis-install' = @(); 'iis-remove' = @(); 'restart' = @(); 'scenario' = @('number'); 'scenario-cleanup' = @('number') }
}[$role]
$serviceName, $servicePath = 'VANTAGE Validation Service', "$env:SystemRoot\System32\vantage-validation-no-program.exe"      # of scenario S21
$testName = '^VANTAGE-TEST-\d{6}(-grp)?$'
function Now { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Save($Job, $State) { $State | ConvertTo-Json -Compress | Set-Content "$Job/state.new" -Encoding ASCII; Move-Item "$Job/state.new" "$Job/state.json" -Force }

function Leftovers {
    $found = @()
    if ($role -eq 'dc') {
        Import-Module ActiveDirectory
        $found += @(Get-ADObject -Filter "SamAccountName -like 'VANTAGE-TEST-*'" -Properties SamAccountName | Where-Object { $_.SamAccountName -match $testName } | ForEach-Object { "domain object $($_.SamAccountName)" })
    } else {
        $found += @(Get-LocalUser | Where-Object { $_.Name -match $testName } | ForEach-Object { "local account $($_.Name)" })
        if (Get-CimInstance Win32_Service -Filter "Name='$serviceName'") { $found += "service $serviceName" }
        if (Get-ScheduledTask -TaskName 'detection-test' -ErrorAction SilentlyContinue) { $found += 'scheduled task detection-test' }
        try { if (@((Get-MpPreference).ExclusionPath) -contains 'C:\detection-test') { $found += 'Defender exclusion C:\detection-test' } } catch { }
        if (Test-Path (Join-Path $env:ProgramData 'VANTAGE/iis-features-added.txt')) { $found += 'IIS test site (action iis-remove)' }
        if (Get-NetFirewallRule -DisplayName 'Lab IIS block all except SIEM', 'Lab IIS allow SIEM' -ErrorAction SilentlyContinue) { $found += 'IIS firewall rules (action iis-remove)' }
    }
    return $found
}
function Check {
    $os = Get-CimInstance Win32_OperatingSystem
    $licence = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" | Where-Object LicenseStatus -eq 1).Count -gt 0
    $result = @{ role = $role; utc = (Now); uptime_minutes = [int]((Get-Date) - $os.LastBootUpTime).TotalMinutes; licence_valid = $licence; allow_restart = [bool]$settings.allow_restart
        sysmon = @(Get-Service 'Sysmon*' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running').Count -gt 0
        agent = @(Get-Service 'Elastic Agent' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running').Count -gt 0; leftovers = @(Leftovers); scenarios = @{} }
    foreach ($file in @(Get-ChildItem "$base/scenarios" -Filter 'S*.ps1' -File -ErrorAction SilentlyContinue)) { $result.scenarios[$file.BaseName] = (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLower() }
    'RESULT ' + ($result | ConvertTo-Json -Compress)
}
function Cleanup {
    if ($role -eq 'dc') {
        Import-Module ActiveDirectory
        Get-ADObject -Filter "SamAccountName -like 'VANTAGE-TEST-*'" -Properties SamAccountName | Where-Object { $_.SamAccountName -match $testName } | ForEach-Object { Remove-ADObject $_ -Confirm:$false; "removed $($_.SamAccountName)" }
    } else {
        Get-LocalUser | Where-Object { $_.Name -match $testName } | ForEach-Object { Remove-LocalUser -Name $_.Name; "removed $($_.Name)" }
        Get-CimInstance Win32_Service -Filter "Name='$serviceName'" | Where-Object { $_.PathName -eq $servicePath } | ForEach-Object { $null = Invoke-CimMethod -InputObject $_ -MethodName Delete; "removed the service $serviceName" }
        if (Get-ScheduledTask -TaskName 'detection-test' -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName 'detection-test' -Confirm:$false; 'removed the task detection-test' }
    }
    Check
}
function Command([string]$Action, $Values, [string]$Id) {
    # Text for a new Windows PowerShell. All values have passed the checks below: digits, dots and commas only.
    $tests = "$base/tests"
    switch ($Action) {
        'domain-test'   { "& '$tests/Start-VantageDomainTest.ps1' -ExpectedHostName '$env:COMPUTERNAME' -Number '$($Values.number)' -ReleaseFile '$base/inbox/$Id.release'" }
        'endpoint-test' { "& '$tests/Start-VantageEndpointTest.ps1' -LinuxTarget '$($Values.linux)' -DomainAccount 'VANTAGE-TEST-$($Values.number)'" }
        'host-test'     { "& '$tests/Start-VantageHostTest.ps1' -SmbTargets '$($Values.smb -split ',' -join "','")'" }
        'iis-check'     { "& '$tests/Install-VantageIISLab.ps1' -SiemAddress '$($settings.siem)' -WhatIf" }
        'iis-install'   { "& '$tests/Install-VantageIISLab.ps1' -SiemAddress '$($settings.siem)'" }
        'scenario'         { "& '$base/scenarios/S$($Values.number).ps1' -RunId '$Id'" + $(if ($Values.targets) { " -Targets '$($Values.targets -split ',' -join "','")'" }) }
        'scenario-cleanup' { "& '$base/scenarios/S$($Values.number).ps1' -RunId '$Id' -Cleanup" + $(if ($Values.targets) { " -Targets '$($Values.targets -split ',' -join "','")'" }) }
        'iis-remove'    { "& '$tests/Install-VantageIISLab.ps1' -Remove" }
    }
}

# Old answers to simple questions are of no use; the records of tests stay.
Get-ChildItem "$base/jobs" -Directory -Filter 'check-*' | Where-Object { $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddDays(-1) } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
foreach ($file in @(Get-ChildItem "$base/inbox" -Filter '*.req' -File)) {
    $id = $file.BaseName
    if ($id -cnotmatch '^[a-z0-9-]{4,48}$') { Remove-Item $file.FullName -Force; continue }
    $job = "$base/jobs/$id"
    if (Test-Path $job) { Remove-Item $file.FullName -Force; continue }
    try { New-Item -ItemType Directory $job -ErrorAction Stop | Out-Null } catch { continue }   # another worker was faster
    $request = "$(Get-Content -Raw $file.FullName)".Trim(); Remove-Item $file.FullName -Force
    $state = @{ id = $id; state = 'running'; exit = $null; action = ''; started = (Now); ended = $null }
    Set-Content "$job/beat" ''; Set-Content "$job/log.txt" '' -NoNewline
    try {
        if ($request -cnotmatch '^start ([a-z0-9-]{4,48}) ([a-z-]{3,20})((?: [a-z]+=[0-9.,]+)*)$' -or $Matches[1] -cne $id) { throw 'request refused' }
        $action = $Matches[2]; $state.action = $action; $values = @{}
        foreach ($pair in @($Matches[3].Trim() -split ' ' | Where-Object { $_ })) { $key, $value = $pair -split '=', 2; $values[$key] = $value }
        if (-not $allowed -or -not $allowed.ContainsKey($action)) { throw "action $action is not allowed on this machine" }
        $given = @($values.Keys | Where-Object { -not ($_ -eq 'targets' -and $action -like 'scenario*') } | Sort-Object)      # targets are optional there
        if (Compare-Object @($allowed[$action] | Sort-Object) $given) { throw 'wrong values for this action' }
        if ($action -like 'scenario*') {
            if ($values.number -notmatch '^\d{2}$' -or -not (Test-Path "$base/scenarios/S$($values.number).ps1")) { throw "scenario S$($values.number) is not installed on this machine" }
        } elseif ($values.ContainsKey('number') -and $values.number -notmatch '^\d{6}$') { throw 'number must have six digits' }
        foreach ($address in @(@($values.linux) + @("$($values.smb),$($values.targets)" -split ',') | Where-Object { $_ })) {
            if ($address -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or -not $address.StartsWith("$prefix.")) { throw 'only addresses of the lab network are allowed' }
        }
        Save $job $state
        if ($action -eq 'check') { Check | Set-Content "$job/log.txt" -Encoding ASCII; $code = 0 }
        elseif ($action -eq 'cleanup') { Cleanup | Set-Content "$job/log.txt" -Encoding ASCII; $code = 0 }
        elseif ($action -eq 'restart') {
            if (-not $settings.allow_restart) { throw 'restarts were not allowed during the setup; restart this machine by hand' }
            & shutdown.exe /r /t 20 /c 'VANTAGE campaign: Windows needs a restart for the IIS test'; $code = $LASTEXITCODE
            Set-Content "$job/log.txt" 'restart in 20 seconds'
        } else {
            $text = "try { $(Command $action $values $id) 2>&1 3>&1 | ForEach-Object { `"`$_`" } } catch { `"`$(`$_.Exception.Message)`"; exit 1 }"
            Set-Content "$job/run.ps1" $text -Encoding ASCII
            $child = Start-Process powershell.exe -ArgumentList '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$job/run.ps1`"" -RedirectStandardOutput "$job/log.txt" -RedirectStandardError "$job/errors.txt" -PassThru
            $null = $child.Handle                                    # without this, ExitCode stays empty
            $end = [DateTime]::UtcNow.AddMinutes(60)
            while (-not $child.WaitForExit(3000)) { Set-Content "$job/beat" ''; if ([DateTime]::UtcNow -gt $end) { $child.Kill(); throw 'stopped after 60 minutes' } }
            $code = $child.ExitCode
        }
        $state.exit = $code
    } catch { Add-Content "$job/log.txt" "FAILURE: $($_.Exception.Message)"; $state.exit = 1 }
    $state.state = 'finished'; $state.ended = (Now); Save $job $state
    Remove-Item "$base/inbox/$id.release" -Force -ErrorAction SilentlyContinue
}
