# Finishes the lab domain controller in one run: Windows auditing, then Sysmon, then the controlled rule test.
# Run elevated in Windows PowerShell from the install folder. Each stage is verified before the next one starts.
# If a check fails, auditing or Sysmon is rolled back and the script stops with FAILURE. -WhatIf shows the plan and changes nothing.
# It never touches the Elastic Agent installation or enrolment (only restarts its service), the firewall or the network.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [ValidateSet('All', 'Telemetry', 'Sysmon', 'Test')][string]$Stage = 'All'
)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $os.ProductType -ne 2 -or $ExpectedHostName -ne $env:COMPUTERNAME) {
    throw 'This script is restricted to the named lab domain controller running as a VMware guest.'
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }

$configure = Join-Path $PSScriptRoot 'Configure-VantageDCTelemetry.ps1'
$ruleTest = Join-Path $PSScriptRoot 'Test-VantageDCRules.ps1'
$template = Join-Path $PSScriptRoot 'VANTAGE-Sysmon-DC.xml.template'
$sysmon = Join-Path $PSScriptRoot 'Sysmon64.exe'
$sums = Join-Path $PSScriptRoot 'SHA256SUMS'
$state = Join-Path $env:ProgramData 'VANTAGE'
$agent = Join-Path $env:ProgramFiles 'Elastic\Agent\elastic-agent.exe'

# Every file must be the checked one, including the scripts that this one calls.
foreach ($line in (Get-Content $sums)) {
    $hash, $name = $line -split '\s+', 2
    if ($name -notin 'Configure-VantageDCTelemetry.ps1', 'Test-VantageDCRules.ps1', 'VANTAGE-Sysmon-DC.xml.template', 'Sysmon64.exe') { continue }
    $path = Join-Path $PSScriptRoot $name
    if (-not (Test-Path $path)) { throw "$name is missing from the install folder; nothing changed." }
    if ((Get-FileHash $path -Algorithm SHA256).Hash -ne $hash) { throw "$name does not match SHA256SUMS; nothing changed." }
}

function Get-AuditProblems {
    # Returns what is missing. Empty means that auditing works as intended.
    $wanted = [ordered]@{
        'Kerberos Authentication Service' = 'both'; 'Kerberos Service Ticket Operations' = 'both'; 'Credential Validation' = 'both'
        'Logon' = 'both'; 'Account Lockout' = 'both'; 'Special Logon' = 'success'; 'User Account Management' = 'both'
        'Computer Account Management' = 'success'; 'Security Group Management' = 'success'; 'Directory Service Changes' = 'success'
        'Audit Policy Change' = 'success'; 'Process Creation' = 'success'
    }
    $current = @{}
    foreach ($row in (& auditpol.exe /get /category:* /r | Where-Object { $_ } | ConvertFrom-Csv)) { $current[$row.Subcategory.Trim()] = $row.'Inclusion Setting' }
    foreach ($name in $wanted.Keys) {
        if ($current[$name] -notmatch 'Success' -or ($wanted[$name] -eq 'both' -and $current[$name] -notmatch 'Failure')) { "auditing '$name' is '$($current[$name])'" }
    }
    foreach ($item in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled'),
                      @('HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging')) {
        $value = Get-ItemProperty -Path $item[0] -Name $item[1] -ErrorAction SilentlyContinue
        if (-not $value -or $value.($item[1]) -ne 1) { "$($item[1]) is not on" }
    }
}

function Test-ProcessEvent([string]$Log, [int]$Id) {
    # Starts one harmless process with a unique text and looks for it in the log.
    $mark = 'VANTAGE-CHECK-{0}' -f [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $since = (Get-Date).AddSeconds(-5)
    & "$env:SystemRoot\System32\cmd.exe" /c "rem $mark"
    for ($try = 0; $try -lt 10; $try++) {
        Start-Sleep -Seconds 1
        $found = Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Id; StartTime = $since } -ErrorAction SilentlyContinue | Where-Object { $_.ToXml().Contains($mark) }
        if ($found) { return $true }
    }
    return $false
}

function Get-SysmonParts {
    @(Get-Service 'Sysmon*' -ErrorAction SilentlyContinue | ForEach-Object { "service $($_.Name) ($($_.Status))" }) +
    @(Get-CimInstance Win32_SystemDriver -Filter "Name LIKE 'Sysmon%'" -ErrorAction SilentlyContinue | ForEach-Object { "driver $($_.Name) ($($_.State))" })
}

function Invoke-Telemetry {
    $problems = @(Get-AuditProblems)
    if ($problems.Count -eq 0) { Write-Host 'PASS auditing: already configured; nothing changed.'; return }
    Write-Host "Auditing to complete: $($problems.Count) settings."
    & $configure -ExpectedHostName $ExpectedHostName
    $stamp = (Get-ChildItem (Join-Path $state 'audit-policy-*.csv') | Sort-Object LastWriteTime | Select-Object -Last 1).BaseName -replace '^audit-policy-', ''
    & gpupdate.exe /target:computer /force | Out-Null
    $problems = @(Get-AuditProblems)
    if ($problems.Count -eq 0 -and -not (Test-ProcessEvent 'Security' 4688)) { $problems = @('no 4688 event with a command line was written') }
    if ($problems.Count -gt 0) {
        & $configure -ExpectedHostName $ExpectedHostName -UndoStamp $stamp
        throw "Auditing did not stay on, probably because a group policy controls it. The previous state was restored. Problems: $($problems -join '; ')"
    }
    Write-Host "PASS auditing: 12 categories, command lines and script logging are on and survive gpupdate. Undo: .\Configure-VantageDCTelemetry.ps1 -ExpectedHostName $ExpectedHostName -UndoStamp $stamp"
}

function Invoke-Sysmon {
    $schema = [regex]::Match((((& $sysmon -accepteula -s) -join "`n") -replace "`0", ''), 'schemaversion="(\d+\.\d+)"').Groups[1].Value
    if (-not $schema) { $schema = '4.90' }   # supported by the pinned Sysmon 15.31, whose own version is 4.91
    New-Item -ItemType Directory -Path $state -Force | Out-Null
    $config = Join-Path $state 'VANTAGE-Sysmon-DC.xml'
    (Get-Content $template -Raw).Replace('schemaversion="SCHEMA_VERSION"', "schemaversion=`"$schema`"") | Set-Content $config -Encoding UTF8
    & $sysmon -accepteula -i $config | Out-Null
    $code = $LASTEXITCODE
    if ($code -ne 0 -or -not (Test-ProcessEvent 'Microsoft-Windows-Sysmon/Operational' 1)) {
        & $sysmon -u force | Out-Null
        throw "Sysmon did not record a test process (exit code $code), so it was removed again."
    }
    Restart-Service 'Elastic Agent'   # opens the new event log
    Write-Host "PASS Sysmon $((Get-Item $sysmon).VersionInfo.ProductVersion): installed, schema $schema, test event recorded. Undo: .\Sysmon64.exe -u"
}

function Wait-Agent {
    $ErrorActionPreference = 'Continue'   # Windows PowerShell treats redirected error text as a failure otherwise
    # In the first real run the agent needed more than two minutes after the restart that Sysmon requires.
    for ($try = 0; $try -lt 120; $try++) {
        $status = $null
        try { $status = (& $agent status --output json 2>$null) -join "`n" | ConvertFrom-Json } catch { }
        if ($status -and $status.FleetState -eq 2 -and $status.state -eq 2) { Write-Host 'PASS Elastic Agent: healthy and connected to Fleet.'; return }
        Start-Sleep -Seconds 5
    }
    throw 'Elastic Agent was not healthy after ten minutes. Auditing and Sysmon stay as they are. When elastic-agent.exe status shows Connected, continue with -Stage Test'
}

# --- checks before the first change ---
$stages = if ($Stage -eq 'All') { 'Telemetry', 'Sysmon', 'Test' } else { @($Stage) }
if ($stages -contains 'Sysmon') {
    $existing = @(Get-SysmonParts)
    if ($existing.Count -gt 0) {
        Write-Host "Sysmon is already installed: $($existing -join ', '). It will not be changed."
        $stages = @($stages | Where-Object { $_ -ne 'Sysmon' })
    }
    elseif (-not (Test-Path $sysmon)) { throw 'Sysmon64.exe is missing from the install folder; nothing changed.' }
    else {
        $signature = Get-AuthenticodeSignature $sysmon
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "Sysmon64.exe has no valid Microsoft signature ($($signature.Status)); nothing changed." }
        Write-Host 'Checked: Sysmon64.exe has a valid Microsoft signature.'
    }
}
if ($stages -contains 'Test') { Import-Module ActiveDirectory }   # needed by the rule test; fails here, before any change
$agentService = Get-Service 'Elastic Agent' -ErrorAction SilentlyContinue
if (-not $agentService -or $agentService.Status -ne 'Running') { throw 'The Elastic Agent service is not running; nothing changed.' }
Write-Host "Checked: files match SHA256SUMS, Elastic Agent is running, $(@(Get-AuditProblems).Count) audit settings still to turn on."
if ($Stage -eq 'Sysmon' -and @(Get-AuditProblems).Count -gt 0) { throw 'Auditing is not complete. Run the Telemetry stage first; nothing changed.' }
$plan = @{ Telemetry = 'turn on Windows auditing'; Sysmon = 'install Sysmon and restart Elastic Agent'; Test = 'create, use and delete one test account and one test group' }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, (@($stages | ForEach-Object { $plan[$_] }) -join ', then '))) { Write-Host 'All checks passed. Nothing changed.'; return }

Write-Host ('Start (UTC): {0:yyyy-MM-ddTHH:mm:ssZ}' -f [DateTime]::UtcNow)
$name = ''
try {
    foreach ($name in $stages) {
        switch ($name) {
            'Telemetry' { Invoke-Telemetry }
            'Sysmon' { Invoke-Sysmon }
            'Test' { Wait-Agent; & $ruleTest -ExpectedHostName $ExpectedHostName; Write-Host 'PASS rule test: the expected events were written and the test objects are gone.' }
        }
    }
    if ($stages -notcontains 'Test') { $name = 'agent check'; Wait-Agent }
}
catch {
    Write-Host "FAILURE in stage $name. Later stages did not run."
    throw
}
Write-Host ('SUCCESS: finished stages {0} at {1:HH:mm:ss} UTC.' -f ($stages -join ', '), [DateTime]::UtcNow)
