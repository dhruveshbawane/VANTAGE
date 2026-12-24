# Run elevated on the lab domain controller. Checks everything first, then installs and enrols Elastic Agent.
# Use -WhatIf to run only the checks. The enrolment token is prompted for, checked before anything changes, and never shown or stored.
# Use -EnrolOnly when the agent is installed but "Not enrolled into Fleet": it only enrols, and reinstalls nothing.
# With -EnrolOnly, -FromClipboard reads the token from the clipboard instead of asking for it, then clears the clipboard.
# Elastic Agent accepts the token only as an argument of its own process, so local administrators can see it there until that process ends.
# Success is reported only when the agent itself says that it is connected to Fleet.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory=$true)][string]$ExpectedHostName,
    [Parameter(Mandatory=$true)][string]$PackageZip,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9A-Fa-f]{128}$')][string]$PackageSha512,
    [Parameter(Mandatory=$true)][string]$CaPath,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$CaSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^https://[^/:]+:\d+$')][string]$FleetUrl,
    [int]$LogstashPort = 5044,
    [switch]$EnrolOnly,
    [switch]$FromClipboard
)
$ErrorActionPreference = 'Stop'
if ($FromClipboard -and -not $EnrolOnly) { throw '-FromClipboard works only together with -EnrolOnly; nothing changed.' }
$ProgressPreference = 'SilentlyContinue'

function ConvertTo-EnrolmentToken([string]$Text) {
    $again = if ($FromClipboard) { 'Copy the token again.' } else { 'Copy the token again and paste with a right-click.' }
    # Removes spaces, tabs and line breaks around the token. Messages describe the problem and never contain the input.
    $value = $Text.Trim([char[]](32, 9, 13, 10))
    if (-not $value) { throw 'The enrolment token was empty.' }
    if ($value.IndexOf([char]0x16) -ge 0) { throw 'The input contains the Ctrl+V control character instead of the pasted text. ' + $(if ($FromClipboard) { $again } else { 'Paste with a right-click.' }) }
    foreach ($character in $value.ToCharArray()) {
        if ([char]::IsControl($character)) { throw "The input contains a control character. $again" }
    }
    if ($value -cnotmatch '^[A-Za-z0-9+/]{20,}={0,2}$') { throw 'The input is not an enrolment token: it has other characters than a token, or is too short.' }
    try { $decoded = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($value)) } catch { throw 'The input is not a complete enrolment token.' }
    if ($decoded -cnotmatch '^[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$') { throw 'The input is not a complete enrolment token.' }
    # Elasticsearch 9.6.0 makes tokens from a 20-character ID and a 22-character key; a cut token can still look valid otherwise.
    if ($FromClipboard -and $decoded -cnotmatch '^[A-Za-z0-9_-]{20}:[A-Za-z0-9_-]{22}$') { throw 'The token is incomplete or has extra text. Copy it again.' }
    return $value
}

function Read-EnrolmentToken {
    for ($try = 1; $try -le 3; $try++) {
        $secure = Read-Host 'Paste the enrolment token for the domain controller policy with a right-click, then press Enter' -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { return ConvertTo-EnrolmentToken ([Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)) }
        catch { Write-Warning $_.Exception.Message }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    throw 'No valid enrolment token was entered; nothing changed.'
}

function ConvertFrom-ProtectedText([Security.SecureString]$Secure) {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function ConvertTo-ProtectedText([string]$Text) {
    $secure = New-Object Security.SecureString
    foreach ($character in $Text.ToCharArray()) { $secure.AppendChar($character) }
    $secure.MakeReadOnly()
    return $secure
}

function Get-ClipboardToken {
    # Returns the checked token as a SecureString. A clipboard without a valid token is left as it is.
    try { $plain = Get-Clipboard -Raw } catch { throw 'The clipboard could not be read; nothing changed.' }
    if (-not $plain) { throw 'The clipboard holds no text; nothing changed.' }
    if ($plain.Length -gt 1000) { $plain = $null; throw 'The clipboard text is too long to be a token; nothing changed.' }
    $raw = ConvertTo-ProtectedText $plain
    $plain = $null
    try { $token = ConvertTo-ProtectedText (ConvertTo-EnrolmentToken (ConvertFrom-ProtectedText $raw)) }
    catch { throw "No valid enrolment token in the clipboard; nothing changed. $($_.Exception.Message)" }
    finally { $raw.Dispose() }
    for ($try = 1; ; $try++) {   # another program can hold the clipboard for a moment
        try { Set-Clipboard -Value $null; break }
        catch { if ($try -ge 5) { $token.Dispose(); throw 'The clipboard could not be cleared; nothing changed. Copy some other text to remove the token.' }; Start-Sleep -Milliseconds 300 }
    }
    Write-Host 'A valid enrolment token was read; the clipboard was cleared.'
    return $token
}

function Get-FleetStatus([string]$Agent) {
    # FleetState 2 is "Connected"; 6 is "Not enrolled into Fleet" (Elastic Agent 9.6.0).
    $ErrorActionPreference = 'Continue'
    try {
        $status = ((& $Agent status --output json 2>$null) -join "`n") | ConvertFrom-Json
        if ($null -ne $status.FleetState) { return $status }
    } catch { }
    return [pscustomobject]@{ FleetState = -1; FleetMessage = 'The agent did not answer.' }
}

function Wait-FleetConnection([string]$Agent, [int]$Seconds) {
    $end = (Get-Date).AddSeconds($Seconds)
    do {
        $status = Get-FleetStatus $Agent
        if ($status.FleetState -eq 2) { return $status }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $end)
    return $status
}

$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $os.ProductType -ne 2 -or $ExpectedHostName -ne $env:COMPUTERNAME) {
    throw 'This script is restricted to the named lab domain controller running as a VMware guest.'
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
$installed = Join-Path $env:ProgramFiles 'Elastic\Agent\elastic-agent.exe'
$service = Get-Service 'Elastic Agent' -ErrorAction SilentlyContinue
if ($EnrolOnly) {
    if (-not $service -or $service.Status -ne 'Running' -or -not (Test-Path -LiteralPath $installed)) { throw 'Elastic Agent is not installed and running; nothing changed.' }
    $before = Get-FleetStatus $installed
    if ($before.FleetState -ne 6) { throw "The agent is not in the state 'Not enrolled into Fleet' (it reports: $($before.FleetMessage)); nothing changed." }
    if (Get-CimInstance Win32_Process -Filter "Name='elastic-agent.exe'" | Where-Object { $_.CommandLine -match '\s(install|enroll)\s' }) {
        throw 'An earlier installation or enrolment is still running. Stop it with Ctrl+C in its window first; nothing changed.'
    }
}
elseif ($service) { throw 'Elastic Agent is already installed; nothing changed. If it is not enrolled, use -EnrolOnly.' }
foreach ($path in $PackageZip, $CaPath) { if (-not (Test-Path -LiteralPath $path)) { throw "Missing file: $path" } }
if ((Get-FileHash -LiteralPath $PackageZip -Algorithm SHA512).Hash -ne $PackageSha512) { throw 'The package hash does not match.' }

$ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $CaPath
$sha = [Security.Cryptography.SHA256]::Create()
$fingerprint = ([BitConverter]::ToString($sha.ComputeHash($ca.RawData))) -replace '-', ''
if ($fingerprint -ne $CaSha256) { throw 'The CA fingerprint does not match the one shown on the SIEM.' }

$server = ([Uri]$FleetUrl).Host
foreach ($port in ([Uri]$FleetUrl).Port, $LogstashPort) {
    if (-not (Test-NetConnection $server -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded) {
        throw "Cannot reach the SIEM on TCP $port. Fix the firewall allowlist first; nothing changed."
    }
}
$caStore = Join-Path $env:ProgramData 'Vantage\certs'
$caInstalled = Join-Path $caStore 'vantage-ca.crt'
if ($EnrolOnly) {
    if (-not (Test-Path -LiteralPath $caInstalled) -or (Get-FileHash -LiteralPath $caInstalled).Hash -ne (Get-FileHash -LiteralPath $CaPath).Hash) { throw 'The CA file from the installation is missing or different; nothing changed.' }
    if (-not (Test-Path "Cert:\LocalMachine\Root\$($ca.Thumbprint)")) { throw 'The VANTAGE CA is not in the Windows root store; nothing changed.' }
}
Write-Host 'All checks passed.'
$action = if ($EnrolOnly) { 'Enrol the installed Elastic Agent' } else { 'Trust the VANTAGE CA, install and enrol Elastic Agent' }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, $action)) { return }
$protected = $null; $token = $null
if ($FromClipboard) { $protected = Get-ClipboardToken } else { $token = Read-EnrolmentToken }   # before the first change

$connected = $false
$work = $null
try {
    if ($EnrolOnly) {
        if ($protected) { $token = ConvertFrom-ProtectedText $protected; $protected.Dispose() }
        $arguments = 'enroll', '--force', "--url=$FleetUrl", "--enrollment-token=$token", "--certificate-authorities=$caInstalled"
        $process = Start-Process -FilePath $installed -ArgumentList $arguments -NoNewWindow -PassThru
        $token = $null; $arguments = $null
        $null = $process.Handle   # without this, Windows PowerShell loses the exit code
        if (-not $process.WaitForExit(180000)) { $process.Kill(); throw 'The enrolment did not finish within 3 minutes and was stopped.' }   # the agent itself retries without end
        if ($process.ExitCode -ne 0) { throw "The enrolment failed with exit code $($process.ExitCode)." }
    }
    else {
        $work = Join-Path $env:TEMP ('vantage-agent-' + [Guid]::NewGuid().ToString('N'))
        Expand-Archive -LiteralPath $PackageZip -DestinationPath $work
        $exe = Get-ChildItem -Path $work -Recurse -Depth 1 -Filter elastic-agent.exe | Select-Object -First 1
        if (-not $exe) { throw 'elastic-agent.exe was not found in the package.' }
        $signature = Get-AuthenticodeSignature -LiteralPath $exe.FullName
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Elastic') { throw 'The Elastic Agent signature is not valid.' }

        # The agent keeps using this file, and the Logstash output relies on the Windows root store.
        New-Item -ItemType Directory -Force -Path $caStore | Out-Null
        Copy-Item -LiteralPath $CaPath -Destination $caInstalled -Force
        Import-Certificate -FilePath $caInstalled -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
        Write-Host "CA trusted. Thumbprint for rollback: $($ca.Thumbprint)"

        & $exe.FullName install "--url=$FleetUrl" "--enrollment-token=$token" "--certificate-authorities=$caInstalled" --non-interactive
        if ($LASTEXITCODE -ne 0) { throw "Elastic Agent install failed with exit code $LASTEXITCODE." }
    }
    $token = $null
    $after = Wait-FleetConnection $installed 120
    if ($after.FleetState -ne 2) { throw "The command finished, but the agent is not connected to Fleet. It reports: $($after.FleetMessage)" }
    $connected = $true
}
finally {   # also runs after Ctrl+C
    $token = $null; $arguments = $null
    if ($protected) { $protected.Dispose() }
    if ($work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    if (-not $connected) { Write-Warning "NOT ENROLLED. Do not continue with auditing or Sysmon. Check the state with: & '$installed' status" }
}
Write-Host 'SUCCESS: Elastic Agent is enrolled and connected to Fleet.'
