# Lets the running Sysmon of the Windows 11 lab machine also record files that are created below C:\inetpub. Run elevated, once.
# usage: .\Add-VantageWebFolderTelemetry.ps1 [-ConfigFile FILE] | -Undo
# It takes the configuration that Sysmon uses now, checks its hash, adds one line and loads it. Nothing is removed from the
# configuration. If Sysmon does not accept the new one or the proof fails, the old configuration is loaded again.
[CmdletBinding()]
param([string]$ConfigFile, [switch]$Undo)
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'VMware' -or (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) { throw 'Restricted to a lab workstation running as a VMware guest.' }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated ("Run as administrator").' }
$folder = Join-Path $env:ProgramData 'VANTAGE'
$old, $new = (Join-Path $folder 'sysmon-before-web-folder.xml'), (Join-Path $folder 'sysmon-web-folder.xml')
$service = Get-CimInstance Win32_Service | Where-Object { $_.Name -match '^Sysmon(64|64a)?$' -and $_.State -eq 'Running' } | Select-Object -First 1
if (-not $service) { throw 'Sysmon is not running; nothing changed.' }
$sysmon = $service.PathName.Trim('"')
function Load([string]$File) { $text = & $sysmon -accepteula -c $File 2>&1 | ForEach-Object { "$_" } | Out-String; if ($LASTEXITCODE -ne 0) { throw "Sysmon refused $File (code $LASTEXITCODE): $text" } }
function Hash([string]$File) { (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash }

if ($Undo) {
    if (-not (Test-Path -LiteralPath $old)) { throw 'No saved configuration found; nothing changed.' }
    $ErrorActionPreference = 'Continue'; Load $old; Write-Output 'PASS: the earlier configuration is loaded again.'; return
}
$ErrorActionPreference = 'Continue'; $report = & $sysmon -accepteula -c 2>&1 | ForEach-Object { "$_" -replace '\x00', '' } | Out-String; $ErrorActionPreference = 'Stop'
$usedFile = if ($report -match '(?im)Config file:[ \t]*(\S[^\r\n]*)') { $Matches[1].Trim() } else { '' }
$usedHash = if ($report -match '(?im)Config hash:[^\r\n]*SHA256=([0-9A-F]{64})') { $Matches[1] } else { '' }
if (-not $ConfigFile) { $ConfigFile = $usedFile }
if (-not $usedHash) { throw 'Sysmon did not report the hash of its configuration. Nothing changed.' }
if (-not $ConfigFile -or -not (Test-Path -LiteralPath $ConfigFile)) { throw "The file of the running configuration was not found ('$ConfigFile'). Give it with -ConfigFile. Nothing changed." }
if ($usedHash -ne (Hash $ConfigFile)) { throw "$ConfigFile is not the configuration that Sysmon uses now (its hash differs). Nothing changed." }
$xml = New-Object Xml.XmlDocument; $xml.PreserveWhitespace = $true; $xml.Load((Resolve-Path -LiteralPath $ConfigFile).ProviderPath)
$include = @($xml.SelectNodes('//EventFiltering//FileCreate[@onmatch="include"]') | Where-Object { $_.ParentNode.Name -ne 'RuleGroup' -or $_.ParentNode.GetAttribute('groupRelation') -ne 'and' }) | Select-Object -First 1
if (-not $include) { throw 'This configuration has no include list for created files, so one line is not enough. Nothing changed.' }
if ($include.InnerXml -match 'inetpub') { Write-Output 'PASS: the web folder is in the configuration already. Nothing changed.'; return }
$line = $xml.CreateElement('TargetFilename'); $line.SetAttribute('name', 'WebFolder'); $line.SetAttribute('condition', 'begin with'); $line.InnerText = 'C:\inetpub\'
$null = $include.AppendChild($line)
New-Item -ItemType Directory $folder -Force | Out-Null
Copy-Item -LiteralPath $ConfigFile -Destination $old -Force
$xml.Save($new)
$made = $false
try {
    $ErrorActionPreference = 'Continue'; Load $new; $ErrorActionPreference = 'Stop'
    if (-not (Test-Path 'C:\inetpub')) { New-Item -ItemType Directory 'C:\inetpub' | Out-Null; $made = $true }
    $probe = 'C:\inetpub\vantage-sysmon-check-{0}.txt' -f [Guid]::NewGuid().ToString('N'); $start = (Get-Date).AddSeconds(-2)
    Start-Sleep -Seconds 2; Set-Content -LiteralPath $probe 'check'; Remove-Item -LiteralPath $probe
    $seen = $false
    for ($i = 0; $i -lt 10 -and -not $seen; $i++) {
        Start-Sleep -Seconds 1
        $seen = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 11; StartTime = $start } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match [regex]::Escape($probe) }).Count -gt 0
    }
    if (-not $seen) { throw 'Sysmon did not record a new file in C:\inetpub' }
} catch {
    $problem = $_.Exception.Message
    $ErrorActionPreference = 'Continue'; Load $old
    throw "FAILURE: $problem. The earlier configuration is loaded again."
} finally { if ($made) { Remove-Item 'C:\inetpub' -ErrorAction SilentlyContinue } }
Write-Output 'PASS: Sysmon now also records new files below C:\inetpub.'
