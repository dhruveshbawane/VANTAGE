# Temporary IIS test site on the Windows 11 lab workstation, reachable only from the SIEM. Run elevated in Windows PowerShell.
# usage: .\Install-VantageIISLab.ps1 -SiemAddress IP -WhatIf | -SiemAddress IP | -Remove
# IIS had critical flaws that were attacked in December 2026 (CVE-2026-142748, CVE-2026-105519, CVE-2026-145705), so:
# a firewall rule blocks ports 80 and 443 for everyone except the SIEM BEFORE IIS is installed, and -Remove takes everything away.
# The site has no form, no upload and no input. activity.aspx runs two fixed commands (whoami, hostname) and writes one text file.
[CmdletBinding(SupportsShouldProcess = $true)]
param([string]$SiemAddress, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($computer.Manufacturer -notmatch 'VMware' -or (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) { throw 'Restricted to a lab workstation running as a VMware guest.' }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
$features = 'IIS-WebServerRole', 'IIS-WebServer', 'IIS-CommonHttpFeatures', 'IIS-StaticContent', 'IIS-DefaultDocument', 'IIS-HttpErrors', 'IIS-HttpLogging', 'IIS-RequestFiltering',
    'IIS-ApplicationDevelopment', 'IIS-ISAPIExtensions', 'IIS-ISAPIFilter', 'IIS-NetFxExtensibility45', 'NetFx4Extended-ASPNET45', 'IIS-ASPNET45', 'IIS-WebServerManagementTools', 'IIS-ManagementScriptingTools'
$site = 'detection-test'
$root = "C:\inetpub\$site"
$state = Join-Path $env:ProgramData 'VANTAGE\iis-features-added.txt'
$appcmd = Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe'
$block, $allow = 'Lab IIS block all except SIEM', 'Lab IIS allow SIEM'

if ($Remove) {
    if (-not (Test-Path $state)) { throw 'No saved state found: this script did not install IIS here. Nothing changed.' }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Remove the test site and the Windows features that this script added')) { return }
    if (Test-Path $appcmd) { & $appcmd delete site $site | Out-Null; & $appcmd delete apppool $site | Out-Null }
    if (Test-Path $root) { Remove-Item $root -Recurse -Force }
    $added = @(Get-Content $state | Where-Object { $_ })
    if ($added.Count -gt 0) { Disable-WindowsOptionalFeature -Online -FeatureName $added -NoRestart -WarningAction SilentlyContinue | Out-Null }
    # The block rule stays until IIS is really gone; that can need a restart.
    $web = Get-Service W3SVC -ErrorAction SilentlyContinue
    if ($web) { Write-Output 'Restart Windows, then run -Remove once more to delete the firewall rules.'; return }
    Get-NetFirewallRule -DisplayName $block, $allow -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Remove-Item $state
    Write-Output 'PASS: test site, IIS and firewall rules are removed. The logs in C:\inetpub\logs stay.'
    return
}

if ($SiemAddress -notmatch '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)\d{1,3}(\.\d{1,3}){0,2}$') { throw 'Give the private address of the SIEM with -SiemAddress.' }
if (-not (Get-Service 'Sysmon*' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')) { throw 'Sysmon is not running; nothing changed.' }
if ((Get-Service W3SVC -ErrorAction SilentlyContinue) -and -not (Test-Path $state)) { throw 'IIS is already installed here and was not installed by this script. Nothing changed.' }
$missing = @($features | Where-Object { (Get-WindowsOptionalFeature -Online -FeatureName $_).State -ne 'Enabled' })
$update = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1
Write-Output "Windows build $([Environment]::OSVersion.Version.Build).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR), newest update: $($update.HotFixID) of $($update.InstalledOn)"
if (-not $update -or $update.InstalledOn -lt [DateTime]'2026-12-08') { Write-Warning 'The December 2026 security updates seem to be missing. Keep the site only for the test, and run -Remove afterwards.' }
Write-Output "Windows features to add: $($missing.Count)"
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Block ports 80 and 443 except for $SiemAddress, add IIS with ASP.NET 4.8, create the site $site")) { Write-Output 'All checks passed. Nothing changed.'; return }

# 1. Firewall first. A block rule wins over the allow rule that Windows adds together with IIS.
$bytes = [Net.IPAddress]::Parse($SiemAddress).GetAddressBytes(); [Array]::Reverse($bytes); $number = [BitConverter]::ToUInt32($bytes, 0)
function Address([uint32]$Value) { $b = [BitConverter]::GetBytes($Value); [Array]::Reverse($b); ([Net.IPAddress]::new($b)).ToString() }
$others = "0.0.0.0-$(Address ($number - 1))", "$(Address ($number + 1))-255.255.255.255"
Get-NetFirewallRule -DisplayName $block, $allow -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $block -Direction Inbound -Action Block -Protocol TCP -LocalPort 80, 443 -RemoteAddress $others | Out-Null
New-NetFirewallRule -DisplayName $block -Direction Inbound -Action Block -Protocol TCP -LocalPort 80, 443 -RemoteAddress '2000::/3', 'fc00::/7', 'fe80::/10' | Out-Null   # IPv6
New-NetFirewallRule -DisplayName $block -Direction Inbound -Action Block -Protocol UDP -LocalPort 443 | Out-Null
New-NetFirewallRule -DisplayName $allow -Direction Inbound -Action Allow -Protocol TCP -LocalPort 80 -RemoteAddress $SiemAddress | Out-Null
$blocked = @(Get-NetFirewallRule -DisplayName $block | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' }).Count
$profiles = @(Get-NetFirewallProfile | Where-Object { $_.Enabled -ne 'True' }).Count
if ($blocked -ne 3 -or $profiles -gt 0) { throw 'FAILURE: the Windows firewall is not fully active, so IIS was not installed.' }
Write-Output 'PASS firewall: only the SIEM can reach port 80.'

# 2. Windows features. The list of added features is saved first, so that -Remove can undo exactly this.
New-Item -ItemType Directory (Split-Path $state) -Force | Out-Null
if (-not (Test-Path $state)) { Set-Content $state $missing }
if ($missing.Count -gt 0) {
    $result = Enable-WindowsOptionalFeature -Online -FeatureName $missing -All -NoRestart -WarningAction SilentlyContinue
    if (@($result | Where-Object RestartNeeded).Count -gt 0) { Write-Output 'Restart Windows, then run the same command again.'; return }
}

# 3. Site
New-Item -ItemType Directory $root, "$root\uploads" -Force | Out-Null
Set-Content "$root\sample.txt" ('detection-test sample ' * 50) -Encoding ASCII
Set-Content "$root\web.config" '<configuration><system.web><compilation debug="false" targetFramework="4.8" /><httpRuntime targetFramework="4.8" /></system.web></configuration>' -Encoding ASCII
Set-Content "$root\default.aspx" '<%@ Page Language="VB" ValidateRequest="false" %><html><body>detection-test <%= DateTime.UtcNow.Year %></body></html>' -Encoding ASCII
Set-Content "$root\activity.aspx" @'
<%@ Page Language="VB" %>
<%@ Import Namespace="System.Diagnostics" %>
<script runat="server">
' Fixed, harmless commands for the detection test. The page takes no input.
Sub Page_Load(sender As Object, e As EventArgs)
    Dim info As New ProcessStartInfo("cmd.exe", "/c echo detection-test & whoami & hostname")
    info.UseShellExecute = False
    info.CreateNoWindow = True
    info.RedirectStandardOutput = True
    Using p As Process = Process.Start(info)
        p.StandardOutput.ReadToEnd()
        p.WaitForExit(10000)
    End Using
    Dim file As String = Server.MapPath("uploads/detection-test-upload.aspx")
    System.IO.File.WriteAllText(file, "plain text")
    System.IO.File.Delete(file)
    Response.Write("detection-test done")
End Sub
</script>
'@ -Encoding ASCII
& $appcmd list site 'Default Web Site' | Out-Null
if ($LASTEXITCODE -eq 0) { & $appcmd stop site 'Default Web Site' | Out-Null }
& $appcmd list site $site | Out-Null
if ($LASTEXITCODE -ne 0) {
    & $appcmd add apppool "/name:$site" /managedRuntimeVersion:v4.0 | Out-Null
    & $appcmd add site "/name:$site" /bindings:http/*:80: "/physicalPath:$root" | Out-Null
    & $appcmd set app "$site/" "/applicationPool:$site" | Out-Null
}
& $appcmd set site $site /logFile.logFormat:W3C /logFile.flushByEntryCountW3CLog:1 | Out-Null
& icacls.exe "$root\uploads" /grant "IIS AppPool\${site}:(OI)(CI)M" | Out-Null
Start-Service W3SVC
& $appcmd start site $site | Out-Null
$answer = ''
for ($try = 0; $try -lt 10 -and $answer -notmatch 'detection-test sample'; $try++) {
    Start-Sleep -Seconds 2
    try { $answer = (Invoke-WebRequest 'http://127.0.0.1/sample.txt' -UseBasicParsing -TimeoutSec 20).Content } catch { $answer = "$_" }
}
if ($answer -notmatch 'detection-test sample') { throw "FAILURE: the test site does not answer. Run -Remove. Last answer: $answer" }
Write-Output 'PASS: the test site is ready. The SIEM sends its requests by itself. Leave this machine on for 20 minutes, then run -Remove.'
