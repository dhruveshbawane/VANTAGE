# Harmless endpoint validation for Windows 10 and Windows 11.
# Run in an elevated PowerShell window so the local Security log can be inspected.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$marker = 'VANTAGE_ANON_VALIDATION_' + [guid]::NewGuid().ToString('N')
$privateIp = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
  Where-Object { $_.IPAddress -match '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|169\.254\.)' -and $_.IPAddress -notmatch '\.255$' } |
  Sort-Object { $_.IPAddress -like '169.254.*' } |  # prefer a routable lab address
  Select-Object -First 1 -ExpandProperty IPAddress
if (-not $privateIp) { throw 'No private IPv4 address found; no test event generated.' }

# Sysmon Event ID 1: one harmless cmd.exe child process. The command line includes
# the endpoint's current private address so the ingest text scrubber is exercised.
$child = Start-Process -FilePath $env:ComSpec -ArgumentList "/d /c echo $marker $privateIp" -Wait -PassThru -WindowStyle Hidden
Write-Output "Sysmon process test marker: $marker (exit $($child.ExitCode))"

# PowerShell Script Block Logging event 4104, if already enabled. No policy is changed.
$psMarker = $marker + '_PS'
$null = Invoke-Expression "'${psMarker} ${privateIp}'"
Write-Output "PowerShell test marker: $psMarker"

# One failed logon for a generated, nonexistent account. This cannot lock out a real account.
# Audit failure policy is observed, never changed. LogonUser call uses fake, non-secret values.
if (-not ('VantageAnonLogonProbe' -as [type])) {
  Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class VantageAnonLogonProbe {
 [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
 public static extern bool LogonUser(string user, string domain, string password,
   int logonType, int provider, out IntPtr token);
}
'@
}
$fakeUser = 'VANTAGE_ANON_NONEXISTENT_' + [guid]::NewGuid().ToString('N')
$token = [IntPtr]::Zero
$ok = [VantageAnonLogonProbe]::LogonUser($fakeUser, '.', 'VANTAGE-INVALID-TEST-ONLY', 2, 0, [ref]$token)
if ($ok) { [void][System.Runtime.InteropServices.Marshal]::GetLastWin32Error(); throw 'Unexpected test logon success; closing returned token.' }
$win32 = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
Write-Output "Failed-logon probe completed for a nonexistent account; Win32 error $win32; account is not disclosed."

Write-Output "Search Fleet data for marker $marker; verify Sysmon 1, PowerShell 4104 when enabled, then the matching Security 4625 alert if the existing rule matches."
