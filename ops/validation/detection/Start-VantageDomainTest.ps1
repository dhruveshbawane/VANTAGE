# Domain part of the detection test session. Run elevated on the lab domain controller.
# Creates one test account (random password) and one group without rights, adds the account to the group, then keeps the
# account for the Windows 11 test until you press Enter (at most 15 minutes). Both objects are always deleted at the end.
[CmdletBinding(SupportsShouldProcess = $true)]
param([Parameter(Mandatory=$true)][string]$ExpectedHostName, [ValidateRange(1, 15)][int]$WaitMinutes = 15,
    [ValidatePattern('^(\d{6})?$')][string]$Number = '', [string]$ReleaseFile = '')   # both only for ops/campaign, which has no keyboard
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $os.ProductType -ne 2 -or $ExpectedHostName -ne $env:COMPUTERNAME) { throw 'Restricted to the named lab domain controller.' }
Import-Module ActiveDirectory

if (-not $Number) { $Number = Get-Date -Format 'HHmmss' }
$name = "VANTAGE-TEST-$Number"   # matches the numbered test-account mapping
$group = "$name-grp"
if (Get-ADObject -Filter "SamAccountName -eq '$name' -or SamAccountName -eq '$group'") { throw 'A test object already exists; remove it first.' }
$lockout = (Get-ADDefaultDomainPasswordPolicy).LockoutThreshold
if ($lockout -ne 0 -and $lockout -lt 7) { Write-Warning "The test account will be locked after $lockout failures. That affects only this test account." }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Create, use and delete $name and $group")) { Write-Output 'All checks passed. Nothing changed.'; return }

$since = Get-Date
Write-Output ('Start (UTC): {0:yyyy-MM-ddTHH:mm:ssZ}' -f $since.ToUniversalTime())
try {
    $secret = ConvertTo-SecureString ('Aa1!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    New-ADUser -Name $name -SamAccountName $name -AccountPassword $secret -Enabled $true   # 4720
    New-ADGroup -Name $group -SamAccountName $group -GroupScope Global                 # a group without any rights
    Add-ADGroupMember -Identity $group -Members $name                                  # 4728
    Write-Output "Test account for Windows 11: $name"
    Write-Output "Run the Windows 11 test now. When it has finished, press Enter here (automatic after $WaitMinutes minutes)."
    $end = $since.AddMinutes($WaitMinutes)
    while ((Get-Date) -lt $end) {
        if ($ReleaseFile) { if (Test-Path -LiteralPath $ReleaseFile) { break } }
        elseif ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq 'Enter') { break }
        Start-Sleep -Milliseconds 300
    }
}
finally {
    foreach ($object in $group, $name) {
        try { Get-ADObject -Filter "SamAccountName -eq '$object'" | Remove-ADObject -Confirm:$false } catch { Write-Warning "Could not remove ${object}: $($_.Exception.Message)" }
    }
}
$left = @($group, $name | Where-Object { Get-ADObject -Filter "SamAccountName -eq '$_'" })
if ($left.Count -gt 0) { throw "FAILURE: remove these test objects by hand: $($left -join ', ')" }
Write-Output 'Cleanup: test account and group are deleted.'
$counts = @{}
foreach ($id in 4720, 4728, 4771) {
    $counts[$id] = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$since.AddSeconds(-2)} -ErrorAction SilentlyContinue |
        Where-Object { $_.ToXml() -match [regex]::Escape($name) }).Count
    Write-Output "event ${id}: $($counts[$id]) for the test account"
}
if ($counts[4720] -eq 0 -or $counts[4728] -eq 0) { throw 'FAILURE: Windows did not write 4720 and 4728.' }
if ($counts[4771] -lt 5) { throw "FAILURE: only $($counts[4771]) Kerberos failures (4771) arrived from Windows 11; the rule needs 5. Repeat both parts." }
Write-Output 'PASS: all expected Windows events were written. The alerts are checked on the SIEM.'
