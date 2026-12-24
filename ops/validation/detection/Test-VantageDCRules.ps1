# Controlled test of the account, group and failed-logon rules on the lab domain controller.
# Run elevated on the DC. Creates one test account with a random password and one group without rights, then removes both.
# Only that test account gets two failed logons, so no real account can be locked out.
[CmdletBinding(SupportsShouldProcess = $true)]
param([Parameter(Mandatory=$true)][string]$ExpectedHostName)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if ($computer.Manufacturer -notmatch 'VMware' -or $os.ProductType -ne 2 -or $ExpectedHostName -ne $env:COMPUTERNAME) { throw 'Restricted to the named lab domain controller.' }
Import-Module ActiveDirectory
Add-Type -AssemblyName System.DirectoryServices.AccountManagement

$name = 'VANTAGE-TEST-{0}' -f (Get-Date -Format 'HHmmss')   # matches the numbered test-account mapping
$group = "$name-grp"
if (Get-ADObject -Filter "SamAccountName -eq '$name' -or SamAccountName -eq '$group'") { throw 'A test object already exists; remove it first.' }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Create, use and delete $name and $group")) { return }

Write-Output ('Start (UTC): {0:yyyy-MM-ddTHH:mm:ssZ}' -f [DateTime]::UtcNow)
try {
    # Enabled for a few seconds only: a disabled account is refused before its password is checked, which never gives 4771.
    $secret = ConvertTo-SecureString ('Aa1!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    New-ADUser -Name $name -SamAccountName $name -AccountPassword $secret -Enabled $true   # 4720
    New-ADGroup -Name $group -SamAccountName $group -GroupScope Global                 # a group without any rights
    Add-ADGroupMember -Identity $group -Members $name                                  # 4728
    # Two wrong-password attempts. Which events appear (4625, 4771, 4776) depends on the protocol Windows chooses.
    $context = New-Object DirectoryServices.AccountManagement.PrincipalContext 'Domain'
    foreach ($option in 'SimpleBind', 'Negotiate') {
        try { [void]$context.ValidateCredentials($name, [Guid]::NewGuid().ToString(), $option) } catch { }
    }
    Start-Sleep -Seconds 5
}
finally {
    foreach ($object in $group, $name) {
        try { Get-ADObject -Filter "SamAccountName -eq '$object'" | Remove-ADObject -Confirm:$false } catch { Write-Warning "Could not remove ${object}: $($_.Exception.Message)" }
    }
}
$left = @($group, $name | Where-Object { Get-ADObject -Filter "SamAccountName -eq '$_'" })
if ($left.Count -gt 0) { throw "Remove these test objects by hand: $($left -join ', ')" }
$counts = @{}
$since = (Get-Date).AddMinutes(-3)
foreach ($id in 4720, 4728, 4625, 4771, 4776, 4768) {
    $count = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$since} -ErrorAction SilentlyContinue |
        Where-Object { $_.ToXml() -match [regex]::Escape($name) }).Count
    $counts[$id] = $count
    Write-Output "event ${id}: $count for the test account"
}
if ($counts[4720] -eq 0 -or $counts[4728] -eq 0 -or ($counts[4625] + $counts[4771] + $counts[4776]) -eq 0) { throw 'Windows did not write all expected events (4720, 4728 and one of 4625, 4771, 4776). The test objects were removed.' }
Write-Output 'If 4771 shows 0, run the client test in the test procedure as well.'
Write-Output 'Test objects removed. Wait 10 minutes, then run scripts/validate-detections.py on the SIEM.'
