# Only command that the campaign key can start on a Windows lab machine (ForceCommand of the SSH server).
# It runs with a normal account without rights. It checks the request and hands it to the task "VANTAGE Campaign Worker".
# requests: start ID ACTION [key=value ...] | status ID | release ID
$ErrorActionPreference = 'Stop'
$base = $PSScriptRoot
function Reply($Object) { [Console]::Out.WriteLine(($Object | ConvertTo-Json -Compress)) }
function StartWorker {
    # Two ways: the interface of the task service, then schtasks.exe. If both fail, the answer names both reasons.
    $why = @()
    try {
        $service = New-Object -ComObject Schedule.Service; $service.Connect()
        $null = $service.GetFolder('\').GetTask('VANTAGE Campaign Worker').Run($null); return
    } catch { $why += "task service: $($_.Exception.Message)" }
    try {
        $text = & schtasks.exe /Run /TN 'VANTAGE Campaign Worker' 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0) { return }
        $why += "schtasks.exe: code $LASTEXITCODE $text"
    } catch { $why += "schtasks.exe: $($_.Exception.Message)" }
    throw "the worker task did not start ($(($why -join '; ').Trim()))"
}
function Status([string]$Id) {
    $job = Join-Path $base "jobs/$Id"
    if (-not (Test-Path "$job/state.json")) { return @{ id = $Id; state = 'unknown' } }
    $state = Get-Content -Raw "$job/state.json" | ConvertFrom-Json
    $log = ''
    if (Test-Path "$job/log.txt") {
        $stream = New-Object IO.FileStream("$job/log.txt", [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite,Delete')
        try { $log = (New-Object IO.StreamReader($stream)).ReadToEnd() } finally { $stream.Close() }
        $log = $log -replace '[^\x09\x0A\x20-\x7E]', ''
        if ($log.Length -gt 6000) { $log = $log.Substring($log.Length - 6000) }
    }
    $now = $state.state
    if ($now -eq 'running' -and ([DateTime]::UtcNow - (Get-Item "$job/beat").LastWriteTimeUtc).TotalSeconds -gt 90) { $now = 'interrupted' }
    return @{ id = $Id; state = $now; exit = $state.exit; action = $state.action; started = $state.started; ended = $state.ended; log = $log }
}
try {
    $request = "$env:SSH_ORIGINAL_COMMAND"
    if ($request -cmatch '^status ([a-z0-9-]{4,48})$') { Reply (Status $Matches[1]); exit 0 }
    if ($request -cmatch '^release ([a-z0-9-]{4,48})$') {
        $id = $Matches[1]
        if (-not (Test-Path "$base/jobs/$id")) { throw 'unknown job' }
        Set-Content "$base/inbox/$id.release" 'release'; Reply (Status $id); exit 0
    }
    if ($request -cnotmatch '^start ([a-z0-9-]{4,48}) ([a-z-]{3,20})((?: [a-z]+=[0-9.,]+)*)$') { throw 'request refused' }
    $id = $Matches[1]
    if (-not (Test-Path "$base/jobs/$id")) {          # the same ID never runs twice
        Set-Content "$base/inbox/$id.new" $request -Encoding ASCII
        Move-Item "$base/inbox/$id.new" "$base/inbox/$id.req" -Force
        try { StartWorker } catch { Remove-Item "$base/inbox/$id.req" -ErrorAction SilentlyContinue; throw }
        for ($i = 0; $i -lt 60 -and -not (Test-Path "$base/jobs/$id/state.json"); $i++) { Start-Sleep -Milliseconds 250 }
    }
    Reply (Status $id)
} catch { Reply @{ state = 'refused'; error = "$($_.Exception.Message)" }; exit 1 }
