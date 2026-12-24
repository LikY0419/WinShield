# WinShield container tier stop: Ctrl+Q Claude first, then run this
param(
    [string] $EgressContainer = "winshield-p0-login-egress",
    [string] $AppContainer = "winshield-p0-login-app"
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'container-common.ps1')

# L-4: Preload native Win32 sync helper at script start to avoid C# compilation delay between stop steps
try { Initialize-WinShieldNativeSync } catch {}

$guardMutexName = "Local\WinShield-ContainerGuard-$EgressContainer"
$guardStopEventName = "Local\WinShield-ContainerGuard-Stop-$EgressContainer"
$egressTokenRe = '(?:^|\s|")' + [regex]::Escape($EgressContainer) + '(?:\s|$|")'

& docker stop -t 10 $AppContainer | Out-Null
if ($LASTEXITCODE -ne 0) { throw "docker stop $AppContainer failed (exit $LASTEXITCODE)" }
$appState = (& docker inspect $AppContainer --format '{{.State.Running}}')
if ($LASTEXITCODE -eq 0 -and $appState -eq 'true') {
    & docker kill $AppContainer | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker kill $AppContainer failed (exit $LASTEXITCODE)" }
}

# L-4: Signal frozen container guard BEFORE stopping egress sidecar so it exits cleanly via stop event
# without recording a false heartbeat-failure cutoff.
if (Send-WinShieldStopEvent -Name $guardStopEventName) {
    $stopDeadline = [DateTime]::UtcNow.AddSeconds(5)
    while ([DateTime]::UtcNow -lt $stopDeadline) {
        if (-not (Test-WinShieldMutexExists -Name $guardMutexName)) { break }
        Start-Sleep -Milliseconds 150
    }
}

& docker stop -t 5 $EgressContainer | Out-Null
if ($LASTEXITCODE -ne 0) { throw "docker stop $EgressContainer failed (exit $LASTEXITCODE)" }
$egressState = (& docker inspect $EgressContainer --format '{{.State.Running}}')
if ($LASTEXITCODE -eq 0 -and $egressState -eq 'true') {
    & docker kill $EgressContainer | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker kill $EgressContainer failed (exit $LASTEXITCODE)" }
}

# Terminate any residual frozen guard processes for this exact sidecar
$frozenWatchers = Get-WinShieldProcessEntries -Names @('WinShield.exe') |
    Where-Object { $_.CommandLine -like '*--container-guard*' -and $_.CommandLine -like '*--sidecar*' -and $_.CommandLine -match $egressTokenRe }
foreach ($fw in $frozenWatchers) {
    Stop-Process -Id $fw.ProcessId -Force -ErrorAction SilentlyContinue
}

# Retained for one release: cleanly stop any legacy guard_watch.py process bound to this exact egress container
$watchers = Get-WinShieldProcessEntries -Names @('pythonw.exe', 'python.exe') |
    Where-Object { $_.CommandLine -like '*guard_watch.py*' -and $_.CommandLine -match $egressTokenRe }
foreach ($w in $watchers) {
    Stop-Process -Id $w.ProcessId -Force -ErrorAction SilentlyContinue
}

Write-Host 'WinShield container tier stopped, login volume preserved'
exit 0
