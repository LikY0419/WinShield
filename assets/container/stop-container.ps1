# WinShield container tier stop: Ctrl+Q Claude first, then run this
param(
    [string] $EgressContainer = "winshield-p0-login-egress",
    [string] $AppContainer = "winshield-p0-login-app"
)
$ErrorActionPreference = 'Stop'

& docker stop -t 10 $AppContainer | Out-Null
if ($LASTEXITCODE -ne 0) { throw "docker stop $AppContainer failed (exit $LASTEXITCODE)" }
$appState = (& docker inspect $AppContainer --format '{{.State.Running}}')
if ($LASTEXITCODE -eq 0 -and $appState -eq 'true') {
    & docker kill $AppContainer | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker kill $AppContainer failed (exit $LASTEXITCODE)" }
}

& docker stop -t 5 $EgressContainer | Out-Null
if ($LASTEXITCODE -ne 0) { throw "docker stop $EgressContainer failed (exit $LASTEXITCODE)" }
$egressState = (& docker inspect $EgressContainer --format '{{.State.Running}}')
if ($LASTEXITCODE -eq 0 -and $egressState -eq 'true') {
    & docker kill $EgressContainer | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker kill $EgressContainer failed (exit $LASTEXITCODE)" }
}

Write-Host 'WinShield container tier stopped, login volume preserved'

# Cleanly stop the bundled guard_watch.py process bound to this egress container
$watchers = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like '*guard_watch.py*' -and $_.CommandLine -like "*$EgressContainer*" }
foreach ($w in $watchers) {
    Stop-Process -Id $w.ProcessId -Force -ErrorAction SilentlyContinue
}
exit 0
