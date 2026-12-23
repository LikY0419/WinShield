# WinShield container tier: recreate app container with explicit host share mount
# Bundled inside {app}\container (not writable from inside the container).
param(
    [Parameter(Mandatory = $true)]
    [string] $ShareDir,
    [string] $AppContainer = "winshield-p0-login-app",
    [string] $NetworkName = "winshield-p0-login-net",
    [string] $VolumeName = "winshield-p0-login-home"
)
$ErrorActionPreference = 'Stop'

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = "${AppContainer}-backup-${stamp}"
$image = "winshield-p0-login:share-${stamp}"
$seccompFile = Join-Path $PSScriptRoot 'seccomp.json'

if (-not (Test-Path -LiteralPath $seccompFile -PathType Leaf)) {
    throw "Bundled seccomp profile missing: $seccompFile"
}
if (-not (Test-Path -LiteralPath $ShareDir -PathType Container)) {
    throw "Share directory does not exist: $ShareDir"
}

& docker version --format '{{.Client.Version}}' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Docker Desktop is not reachable (exit $LASTEXITCODE)" }

$existing = & docker ps -a --filter "name=^/$backup$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
if ($existing) { throw "Backup container $backup already exists" }

Write-Host 'Committing current app container to image...'
& docker commit $AppContainer $image | Out-Null
if ($LASTEXITCODE -ne 0) { throw "docker commit failed (exit $LASTEXITCODE)" }

Write-Host 'Stopping app container...'
& docker stop -t 10 $AppContainer | Out-Null
if ($LASTEXITCODE -ne 0) { throw "docker stop failed (exit $LASTEXITCODE)" }

& docker rename $AppContainer $backup
if ($LASTEXITCODE -ne 0) { throw "docker rename failed (exit $LASTEXITCODE)" }
Write-Host "Old container kept as $backup for rollback"

$createArgs = @(
    'create', '--name', $AppContainer,
    '--network', $NetworkName,
    '--user', '0', '--workdir', '/home/tester',
    '-e', 'DISPLAY=:0',
    '-v', "${VolumeName}:/home/tester",
    '-v', '/run/desktop/mnt/host/wslg/.X11-unix:/tmp/.X11-unix:ro',
    '-v', "${ShareDir}:/home/tester/shared",
    '--log-driver', 'local',
    '--security-opt', "seccomp=$seccompFile",
    '--entrypoint', '/bin/sleep', $image, 'infinity'
)
& docker @createArgs | Out-Null
if ($LASTEXITCODE -ne 0) {
    & docker rename $backup $AppContainer | Out-Null
    throw "docker create failed (exit $LASTEXITCODE); restored $AppContainer from $backup"
}

& docker start $AppContainer | Out-Null
if ($LASTEXITCODE -ne 0) { throw "docker start failed (exit $LASTEXITCODE)" }

Write-Host 'New app container started.'
Write-Host "Rollback if needed: docker stop $AppContainer; docker rename $AppContainer ${AppContainer}-bad; docker rename $backup $AppContainer"
