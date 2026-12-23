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

function Assert-SafeShareDir {
    param([string] $PathToCheck)
    $full = [IO.Path]::GetFullPath($PathToCheck).TrimEnd('\')
    $root = [IO.Path]::GetPathRoot($full).TrimEnd('\')
    if ($full.Equals($root, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to share drive root directory: $PathToCheck"
    }
    $protected = @($PSScriptRoot)
    if ($env:USERPROFILE) { $protected += $env:USERPROFILE }
    if ($env:LOCALAPPDATA) {
        $protected += (Join-Path $env:LOCALAPPDATA 'Programs\WinShield')
        $protected += (Join-Path $env:LOCALAPPDATA 'WinShield')
    }
    foreach ($p in $protected) {
        if (-not $p) { continue }
        $pFull = [IO.Path]::GetFullPath($p).TrimEnd('\')
        if ($full.Equals($pFull, [StringComparison]::OrdinalIgnoreCase) -or
            $pFull.StartsWith("$full\", [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to share sensitive or parent directory ($PathToCheck) containing $pFull"
        }
    }
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = "${AppContainer}-backup-${stamp}"
$image = "winshield-p0-login:share-${stamp}"
$seccompFile = Join-Path $PSScriptRoot 'seccomp.json'

if (-not (Test-Path -LiteralPath $seccompFile -PathType Leaf)) {
    throw "Bundled seccomp profile missing: $seccompFile"
}
$seccompSha256 = (Get-FileHash -LiteralPath $seccompFile -Algorithm SHA256).Hash.ToLowerInvariant()
if (-not (Test-Path -LiteralPath $ShareDir -PathType Container)) {
    throw "Share directory does not exist: $ShareDir"
}
Assert-SafeShareDir $ShareDir

$rawOsLines = @()
$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $rawOsLines = @(& docker info --format '{{.OSType}}' 2>$null)
} finally {
    $ErrorActionPreference = $prevEap
}
$osType = ($rawOsLines | ForEach-Object { ("$_").Trim().ToLowerInvariant() } | Where-Object { $_ -in @('linux', 'windows') } | Select-Object -First 1)
if ($osType -ne 'linux') { throw "Docker Desktop Linux Engine is not reachable (OSType='$osType')" }

$existing = & docker ps -a --filter "name=^/$backup$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
if ($existing) { throw "Backup container $backup already exists" }

$wasRunning = (& docker inspect $AppContainer --format '{{.State.Running}}' 2>$null | Select-Object -First 1)

Write-Host 'Committing current app container to image...'
& docker commit $AppContainer $image | Out-Null
if ($LASTEXITCODE -ne 0) { throw "docker commit failed (exit $LASTEXITCODE)" }

Write-Host 'Stopping app container...'
& docker stop -t 10 $AppContainer | Out-Null
if ($LASTEXITCODE -ne 0) { throw "docker stop failed (exit $LASTEXITCODE)" }

& docker rename $AppContainer $backup
if ($LASTEXITCODE -ne 0) { throw "docker rename failed (exit $LASTEXITCODE)" }
Write-Host "Old container kept as $backup for rollback"

function Restore-OriginalContainer {
    & docker rm -f $AppContainer 2>$null | Out-Null
    & docker rename $backup $AppContainer 2>$null | Out-Null
    if ($wasRunning -eq 'true') {
        & docker start $AppContainer 2>$null | Out-Null
    }
}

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
    '--label', "winshield.seccomp-sha256=$seccompSha256",
    '--entrypoint', '/bin/sleep', $image, 'infinity'
)
& docker @createArgs | Out-Null
$createCode = $LASTEXITCODE
if ($createCode -ne 0) {
    Restore-OriginalContainer
    throw "docker create failed (exit $createCode); rolled back $AppContainer from $backup"
}

& docker start $AppContainer | Out-Null
$startCode = $LASTEXITCODE
if ($startCode -ne 0) {
    Restore-OriginalContainer
    throw "docker start failed (exit $startCode); rolled back $AppContainer from $backup"
}

Write-Host 'New app container started.'
Write-Host "Rollback if needed: docker stop $AppContainer; docker rename $AppContainer ${AppContainer}-bad; docker rename $backup $AppContainer"
