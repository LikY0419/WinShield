# WinShield container tier provisioning (idempotent, safe for new users and upgrades)
# Bundled inside {app}\container (container-unwritable). Never overwrites existing login volumes.
param(
    [string] $AppImage = "",
    [string] $ShareDir = "",
    [string] $EgressImage = "winshield-sidecar:bundled",
    [string] $EgressContainer = "winshield-p0-login-egress",
    [string] $AppContainer = "winshield-p0-login-app",
    [string] $NetworkName = "winshield-p0-login-net",
    [string] $VolumeName = "winshield-p0-login-home"
)
$ErrorActionPreference = 'Stop'

function Invoke-Docker {
    param([string[]] $ArgsList)
    $out = & docker @ArgsList
    if ($LASTEXITCODE -ne 0) {
        throw "docker $($ArgsList -join ' ') failed (exit $LASTEXITCODE)"
    }
    return $out
}

$seccompFile = Join-Path $PSScriptRoot 'seccomp.json'
$dockerfileEgress = Join-Path $PSScriptRoot 'Dockerfile.egress'
if (-not (Test-Path -LiteralPath $seccompFile -PathType Leaf)) {
    throw "Bundled seccomp.json missing: $seccompFile"
}

$osType = (Invoke-Docker @('info', '--format', '{{.OSType}}') | Select-Object -First 1).Trim()
if ($osType -ne 'linux') {
    throw "Docker Linux Engine is required (got OSType=$osType)"
}

# 1) Internal isolated network (idempotent)
$existingNet = & docker network ls --filter "name=^${NetworkName}$" --format '{{.Name}}'
if ($LASTEXITCODE -ne 0) { throw "docker network ls failed (exit $LASTEXITCODE)" }
if (-not $existingNet) {
    Write-Host "Creating internal network $NetworkName ..."
    Invoke-Docker @('network', 'create', '--internal', $NetworkName) | Out-Null
} else {
    Write-Host "Network $NetworkName already exists (preserved)."
}

# 2) Persistent login volume (NEVER overwrite or recreate if existing)
$existingVol = & docker volume ls --filter "name=^${VolumeName}$" --format '{{.Name}}'
if ($LASTEXITCODE -ne 0) { throw "docker volume ls failed (exit $LASTEXITCODE)" }
if (-not $existingVol) {
    Write-Host "Creating login volume $VolumeName ..."
    Invoke-Docker @('volume', 'create', $VolumeName) | Out-Null
} else {
    Write-Host "Login volume $VolumeName already exists (preserved, untouched)."
}

# 3) Egress sidecar container (idempotent)
$existingEgress = & docker ps -a --filter "name=^/${EgressContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
if (-not $existingEgress) {
    $hasImg = & docker images -q $EgressImage
    if (-not $hasImg) {
        if (-not (Test-Path -LiteralPath $dockerfileEgress -PathType Leaf)) {
            throw "Bundled Dockerfile.egress missing: $dockerfileEgress"
        }
        Write-Host "Building egress sidecar image $EgressImage ..."
        Invoke-Docker @('build', '-f', $dockerfileEgress, '-t', $EgressImage, $PSScriptRoot) | Out-Null
    }
    Write-Host "Creating egress container $EgressContainer ..."
    Invoke-Docker @(
        'create', '--name', $EgressContainer,
        '--cap-add', 'NET_ADMIN',
        '--add-host', 'host.docker.internal:host-gateway',
        '--log-driver', 'local',
        $EgressImage
    ) | Out-Null
    Invoke-Docker @('network', 'connect', '--alias', 'ws-p0-proxy', $NetworkName, $EgressContainer) | Out-Null
} else {
    Write-Host "Egress container $EgressContainer already exists (preserved)."
}

# 4) App container (idempotent; requires user-supplied or existing local desktop image)
$existingApp = & docker ps -a --filter "name=^/${AppContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
if (-not $existingApp) {
    if (-not $AppImage) {
        $AppImage = (& docker images --format '{{.Repository}}:{{.Tag}}' | Where-Object { $_ -like 'winshield-p0-login:*' } | Select-Object -First 1)
    }
    if (-not $AppImage) {
        Write-Host "Egress sidecar, network, and login volume are ready."
        Write-Host "No desktop app image found yet. Build or load your Claude Desktop Linux image and re-run:"
        Write-Host "  & `"$PSCommandPath`" -AppImage <your-image:tag> [-ShareDir <host-share-dir>]"
        exit 0
    }
    $createArgs = @(
        'create', '--name', $AppContainer,
        '--network', $NetworkName,
        '--user', '0', '--workdir', '/home/tester',
        '-e', 'DISPLAY=:0',
        '-v', "${VolumeName}:/home/tester",
        '-v', '/run/desktop/mnt/host/wslg/.X11-unix:/tmp/.X11-unix:ro',
        '--log-driver', 'local',
        '--security-opt', "seccomp=$seccompFile"
    )
    if ($ShareDir) {
        if (-not (Test-Path -LiteralPath $ShareDir -PathType Container)) {
            throw "ShareDir does not exist: $ShareDir"
        }
        $createArgs += @('-v', "${ShareDir}:/home/tester/shared")
    }
    $createArgs += @('--entrypoint', '/bin/sleep', $AppImage, 'infinity')
    Write-Host "Creating app container $AppContainer from $AppImage ..."
    Invoke-Docker $createArgs | Out-Null
} else {
    Write-Host "App container $AppContainer already exists (preserved)."
}

Write-Host 'WinShield container tier provisioning completed.'
