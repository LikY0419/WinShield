# WinShield container tier provisioning (idempotent, safe for new users and upgrades)
# Bundled inside {app}\container (container-unwritable). Never overwrites existing login volumes.
param(
    [string] $AppImage = "",
    [string] $ShareDir = "",
    [string] $DataDir = "",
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

$seccompFile = Join-Path $PSScriptRoot 'seccomp.json'
$dockerfileEgress = Join-Path $PSScriptRoot 'Dockerfile.egress'
if (-not (Test-Path -LiteralPath $seccompFile -PathType Leaf)) {
    throw "Bundled seccomp.json missing: $seccompFile"
}
if ($ShareDir) {
    if (-not (Test-Path -LiteralPath $ShareDir -PathType Container)) {
        throw "ShareDir does not exist: $ShareDir"
    }
    Assert-SafeShareDir $ShareDir
}

# Parse OSType from stdout rather than relying on docker info exit code;
# relax ErrorActionPreference around docker info so PowerShell 5.1 stderr doesn't abort early.
$rawOsLines = @()
$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $rawOsLines = @(& docker info --format '{{.OSType}}' 2>$null)
} finally {
    $ErrorActionPreference = $prevEap
}
$osType = ($rawOsLines | ForEach-Object { ("$_").Trim().ToLowerInvariant() } | Where-Object { $_ -in @('linux', 'windows') } | Select-Object -First 1)
if ($osType -ne 'linux') {
    throw "Docker Linux Engine is required (got OSType='$osType')"
}

# 0) Check existing containers BEFORE touching keyring.dpapi:
# If either container already exists and keyring.dpapi is missing, REFUSE to generate a new random password
# (which would fail to unlock the existing container login keyring and risk losing login state).
$existingEgressEarly = & docker ps -a --filter "name=^/${EgressContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
$existingAppEarly = & docker ps -a --filter "name=^/${AppContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
$hasExistingContainer = [bool]($existingEgressEarly -or $existingAppEarly)

$effectiveDataDir = if ($DataDir) { $DataDir } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'WinShield\data' } else { '' }
if ($effectiveDataDir) {
    $containerDataDir = Join-Path $effectiveDataDir 'container'
    $keyringFile = Join-Path $containerDataDir 'keyring.dpapi'
    if (-not (Test-Path -LiteralPath $keyringFile -PathType Leaf)) {
        if ($hasExistingContainer) {
            Write-Host "Refusing to generate a new keyring.dpapi because container ($EgressContainer / $AppContainer) already exists. Please migrate your existing keyring.dpapi to $keyringFile instead."
            exit 7
        }
        New-Item -ItemType Directory -Force -Path $containerDataDir | Out-Null
        Add-Type -AssemblyName System.Security
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        $buf = New-Object byte[] 24
        $rng.GetBytes($buf)
        $pass = [Convert]::ToBase64String($buf) -replace '[^A-Za-z0-9]', ''
        $plain = [Text.Encoding]::UTF8.GetBytes($pass)
        $sealed = [System.Security.Cryptography.ProtectedData]::Protect($plain, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        [Convert]::ToBase64String($sealed) | Set-Content -LiteralPath $keyringFile -NoNewline
        Remove-Variable buf, pass, plain, sealed, rng
        Write-Host "Initialized container keyring DPAPI file: $keyringFile"
    }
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
        Write-Host "Egress sidecar, network, login volume, and keyring are ready, but no desktop app image was found."
        Write-Host "Build or load a Linux desktop image containing claude-desktop, gnome-keyring, dbus-x11, and fcitx5, then re-run:"
        Write-Host "  & `"$PSCommandPath`" -AppImage <your-image:tag> [-ShareDir <dedicated-share-dir>]"
        exit 2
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
        $createArgs += @('-v', "${ShareDir}:/home/tester/shared")
    }
    $createArgs += @('--entrypoint', '/bin/sleep', $AppImage, 'infinity')
    Write-Host "Creating app container $AppContainer from $AppImage ..."
    Invoke-Docker $createArgs | Out-Null
} else {
    Write-Host "App container $AppContainer already exists (preserved)."
}

Write-Host 'WinShield container tier provisioning completed.'
