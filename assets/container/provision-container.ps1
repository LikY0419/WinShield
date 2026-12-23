# WinShield container tier provisioning (P1: idempotent, real-state verified, safe for new users and upgrades)
# Bundled inside {app}\container (container-unwritable). Never overwrites existing login volumes or keyrings.
param(
    [string] $AppImage = "winshield-app:p1-v1",
    [string] $ShareDir = "",
    [string] $DataDir = "",
    [string] $EgressImage = "winshield-sidecar:bundled",
    [string] $EgressContainer = "winshield-p0-login-egress",
    [string] $AppContainer = "winshield-p0-login-app",
    [string] $NetworkName = "winshield-p0-login-net",
    [string] $VolumeName = "winshield-p0-login-home",
    [switch] $SkipAutoBuild
)
$ErrorActionPreference = 'Stop'

function Emit-Progress {
    param([string] $Step, [int] $Percent, [string] $Message)
    Write-Host ("[WINSHIELD_PROGRESS step={0} pct={1}] {2}" -f $Step, $Percent, $Message)
}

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

function Assert-WinShieldArmedForBuild {
    param([string] $PreferredDataDir)
    $candidates = @()
    if ($PreferredDataDir) { $candidates += (Join-Path $PreferredDataDir 'guard_stats.json') }
    if ($env:LOCALAPPDATA) {
        $candidates += (Join-Path $env:LOCALAPPDATA 'WinShield\data\guard_stats.json')
        $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\WinShield\data\guard_stats.json')
    }
    $statsPath = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $statsPath) {
        Write-Host 'WinShield is not armed (guard_stats.json missing); refusing to build container images directly.'
        exit 4
    }
    $stats = Get-Content -LiteralPath $statsPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $stats.armed_since) {
        Write-Host 'WinShield is not armed (armed_since empty); refusing to build container images directly.'
        exit 4
    }
    $p17896 = Get-NetTCPConnection -LocalPort 17896 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $p17896) {
        Write-Host 'WinShield fixed egress proxy (127.0.0.1:17896) is not listening; refusing to build container images directly.'
        exit 4
    }
}

function Stamp-AppPackageLabels {
    param([string] $ImageTag)
    $pkgLines = @(& docker run --rm --network none --entrypoint /bin/cat $ImageTag /etc/winshield-packages.env 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $pkgLines) { return }
    $labelArgs = @()
    foreach ($line in $pkgLines) {
        if ($line -match '^([a-z0-9\-]+)=(.+)$') {
            $pkg = $Matches[1]
            $ver = $Matches[2].Trim()
            $labelArgs += @('--label', "org.winshield.pkg.${pkg}=${ver}")
        }
    }
    if ($labelArgs.Count -eq 0) { return }
    $metaDf = "FROM ${ImageTag}`n"
    $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("ws-label-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $dfPath = Join-Path $tmpDir 'Dockerfile'
        [IO.File]::WriteAllText($dfPath, $metaDf, [Text.UTF8Encoding]::new($false))
        $bArgs = @('build', '-f', $dfPath, '-t', $ImageTag) + $labelArgs + @($tmpDir)
        & docker @bArgs | Out-Null
    } finally {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$seccompFile = Join-Path $PSScriptRoot 'seccomp.json'
$dockerfileEgress = Join-Path $PSScriptRoot 'Dockerfile.egress'
$dockerfileApp = Join-Path $PSScriptRoot 'Dockerfile.app'
if (-not (Test-Path -LiteralPath $seccompFile -PathType Leaf)) {
    throw "Bundled seccomp.json missing: $seccompFile"
}
$seccompSha256 = (Get-FileHash -LiteralPath $seccompFile -Algorithm SHA256).Hash.ToLowerInvariant()

if ($ShareDir) {
    if (-not (Test-Path -LiteralPath $ShareDir -PathType Container)) {
        throw "ShareDir does not exist: $ShareDir"
    }
    Assert-SafeShareDir $ShareDir
}

Emit-Progress 'preflight' 5 'Checking Docker Desktop Linux Engine...'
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

# 0) H3: Check existing containers AND existing login volume BEFORE touching keyring.dpapi.
# If either container OR the login volume already exists while keyring.dpapi is missing,
# REFUSE to generate a new random password (which would fail to unlock the existing login keyring).
Emit-Progress 'keyring_check' 10 'Checking existing containers, login volume, and keyring state...'
$existingEgressEarly = & docker ps -a --filter "name=^/${EgressContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
$existingAppEarly = & docker ps -a --filter "name=^/${AppContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
$existingVolEarly = & docker volume ls --filter "name=^${VolumeName}$" --format '{{.Name}}'
if ($LASTEXITCODE -ne 0) { throw "docker volume ls failed (exit $LASTEXITCODE)" }
$hasExistingState = [bool]($existingEgressEarly -or $existingAppEarly -or $existingVolEarly)

$effectiveDataDir = if ($DataDir) { $DataDir } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'WinShield\data' } else { '' }
if ($effectiveDataDir) {
    $containerDataDir = Join-Path $effectiveDataDir 'container'
    $keyringFile = Join-Path $containerDataDir 'keyring.dpapi'
    if (-not (Test-Path -LiteralPath $keyringFile -PathType Leaf)) {
        if ($hasExistingState) {
            Write-Host "Refusing to generate a new keyring.dpapi because existing container or login volume ($EgressContainer / $AppContainer / $VolumeName) already exists. Please migrate your existing keyring.dpapi to $keyringFile instead."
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
Emit-Progress 'network' 15 "Ensuring internal network $NetworkName ..."
$existingNet = & docker network ls --filter "name=^${NetworkName}$" --format '{{.Name}}'
if ($LASTEXITCODE -ne 0) { throw "docker network ls failed (exit $LASTEXITCODE)" }
if (-not $existingNet) {
    Write-Host "Creating internal network $NetworkName ..."
    Invoke-Docker @('network', 'create', '--internal', $NetworkName) | Out-Null
} else {
    Write-Host "Network $NetworkName already exists (preserved)."
}

# 2) Persistent login volume (NEVER overwrite or recreate if existing)
Emit-Progress 'volume' 20 "Ensuring persistent login volume $VolumeName ..."
$existingVol = & docker volume ls --filter "name=^${VolumeName}$" --format '{{.Name}}'
if ($LASTEXITCODE -ne 0) { throw "docker volume ls failed (exit $LASTEXITCODE)" }
if (-not $existingVol) {
    Write-Host "Creating login volume $VolumeName ..."
    Invoke-Docker @('volume', 'create', $VolumeName) | Out-Null
} else {
    Write-Host "Login volume $VolumeName already exists (preserved, untouched)."
}

# 3) Egress sidecar image & container (H4: verify actual network attachment on resume, not just container name)
Emit-Progress 'egress' 30 "Verifying egress sidecar $EgressContainer ..."
$existingEgress = & docker ps -a --filter "name=^/${EgressContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
if (-not $existingEgress) {
    $hasImg = & docker images -q $EgressImage
    if (-not $hasImg) {
        if (-not (Test-Path -LiteralPath $dockerfileEgress -PathType Leaf)) {
            throw "Bundled Dockerfile.egress missing: $dockerfileEgress"
        }
        Assert-WinShieldArmedForBuild $effectiveDataDir
        Emit-Progress 'build_egress' 35 "Building egress sidecar image $EgressImage via WinShield 17896 proxy..."
        $env:DOCKER_BUILDKIT = '1'
        Invoke-Docker @(
            'build', '--progress=plain',
            '--add-host', 'host.docker.internal:host-gateway',
            '--build-arg', 'http_proxy=http://host.docker.internal:17896',
            '--build-arg', 'https_proxy=http://host.docker.internal:17896',
            '--build-arg', 'HTTP_PROXY=http://host.docker.internal:17896',
            '--build-arg', 'HTTPS_PROXY=http://host.docker.internal:17896',
            '-f', $dockerfileEgress, '-t', $EgressImage, $PSScriptRoot
        ) | Out-Null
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
    Write-Host "Egress container $EgressContainer already exists; verifying actual network & image state..."
    $egressNetsRaw = (& docker inspect $EgressContainer --format '{{json .NetworkSettings.Networks}}' 2>$null | Out-String).Trim()
    $egressConnected = $false
    if ($egressNetsRaw) {
        try {
            $egressNets = $egressNetsRaw | ConvertFrom-Json
            if ($egressNets.PSObject.Properties.Name -contains $NetworkName) {
                $egressConnected = $true
            }
        } catch {
            $egressConnected = $false
        }
    }
    if (-not $egressConnected) {
        Write-Host "Resuming interrupted setup: connecting $EgressContainer to $NetworkName (--alias ws-p0-proxy)..."
        Invoke-Docker @('network', 'connect', '--alias', 'ws-p0-proxy', $NetworkName, $EgressContainer) | Out-Null
    } else {
        Write-Host "Egress container $EgressContainer network attachment verified ($NetworkName)."
    }
}

# 4) App image (M5: explicit dedicated tag, no wildcard lookup) and container (H4 real-state verification)
Emit-Progress 'app_image' 45 "Checking application image $AppImage ..."
$existingApp = & docker ps -a --filter "name=^/${AppContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
if (-not $existingApp) {
    $hasAppImg = (& docker images -q $AppImage | Select-Object -First 1)
    if (-not $hasAppImg) {
        if ($SkipAutoBuild) {
            Write-Host "Application image $AppImage not found and -SkipAutoBuild was specified."
            exit 2
        }
        if (-not (Test-Path -LiteralPath $dockerfileApp -PathType Leaf)) {
            throw "Bundled Dockerfile.app missing: $dockerfileApp"
        }
        Assert-WinShieldArmedForBuild $effectiveDataDir
        Emit-Progress 'build_app' 50 "Building application image $AppImage from Dockerfile.app via WinShield 17896 proxy (first build may take 10-30 min)..."
        $env:DOCKER_BUILDKIT = '1'
        Invoke-Docker @(
            'build', '--progress=plain',
            '--add-host', 'host.docker.internal:host-gateway',
            '--build-arg', 'http_proxy=http://host.docker.internal:17896',
            '--build-arg', 'https_proxy=http://host.docker.internal:17896',
            '--build-arg', 'HTTP_PROXY=http://host.docker.internal:17896',
            '--build-arg', 'HTTPS_PROXY=http://host.docker.internal:17896',
            '-f', $dockerfileApp, '-t', $AppImage, $PSScriptRoot
        ) | Out-Null
        Emit-Progress 'label_app' 85 "Stamping installed package versions into OCI image labels for $AppImage ..."
        Stamp-AppPackageLabels $AppImage
    }
    Emit-Progress 'create_app' 90 "Creating app container $AppContainer from $AppImage (seccomp sha256=$seccompSha256)..."
    $createArgs = @(
        'create', '--name', $AppContainer,
        '--network', $NetworkName,
        '--user', '0', '--workdir', '/home/tester',
        '-e', 'DISPLAY=:0',
        '-v', "${VolumeName}:/home/tester",
        '-v', '/run/desktop/mnt/host/wslg/.X11-unix:/tmp/.X11-unix:ro',
        '--log-driver', 'local',
        '--security-opt', "seccomp=$seccompFile",
        '--label', "winshield.seccomp-sha256=$seccompSha256"
    )
    if ($ShareDir) {
        $createArgs += @('-v', "${ShareDir}:/home/tester/shared")
    }
    $createArgs += @('--entrypoint', '/bin/sleep', $AppImage, 'infinity')
    Invoke-Docker $createArgs | Out-Null
} else {
    Write-Host "App container $AppContainer already exists (preserved); verifying actual state..."
    $appInspectRaw = (& docker inspect $AppContainer --format '{{json .}}' 2>$null | Out-String).Trim()
    if ($appInspectRaw) {
        try {
            $appObj = $appInspectRaw | ConvertFrom-Json
            $appImgReal = $appObj.Image
            $appNets = @($appObj.NetworkSettings.Networks.PSObject.Properties.Name)
            $appMounts = @($appObj.Mounts | ForEach-Object { "$($_.Source)->$($_.Destination)" })
            $appSecLabel = $null
            if ($appObj.Config.Labels -and ($appObj.Config.Labels.PSObject.Properties.Name -contains 'winshield.seccomp-sha256')) {
                $appSecLabel = $appObj.Config.Labels.'winshield.seccomp-sha256'
            }
            Write-Host ("APP_STATE image={0} networks={1} mounts={2} seccomp_label={3}" -f $appImgReal, ($appNets -join ','), ($appMounts -join ','), $appSecLabel)
            if (-not ($appNets -contains $NetworkName)) {
                Write-Host "Resuming interrupted setup: connecting $AppContainer to $NetworkName ..."
                Invoke-Docker @('network', 'connect', $NetworkName, $AppContainer) | Out-Null
            }
            if ($appSecLabel -ne $seccompSha256) {
                Write-Host "WARNING: $AppContainer seccomp label ('$appSecLabel') does not match bundled seccomp.json ('$seccompSha256'). Existing container was preserved untouched; rebuild container (login volume preserved) when ready to apply the updated seccomp profile."
            }
        } catch {
            Write-Host "App container $AppContainer state inspection skipped: $($_.Exception.Message)"
        }
    }
}

Emit-Progress 'done' 100 'WinShield container tier provisioning completed.'
Write-Host 'WinShield container tier provisioning completed.'
