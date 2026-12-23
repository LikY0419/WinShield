# WinShield container tier provisioning (P1-v2: idempotent, --pull never, internal-net verified, atomic create)
# Bundled inside {app}\container (container-unwritable). Never overwrites existing login volumes or keyrings.
param(
    [string] $AppImage = "winshield-app:p1-v2",
    [string] $ShareDir = "",
    [string] $DataDir = "",
    [string] $EgressImage = "winshield-sidecar:p1-v1",
    [string] $EgressContainer = "winshield-p0-login-egress",
    [string] $AppContainer = "winshield-p0-login-app",
    [string] $NetworkName = "winshield-p0-login-net",
    [string] $VolumeName = "winshield-p0-login-home",
    [switch] $SkipAutoBuild
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'container-common.ps1')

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

function Test-LocalDockerImage {
    param([string] $ImageRef)
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $idLines = @(& docker image inspect $ImageRef --format '{{.Id}}' 2>$null)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $id = ($idLines | Where-Object { $_ } | Select-Object -First 1)
    if ($code -eq 0 -and $id) { return $true }
    # Distinguish missing image from engine failure by verifying engine is still reachable
    $prevEap2 = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & docker info --format '{{.OSType}}' 2>$null | Out-Null
        $infoCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap2
    }
    if ($code -ne 0 -and $infoCode -ne 0 -and $infoCode -ne -1) {
        throw "docker image inspect $ImageRef failed while engine check exited $infoCode"
    }
    return $false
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
    $pkgLines = @(& docker run --rm --pull never --network none --entrypoint /bin/cat $ImageTag /etc/winshield-packages.env 2>$null)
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
    $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("ws-label-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $dfPath = Join-Path $tmpDir 'Dockerfile'
        [IO.File]::WriteAllText($dfPath, "FROM ${ImageTag}`n", [Text.UTF8Encoding]::new($false))
        $bArgs = @('build', '-f', $dfPath, '-t', $ImageTag) + $labelArgs + @($tmpDir)
        $exitCode = Invoke-DockerBuildSafe -BuildArgs $bArgs
        if ($exitCode -ne 0) { throw "Failed to stamp OCI package labels (exit $exitCode)" }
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

$effectiveDataDir = if ($DataDir) { $DataDir } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'WinShield\data' } else { '' }
if (-not $effectiveDataDir) {
    throw "Cannot determine WinShield data directory (both -DataDir and LOCALAPPDATA are empty)."
}

if ($ShareDir) {
    if (-not (Test-Path -LiteralPath $ShareDir -PathType Container)) {
        throw "ShareDir does not exist: $ShareDir"
    }
    Assert-SafeShareDir $ShareDir
}

Emit-Progress 'preflight' 5 'Checking Docker Desktop Linux Engine...'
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

# 0) H3 pre-check BEFORE building images or touching keyring.dpapi:
#    - Existing container + missing keyring -> exit 7
#    - No container, but existing login volume + missing keyring -> exit 8
Emit-Progress 'keyring_check' 10 'Checking existing containers, login volume, and keyring state...'
$existingEgressEarly = & docker ps -a --filter "name=^/${EgressContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
$existingAppEarly = & docker ps -a --filter "name=^/${AppContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
$existingVolEarly = & docker volume ls --filter "name=^${VolumeName}$" --format '{{.Name}}'
if ($LASTEXITCODE -ne 0) { throw "docker volume ls failed (exit $LASTEXITCODE)" }

$containerDataDir = Join-Path $effectiveDataDir 'container'
$keyringFile = Join-Path $containerDataDir 'keyring.dpapi'
if (-not (Test-Path -LiteralPath $keyringFile -PathType Leaf)) {
    if ($existingEgressEarly -or $existingAppEarly) {
        Write-Host "Refusing to generate a new keyring.dpapi because container ($EgressContainer / $AppContainer) already exists. Please migrate your existing keyring.dpapi to $keyringFile instead."
        exit 7
    }
    if ($existingVolEarly) {
        Write-Host "Login volume $VolumeName already exists but keyring.dpapi is missing at $keyringFile; refusing to generate a new password."
        exit 8
    }
}

# 1) M5: Ensure required images exist BEFORE creating new keyring / network / volume
#    (so a failed build never leaves orphan empty network, volume, or keyring files behind).
if (-not $existingEgressEarly) {
    if (-not (Test-LocalDockerImage $EgressImage)) {
        if (-not (Test-Path -LiteralPath $dockerfileEgress -PathType Leaf)) {
            throw "Bundled Dockerfile.egress missing: $dockerfileEgress"
        }
        Assert-WinShieldArmedForBuild $effectiveDataDir
        Emit-Progress 'build_egress' 20 "Building egress sidecar image $EgressImage via WinShield 17896 proxy..."
        $egressBuildExit = Invoke-DockerBuildSafe -BuildArgs @(
            'build', '--progress=plain',
            '--add-host', 'host.docker.internal:host-gateway',
            '--build-arg', 'http_proxy=http://host.docker.internal:17896',
            '--build-arg', 'https_proxy=http://host.docker.internal:17896',
            '--build-arg', 'HTTP_PROXY=http://host.docker.internal:17896',
            '--build-arg', 'HTTPS_PROXY=http://host.docker.internal:17896',
            '-f', $dockerfileEgress, '-t', $EgressImage, $PSScriptRoot
        )
        if ($egressBuildExit -ne 0) { throw "Failed to build egress image $EgressImage (exit $egressBuildExit)" }
    }
}

if (-not $existingAppEarly) {
    if (-not (Test-LocalDockerImage $AppImage)) {
        if ($SkipAutoBuild) {
            Write-Host "Application image $AppImage not found and -SkipAutoBuild was specified."
            exit 9
        }
        if (-not (Test-Path -LiteralPath $dockerfileApp -PathType Leaf)) {
            throw "Bundled Dockerfile.app missing: $dockerfileApp"
        }
        Assert-WinShieldArmedForBuild $effectiveDataDir
        Emit-Progress 'build_app' 35 "Building application image $AppImage from Dockerfile.app via WinShield 17896 proxy (first build may take 10-30 min)..."
        $appBuildExit = Invoke-DockerBuildSafe -BuildArgs @(
            'build', '--progress=plain',
            '--add-host', 'host.docker.internal:host-gateway',
            '--build-arg', 'http_proxy=http://host.docker.internal:17896',
            '--build-arg', 'https_proxy=http://host.docker.internal:17896',
            '--build-arg', 'HTTP_PROXY=http://host.docker.internal:17896',
            '--build-arg', 'HTTPS_PROXY=http://host.docker.internal:17896',
            '-f', $dockerfileApp, '-t', $AppImage, $PSScriptRoot
        )
        if ($appBuildExit -ne 0) { throw "Failed to build application image $AppImage (exit $appBuildExit)" }
        Emit-Progress 'label_app' 65 "Stamping installed package versions into OCI image labels for $AppImage ..."
        Stamp-AppPackageLabels $AppImage
    }
}

# 2) Atomic keyring.dpapi creation for brand-new users (verify decrypt roundtrip before rename)
if (-not (Test-Path -LiteralPath $keyringFile -PathType Leaf)) {
    Emit-Progress 'keyring_init' 70 'Initializing DPAPI-protected container keyring password...'
    New-Item -ItemType Directory -Force -Path $containerDataDir | Out-Null
    Add-Type -AssemblyName System.Security
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] 24
    $rng.GetBytes($buf)
    $pass = [Convert]::ToBase64String($buf) -replace '[^A-Za-z0-9]', ''
    $plain = [Text.Encoding]::UTF8.GetBytes($pass)
    $sealed = [System.Security.Cryptography.ProtectedData]::Protect($plain, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $b64 = [Convert]::ToBase64String($sealed)
    $tmpKeyFile = "$keyringFile.tmp.$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    try {
        [IO.File]::WriteAllText($tmpKeyFile, $b64, [Text.Encoding]::ASCII)
        $readBack = [Convert]::FromBase64String(([IO.File]::ReadAllText($tmpKeyFile)).Trim())
        $unsealed = [System.Security.Cryptography.ProtectedData]::Unprotect($readBack, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        if ([Text.Encoding]::UTF8.GetString($unsealed) -ne $pass) {
            throw "DPAPI keyring roundtrip verification failed"
        }
        Move-Item -LiteralPath $tmpKeyFile -Destination $keyringFile -ErrorAction Stop
        Write-Host "Initialized container keyring DPAPI file (verified atomic write): $keyringFile"
    } finally {
        Remove-Item -LiteralPath $tmpKeyFile -Force -ErrorAction SilentlyContinue
        Remove-Variable buf, pass, plain, sealed, b64, rng -ErrorAction SilentlyContinue
    }
}

# 3) H-3: Internal isolated network (if already present, MUST verify Internal == true; refuse non-internal!)
Emit-Progress 'network' 75 "Ensuring internal isolated network $NetworkName ..."
$existingNet = & docker network ls --filter "name=^${NetworkName}$" --format '{{.Name}}'
if ($LASTEXITCODE -ne 0) { throw "docker network ls failed (exit $LASTEXITCODE)" }
if (-not $existingNet) {
    Write-Host "Creating internal network $NetworkName ..."
    Invoke-Docker @('network', 'create', '--internal', $NetworkName) | Out-Null
} else {
    $netInspectLines = @(& docker network inspect $NetworkName --format '{{.Internal}}' 2>$null)
    if ($LASTEXITCODE -ne 0) { throw "docker network inspect $NetworkName failed (exit $LASTEXITCODE)" }
    $isInternal = (($netInspectLines | Select-Object -First 1) + '').Trim().ToLowerInvariant()
    if ($isInternal -ne 'true') {
        throw "Refusing to use existing network '$NetworkName': Internal='$isInternal' (must be 'true' to prevent bypassing egress sidecar). Remove or fix the network manually before retrying."
    }
    Write-Host "Network $NetworkName already exists and verified Internal=true (preserved)."
}

# 4) Persistent login volume (NEVER overwrite or recreate if existing)
Emit-Progress 'volume' 80 "Ensuring persistent login volume $VolumeName ..."
$existingVol = & docker volume ls --filter "name=^${VolumeName}$" --format '{{.Name}}'
if ($LASTEXITCODE -ne 0) { throw "docker volume ls failed (exit $LASTEXITCODE)" }
if (-not $existingVol) {
    Write-Host "Creating login volume $VolumeName ..."
    Invoke-Docker @('volume', 'create', $VolumeName) | Out-Null
} else {
    Write-Host "Login volume $VolumeName already exists (preserved, untouched)."
}

# 5) Egress sidecar container (H-1 --pull never; H4 atomic tmp -> connect -> rename; self-heal legacy half-created)
Emit-Progress 'egress' 85 "Ensuring egress sidecar $EgressContainer ..."
$existingEgress = & docker ps -a --filter "name=^/${EgressContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
if (-not $existingEgress) {
    $tmpEgress = "${EgressContainer}-creating"
    $staleTmp = & docker ps -aq --filter "name=^/${tmpEgress}$"
    if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
    if ($staleTmp) {
        Invoke-Docker @('rm', '-f', $tmpEgress) | Out-Null
    }
    Write-Host "Creating egress container $EgressContainer atomically (via $tmpEgress)..."
    Invoke-Docker @(
        'create', '--pull', 'never', '--name', $tmpEgress,
        '--cap-add', 'NET_ADMIN',
        '--add-host', 'host.docker.internal:host-gateway',
        '--log-driver', 'local',
        $EgressImage
    ) | Out-Null
    Invoke-Docker @('network', 'connect', '--alias', 'ws-p0-proxy', $NetworkName, $tmpEgress) | Out-Null
    Invoke-Docker @('rename', $tmpEgress, $EgressContainer) | Out-Null
} else {
    Write-Host "Egress container $EgressContainer already exists; verifying actual network state..."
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

# 6) App container (M-6 shared create args: --pull never, --init, --shm-size=1g, seccomp label; H4 real-state verification)
Emit-Progress 'create_app' 92 "Ensuring application container $AppContainer ..."
$existingApp = & docker ps -a --filter "name=^/${AppContainer}$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw "docker ps failed (exit $LASTEXITCODE)" }
if (-not $existingApp) {
    $createArgs = Get-WinShieldAppCreateArgs `
        -ContainerName $AppContainer `
        -NetworkName $NetworkName `
        -VolumeName $VolumeName `
        -SeccompFile $seccompFile `
        -SeccompSha256 $seccompSha256 `
        -AppImage $AppImage `
        -ShareDir $ShareDir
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
            $extraNets = @($appNets | Where-Object { $_ -ne $NetworkName })
            if ($extraNets.Count -gt 0) {
                throw "App container $AppContainer is attached to unexpected network(s): $($extraNets -join ', ') (must only attach to isolated internal network $NetworkName)."
            }
            if (-not ($appNets -contains $NetworkName)) {
                Write-Host "Resuming interrupted setup: connecting $AppContainer to $NetworkName ..."
                Invoke-Docker @('network', 'connect', $NetworkName, $AppContainer) | Out-Null
            }
            if ($appSecLabel -ne $seccompSha256) {
                Write-Host "WARNING: $AppContainer seccomp label ('$appSecLabel') does not match bundled seccomp.json ('$seccompSha256'). Existing container was preserved untouched; rebuild container (login volume preserved) when ready to apply the updated seccomp profile."
            }
        } catch {
            if ($_.Exception.Message -like 'App container * unexpected network*') { throw }
            Write-Host "App container $AppContainer state inspection skipped: $($_.Exception.Message)"
        }
    }
}

Emit-Progress 'done' 100 'WinShield container tier provisioning completed.'
Write-Host 'WinShield container tier provisioning completed.'
