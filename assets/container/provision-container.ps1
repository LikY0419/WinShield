# WinShield container tier provisioning (P1-v3: strict validation, --pull never, early internal-net check, atomic create)
# Bundled inside {app}\container (container-unwritable). Never overwrites existing login volumes or keyrings.
param(
    [string] $AppImage = "",
    [string] $ShareDir = "",
    [string] $DataDir = "",
    [string] $EgressImage = "",
    [string] $EgressContainer = "winshield-p0-login-egress",
    [string] $AppContainer = "winshield-p0-login-app",
    [string] $NetworkName = "winshield-p0-login-net",
    [string] $VolumeName = "winshield-p0-login-home",
    [switch] $SkipAutoBuild
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'container-common.ps1')

if (-not $AppImage) { $AppImage = $script:WINSHIELD_DEFAULT_APP_IMAGE }
if (-not $EgressImage) { $EgressImage = $script:WINSHIELD_DEFAULT_EGRESS_IMAGE }

function Emit-Progress {
    param([string] $Step, [int] $Percent, [string] $Message)
    Write-Host ("[WINSHIELD_PROGRESS step={0} pct={1}] {2}" -f $Step, $Percent, $Message)
}

function Invoke-Docker {
    param([string[]] $ArgsList)
    $res = Invoke-DockerSafe $ArgsList
    if ($res.ExitCode -ne 0) {
        throw "docker $($ArgsList -join ' ') failed (exit $($res.ExitCode)): $($res.Text)"
    }
    return $res.Lines
}

function Test-LocalDockerImage {
    param([string] $ImageRef)
    $res = Invoke-DockerStdoutSafe @('image', 'inspect', $ImageRef, '--format', '{{.Id}}')
    if ($res.ExitCode -eq 0 -and $res.Text) { return $true }
    $infoRes = Invoke-DockerStdoutSafe @('info', '--format', '{{.OSType}}')
    if ($infoRes.ExitCode -ne 0 -and $infoRes.ExitCode -ne -1) {
        throw "docker image inspect $ImageRef failed while engine check exited $($infoRes.ExitCode)"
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
    if ($PreferredDataDir) {
        $candidates += (Join-Path $PreferredDataDir 'guard_stats.json')
    } elseif ($env:LOCALAPPDATA) {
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
    $pkgRes = Invoke-DockerStdoutSafe @('run', '--rm', '--pull', 'never', '--network', 'none', '--entrypoint', '/bin/cat', $ImageTag, '/etc/winshield-packages.env')
    if ($pkgRes.ExitCode -ne 0 -or -not $pkgRes.Lines) { return }
    $labelArgs = @()
    foreach ($line in $pkgRes.Lines) {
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
        # M-6: Pin local docker-driver builder (via Invoke-DockerBuildSafe) and --pull=false so label stamp NEVER queries Docker Hub
        $bArgs = @('build', '--pull=false', '-f', $dfPath, '-t', $ImageTag) + $labelArgs + @($tmpDir)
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
$infoRes = Invoke-DockerStdoutSafe @('info', '--format', '{{.OSType}}')
$osType = ($infoRes.Lines | ForEach-Object { ("$_").Trim().ToLowerInvariant() } | Where-Object { $_ -in @('linux', 'windows') } | Select-Object -First 1)
if ($osType -ne 'linux') {
    throw "Docker Linux Engine is required (got OSType='$osType')"
}

# 0) Early pre-checks BEFORE spending time building images (H3 + M-5 + M-7):
#    - Existing container + missing keyring -> exit 7
#    - Existing login volume + missing keyring -> exit 8
#    - Existing keyring is 0 bytes or corrupt DPAPI -> exit 13 (never overwrite)
#    - Existing network is NOT Internal=true -> exit 12 (fail fast before 15-min build!)
Emit-Progress 'precheck' 10 'Checking existing containers, login volume, keyring integrity, and network isolation...'
$egEarly = Invoke-DockerStdoutSafe @('ps', '-a', '--filter', "name=^/${EgressContainer}$", '--format', '{{.Names}}')
if ($egEarly.ExitCode -ne 0) { throw "docker ps failed (exit $($egEarly.ExitCode))" }
$appEarly = Invoke-DockerStdoutSafe @('ps', '-a', '--filter', "name=^/${AppContainer}$", '--format', '{{.Names}}')
if ($appEarly.ExitCode -ne 0) { throw "docker ps failed (exit $($appEarly.ExitCode))" }
$volEarly = Invoke-DockerStdoutSafe @('volume', 'ls', '--filter', "name=^${VolumeName}$", '--format', '{{.Name}}')
if ($volEarly.ExitCode -ne 0) { throw "docker volume ls failed (exit $($volEarly.ExitCode))" }

$containerDataDir = Join-Path $effectiveDataDir 'container'
$keyringFile = Join-Path $containerDataDir 'keyring.dpapi'
if (-not (Test-Path -LiteralPath $keyringFile -PathType Leaf)) {
    if ($egEarly.Text -or $appEarly.Text) {
        Write-Host "Refusing to generate a new keyring.dpapi because container ($EgressContainer / $AppContainer) already exists. Please migrate your existing keyring.dpapi to $keyringFile instead."
        exit 7
    }
    if ($volEarly.Text) {
        Write-Host "Login volume $VolumeName already exists but keyring.dpapi is missing at $keyringFile; refusing to generate a new password."
        exit 8
    }
} else {
    # M-5: Validate existing keyring.dpapi is non-empty and decryptable
    Add-Type -AssemblyName System.Security
    try {
        $rawK = ([IO.File]::ReadAllText($keyringFile)).Trim()
        if (-not $rawK) { throw 'empty file' }
        $blobK = [Convert]::FromBase64String($rawK)
        $plainK = [System.Security.Cryptography.ProtectedData]::Unprotect($blobK, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        if (-not $plainK -or $plainK.Length -eq 0) { throw 'empty decrypted secret' }
        Remove-Variable rawK, blobK, plainK -ErrorAction SilentlyContinue
    } catch {
        Write-Host "Existing keyring.dpapi at $keyringFile is empty or corrupted ($($_.Exception.Message)); refusing to proceed or overwrite."
        exit 13
    }
}

# M-7: Verify existing network isolation BEFORE image build (fail fast with exit 12)
$netEarly = Invoke-DockerStdoutSafe @('network', 'ls', '--filter', "name=^${NetworkName}$", '--format', '{{.Name}}')
if ($netEarly.ExitCode -ne 0) { throw "docker network ls failed (exit $($netEarly.ExitCode))" }
if ($netEarly.Text) {
    $netIntRes = Invoke-DockerStdoutSafe @('network', 'inspect', $NetworkName, '--format', '{{.Internal}}')
    if ($netIntRes.ExitCode -ne 0) { throw "docker network inspect $NetworkName failed (exit $($netIntRes.ExitCode))" }
    $isInternal = $netIntRes.Text.Trim().ToLowerInvariant()
    if ($isInternal -ne 'true') {
        Write-Host "Refusing to use existing network '$NetworkName': Internal='$isInternal' (must be 'true' to prevent bypassing egress sidecar). Remove or fix the network manually before retrying."
        exit 12
    }
}

# 1) M5: Ensure required images exist BEFORE creating new keyring / network / volume
if (-not $egEarly.Text) {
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

if (-not $appEarly.Text) {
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

# 3) Internal isolated network (idempotent; already pre-checked if existing)
Emit-Progress 'network' 75 "Ensuring internal isolated network $NetworkName ..."
if (-not $netEarly.Text) {
    Write-Host "Creating internal network $NetworkName ..."
    Invoke-Docker @('network', 'create', '--internal', $NetworkName) | Out-Null
} else {
    Write-Host "Network $NetworkName already exists and verified Internal=true (preserved)."
}

# 4) Persistent login volume (NEVER overwrite or recreate if existing)
Emit-Progress 'volume' 80 "Ensuring persistent login volume $VolumeName ..."
if (-not $volEarly.Text) {
    Write-Host "Creating login volume $VolumeName ..."
    Invoke-Docker @('volume', 'create', $VolumeName) | Out-Null
} else {
    Write-Host "Login volume $VolumeName already exists (preserved, untouched)."
}

# 5) Egress sidecar container (H-1 --pull never; H4 atomic tmp -> connect -> rename; M-4 verify alias 'ws-p0-proxy' on resume)
Emit-Progress 'egress' 85 "Ensuring egress sidecar $EgressContainer ..."
if (-not $egEarly.Text) {
    $tmpEgress = "${EgressContainer}-creating"
    $staleRes = Invoke-DockerStdoutSafe @('ps', '-aq', '--filter', "name=^/${tmpEgress}$")
    if ($staleRes.ExitCode -ne 0) { throw "docker ps failed (exit $($staleRes.ExitCode))" }
    if ($staleRes.Text) {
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
    Write-Host "Egress container $EgressContainer already exists; verifying actual network & alias state..."
    $egInsp = Invoke-DockerStdoutSafe @('inspect', $EgressContainer, '--format', '{{json .NetworkSettings.Networks}}')
    if ($egInsp.ExitCode -ne 0 -or -not $egInsp.Text) {
        throw "Failed to inspect existing egress container $EgressContainer (exit $($egInsp.ExitCode))"
    }
    $egressNets = $egInsp.Text | ConvertFrom-Json
    $egressConnected = ($egressNets.PSObject.Properties.Name -contains $NetworkName)
    $hasProxyAlias = $false
    if ($egressConnected) {
        $netEntry = $egressNets.$NetworkName
        $aliases = @($netEntry.Aliases)
        if ($aliases -contains 'ws-p0-proxy') { $hasProxyAlias = $true }
    }
    if (-not $egressConnected) {
        Write-Host "Resuming interrupted setup: connecting $EgressContainer to $NetworkName (--alias ws-p0-proxy)..."
        Invoke-Docker @('network', 'connect', '--alias', 'ws-p0-proxy', $NetworkName, $EgressContainer) | Out-Null
    } elseif (-not $hasProxyAlias) {
        Write-Host "Repairing missing network alias 'ws-p0-proxy' on $EgressContainer..."
        Invoke-Docker @('network', 'disconnect', $NetworkName, $EgressContainer) | Out-Null
        Invoke-Docker @('network', 'connect', '--alias', 'ws-p0-proxy', $NetworkName, $EgressContainer) | Out-Null
    } else {
        Write-Host "Egress container $EgressContainer network and alias 'ws-p0-proxy' verified ($NetworkName)."
    }
}

# 6) App container (M-6 shared create args; H-2 STRICT refusal of privileged/CapAdd/unconfined/wrong-volume/extra-nets, NEVER swallow errors)
Emit-Progress 'create_app' 92 "Ensuring application container $AppContainer ..."
if (-not $appEarly.Text) {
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
    Write-Host "App container $AppContainer already exists (preserved); verifying security & mount invariants..."
    $appInsp = Invoke-DockerStdoutSafe @('inspect', $AppContainer, '--format', '{{json .}}')
    if ($appInsp.ExitCode -ne 0 -or -not $appInsp.Text) {
        throw "Failed to inspect existing app container $AppContainer (exit $($appInsp.ExitCode))"
    }
    $appObj = $appInsp.Text | ConvertFrom-Json
    $appImgReal = $appObj.Image
    $appNets = @($appObj.NetworkSettings.Networks.PSObject.Properties.Name)
    $appMounts = @($appObj.Mounts)
    $appSecOpts = @($appObj.HostConfig.SecurityOpt)
    $appCaps = @($appObj.HostConfig.CapAdd | Where-Object { $_ })
    $appSecLabel = $null
    if ($appObj.Config.Labels -and ($appObj.Config.Labels.PSObject.Properties.Name -contains 'winshield.seccomp-sha256')) {
        $appSecLabel = $appObj.Config.Labels.'winshield.seccomp-sha256'
    }
    Write-Host ("APP_STATE image={0} networks={1} seccomp_label={2}" -f $appImgReal, ($appNets -join ','), $appSecLabel)

    # H-2: Hard-refuse dangerous or misconfigured existing containers (NEVER warn and exit 0)
    if ($appObj.HostConfig.Privileged -eq $true) {
        throw "Refusing unsafe existing app container '$AppContainer': Privileged=true is forbidden."
    }
    if ($appCaps.Count -gt 0) {
        throw "Refusing unsafe existing app container '$AppContainer': extra capabilities CapAdd=$($appCaps -join ',') are forbidden."
    }
    if (($appSecOpts -join ' ') -match 'seccomp=unconfined') {
        throw "Refusing unsafe existing app container '$AppContainer': seccomp=unconfined is forbidden."
    }
    $homeMount = $appMounts | Where-Object { $_.Destination -eq '/home/tester' } | Select-Object -First 1
    if (-not $homeMount -or $homeMount.Type -ne 'volume' -or $homeMount.Name -ne $VolumeName) {
        $actualHome = if ($homeMount) { "$($homeMount.Type):$($homeMount.Name)$($homeMount.Source)" } else { 'none' }
        throw "Refusing misconfigured existing app container '$AppContainer': /home/tester mount '$actualHome' does not match expected login volume '$VolumeName'."
    }
    $extraNets = @($appNets | Where-Object { $_ -ne $NetworkName })
    if ($extraNets.Count -gt 0) {
        throw "Refusing unsafe existing app container '$AppContainer': attached to unexpected network(s) $($extraNets -join ', ') (must only attach to isolated internal network '$NetworkName')."
    }
    if (-not ($appNets -contains $NetworkName)) {
        Write-Host "Resuming interrupted setup: connecting $AppContainer to $NetworkName ..."
        Invoke-Docker @('network', 'connect', $NetworkName, $AppContainer) | Out-Null
    }
    if ($appSecLabel -ne $seccompSha256) {
        Write-Host "WARNING: $AppContainer seccomp label ('$appSecLabel') does not match bundled seccomp.json ('$seccompSha256'). Run rebuild-container.ps1 (login volume preserved) to apply the 327-syscall profile."
    }
}

Emit-Progress 'done' 100 'WinShield container tier provisioning completed.'
Write-Host 'WinShield container tier provisioning completed.'
exit 0
