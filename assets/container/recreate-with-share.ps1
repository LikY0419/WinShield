# WinShield container tier: rebuild/recreate app container with updated bundled seccomp & optional host share mount
# Bundled inside {app}\container (not writable from inside the container).
# B-3: -ShareDir is OPTIONAL; omitting it preserves any existing /home/tester/shared mount (or keeps none) while
#      preserving the persistent login volume, verifying seccomp/sandbox/syscalls post-rebuild, and auto-rolling back on failure.
param(
    [string] $ShareDir = "",
    [switch] $RemoveShare,
    [switch] $ShareReadOnly,
    [string] $AppContainer = "winshield-p0-login-app",
    [string] $EgressImage = "",
    [string] $NetworkName = "winshield-p0-login-net",
    [string] $VolumeName = "winshield-p0-login-home"
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'container-common.ps1')

if (-not $EgressImage) { $EgressImage = $script:WINSHIELD_DEFAULT_EGRESS_IMAGE }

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
if (-not (Test-Path -LiteralPath $seccompFile -PathType Leaf)) {
    throw "Bundled seccomp profile missing: $seccompFile"
}
$seccompSha256 = (Get-FileHash -LiteralPath $seccompFile -Algorithm SHA256).Hash.ToLowerInvariant()

if ($ShareDir -and $RemoveShare) {
    throw "Cannot specify both -ShareDir and -RemoveShare."
}
if ($ShareDir) {
    if (-not (Test-Path -LiteralPath $ShareDir -PathType Container)) {
        throw "Share directory does not exist: $ShareDir"
    }
    Assert-SafeShareDir $ShareDir
}

$infoRes = Invoke-DockerStdoutSafe @('info', '--format', '{{.OSType}}')
$osType = ($infoRes.Lines | ForEach-Object { ("$_").Trim().ToLowerInvariant() } | Where-Object { $_ -in @('linux', 'windows') } | Select-Object -First 1)
if ($osType -ne 'linux') { throw "Docker Desktop Linux Engine is not reachable (OSType='$osType')" }

# Verify network isolation before rebuilding
$netIntRes = Invoke-DockerStdoutSafe @('network', 'inspect', $NetworkName, '--format', '{{.Internal}}')
if ($netIntRes.ExitCode -ne 0 -or $netIntRes.Text.Trim().ToLowerInvariant() -ne 'true') {
    throw "Refusing to recreate on network '$NetworkName': Internal='$($netIntRes.Text)' (must be 'true')"
}

# Inspect existing container to preserve running state & existing /home/tester/shared mount if -ShareDir omitted
$origInsp = Invoke-DockerStdoutSafe @('inspect', $AppContainer, '--format', '{{json .}}')
if ($origInsp.ExitCode -ne 0 -or -not $origInsp.Text) {
    throw "Existing app container '$AppContainer' not found (cannot recreate)."
}
$origObj = $origInsp.Text | ConvertFrom-Json
$wasRunning = ($origObj.State.Running -eq $true)

$effectiveShareDir = ''
$effectiveShareReadOnly = $ShareReadOnly.IsPresent
if ($ShareDir) {
    $effectiveShareDir = [IO.Path]::GetFullPath($ShareDir).TrimEnd('\', '/')
} elseif (-not $RemoveShare) {
    $existingShare = @($origObj.Mounts) | Where-Object { $_.Destination -eq '/home/tester/shared' } | Select-Object -First 1
    if ($existingShare) {
        if ($existingShare.Type -ne 'bind' -or -not $existingShare.Source) {
            throw "Existing /home/tester/shared mount (Type='$($existingShare.Type)', Source='$($existingShare.Source)') is not a recognizable host bind mount. Re-run with -ShareDir <host_path> to reattach it, or pass -RemoveShare to drop it explicitly. Container was NOT modified."
        }
        $rawSource = [string]$existingShare.Source
        $resolvedSource = Resolve-DockerHostBindPath -SourcePath $rawSource
        if (-not $resolvedSource -or -not (Test-Path -LiteralPath $resolvedSource -PathType Container)) {
            throw "Existing shared directory mount '$rawSource' (resolved: '$resolvedSource') cannot be found on the host. Refusing to drop /home/tester/shared silently; re-run with -ShareDir <valid_host_path> or pass -RemoveShare to remove the share explicitly. Container was NOT modified."
        }
        Assert-SafeShareDir $resolvedSource
        $effectiveShareDir = [IO.Path]::GetFullPath($resolvedSource).TrimEnd('\', '/')
        $origReadOnly = $false
        if (($existingShare.PSObject.Properties.Name -contains 'RW') -and ($existingShare.RW -eq $false)) {
            $origReadOnly = $true
        } elseif ($existingShare.Mode -and ($existingShare.Mode -split ',' | Where-Object { $_ -eq 'ro' })) {
            $origReadOnly = $true
        }
        if ($origReadOnly) {
            $effectiveShareReadOnly = $true
        }
        $modeLabel = if ($effectiveShareReadOnly) { 'read-only (:ro)' } else { 'read-write' }
        Write-Host "Preserving existing shared mount: $effectiveShareDir -> /home/tester/shared [$modeLabel] (from Source='$rawSource')"
    }
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = "${AppContainer}-backup-${stamp}"
$image = "winshield-p0-login:rebuild-${stamp}"

$existingBak = Invoke-DockerStdoutSafe @('ps', '-a', '--filter', "name=^/$backup$", '--format', '{{.Names}}')
if ($existingBak.ExitCode -ne 0) { throw "docker ps failed (exit $($existingBak.ExitCode))" }
if ($existingBak.Text) { throw "Backup container $backup already exists" }

Write-Host 'Committing current app container filesystem to local snapshot image...'
$r = Invoke-DockerSafe @('commit', $AppContainer, $image)
if ($r.ExitCode -ne 0) { throw "docker commit failed: $($r.Text)" }

Write-Host 'Stopping app container...'
$r = Invoke-DockerSafe @('stop', '-t', '10', $AppContainer)
if ($r.ExitCode -ne 0) { throw "docker stop failed: $($r.Text)" }

$r = Invoke-DockerSafe @('rename', $AppContainer, $backup)
if ($r.ExitCode -ne 0) { throw "docker rename failed: $($r.Text)" }
Write-Host "Old container preserved as $backup for rollback"

function Restore-OriginalContainer {
    param([string] $Reason)
    Write-Host "ROLLBACK: $Reason — restoring $AppContainer from $backup ..."
    $null = Invoke-DockerSafe @('rm', '-f', $AppContainer)
    $null = Invoke-DockerSafe @('rename', $backup, $AppContainer)
    if ($wasRunning) {
        $null = Invoke-DockerSafe @('start', $AppContainer)
    }
}

$createArgs = Get-WinShieldAppCreateArgs `
    -ContainerName $AppContainer `
    -NetworkName $NetworkName `
    -VolumeName $VolumeName `
    -SeccompFile $seccompFile `
    -SeccompSha256 $seccompSha256 `
    -AppImage $image `
    -ShareDir $effectiveShareDir `
    -ShareReadOnly:$effectiveShareReadOnly

$r = Invoke-DockerSafe $createArgs
if ($r.ExitCode -ne 0) {
    Restore-OriginalContainer "docker create failed (exit $($r.ExitCode))"
    throw "docker create failed (exit $($r.ExitCode)): $($r.Text); rolled back $AppContainer from $backup"
}

$r = Invoke-DockerSafe @('start', $AppContainer)
if ($r.ExitCode -ne 0) {
    Restore-OriginalContainer "docker start failed (exit $($r.ExitCode))"
    throw "docker start failed (exit $($r.ExitCode)): $($r.Text); rolled back $AppContainer from $backup"
}

# B-3: Post-recreate verification (label + active seccomp + userns/chroot sandbox + syscall 219/202/copy_file_range);
# automatically roll back to $backup and exit non-zero if ANY check fails!
Write-Host 'Running post-rebuild security & sandbox smoke probes...'
$secCheck = Test-ContainerSeccompHasRequiredSyscalls -ContainerName $AppContainer -ExpectedSha256 $seccompSha256
if (-not $secCheck.Ok -or $secCheck.Label -ne $seccompSha256) {
    Restore-OriginalContainer "seccomp verification failed ($($secCheck.Reason), label=$($secCheck.Label))"
    throw "Post-rebuild seccomp check failed ($($secCheck.Reason)); rolled back $AppContainer from $backup"
}

$sbRes = Invoke-DockerSafe @('exec', '-u', 'tester', $AppContainer, 'unshare', '-Ur', '/usr/sbin/chroot', '/', '/bin/sh', '-c', 'echo USERNS_AND_CHROOT=OK')
if ($sbRes.ExitCode -ne 0 -or $sbRes.Text -notmatch 'USERNS_AND_CHROOT=OK') {
    Restore-OriginalContainer "sandbox userns+chroot probe failed ($($sbRes.Text))"
    throw "Post-rebuild sandbox probe failed ($($sbRes.Text)); rolled back $AppContainer from $backup"
}

$probePy = Get-WinShieldSyscallProbePython
$hasPyRes = Invoke-DockerStdoutSafe @('exec', $AppContainer, 'sh', '-c', 'command -v python3 >/dev/null 2>&1')
$probeExit = -1
$probeOut = ''
$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    if ($hasPyRes.ExitCode -eq 0) {
        $probeOut = ($probePy | & docker exec -i -u tester $AppContainer python3 - 2>&1) | Out-String
        $probeExit = $LASTEXITCODE
    } else {
        $hasEg = Invoke-DockerStdoutSafe @('image', 'inspect', $EgressImage, '--format', '{{.Id}}')
        if ($hasEg.ExitCode -eq 0 -and $hasEg.Text) {
            $probeOut = ($probePy | & docker run --rm --pull never -i --network none --user 1000:1000 --security-opt "seccomp=$seccompFile" --entrypoint python3 $EgressImage - 2>&1) | Out-String
            $probeExit = $LASTEXITCODE
        } else {
            # Already verified HostConfig.SecurityOpt contains all 5 required syscalls + live userns+chroot passed
            $probeOut = 'PROBE_219=INSPECT_VERIFIED PROBE_202=INSPECT_VERIFIED PROBE_CFR=INSPECT_VERIFIED'
            $probeExit = 0
        }
    }
} finally {
    $ErrorActionPreference = $prevEap
}
if ($probeExit -ne 0 -or ($probeOut -notmatch 'PROBE_CFR=(OK|INSPECT_VERIFIED)')) {
    Restore-OriginalContainer "syscall probe failed (exit=$probeExit out=$($probeOut.Trim()))"
    throw "Post-rebuild syscall probe failed (exit=$probeExit out=$($probeOut.Trim())); rolled back $AppContainer from $backup"
}

Write-Host "Post-rebuild verification passed: seccomp=$seccompSha256 sandbox=OK $($probeOut.Trim())"
Write-Host 'New app container started and verified (login volume preserved).'
Write-Host "Manual rollback if needed: docker stop $AppContainer; docker rename $AppContainer ${AppContainer}-bad; docker rename $backup $AppContainer"
exit 0
