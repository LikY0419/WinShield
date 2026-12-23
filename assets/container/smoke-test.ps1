# WinShield bundled container assets smoke-test gate (B-1 / B-2 / H-3 / M-3 / M-9 / L-3)
# Exit codes:
#   0 = all checks PASS (zero FAIL, zero PENDING/SKIP)
#   1 = one or more checks FAIL
#   3 = zero FAIL, but one or more checks PENDING_REAL_HOST or SKIP (incomplete; requires signed manual sign-off for release)
param(
    [string] $AppImage = "",
    [string] $EgressImage = "",
    [int] $ClaudeSurviveSeconds = 30,
    [string] $AssetManifestPath = "",
    [switch] $SkipClaudeWindowCheck
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'container-common.ps1')

if (-not $AppImage) { $AppImage = $script:WINSHIELD_DEFAULT_APP_IMAGE }
if (-not $EgressImage) { $EgressImage = $script:WINSHIELD_DEFAULT_EGRESS_IMAGE }

$seccompFile = Join-Path $PSScriptRoot 'seccomp.json'
$launchFile = Join-Path $PSScriptRoot 'launch.sh'
$provisionFile = Join-Path $PSScriptRoot 'provision-container.ps1'
$recreateFile = Join-Path $PSScriptRoot 'recreate-with-share.ps1'
$commonFile = Join-Path $PSScriptRoot 'container-common.ps1'
$dockerfileApp = Join-Path $PSScriptRoot 'Dockerfile.app'
$dockerfileEgress = Join-Path $PSScriptRoot 'Dockerfile.egress'
$contractFile = Join-Path $PSScriptRoot 'image-contract.sh'
$pinKeyFile = Join-Path $PSScriptRoot 'pin-key.sh'
$fcitxProfile = Join-Path $PSScriptRoot 'fcitx5\profile'
$fcitxConfig = Join-Path $PSScriptRoot 'fcitx5\config'

# B-2: Every bundled container asset is REQUIRED; missing image-contract.sh / pin-key.sh / Dockerfile.app MUST fail non-zero.
$requiredAssets = @(
    $seccompFile, $launchFile, $provisionFile, $recreateFile, $commonFile,
    $dockerfileApp, $dockerfileEgress, $contractFile, $pinKeyFile, $fcitxProfile, $fcitxConfig
)
foreach ($reqFile in $requiredAssets) {
    if (-not (Test-Path -LiteralPath $reqFile -PathType Leaf)) {
        Write-Host "FATAL: Required bundled container asset missing: $reqFile"
        exit 1
    }
}
$seccompSha256 = (Get-FileHash -LiteralPath $seccompFile -Algorithm SHA256).Hash.ToLowerInvariant()

$actualHashes = @{}
Write-Host "=== BUNDLED ASSET SHA-256 ==="
foreach ($f in $requiredAssets) {
    $relName = $f.Substring($PSScriptRoot.Length).TrimStart('\', '/') -replace '\\', '/'
    $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()
    $actualHashes[$relName] = $h
    Write-Host ("ASSET_SHA256 {0} = {1}" -f $relName, $h)
}

# L-3: Optional release manifest hash verification
if ($AssetManifestPath) {
    if (-not (Test-Path -LiteralPath $AssetManifestPath -PathType Leaf)) {
        Write-Host "FATAL: AssetManifestPath not found: $AssetManifestPath"
        exit 1
    }
    foreach ($line in (Get-Content -LiteralPath $AssetManifestPath -Encoding UTF8)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            $expHash = $Matches[1].ToLowerInvariant()
            $assetRel = ($Matches[2].Trim() -replace '\\', '/')
            if ($actualHashes.ContainsKey($assetRel) -and $actualHashes[$assetRel] -ne $expHash) {
                Write-Host "FATAL: Asset hash mismatch for $assetRel (expected $expHash, got $($actualHashes[$assetRel]))"
                exit 1
            }
        }
    }
    Write-Host "ASSET_MANIFEST_VERIFIED=True"
}

$infoRes = Invoke-DockerStdoutSafe @('info', '--format', '{{.OSType}}')
$osType = ($infoRes.Lines | ForEach-Object { ("$_").Trim().ToLowerInvariant() } | Where-Object { $_ -in @('linux', 'windows') } | Select-Object -First 1)
if ($osType -ne 'linux') {
    throw "Docker Desktop Linux Engine is required (got OSType='$osType')"
}

$appImgRes = Invoke-DockerStdoutSafe @('image', 'inspect', $AppImage, '--format', '{{.Id}}')
if ($appImgRes.ExitCode -ne 0 -or -not $appImgRes.Text) {
    throw "Target app image not found locally: $AppImage"
}
Write-Host "APP_IMAGE=$AppImage ID=$($appImgRes.Text)"

$stamp = Get-Date -Format 'yyyyMMddHHmmss'
$tmpNet = "winshield-smoke-net-$stamp"
$tmpVol = "winshield-smoke-vol-$stamp"
$tmpEgress = "winshield-smoke-egress-$stamp"
$tmpApp = "winshield-smoke-app-$stamp"
$tmpEgressImageBuilt = $null

# H-3: If official egress image is missing locally, REQUIRE WinShield proxy (17896) + build under TEMPORARY tag and delete it in finally.
$egressImgRes = Invoke-DockerStdoutSafe @('image', 'inspect', $EgressImage, '--format', '{{.Id}}')
$effectiveEgressImage = $EgressImage
if ($egressImgRes.ExitCode -ne 0 -or -not $egressImgRes.Text) {
    $p17896 = Get-NetTCPConnection -LocalPort 17896 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $p17896) {
        Write-Host "FATAL: Local egress image '$EgressImage' is missing and WinShield proxy 127.0.0.1:17896 is not listening; refusing direct unproxied build."
        exit 1
    }
    $tmpEgressImageBuilt = "winshield-smoke-egress-img-$stamp"
    $effectiveEgressImage = $tmpEgressImageBuilt
    Write-Host "Building temporary egress image $effectiveEgressImage via 17896 proxy..."
    $ebExit = Invoke-DockerBuildSafe -BuildArgs @(
        'build', '--progress=plain',
        '--add-host', 'host.docker.internal:host-gateway',
        '--build-arg', 'http_proxy=http://host.docker.internal:17896',
        '--build-arg', 'https_proxy=http://host.docker.internal:17896',
        '--build-arg', 'HTTP_PROXY=http://host.docker.internal:17896',
        '--build-arg', 'HTTPS_PROXY=http://host.docker.internal:17896',
        '-f', $dockerfileEgress, '-t', $effectiveEgressImage, $PSScriptRoot
    )
    if ($ebExit -ne 0) { throw "Failed to build temporary egress image $effectiveEgressImage (exit $ebExit)" }
}

$results = [ordered]@{}
$failedCount = 0
$pendingCount = 0

function Record-Check {
    param([string] $Name, [string] $Status, [string] $Detail)
    $results[$Name] = "$Status : $Detail"
    Write-Host ("CHECK [{0}] {1} - {2}" -f $Status, $Name, $Detail)
    if ($Status -eq 'FAIL') { $script:failedCount++ }
    elseif ($Status -in @('PENDING_REAL_HOST', 'SKIP')) { $script:pendingCount++ }
}

try {
    $r = Invoke-DockerSafe @('network', 'create', '--internal', $tmpNet)
    if ($r.ExitCode -ne 0) { throw "docker network create failed: $($r.Text)" }
    $r = Invoke-DockerSafe @('volume', 'create', $tmpVol)
    if ($r.ExitCode -ne 0) { throw "docker volume create failed: $($r.Text)" }

    $r = Invoke-DockerSafe @(
        'create', '--pull', 'never', '--name', $tmpEgress,
        '--cap-add', 'NET_ADMIN',
        '--add-host', 'host.docker.internal:host-gateway',
        '--log-driver', 'local',
        $effectiveEgressImage
    )
    if ($r.ExitCode -ne 0) { throw "docker create egress failed: $($r.Text)" }
    $r = Invoke-DockerSafe @('network', 'connect', '--alias', 'ws-p0-proxy', $tmpNet, $tmpEgress)
    if ($r.ExitCode -ne 0) { throw "docker network connect egress failed: $($r.Text)" }

    $appCreateArgs = Get-WinShieldAppCreateArgs `
        -ContainerName $tmpApp `
        -NetworkName $tmpNet `
        -VolumeName $tmpVol `
        -SeccompFile $seccompFile `
        -SeccompSha256 $seccompSha256 `
        -AppImage $AppImage
    $r = Invoke-DockerSafe $appCreateArgs
    if ($r.ExitCode -ne 0) { throw "docker create app failed: $($r.Text)" }

    $r = Invoke-DockerSafe @('start', $tmpEgress)
    if ($r.ExitCode -ne 0) { throw "docker start egress failed: $($r.Text)" }
    $r = Invoke-DockerSafe @('start', $tmpApp)
    if ($r.ExitCode -ne 0) { throw "docker start app failed: $($r.Text)" }

    # Ensure fresh temp volume ownership matches tester (1000:1000)
    $r = Invoke-DockerSafe @('exec', $tmpApp, 'sh', '-c', 'chown tester:tester /home/tester; mkdir -p /run/winshield-p0-login; chown tester:tester /run/winshield-p0-login; chmod 700 /run/winshield-p0-login')
    if ($r.ExitCode -ne 0) { throw "Failed to prepare /home/tester ownership: $($r.Text)" }

    # 0) Full runtime image-contract check (as non-root tester under bundled 327-syscall seccomp) + host-side inspect checks
    $r = Invoke-DockerSafe @('cp', $contractFile, "${tmpApp}:/tmp/image-contract.sh")
    if ($r.ExitCode -ne 0) { throw "docker cp image-contract.sh failed: $($r.Text)" }
    $r = Invoke-DockerSafe @('exec', $tmpApp, 'sh', '-c', "sed -i 's/\r$//' /tmp/image-contract.sh; chmod 755 /tmp/image-contract.sh")
    $cRes = Invoke-DockerSafe @('exec', '-u', 'tester', $tmpApp, '/bin/sh', '/tmp/image-contract.sh')
    $imgEnvRes = Invoke-DockerStdoutSafe @('inspect', $AppImage, '--format', '{{json .Config.Env}}')
    $secOptRes = Invoke-DockerStdoutSafe @('inspect', $tmpApp, '--format', '{{json .HostConfig.SecurityOpt}} {{.HostConfig.Privileged}} {{json .HostConfig.CapAdd}}')
    $envHasProxy = ($imgEnvRes.Text -match '(?i)(http_proxy|https_proxy)')
    $hasUnconfined = ($secOptRes.Text -match 'unconfined|true|SYS_ADMIN')
    if ($cRes.ExitCode -eq 0 -and (-not $envHasProxy) -and (-not $hasUnconfined)) {
        Record-Check '0_image_contract' 'PASS' 'runtime contract (tester, GTK3+GTK4 fcitx5, /dev/shm>=512M, UTF-8, userns+chroot) + clean image ENV + confined seccomp passed'
    } else {
        Record-Check '0_image_contract' 'FAIL' ("exit=$($cRes.ExitCode) envProxy=$envHasProxy unconfined=$hasUnconfined detail=" + ($cRes.Text -replace "`r?`n", ' | '))
    }

    # 1) Syscall probe: restart_syscall(219) != EPERM, futex(202) STOP/CONT == ETIMEDOUT, copy_file_range != EPERM
    $probePy = Get-WinShieldSyscallProbePython
    $hasPyRes = Invoke-DockerStdoutSafe @('exec', $tmpApp, 'sh', '-c', 'command -v python3 >/dev/null 2>&1')
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        if ($hasPyRes.ExitCode -eq 0) {
            $probeOut = ($probePy | & docker exec -i -u tester $tmpApp python3 - 2>&1) | Out-String
            $probeExit = $LASTEXITCODE
            $probeWhere = 'in-app'
        } else {
            $probeOut = ($probePy | & docker run --rm --pull never -i --network none --user 1000:1000 --security-opt "seccomp=$seccompFile" --entrypoint python3 $effectiveEgressImage - 2>&1) | Out-String
            $probeExit = $LASTEXITCODE
            $probeWhere = 'same-seccomp-python-probe'
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($probeExit -eq 0 -and $probeOut -match 'PROBE_CFR=OK') {
        Record-Check '1_syscall_probe' 'PASS' ("($probeWhere) " + $probeOut.Trim())
    } else {
        Record-Check '1_syscall_probe' 'FAIL' ("($probeWhere exit=$probeExit) " + $probeOut.Trim())
    }

    # 2) Sandbox probe: non-root tester inside $tmpApp can unshare(CLONE_NEWUSER) + chroot
    $sbRes = Invoke-DockerSafe @('exec', '-u', 'tester', $tmpApp, 'unshare', '-Ur', '/usr/sbin/chroot', '/', '/bin/sh', '-c', 'echo USERNS_AND_CHROOT=OK')
    if ($sbRes.ExitCode -eq 0 -and $sbRes.Text -match 'USERNS_AND_CHROOT=OK') {
        Record-Check '2_sandbox_userns_chroot' 'PASS' $sbRes.Text
    } else {
        Record-Check '2_sandbox_userns_chroot' 'FAIL' $sbRes.Text
    }

    # 3) Keyring-ready via bundled launch.sh + temporary FIFO passphrase (LF only, 15s mandatory timeout!)
    $r = Invoke-DockerSafe @('cp', $launchFile, "${tmpApp}:/run/winshield-p0-login/launch.sh")
    if ($r.ExitCode -ne 0) { throw "docker cp launch.sh failed: $($r.Text)" }
    $r = Invoke-DockerSafe @('exec', $tmpApp, 'sh', '-c', "sed -i 's/\r$//' /run/winshield-p0-login/launch.sh; chown tester:tester /run/winshield-p0-login/launch.sh; chmod 755 /run/winshield-p0-login/launch.sh; rm -f /run/winshield-p0-login/keyring-ready /run/winshield-p0-login/unlock.fifo /run/winshield-p0-login/launch.log; mkfifo /run/winshield-p0-login/unlock.fifo; chown tester:tester /run/winshield-p0-login/unlock.fifo; chmod 600 /run/winshield-p0-login/unlock.fifo")
    if ($r.ExitCode -ne 0) { throw "Failed to prepare unlock.fifo: $($r.Text)" }
    $r = Invoke-DockerSafe @('exec', '-d', '-u', 'tester', $tmpApp, 'sh', '-c', '/bin/sh /run/winshield-p0-login/launch.sh >/run/winshield-p0-login/launch.log 2>&1')
    if ($r.ExitCode -ne 0) { throw "Failed to launch launch.sh: $($r.Text)" }

    $dockerExe = (Get-Command docker -ErrorAction Stop).Source
    $passBytes = [Text.Encoding]::ASCII.GetBytes("WinShieldTempSmokePass_2026")
    $fifoExit = Invoke-DockerWithStdinBytes -DockerPath $dockerExe -ArgsText "exec -i -u tester $tmpApp sh -c `"cat > /run/winshield-p0-login/unlock.fifo`"" -Payload $passBytes -AppendLF -TimeoutMs 15000

    $keyringOk = $false
    if ($fifoExit -eq 0) {
        for ($i = 0; $i -lt 30; $i++) {
            $kr = Invoke-DockerStdoutSafe @('exec', $tmpApp, 'test', '-f', '/run/winshield-p0-login/keyring-ready')
            if ($kr.ExitCode -eq 0) { $keyringOk = $true; break }
            Start-Sleep -Milliseconds 500
        }
    }
    if ($fifoExit -eq 124) {
        $lTail = (Invoke-DockerStdoutSafe @('exec', $tmpApp, 'tail', '-n', '20', '/run/winshield-p0-login/launch.log')).Text
        Record-Check '3_keyring_ready' 'FAIL' ("Timed out (15s) writing unlock.fifo (launch.sh exited before reading passphrase); launch.log=" + ($lTail -replace "`r?`n", ' | '))
    } elseif ($fifoExit -ne 0 -or (-not $keyringOk)) {
        $lTail = (Invoke-DockerStdoutSafe @('exec', $tmpApp, 'tail', '-n', '20', '/run/winshield-p0-login/launch.log')).Text
        Record-Check '3_keyring_ready' 'FAIL' ("fifoExit=$fifoExit keyringOk=$keyringOk; launch.log=" + ($lTail -replace "`r?`n", ' | '))
    } else {
        Record-Check '3_keyring_ready' 'PASS' '/run/winshield-p0-login/keyring-ready appeared within 15s'
    }

    # 4 & 5) Claude Desktop real main process survival (Appendix A: /proc/PID/exe as tester, same MAIN_PID + MAIN_START before & after, strict log check)
    if ($SkipClaudeWindowCheck) {
        Record-Check '4_claude_survival' 'SKIP' 'SkipClaudeWindowCheck specified'
        Record-Check '4b_claude_window' 'SKIP' 'SkipClaudeWindowCheck specified'
        Record-Check '5_no_sandbox_absent' 'SKIP' 'SkipClaudeWindowCheck specified'
    } else {
        $snapBefore = $null
        for ($i = 0; $i -lt 20; $i++) {
            $snap = Get-ClaudeMainProcessSnapshot -ContainerName $tmpApp
            if ($snap.ClaudeMain -eq 1 -and $snap.MainPid -and $snap.MainStart) {
                $snapBefore = $snap
                break
            }
            Start-Sleep -Milliseconds 1000
        }
        if (-not $snapBefore) {
            $snapBefore = Get-ClaudeMainProcessSnapshot -ContainerName $tmpApp
        }

        $waitSec = [Math]::Max(5, $ClaudeSurviveSeconds)
        Write-Host "Waiting ${waitSec}s to verify Claude Desktop main process (PID=$($snapBefore.MainPid)) survival..."
        Start-Sleep -Seconds $waitSec
        $snapAfter = Get-ClaudeMainProcessSnapshot -ContainerName $tmpApp
        $launchLog = (Invoke-DockerStdoutSafe @('exec', $tmpApp, 'cat', '/run/winshield-p0-login/launch.log')).Text
        $hasFatalLog = ($launchLog -match $script:WINSHIELD_LAUNCH_FATAL_REGEX)

        $sameMainAlive = (
            $snapBefore.ClaudeMain -eq 1 -and
            $snapAfter.ClaudeMain -eq 1 -and
            $snapBefore.MainPid -ne '' -and
            $snapBefore.MainPid -eq $snapAfter.MainPid -and
            $snapBefore.MainStart -ne '' -and
            $snapBefore.MainStart -eq $snapAfter.MainStart
        )

        if ($sameMainAlive -and (-not $hasFatalLog)) {
            Record-Check '4_claude_survival' 'PASS' ("survived ${waitSec}s; MAIN_PID=$($snapAfter.MainPid) START=$($snapAfter.MainStart) CLAUDE_MAIN=1 X11_SOCKETS=$($snapAfter.X11Sockets)")
        } else {
            $tail = ($launchLog -split "`r?`n" | Select-Object -Last 10) -join ' | '
            Record-Check '4_claude_survival' 'FAIL' ("before=(main=$($snapBefore.ClaudeMain),pid=$($snapBefore.MainPid),start=$($snapBefore.MainStart)) after=(main=$($snapAfter.ClaudeMain),pid=$($snapAfter.MainPid),start=$($snapAfter.MainStart)) fatalLog=$hasFatalLog; log_tail=$tail")
        }

        # 4b) X11 window existence check via xwininfo (or explicit PENDING_REAL_HOST if window cannot be confirmed)
        $xwinRes = Invoke-DockerSafe @('exec', '-u', 'tester', '-e', 'DISPLAY=:0', $tmpApp, 'sh', '-c', 'command -v xwininfo >/dev/null 2>&1 && xwininfo -root -tree 2>&1 || echo NO_XWININFO')
        if ($xwinRes.ExitCode -eq 0 -and $xwinRes.Text -match '(?i)claude') {
            Record-Check '4b_claude_window' 'PASS' 'X11 root tree contains mapped Claude window'
        } elseif ($sameMainAlive -and (-not $hasFatalLog)) {
            Record-Check '4b_claude_window' 'PENDING_REAL_HOST' ("Claude main process alive but X11 Claude window not confirmed automatically (" + (($xwinRes.Text -split "`r?`n" | Select-Object -First 3) -join ' | ') + "); requires manual visual check")
        } else {
            Record-Check '4b_claude_window' 'FAIL' 'Claude main process not healthy; window check failed'
        }

        if ($snapBefore.NoSandboxHits -eq 0 -and $snapAfter.NoSandboxHits -eq 0) {
            Record-Check '5_no_sandbox_absent' 'PASS' '0 processes with --no-sandbox'
        } else {
            Record-Check '5_no_sandbox_absent' 'FAIL' ("NO_SANDBOX_HITS before=$($snapBefore.NoSandboxHits) after=$($snapAfter.NoSandboxHits)")
        }
    }

    # 6) Chrome launch with sandbox enabled (NO --no-sandbox)
    $chromeRes = Invoke-DockerSafe @('exec', '-u', 'tester', $tmpApp, 'sh', '-c', 'timeout 20 google-chrome --headless=new --disable-gpu --dump-dom about:blank 2>/tmp/chrome-smoke.err')
    if ($chromeRes.ExitCode -eq 0 -and $chromeRes.Text -match '<html') {
        $cVer = (Invoke-DockerStdoutSafe @('exec', '-u', 'tester', $tmpApp, 'google-chrome', '--version')).Text
        Record-Check '6_chrome_sandbox_launch' 'PASS' ("$cVer headless DOM dump ok without --no-sandbox")
    } else {
        $cErr = (Invoke-DockerStdoutSafe @('exec', '-u', 'tester', $tmpApp, 'tail', '-n', '10', '/tmp/chrome-smoke.err')).Text
        Record-Check '6_chrome_sandbox_launch' 'FAIL' ("exit=$($chromeRes.ExitCode) err=" + ($cErr -replace "`r?`n", ' | '))
    }

    # 7) Claude Code CLI interactive survival (explicitly PENDING_REAL_HOST -> exit 3 unless run on real host)
    $cliRes = Invoke-DockerStdoutSafe @('exec', '-u', 'tester', $tmpApp, 'sh', '-c', 'command -v claude >/dev/null 2>&1')
    if ($cliRes.ExitCode -ne 0) {
        Record-Check '7_cli_interactive_survival' 'PENDING_REAL_HOST' 'claude CLI is not preinstalled in clean app image; requires real-host interactive acceptance with shell subcommands (--version alone is NOT sufficient)'
    } else {
        Record-Check '7_cli_interactive_survival' 'PENDING_REAL_HOST' 'CLI binary present but unauthenticated in ephemeral smoke container; requires real-host interactive acceptance'
    }

    # 8) M-3: Positive control + network Internal check + egress cutoff after sidecar stops
    $netIntRes = Invoke-DockerStdoutSafe @('network', 'inspect', $tmpNet, '--format', '{{.Internal}}')
    $appNetsRes = Invoke-DockerStdoutSafe @('inspect', $tmpApp, '--format', '{{json .NetworkSettings.Networks}}')
    $appNetCount = 0
    if ($appNetsRes.ExitCode -eq 0 -and $appNetsRes.Text) {
        $appNetsObj = $appNetsRes.Text | ConvertFrom-Json
        $appNetCount = @($appNetsObj.PSObject.Properties.Name).Count
    }
    $netIsolated = ($netIntRes.Text.Trim().ToLowerInvariant() -eq 'true' -and $appNetCount -eq 1)

    # Start positive-control HTTP responder on ws-p0-proxy:8119 inside sidecar BEFORE stopping it (zero quotes for PS 5.1 safety)
    $null = Invoke-DockerSafe @('exec', '-d', $tmpEgress, 'python3', '-m', 'http.server', '8119')
    Start-Sleep -Milliseconds 1000
    $posProxy = Invoke-DockerSafe @('exec', '-u', 'tester', $tmpApp, 'curl', '-sS', '--max-time', '3', '--noproxy', '*', 'http://ws-p0-proxy:8119/')
    $dirBefore = Invoke-DockerSafe @('exec', '-u', 'tester', $tmpApp, 'curl', '-sS', '--max-time', '3', '--noproxy', '*', 'https://1.1.1.1/')

    $null = Invoke-DockerSafe @('stop', '-t', '5', $tmpEgress)
    $proxyAfter = Invoke-DockerSafe @('exec', '-u', 'tester', $tmpApp, 'curl', '-sS', '--max-time', '3', '--noproxy', '*', 'http://ws-p0-proxy:8119/')
    $dirAfter = Invoke-DockerSafe @('exec', '-u', 'tester', $tmpApp, 'curl', '-sS', '--max-time', '3', '--noproxy', '*', 'https://1.1.1.1/')

    $egressOk = (
        $netIsolated -and
        ($posProxy.ExitCode -eq 0) -and
        ($dirBefore.ExitCode -ne 0) -and
        ($proxyAfter.ExitCode -ne 0) -and
        ($dirAfter.ExitCode -ne 0)
    )
    $egressDetail = "internal=$netIsolated posProxyBefore=$($posProxy.ExitCode -eq 0) directBlockedBefore=$($dirBefore.ExitCode -ne 0) proxyBlockedAfter=$($proxyAfter.ExitCode -ne 0) directBlockedAfter=$($dirAfter.ExitCode -ne 0)"
    if ($egressOk) {
        Record-Check '8_egress_cutoff_on_sidecar_stop' 'PASS' $egressDetail
    } else {
        Record-Check '8_egress_cutoff_on_sidecar_stop' 'FAIL' $egressDetail
    }
} finally {
    $null = Invoke-DockerSafe @('rm', '-f', $tmpApp, $tmpEgress)
    $null = Invoke-DockerSafe @('network', 'rm', $tmpNet)
    $null = Invoke-DockerSafe @('volume', 'rm', '-f', $tmpVol)
    if ($tmpEgressImageBuilt) {
        $null = Invoke-DockerSafe @('rmi', '-f', $tmpEgressImageBuilt)
    }
    Write-Host "SMOKE_CLEANUP_DONE=True"
}

Write-Host "=== SMOKE SUMMARY ==="
foreach ($k in $results.Keys) {
    Write-Host ("  {0}: {1}" -f $k, $results[$k])
}
if ($failedCount -gt 0) {
    Write-Host "SMOKE_VERDICT=FAILED (failed=$failedCount pending=$pendingCount)"
    exit 1
}
if ($pendingCount -gt 0) {
    Write-Host "SMOKE_VERDICT=INCOMPLETE (failed=0 pending=$pendingCount; exit 3 requires manual real-host sign-off for release)"
    exit 3
}
Write-Host "SMOKE_VERDICT=PASSED"
exit 0
