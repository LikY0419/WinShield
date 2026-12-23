# WinShield bundled container assets smoke-test gate
# Shared by P0/P1 verification, wizard health check reference, P3 clean-machine QA, and release gate.
# Uses ONLY temporary containers/network/volume and temporary password; NEVER touches host primary containers or login volume.
param(
    [string] $AppImage = "winshield-app:dev",
    [string] $EgressImage = "winshield-sidecar:p1-v1",
    [int] $ClaudeSurviveSeconds = 30,
    [switch] $SkipClaudeWindowCheck
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'container-common.ps1')

$seccompFile = Join-Path $PSScriptRoot 'seccomp.json'
$launchFile = Join-Path $PSScriptRoot 'launch.sh'
$provisionFile = Join-Path $PSScriptRoot 'provision-container.ps1'
$dockerfileApp = Join-Path $PSScriptRoot 'Dockerfile.app'
$dockerfileEgress = Join-Path $PSScriptRoot 'Dockerfile.egress'
$contractFile = Join-Path $PSScriptRoot 'image-contract.sh'
$pinKeyFile = Join-Path $PSScriptRoot 'pin-key.sh'

foreach ($reqFile in @($seccompFile, $launchFile, $provisionFile, $dockerfileEgress)) {
    if (-not (Test-Path -LiteralPath $reqFile -PathType Leaf)) {
        throw "Required bundled container asset missing: $reqFile"
    }
}
$seccompSha256 = (Get-FileHash -LiteralPath $seccompFile -Algorithm SHA256).Hash.ToLowerInvariant()

Write-Host "=== BUNDLED ASSET SHA-256 ==="
foreach ($f in @($seccompFile, $launchFile, $provisionFile, $dockerfileApp, $dockerfileEgress, $contractFile, $pinKeyFile)) {
    if (Test-Path -LiteralPath $f -PathType Leaf) {
        $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host ("ASSET_SHA256 {0} = {1}" -f (Split-Path -Leaf $f), $h)
    }
}

$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $osLines = @(& docker info --format '{{.OSType}}' 2>$null)
} finally {
    $ErrorActionPreference = $prevEap
}
$osType = ($osLines | ForEach-Object { ("$_").Trim().ToLowerInvariant() } | Where-Object { $_ -in @('linux', 'windows') } | Select-Object -First 1)
if ($osType -ne 'linux') {
    throw "Docker Desktop Linux Engine is required (got OSType='$osType')"
}

$appImgId = (& docker images -q $AppImage | Select-Object -First 1)
if (-not $appImgId) {
    throw "Target app image not found: $AppImage"
}
Write-Host "APP_IMAGE=$AppImage ID=$appImgId"

$egressImgId = (& docker images -q $EgressImage | Select-Object -First 1)
if (-not $egressImgId) {
    Write-Host "Building temporary egress image $EgressImage from bundled Dockerfile.egress..."
    $bArgs = @('build', '--progress=plain', '-f', $dockerfileEgress, '-t', $EgressImage)
    $p17896 = Get-NetTCPConnection -LocalPort 17896 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($p17896) {
        $bArgs += @(
            '--add-host', 'host.docker.internal:host-gateway',
            '--build-arg', 'http_proxy=http://host.docker.internal:17896',
            '--build-arg', 'https_proxy=http://host.docker.internal:17896',
            '--build-arg', 'HTTP_PROXY=http://host.docker.internal:17896',
            '--build-arg', 'HTTPS_PROXY=http://host.docker.internal:17896'
        )
    }
    $bArgs += $PSScriptRoot
    $ebExit = Invoke-DockerBuildSafe -BuildArgs $bArgs
    if ($ebExit -ne 0) { throw "Failed to build $EgressImage (exit $ebExit)" }
}

$stamp = Get-Date -Format 'yyyyMMddHHmmss'
$tmpNet = "winshield-smoke-net-$stamp"
$tmpVol = "winshield-smoke-vol-$stamp"
$tmpEgress = "winshield-smoke-egress-$stamp"
$tmpApp = "winshield-smoke-app-$stamp"

$results = [ordered]@{}
$failed = $false

function Record-Check {
    param([string] $Name, [string] $Status, [string] $Detail)
    $results[$Name] = "$Status : $Detail"
    Write-Host ("CHECK [{0}] {1} - {2}" -f $Status, $Name, $Detail)
    if ($Status -eq 'FAIL') { $script:failed = $true }
}

try {
    # Create isolated internal network, temp login volume, temp sidecar, and temp app container
    # using the shared Get-WinShieldAppCreateArgs helper (--pull never, --init, --shm-size=1g, bundled seccomp)
    & docker network create --internal $tmpNet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker network create failed" }
    & docker volume create $tmpVol | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker volume create failed" }

    & docker create --pull never --name $tmpEgress `
        --cap-add NET_ADMIN `
        --add-host host.docker.internal:host-gateway `
        --log-driver local `
        $EgressImage | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker create egress failed" }
    & docker network connect --alias ws-p0-proxy $tmpNet $tmpEgress | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker network connect egress failed" }

    $appCreateArgs = Get-WinShieldAppCreateArgs `
        -ContainerName $tmpApp `
        -NetworkName $tmpNet `
        -VolumeName $tmpVol `
        -SeccompFile $seccompFile `
        -SeccompSha256 $seccompSha256 `
        -AppImage $AppImage
    & docker @appCreateArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker create app failed" }

    & docker start $tmpEgress | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker start egress failed" }
    & docker start $tmpApp | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker start app failed" }

    # Ensure fresh temp volume ownership matches tester (1000:1000)
    & docker exec $tmpApp sh -c 'chown tester:tester /home/tester; mkdir -p /run/winshield-p0-login; chown tester:tester /run/winshield-p0-login; chmod 700 /run/winshield-p0-login' | Out-Null

    # 0) Full runtime image-contract check (as non-root tester under bundled 326-syscall seccomp) + host-side inspect checks
    if (Test-Path -LiteralPath $contractFile -PathType Leaf) {
        & docker cp $contractFile "${tmpApp}:/tmp/image-contract.sh" | Out-Null
        & docker exec $tmpApp sh -c "sed -i 's/\r$//' /tmp/image-contract.sh; chmod 755 /tmp/image-contract.sh" | Out-Null
        $prevEap0 = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $cOut = (& docker exec -u tester $tmpApp /bin/sh /tmp/image-contract.sh 2>&1) | Out-String
        $cExit = $LASTEXITCODE
        $imgEnv = (& docker inspect $AppImage --format '{{json .Config.Env}}' 2>$null) | Out-String
        $secOpt = (& docker inspect $tmpApp --format '{{json .HostConfig.SecurityOpt}} {{.HostConfig.Privileged}} {{json .HostConfig.CapAdd}}' 2>$null) | Out-String
        $ErrorActionPreference = $prevEap0
        $envHasProxy = ($imgEnv -match '(?i)(http_proxy|https_proxy)')
        $hasUnconfined = ($secOpt -match 'unconfined|true|SYS_ADMIN')
        if ($cExit -eq 0 -and (-not $envHasProxy) -and (-not $hasUnconfined)) {
            Record-Check '0_image_contract' 'PASS' 'runtime contract (as tester, /dev/shm>=512M, fcitx5, UTF-8, userns+chroot) + clean image ENV + confined seccomp passed'
        } else {
            Record-Check '0_image_contract' 'FAIL' ("exit=$cExit envProxy=$envHasProxy unconfined=$hasUnconfined detail=" + ($cOut.Trim() -replace "`r?`n", ' | '))
        }
    }

    # 1) Syscall probe: restart_syscall(219) != EPERM & futex(202) 2s + STOP/CONT == ETIMEDOUT
    $probePy = @'
import ctypes, errno, os, signal, sys, time
libc = ctypes.CDLL(None, use_errno=True)
L = ctypes.c_long
def ename(r):
    return "OK" if r >= 0 else errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
ctypes.set_errno(0)
r219 = ename(libc.syscall(L(219)))
class TS(ctypes.Structure):
    _fields_ = [("s", L), ("n", L)]
r_fd, w_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r_fd)
    w, t = ctypes.c_uint32(0), TS(2, 0)
    ctypes.set_errno(0)
    r = libc.syscall(L(202), ctypes.byref(w), L(0x80), L(0), ctypes.byref(t), None, L(0))
    os.write(w_fd, ename(r).encode("ascii"))
    os.close(w_fd)
    os._exit(0)
os.close(w_fd)
time.sleep(0.5)
os.kill(pid, signal.SIGSTOP)
time.sleep(0.1)
os.kill(pid, signal.SIGCONT)
os.waitpid(pid, 0)
r202 = os.read(r_fd, 64).decode("ascii", errors="ignore").strip()
os.close(r_fd)
print(f"PROBE_219={r219} PROBE_202={r202}")
if r219 == "EPERM" or r202 != "ETIMEDOUT":
    sys.exit(1)
'@
    $prevEap2 = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & docker exec $tmpApp sh -c 'command -v python3 >/dev/null 2>&1' 2>$null
    $hasPyInApp = ($LASTEXITCODE -eq 0)
    if ($hasPyInApp) {
        $probeOut = ($probePy | & docker exec -i -u tester $tmpApp python3 - 2>&1) | Out-String
        $probeExit = $LASTEXITCODE
        $probeWhere = 'in-app'
    } else {
        $probeOut = ($probePy | & docker run --rm --pull never -i --network none --user 1000:1000 --security-opt "seccomp=$seccompFile" --entrypoint python3 $EgressImage - 2>&1) | Out-String
        $probeExit = $LASTEXITCODE
        $probeWhere = 'same-seccomp-python-probe'
    }
    $ErrorActionPreference = $prevEap2
    if ($probeExit -eq 0) {
        Record-Check '1_syscall_probe' 'PASS' ("($probeWhere) " + $probeOut.Trim())
    } else {
        Record-Check '1_syscall_probe' 'FAIL' ("($probeWhere) " + $probeOut.Trim())
    }

    # 2) Sandbox probe: non-root tester inside $tmpApp can unshare(CLONE_NEWUSER) + chroot
    $prevEap3 = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $sbOut = (& docker exec -u tester $tmpApp unshare -Ur /usr/sbin/chroot / /bin/sh -c 'echo USERNS_AND_CHROOT=OK' 2>&1) | Out-String
    $sbExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap3
    if ($sbExit -eq 0 -and $sbOut -match 'USERNS_AND_CHROOT=OK') {
        Record-Check '2_sandbox_userns_chroot' 'PASS' ($sbOut.Trim())
    } else {
        Record-Check '2_sandbox_userns_chroot' 'FAIL' ($sbOut.Trim())
    }

    # 3) Keyring-ready via bundled launch.sh + temporary FIFO passphrase (LF only)
    & docker cp $launchFile "${tmpApp}:/run/winshield-p0-login/launch.sh" | Out-Null
    & docker exec $tmpApp sh -c 'chown tester:tester /run/winshield-p0-login/launch.sh; chmod 755 /run/winshield-p0-login/launch.sh; rm -f /run/winshield-p0-login/keyring-ready /run/winshield-p0-login/unlock.fifo /run/winshield-p0-login/launch.log; mkfifo /run/winshield-p0-login/unlock.fifo; chown tester:tester /run/winshield-p0-login/unlock.fifo; chmod 600 /run/winshield-p0-login/unlock.fifo' | Out-Null
    & docker exec -d -u tester $tmpApp sh -c '/bin/sh /run/winshield-p0-login/launch.sh >/run/winshield-p0-login/launch.log 2>&1' | Out-Null

    $dockerExe = (Get-Command docker).Source
    $psi = [Diagnostics.ProcessStartInfo]::new($dockerExe, "exec -i -u tester $tmpApp sh -c `"cat > /run/winshield-p0-login/unlock.fifo`"")
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $proc = [Diagnostics.Process]::Start($psi)
    try {
        $passBytes = [Text.Encoding]::ASCII.GetBytes("WinShieldTempSmokePass_2026")
        $proc.StandardInput.BaseStream.Write($passBytes, 0, $passBytes.Length)
        $proc.StandardInput.BaseStream.WriteByte(10)
        $proc.StandardInput.BaseStream.Flush()
        $proc.StandardInput.Close()
        $proc.WaitForExit()
    } finally {
        $proc.Dispose()
    }

    $keyringOk = $false
    $prevEap4 = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    for ($i = 0; $i -lt 30; $i++) {
        & docker exec $tmpApp test -f /run/winshield-p0-login/keyring-ready 2>$null
        if ($LASTEXITCODE -eq 0) { $keyringOk = $true; break }
        Start-Sleep -Milliseconds 500
    }
    $ErrorActionPreference = $prevEap4
    if ($keyringOk) {
        Record-Check '3_keyring_ready' 'PASS' '/run/winshield-p0-login/keyring-ready appeared within 15s'
    } else {
        $lTail = (& docker exec $tmpApp tail -n 20 /run/winshield-p0-login/launch.log 2>$null) | Out-String
        Record-Check '3_keyring_ready' 'FAIL' ("keyring-ready missing; launch.log=" + $lTail.Trim())
    }

    # 4 & 5) Claude Desktop survival + zero --no-sandbox + no zygote/EPERM error
    if ($SkipClaudeWindowCheck) {
        Record-Check '4_claude_survival' 'SKIP' 'SkipClaudeWindowCheck specified'
        Record-Check '5_no_sandbox_absent' 'SKIP' 'SkipClaudeWindowCheck specified'
    } else {
        $waitSec = [Math]::Max(5, $ClaudeSurviveSeconds)
        Write-Host "Waiting ${waitSec}s to verify Claude Desktop survival under bundled seccomp..."
        Start-Sleep -Seconds $waitSec
        $psSh = @'
claude_n=0
nosb_n=0
for p in /proc/[0-9]*/cmdline; do
    [ -r "$p" ] || continue
    cmd="$(tr '\0' ' ' < "$p" 2>/dev/null || true)"
    case "$cmd" in *claude-desktop*) claude_n=$((claude_n + 1)) ;; esac
    case "$cmd" in *--no-sandbox*) nosb_n=$((nosb_n + 1)) ;; esac
done
x11_n=0
for s in /tmp/.X11-unix/X*; do
    [ -e "$s" ] && x11_n=$((x11_n + 1))
done
echo "CLAUDE_PROCS=$claude_n"
echo "NO_SANDBOX_HITS=$nosb_n"
echo "X11_SOCKETS=$x11_n"
'@
        $prevEap5 = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $psOut = ($psSh | & docker exec -i $tmpApp /bin/sh 2>&1) | Out-String
        $launchLog = (& docker exec $tmpApp cat /run/winshield-p0-login/launch.log 2>$null) | Out-String
        $ErrorActionPreference = $prevEap5
        $hasZygoteErr = ($launchLog -match 'Zygote process exited prematurely|Failed to move to new namespace|Operation not permitted')
        $claudeAlive = ($psOut -match 'CLAUDE_PROCS=[1-9]')
        $noSandboxClean = ($psOut -match 'NO_SANDBOX_HITS=0')

        if ($claudeAlive -and (-not $hasZygoteErr)) {
            Record-Check '4_claude_survival' 'PASS' ("survived ${waitSec}s; " + ($psOut.Trim() -replace "`r?`n", '; '))
        } else {
            $tail = ($launchLog -split "`r?`n" | Select-Object -Last 10) -join ' | '
            Record-Check '4_claude_survival' 'FAIL' ("alive=$claudeAlive zygoteErr=$hasZygoteErr; " + ($psOut.Trim() -replace "`r?`n", '; ') + "; log_tail=$tail")
        }

        if ($noSandboxClean) {
            Record-Check '5_no_sandbox_absent' 'PASS' '0 processes with --no-sandbox'
        } else {
            Record-Check '5_no_sandbox_absent' 'FAIL' ($psOut.Trim())
        }
    }

    # 6) Chrome launch with sandbox enabled (NO --no-sandbox)
    $prevEap6 = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $chromeOut = (& docker exec -u tester $tmpApp sh -c 'timeout 20 google-chrome --headless=new --disable-gpu --dump-dom about:blank 2>/tmp/chrome-smoke.err' 2>&1) | Out-String
    $chromeCode = $LASTEXITCODE
    $ErrorActionPreference = $prevEap6
    if ($chromeCode -eq 0 -and $chromeOut -match '<html') {
        $cVer = (& docker exec -u tester $tmpApp google-chrome --version 2>$null | Select-Object -First 1)
        Record-Check '6_chrome_sandbox_launch' 'PASS' ("$cVer headless DOM dump ok without --no-sandbox")
    } else {
        $cErr = (& docker exec -u tester $tmpApp tail -n 10 /tmp/chrome-smoke.err 2>$null) | Out-String
        Record-Check '6_chrome_sandbox_launch' 'FAIL' ("exit=$chromeCode err=" + $cErr.Trim())
    }

    # 7) Claude Code CLI interactive survival (explicitly marked pending if CLI not installed/logged in)
    $prevEap7 = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & docker exec -u tester $tmpApp sh -c 'command -v claude >/dev/null 2>&1' 2>$null
    $hasCli = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = $prevEap7
    if (-not $hasCli) {
        Record-Check '7_cli_interactive_survival' 'PENDING_REAL_HOST' 'claude CLI is not preinstalled in clean app image; requires real-host interactive 2-min acceptance with shell subcommands (--version alone is NOT sufficient)'
    } else {
        Record-Check '7_cli_interactive_survival' 'PENDING_REAL_HOST' 'CLI binary present but unauthenticated in ephemeral smoke container; requires real-host interactive 2-min acceptance'
    }

    # 8) Egress cutoff after sidecar stops (app is on --internal network; pure curl)
    & docker stop -t 5 $tmpEgress | Out-Null
    $netSh = @'
ok=1
if curl -sS --max-time 3 --noproxy '*' https://1.1.1.1/ >/dev/null 2>&1; then
    echo "UNEXPECTED_DIRECT_CONNECT=1.1.1.1"
    ok=0
else
    echo "BLOCKED_DIRECT=True"
fi
if curl -sS --max-time 3 --proxy http://ws-p0-proxy:8119 https://1.1.1.1/ >/dev/null 2>&1; then
    echo "UNEXPECTED_PROXY_CONNECT=ws-p0-proxy"
    ok=0
else
    echo "BLOCKED_PROXY=True"
fi
if [ "$ok" -eq 1 ]; then
    echo "EGRESS_CUTOFF_OK=True"
    exit 0
fi
exit 1
'@
    $prevEap8 = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $netOut = ($netSh | & docker exec -i -u tester $tmpApp /bin/sh 2>&1) | Out-String
    $netExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap8
    if ($netExit -eq 0 -and $netOut -match 'EGRESS_CUTOFF_OK=True') {
        Record-Check '8_egress_cutoff_on_sidecar_stop' 'PASS' (($netOut.Trim() -replace "`r?`n", '; '))
    } else {
        Record-Check '8_egress_cutoff_on_sidecar_stop' 'FAIL' ($netOut.Trim())
    }
} finally {
    $ErrorActionPreference = 'Continue'
    & docker rm -f $tmpApp $tmpEgress 2>$null | Out-Null
    & docker network rm $tmpNet 2>$null | Out-Null
    & docker volume rm -f $tmpVol 2>$null | Out-Null
    Write-Host "SMOKE_CLEANUP_DONE=True"
}

Write-Host "=== SMOKE SUMMARY ==="
foreach ($k in $results.Keys) {
    Write-Host ("  {0}: {1}" -f $k, $results[$k])
}
if ($failed) {
    exit 1
}
exit 0
