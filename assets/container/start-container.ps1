# WinShield container tier start (bundled in {app}\container, container-read-only)
# H-1 / B-2 / M-5 / M-9: Pre-start seccomp check (exit 10), keyring decrypt check (exit 13),
# 15s FIFO write timeout, and post-start health verification (keyring-ready + Claude main process, exit 11).
param(
    [string] $DataDir = "",
    [string] $EgressContainer = "winshield-p0-login-egress",
    [string] $AppContainer = "winshield-p0-login-app",
    [string] $NetworkName = "winshield-p0-login-net",
    [string[]] $LegacyKeyringDirs = @(),
    [int] $HealthTimeoutSeconds = 60,
    [int] $StableSeconds = 10,
    [ValidateSet('Exe', 'Python')]
    [string] $GuardMode = 'Exe',
    [string] $GuardExe = "",
    [int] $GuardStartupTimeoutSeconds = 10,
    [int] $GuardDrainTimeoutSeconds = 20,
    [switch] $SkipHealthCheck
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'container-common.ps1')

function Invoke-Docker {
    param([string[]] $ArgsList)
    $res = Invoke-DockerSafe $ArgsList
    if ($res.ExitCode -ne 0) {
        throw "docker $($ArgsList -join ' ') failed (exit $($res.ExitCode)): $($res.Text)"
    }
    return $res.Lines
}

$candidates = @()
if ($DataDir) {
    $candidates += (Join-Path $DataDir 'guard_stats.json')
} elseif ($env:LOCALAPPDATA) {
    $candidates += (Join-Path $env:LOCALAPPDATA 'WinShield\data\guard_stats.json')
    $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\WinShield\data\guard_stats.json')
}
$statsPath = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $statsPath) { Write-Host 'WinShield guard_stats.json not found (not armed)'; exit 4 }

$stats = Get-Content -LiteralPath $statsPath -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $stats.armed_since) { Write-Host 'WinShield not armed'; exit 4 }

$effectiveDataDir = if ($DataDir) { $DataDir } else { Split-Path -Parent $statsPath }
$containerDataDir = Join-Path $effectiveDataDir 'container'
$hasLocalContainerData = (Test-Path -LiteralPath (Join-Path $containerDataDir 'sidecar-auth.dpapi')) -or (Test-Path -LiteralPath (Join-Path $containerDataDir 'keyring.dpapi'))
$provisionScript = Join-Path $PSScriptRoot 'provision-container.ps1'
$rebuildScript = Join-Path $PSScriptRoot 'rebuild-container.ps1'
$seccompFile = Join-Path $PSScriptRoot 'seccomp.json'

# 1) Pre-check heartbeat guard BEFORE starting any container (P2-A: frozen WinShield.exe default; Python fallback retained for one release)
$guardExePath = ''
$watchScript = Join-Path $PSScriptRoot 'guard_watch.py'
$pyw = $null
if ($GuardMode -eq 'Exe') {
    $guardExePath = if ($GuardExe) { $GuardExe } else { Join-Path (Split-Path -Parent $PSScriptRoot) 'WinShield.exe' }
    if (-not (Test-Path -LiteralPath $guardExePath -PathType Leaf)) {
        Write-Host "Bundled WinShield guard executable missing: $guardExePath; refusing to start unguarded containers."
        exit 6
    }
} else {
    if (-not (Test-Path -LiteralPath $watchScript -PathType Leaf)) {
        Write-Host "Bundled guard_watch.py missing: $watchScript"
        exit 6
    }
    $pyCandidates = @()
    foreach ($cmdName in @('pythonw.exe', 'python.exe')) {
        foreach ($cmd in @(Get-Command $cmdName -All -ErrorAction SilentlyContinue)) {
            if ($cmd.Source -and ($pyCandidates -notcontains $cmd.Source)) {
                $pyCandidates += $cmd.Source
            }
        }
    }
    if ($env:LOCALAPPDATA) {
        foreach ($rel in @('Programs\Python\Python312\pythonw.exe', 'Programs\Python\Python312\python.exe')) {
            $cand = Join-Path $env:LOCALAPPDATA $rel
            if ((Test-Path -LiteralPath $cand -PathType Leaf) -and ($pyCandidates -notcontains $cand)) {
                $pyCandidates += $cand
            }
        }
    }
    foreach ($cand in $pyCandidates) {
        if (Test-PythonWithPsutil -PythonExe $cand) {
            $pyw = $cand
            break
        }
    }
    if (-not $pyw) {
        Write-Host 'Host Python with psutil not found (or only Microsoft Store stub present); refusing to start unguarded containers.'
        exit 6
    }
}

# 2) Check Docker availability by parsing OSType output rather than trusting exit code (Docker Desktop may return -1 with OSType=linux)
$dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
if (-not $dockerCmd) {
    if (-not $hasLocalContainerData) {
        Write-Host "Docker Desktop not installed and container tier not initialized. Install/start Docker Desktop, then run: $provisionScript"
        exit 5
    }
    Write-Host 'Docker CLI not found. Please install and start Docker Desktop.'
    exit 3
}

$infoRes = Invoke-DockerStdoutSafe @('info', '--format', '{{.OSType}}')
$osType = ($infoRes.Lines | ForEach-Object { ("$_").Trim().ToLowerInvariant() } | Where-Object { $_ -in @('linux', 'windows') } | Select-Object -First 1)
if (-not $osType) {
    if (-not $hasLocalContainerData) {
        Write-Host "Docker Desktop is not running and container tier is not initialized yet. Start Docker Desktop, then run: $provisionScript"
        exit 5
    }
    Write-Host 'Docker Desktop is not running. Please start Docker Desktop and retry.'
    exit 3
}
if ($osType -ne 'linux') {
    Write-Host "Docker Desktop Linux Engine is required (got OSType=$osType)."
    exit 3
}

$egRes = Invoke-DockerStdoutSafe @('ps', '-a', '--filter', "name=^/$EgressContainer$", '--format', '{{.Names}}')
$appRes = Invoke-DockerStdoutSafe @('ps', '-a', '--filter', "name=^/$AppContainer$", '--format', '{{.Names}}')
if (-not $egRes.Text -or -not $appRes.Text) {
    Write-Host "WinShield container tier is not initialized yet ($EgressContainer / $AppContainer missing). Run: $provisionScript"
    exit 2
}

# 2b) H-1: Pre-start seccomp check (compare label, fallback to inspecting active SecurityOpt for all 5 required syscalls)
if (Test-Path -LiteralPath $seccompFile -PathType Leaf) {
    $expectedSecSha = (Get-FileHash -LiteralPath $seccompFile -Algorithm SHA256).Hash.ToLowerInvariant()
    $secCheck = Test-ContainerSeccompHasRequiredSyscalls -ContainerName $AppContainer -ExpectedSha256 $expectedSecSha
    if (-not $secCheck.Ok) {
        Write-Host "Container '$AppContainer' has an outdated or unsafe seccomp profile ($($secCheck.Reason))."
        Write-Host "Rebuild once (your login volume will be preserved) by running: & `"$rebuildScript`""
        exit 10
    }
    if ($secCheck.Label -and $secCheck.Label -ne $expectedSecSha) {
        Write-Host "NOTE: Container '$AppContainer' seccomp label differs from bundled seccomp.json (all required syscalls present; consider running rebuild-container.ps1)."
    }
}

$keyringFile = Join-Path $containerDataDir 'keyring.dpapi'
if (-not (Test-Path -LiteralPath $keyringFile -PathType Leaf)) {
    $searchDirs = @()
    if ($LegacyKeyringDirs -and $LegacyKeyringDirs.Count -gt 0) {
        $searchDirs = @($LegacyKeyringDirs)
    } else {
        if ($env:LOCALAPPDATA) {
            $searchDirs += (Join-Path $env:LOCALAPPDATA 'Programs\WinShield\data\container')
            $searchDirs += (Join-Path $env:LOCALAPPDATA 'WinShield\data')
        }
        foreach ($drv in [IO.DriveInfo]::GetDrives()) {
            if ($drv.DriveType -eq [IO.DriveType]::Fixed -and $drv.IsReady) {
                $searchDirs += (Join-Path $drv.RootDirectory.FullName 'winshield-p0\gate6\live-login')
                $searchDirs += (Join-Path $drv.RootDirectory.FullName 'winshield-p0\p1')
            }
        }
    }
    $legacyKeyring = $null
    foreach ($dir in $searchDirs) {
        if (-not $dir) { continue }
        $candKey = Join-Path $dir 'keyring.dpapi'
        if (Test-Path -LiteralPath $candKey -PathType Leaf) {
            $legacyKeyring = $candKey
            break
        }
    }
    if ($legacyKeyring) {
        New-Item -ItemType Directory -Force -Path $containerDataDir | Out-Null
        if (-not (Test-Path -LiteralPath $keyringFile -PathType Leaf)) {
            $srcHash = (Get-FileHash -LiteralPath $legacyKeyring -Algorithm SHA256).Hash
            Copy-Item -LiteralPath $legacyKeyring -Destination $keyringFile -ErrorAction Stop
            $dstHash = (Get-FileHash -LiteralPath $keyringFile -Algorithm SHA256).Hash
            if (-not $srcHash -or $srcHash -ne $dstHash) {
                Remove-Item -LiteralPath $keyringFile -Force -ErrorAction SilentlyContinue
                Write-Host "Keyring migration hash mismatch; aborted to protect login state."
                exit 7
            }
            Write-Host "Migrated existing keyring.dpapi (verified SHA-256) to $keyringFile"
        }
    } else {
        Write-Host "Container exists, but keyring.dpapi is missing at $keyringFile and was not found in legacy locations. Do NOT run provision-container.ps1 (it would generate a new password). Copy your existing keyring.dpapi to $keyringFile and retry."
        exit 7
    }
}

# M-5: Verify keyring.dpapi is non-empty and decryptable before starting containers
Add-Type -AssemblyName System.Security
try {
    $rawKeyText = ([IO.File]::ReadAllText($keyringFile)).Trim()
    if (-not $rawKeyText) { throw 'empty keyring.dpapi' }
    $keyringBlob = [Convert]::FromBase64String($rawKeyText)
    $keyringPlain = [System.Security.Cryptography.ProtectedData]::Unprotect($keyringBlob, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    if (-not $keyringPlain -or $keyringPlain.Length -eq 0) { throw 'decrypted keyring passphrase is empty' }
} catch {
    Write-Host "Existing keyring.dpapi at $keyringFile is empty or cannot be decrypted ($($_.Exception.Message)); refusing to overwrite."
    exit 13
}

$guardMutexName = "Local\WinShield-ContainerGuard-$EgressContainer"
$guardStopEventName = "Local\WinShield-ContainerGuard-Stop-$EgressContainer"
$egressTokenRe = '(?:^|\s|")' + [regex]::Escape($EgressContainer) + '(?:\s|$|")'
$spawnedPyGuard = $null

function Test-GuardStillAlive {
    if ($GuardMode -eq 'Exe') {
        return (Test-WinShieldMutexExists -Name $guardMutexName)
    }
    if ($spawnedPyGuard -and $spawnedPyGuard.HasExited) {
        return $false
    }
    return [bool](Get-WinShieldProcessEntries -Names @('pythonw.exe', 'python.exe') |
        Where-Object { $_.CommandLine -like '*guard_watch.py*' -and $_.CommandLine -match $egressTokenRe })
}

# N-1: Stop containers if startup throws while unguarded (between draining old guard and confirming new guard,
# or if the new guard died before an error occurred).
$unguardedWindow = $false
$guardStarted = $false
trap {
    if ($unguardedWindow -or ($guardStarted -and -not (Test-GuardStillAlive))) {
        $null = Invoke-DockerSafe @('stop', '-t', '2', $EgressContainer)
        $null = Invoke-DockerSafe @('stop', '-t', '4', $AppContainer)
        Write-Host 'Startup failed before the container guard was confirmed; stopped containers.'
    }
    break
}

# L-2: Drain any existing frozen guard (e.g. mid-cutoff or older version) BEFORE starting containers
if (Test-WinShieldMutexExists -Name $guardMutexName) {
    $null = Send-WinShieldStopEvent -Name $guardStopEventName
    $drainWaitSec = [Math]::Max(1, $GuardDrainTimeoutSeconds)
    $drainDeadline = [DateTime]::UtcNow.AddSeconds($drainWaitSec)
    while ([DateTime]::UtcNow -lt $drainDeadline) {
        if (-not (Test-WinShieldMutexExists -Name $guardMutexName)) { break }
        Start-Sleep -Milliseconds 150
    }
    if (Test-WinShieldMutexExists -Name $guardMutexName) {
        Write-Host "Previous container guard ($guardMutexName) did not exit within ${drainWaitSec}s; refusing to start containers."
        exit 6
    }
}
$unguardedWindow = $true
if ($GuardMode -eq 'Exe') {
    # P2-A Migration (G7): stop any legacy Python guard_watch.py for this sidecar before starting containers
    $legacyWatchers = Get-WinShieldProcessEntries -Names @('pythonw.exe', 'python.exe') |
        Where-Object { $_.CommandLine -like '*guard_watch.py*' -and $_.CommandLine -match $egressTokenRe }
    foreach ($lw in $legacyWatchers) {
        Stop-Process -Id $lw.ProcessId -Force -ErrorAction SilentlyContinue
    }
}

New-Item -ItemType Directory -Force -Path $containerDataDir | Out-Null
Invoke-Docker @('start', $EgressContainer) | Out-Null
Invoke-Docker @('start', $AppContainer) | Out-Null

$gwRes = Invoke-DockerStdoutSafe @('exec', $EgressContainer, 'sh', '-c', "getent ahostsv4 host.docker.internal | cut -d' ' -f1 | head -1")
if ($gwRes.ExitCode -ne 0) {
    throw "Failed to resolve host.docker.internal gateway IP (exit $($gwRes.ExitCode))"
}
$gw = ("$($gwRes.Lines | Select-Object -First 1)").Trim()
if (-not $gw) { throw 'Failed to resolve host.docker.internal gateway IP' }

Invoke-Docker @('exec', $EgressContainer, 'sh', '-c', "iptables -F OUTPUT; iptables -P OUTPUT DROP; iptables -A OUTPUT -o lo -j ACCEPT; iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; iptables -A OUTPUT -p tcp -d $gw --dport 17896 -j ACCEPT") | Out-Null
Invoke-Docker @('exec', $EgressContainer, 'touch', '/run/winshield-p0/guard-heartbeat') | Out-Null

if ($GuardMode -eq 'Exe') {
    $guardProc = $null
    try {
        $guardArgList = @(
            '--container-guard',
            '--sidecar', ('"' + $EgressContainer + '"'),
            '--app', ('"' + $AppContainer + '"'),
            '--stats-path', ('"' + $statsPath + '"')
        )
        $guardProc = Start-Process -FilePath $guardExePath -ArgumentList $guardArgList -WindowStyle Hidden -PassThru -ErrorAction Stop
    } catch {
        $null = Invoke-DockerSafe @('stop', '-t', '2', $EgressContainer)
        $null = Invoke-DockerSafe @('stop', '-t', '4', $AppContainer)
        Write-Host "Failed to launch frozen container guard ($guardExePath): $($_.Exception.Message); stopped containers."
        exit 6
    }
    $guardReady = $false
    $guardExitedEarly = $false
    $guardWaitSec = [Math]::Max(1, $GuardStartupTimeoutSeconds)
    $guardDeadline = [DateTime]::UtcNow.AddSeconds($guardWaitSec)
    while ([DateTime]::UtcNow -lt $guardDeadline) {
        if (Test-WinShieldMutexExists -Name $guardMutexName) {
            $guardReady = $true
            break
        }
        if ($guardProc -and $guardProc.HasExited) {
            $guardExitedEarly = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $guardReady) {
        if ($guardProc -and -not $guardProc.HasExited) {
            Stop-Process -Id $guardProc.Id -Force -ErrorAction SilentlyContinue
        }
        $null = Invoke-DockerSafe @('stop', '-t', '2', $EgressContainer)
        $null = Invoke-DockerSafe @('stop', '-t', '4', $AppContainer)
        if ($guardExitedEarly) {
            Write-Host "Frozen container guard exited early (exit $($guardProc.ExitCode)) before acquiring mutex $guardMutexName; stopped containers."
        } else {
            Write-Host "Frozen container guard failed to acquire mutex $guardMutexName within ${guardWaitSec}s (terminated late process); stopped containers."
        }
        exit 6
    }
} else {
    # Fallback mode (-GuardMode Python): ensure guard_watch.py is running
    $watchRunning = Get-WinShieldProcessEntries -Names @('pythonw.exe', 'python.exe') |
        Where-Object { $_.CommandLine -like '*guard_watch.py*' -and $_.CommandLine -match $egressTokenRe }
    if (-not $watchRunning) {
        try {
            $spawnedPyGuard = Start-Process -FilePath $pyw -ArgumentList @(
                ('"' + $watchScript + '"'),
                ('"' + $EgressContainer + '"'),
                ('"' + $AppContainer + '"'),
                '--stats-path', ('"' + $statsPath + '"')
            ) -WindowStyle Hidden -PassThru -ErrorAction Stop
        } catch {
            $null = Invoke-DockerSafe @('stop', '-t', '2', $EgressContainer)
            $null = Invoke-DockerSafe @('stop', '-t', '4', $AppContainer)
            Write-Host "Failed to launch Python container guard ($pyw): $($_.Exception.Message); stopped containers."
            exit 6
        }
    }
}
$unguardedWindow = $false
$guardStarted = $true

$authFile = Join-Path $containerDataDir 'sidecar-auth.dpapi'
if (-not (Test-Path -LiteralPath $authFile)) {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] 24
    $rng.GetBytes($buf)
    $pass = [Convert]::ToBase64String($buf) -replace '[^A-Za-z0-9]', ''
    $plainAuth = [Text.Encoding]::UTF8.GetBytes("winshield`n$pass`n")
    $sealed = [System.Security.Cryptography.ProtectedData]::Protect($plainAuth, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    [Convert]::ToBase64String($sealed) | Set-Content -LiteralPath $authFile -NoNewline
    Remove-Variable buf, pass, plainAuth, sealed, rng
}

$authBlob = [Convert]::FromBase64String((Get-Content -LiteralPath $authFile -Raw).Trim())
$authPlain = [System.Security.Cryptography.ProtectedData]::Unprotect($authBlob, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
Invoke-Docker @('exec', $EgressContainer, 'sh', '-c', 'kill $(pidof python3) 2>/dev/null; mkdir -p /run/winshield-p0; true') | Out-Null
$sidecarSrc = Join-Path $PSScriptRoot 'socks5_sidecar.py'
$adapterSrc = Join-Path $PSScriptRoot 'connect_adapter.py'
$launchSrc = Join-Path $PSScriptRoot 'launch.sh'
if (Test-Path -LiteralPath $sidecarSrc -PathType Leaf) {
    Invoke-Docker @('cp', $sidecarSrc, "${EgressContainer}:/run/winshield-p0/socks5_sidecar.py") | Out-Null
}
if (Test-Path -LiteralPath $adapterSrc -PathType Leaf) {
    Invoke-Docker @('cp', $adapterSrc, "${EgressContainer}:/run/winshield-p0/connect_adapter.py") | Out-Null
}
if (Test-Path -LiteralPath $launchSrc -PathType Leaf) {
    Invoke-Docker @('exec', $AppContainer, 'sh', '-c', 'mkdir -p /run/winshield-p0-login') | Out-Null
    Invoke-Docker @('cp', $launchSrc, "${AppContainer}:/run/winshield-p0-login/launch.sh") | Out-Null
    Invoke-Docker @('exec', $AppContainer, 'sh', '-c', "sed -i 's/\r$//' /run/winshield-p0-login/launch.sh 2>/dev/null || true; chown tester:tester /run/winshield-p0-login/launch.sh 2>/dev/null || true; chmod 755 /run/winshield-p0-login/launch.sh") | Out-Null
}
$exitAuth = Invoke-DockerWithStdinBytes -DockerPath $dockerCmd.Source -ArgsText "exec -i $EgressContainer sh -c `"cat > /run/winshield-p0/sidecar-auth; chmod 600 /run/winshield-p0/sidecar-auth`"" -Payload $authPlain -TimeoutMs 15000
if ($exitAuth -ne 0) { throw "Failed to write sidecar-auth (exit $exitAuth)" }
Remove-Variable authBlob, authPlain, exitAuth

Invoke-Docker @('exec', '-d', $EgressContainer, 'sh', '-c', 'python3 /run/winshield-p0/socks5_sidecar.py >/run/winshield-p0/socks.log 2>&1') | Out-Null
$netsRes = Invoke-DockerStdoutSafe @('inspect', $EgressContainer, '--format', '{{json .NetworkSettings.Networks}}')
if ($netsRes.ExitCode -ne 0 -or -not $netsRes.Text) {
    throw "Failed to inspect egress container networks (exit $($netsRes.ExitCode))"
}
$nets = $netsRes.Text | ConvertFrom-Json
$ip = $nets.$NetworkName.IPAddress
if (-not $ip) { throw "Failed to resolve container IP on network $NetworkName" }
Invoke-Docker @('exec', '-d', $EgressContainer, 'sh', '-c', "python3 /run/winshield-p0/connect_adapter.py $ip >/run/winshield-p0/adapter.log 2>&1") | Out-Null

Invoke-Docker @('exec', $AppContainer, 'sh', '-c', 'rm -f /run/winshield-p0-login/keyring-ready /run/winshield-p0-login/unlock.fifo /run/winshield-p0-login/launch.log; mkfifo /run/winshield-p0-login/unlock.fifo; chown tester:tester /run/winshield-p0-login/unlock.fifo; chmod 600 /run/winshield-p0-login/unlock.fifo') | Out-Null
Invoke-Docker @('exec', '-d', '-u', 'tester', $AppContainer, 'sh', '-c', '/bin/sh /run/winshield-p0-login/launch.sh >/run/winshield-p0-login/launch.log 2>&1') | Out-Null

$exitUnlock = Invoke-DockerWithStdinBytes -DockerPath $dockerCmd.Source -ArgsText "exec -i -u tester $AppContainer sh -c `"cat > /run/winshield-p0-login/unlock.fifo`"" -Payload $keyringPlain -AppendLF -TimeoutMs 15000
Remove-Variable keyringPlain, keyringBlob -ErrorAction SilentlyContinue
if ($exitUnlock -eq 124) {
    $lTail = (Invoke-DockerStdoutSafe @('exec', $AppContainer, 'tail', '-n', '20', '/run/winshield-p0-login/launch.log')).Text
    if (-not (Test-GuardStillAlive)) {
        $null = Invoke-DockerSafe @('stop', '-t', '2', $EgressContainer)
        $null = Invoke-DockerSafe @('stop', '-t', '4', $AppContainer)
        Write-Host 'Container guard is not running when keyring unlock timed out; stopped containers.'
    }
    Write-Host "Timed out (15s) unlocking container keyring; launch.sh exited early. log=$lTail"
    exit 11
}
if ($exitUnlock -ne 0) { throw "Failed to unlock container keyring (exit $exitUnlock)" }

# R-1 / H-1: Post-start health check — require keyring-ready AND the SAME Claude main process (PID + start time)
# to stay stably alive for $StableSeconds (default 10s) within $HealthTimeoutSeconds; only attach launch.log tail on failure.
if (-not $SkipHealthCheck) {
    $requiredStable = [Math]::Max(1, $StableSeconds)
    $deadline = [DateTime]::UtcNow.AddSeconds([Math]::Max(5, $HealthTimeoutSeconds))
    $keyringReady = $false
    $claudeHealthy = $false
    $lastId = ''
    $stableSince = [DateTime]::UtcNow
    while ([DateTime]::UtcNow -lt $deadline) {
        if (-not $keyringReady) {
            $kr = Invoke-DockerStdoutSafe @('exec', $AppContainer, 'test', '-f', '/run/winshield-p0-login/keyring-ready')
            if ($kr.ExitCode -eq 0) { $keyringReady = $true }
        }
        if ($keyringReady) {
            $snap = Get-ClaudeMainProcessSnapshot -ContainerName $AppContainer
            $id = if ($snap.ClaudeMain -ge 1 -and $snap.MainPid -and $snap.MainStart) { "$($snap.MainPid):$($snap.MainStart)" } else { '' }
            if ($id -and $id -eq $lastId) {
                if (([DateTime]::UtcNow - $stableSince).TotalSeconds -ge $requiredStable) {
                    $claudeHealthy = $true
                    break
                }
            } else {
                $lastId = $id
                $stableSince = [DateTime]::UtcNow
            }
        }
        Start-Sleep -Milliseconds 1000
    }
    if (-not $keyringReady -or -not $claudeHealthy) {
        $tail = ((Invoke-DockerStdoutSafe @('exec', $AppContainer, 'tail', '-n', '15', '/run/winshield-p0-login/launch.log')).Text -replace "`r?`n", ' | ')
        if (-not (Test-GuardStillAlive)) {
            $null = Invoke-DockerSafe @('stop', '-t', '2', $EgressContainer)
            $null = Invoke-DockerSafe @('stop', '-t', '4', $AppContainer)
            Write-Host 'Container guard is not running when startup health check failed; stopped containers.'
        }
        Write-Host "Container Claude did not remain stably healthy for ${requiredStable}s within ${HealthTimeoutSeconds}s (keyringReady=$keyringReady claudeHealthy=$claudeHealthy lastId=$lastId). log_tail=$tail"
        exit 11
    }
}

# B-1: Verify the container guard is still alive at the end of startup (runs even with -SkipHealthCheck)
if ($GuardMode -eq 'Python' -and $SkipHealthCheck -and $spawnedPyGuard -and -not $spawnedPyGuard.HasExited) {
    $null = $spawnedPyGuard.WaitForExit(400)
}
$guardAlive = Test-GuardStillAlive
if (-not $guardAlive) {
    $null = Invoke-DockerSafe @('stop', '-t', '2', $EgressContainer)
    $null = Invoke-DockerSafe @('stop', '-t', '4', $AppContainer)
    Write-Host 'Container guard is not running at the end of startup; stopped containers.'
    exit 6
}

Write-Host 'WinShield container tier started and verified healthy'
exit 0
