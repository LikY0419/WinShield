# WinShield container tier start (bundled in {app}\container, container-read-only)
param(
    [string] $DataDir = "",
    [string] $EgressContainer = "winshield-p0-login-egress",
    [string] $AppContainer = "winshield-p0-login-app",
    [string] $NetworkName = "winshield-p0-login-net",
    [string[]] $LegacyKeyringDirs = @()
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

$candidates = @()
if ($DataDir) { $candidates += (Join-Path $DataDir 'guard_stats.json') }
$candidates += (Join-Path $env:LOCALAPPDATA 'WinShield\data\guard_stats.json')
$candidates += (Join-Path $env:LOCALAPPDATA 'Programs\WinShield\data\guard_stats.json')
$statsPath = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $statsPath) { Write-Host 'WinShield guard_stats.json not found (not armed)'; exit 4 }

$stats = Get-Content -LiteralPath $statsPath -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $stats.armed_since) { Write-Host 'WinShield not armed'; exit 4 }

$effectiveDataDir = if ($DataDir) { $DataDir } else { Split-Path -Parent $statsPath }
$containerDataDir = Join-Path $effectiveDataDir 'container'
$hasLocalContainerData = (Test-Path -LiteralPath (Join-Path $containerDataDir 'sidecar-auth.dpapi')) -or (Test-Path -LiteralPath (Join-Path $containerDataDir 'keyring.dpapi'))
$provisionScript = Join-Path $PSScriptRoot 'provision-container.ps1'

# 1) Pre-check bundled guard_watch.py and host Python BEFORE starting any container (N4)
$watchScript = Join-Path $PSScriptRoot 'guard_watch.py'
if (-not (Test-Path -LiteralPath $watchScript -PathType Leaf)) {
    Write-Host "Bundled guard_watch.py missing: $watchScript"
    exit 6
}
$pyw = Get-Command pythonw.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
if (-not $pyw -and $env:LOCALAPPDATA) {
    $cand = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312\pythonw.exe'
    if (Test-Path -LiteralPath $cand -PathType Leaf) { $pyw = $cand }
}
if (-not $pyw) {
    $pyw = Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
}
if (-not $pyw) {
    Write-Host 'Host Python (pythonw.exe / python.exe) not found; refusing to start unguarded containers.'
    exit 6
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

$rawOsLines = @()
$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $rawOsLines = @(& docker info --format '{{.OSType}}' 2>$null)
} finally {
    $ErrorActionPreference = $prevEap
}
$osType = ($rawOsLines | ForEach-Object { ("$_").Trim().ToLowerInvariant() } | Where-Object { $_ -in @('linux', 'windows') } | Select-Object -First 1)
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

$existingEgress = $null
$existingApp = $null
$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $existingEgress = & docker ps -a --filter "name=^/$EgressContainer$" --format '{{.Names}}' 2>$null
    $existingApp = & docker ps -a --filter "name=^/$AppContainer$" --format '{{.Names}}' 2>$null
} finally {
    $ErrorActionPreference = $prevEap
}
if (-not $existingEgress -or -not $existingApp) {
    Write-Host "WinShield container tier is not initialized yet ($EgressContainer / $AppContainer missing). Run: $provisionScript"
    exit 2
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

function Invoke-DockerWithStdinBytes {
    param(
        [string] $DockerPath,
        [string] $ArgsText,
        [byte[]] $Payload,
        [switch] $AppendLF
    )
    $psi = [Diagnostics.ProcessStartInfo]::new($DockerPath, $ArgsText)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $proc = [Diagnostics.Process]::Start($psi)
    try {
        $proc.StandardInput.BaseStream.Write($Payload, 0, $Payload.Length)
        if ($AppendLF) {
            $proc.StandardInput.BaseStream.WriteByte(10)
        }
        $proc.StandardInput.BaseStream.Flush()
        $proc.StandardInput.Close()
        $proc.WaitForExit()
        return $proc.ExitCode
    } finally {
        $proc.Dispose()
    }
}

New-Item -ItemType Directory -Force -Path $containerDataDir | Out-Null
Invoke-Docker @('start', $EgressContainer) | Out-Null
Invoke-Docker @('start', $AppContainer) | Out-Null

$gw = (Invoke-Docker @('exec', $EgressContainer, 'sh', '-c', "getent ahostsv4 host.docker.internal | cut -d' ' -f1 | head -1") | Select-Object -First 1).Trim()
if (-not $gw) { throw 'Failed to resolve host.docker.internal gateway IP' }

Invoke-Docker @('exec', $EgressContainer, 'sh', '-c', "iptables -F OUTPUT; iptables -P OUTPUT DROP; iptables -A OUTPUT -o lo -j ACCEPT; iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; iptables -A OUTPUT -p tcp -d $gw --dport 17896 -j ACCEPT") | Out-Null
Invoke-Docker @('exec', $EgressContainer, 'touch', '/run/winshield-p0/guard-heartbeat') | Out-Null

$watchRunning = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like '*guard_watch.py*' -and $_.CommandLine -like "*$EgressContainer*" }
if (-not $watchRunning) {
    Start-Process -FilePath $pyw -ArgumentList @($watchScript, $EgressContainer, $AppContainer, '--stats-path', $statsPath) -WindowStyle Hidden
}

Add-Type -AssemblyName System.Security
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
    Invoke-Docker @('exec', $AppContainer, 'sh', '-c', 'chown tester:tester /run/winshield-p0-login/launch.sh 2>/dev/null || true; chmod 755 /run/winshield-p0-login/launch.sh') | Out-Null
}
$exitAuth = Invoke-DockerWithStdinBytes -DockerPath $dockerCmd.Source -ArgsText "exec -i $EgressContainer sh -c `"cat > /run/winshield-p0/sidecar-auth; chmod 600 /run/winshield-p0/sidecar-auth`"" -Payload $authPlain
if ($exitAuth -ne 0) { throw "Failed to write sidecar-auth (exit $exitAuth)" }
Remove-Variable authBlob, authPlain, exitAuth

Invoke-Docker @('exec', '-d', $EgressContainer, 'sh', '-c', 'python3 /run/winshield-p0/socks5_sidecar.py >/run/winshield-p0/socks.log 2>&1') | Out-Null
$nets = (Invoke-Docker @('inspect', $EgressContainer, '--format', '{{json .NetworkSettings.Networks}}') | Out-String) | ConvertFrom-Json
$ip = $nets.$NetworkName.IPAddress
if (-not $ip) { throw "Failed to resolve container IP on network $NetworkName" }
Invoke-Docker @('exec', '-d', $EgressContainer, 'sh', '-c', "python3 /run/winshield-p0/connect_adapter.py $ip >/run/winshield-p0/adapter.log 2>&1") | Out-Null

Invoke-Docker @('exec', $AppContainer, 'sh', '-c', 'rm -f /run/winshield-p0-login/keyring-ready /run/winshield-p0-login/unlock.fifo; mkfifo /run/winshield-p0-login/unlock.fifo; chown tester:tester /run/winshield-p0-login/unlock.fifo; chmod 600 /run/winshield-p0-login/unlock.fifo') | Out-Null
Invoke-Docker @('exec', '-d', '-u', 'tester', $AppContainer, 'sh', '-c', '/bin/sh /run/winshield-p0-login/launch.sh >/run/winshield-p0-login/launch.log 2>&1') | Out-Null

$keyringFile = Join-Path $containerDataDir 'keyring.dpapi'
if (Test-Path -LiteralPath $keyringFile) {
    $blob = [Convert]::FromBase64String((Get-Content -LiteralPath $keyringFile -Raw).Trim())
    $plain = [System.Security.Cryptography.ProtectedData]::Unprotect($blob, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $exitUnlock = Invoke-DockerWithStdinBytes -DockerPath $dockerCmd.Source -ArgsText "exec -i -u tester $AppContainer sh -c `"cat > /run/winshield-p0-login/unlock.fifo`"" -Payload $plain -AppendLF
    if ($exitUnlock -ne 0) { throw "Failed to unlock container keyring (exit $exitUnlock)" }
    Remove-Variable plain, blob, exitUnlock
}

Write-Host 'WinShield container tier started'
