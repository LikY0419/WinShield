# WinShield container tier: official rebuild entrypoint (B-3)
# Rebuilds the existing app container to apply the latest bundled 327-syscall seccomp profile
# while preserving the login volume (winshield-p0-login-home) and any existing shared directory mount.
# Works for BOTH users with no shared directory and users who pass an optional -ShareDir.
param(
    [string] $ShareDir = "",
    [switch] $RemoveShare,
    [switch] $ShareReadOnly,
    [string] $AppContainer = "winshield-p0-login-app",
    [string] $NetworkName = "winshield-p0-login-net",
    [string] $VolumeName = "winshield-p0-login-home"
)
$ErrorActionPreference = 'Stop'

$recreateScript = Join-Path $PSScriptRoot 'recreate-with-share.ps1'
if (-not (Test-Path -LiteralPath $recreateScript -PathType Leaf)) {
    throw "Bundled recreate-with-share.ps1 missing: $recreateScript"
}

& $recreateScript `
    -ShareDir $ShareDir `
    -RemoveShare:$RemoveShare `
    -ShareReadOnly:$ShareReadOnly `
    -AppContainer $AppContainer `
    -NetworkName $NetworkName `
    -VolumeName $VolumeName
exit $LASTEXITCODE
