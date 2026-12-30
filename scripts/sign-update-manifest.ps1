# Run manually in an offline Windows console. OpenSSL prompts for the PKCS#8
# passphrase. The passphrase is never passed to this script or to OpenSSL as an argument.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Manifest,
    [Parameter(Mandatory = $true)][string]$EncryptedKey,
    [Parameter(Mandatory = $true)][string]$PublicDer,
    [string]$Out,
    [string]$OpenSsl = 'openssl.exe'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$manifestPath = (Get-Item -LiteralPath $Manifest).FullName
$keyPath = (Get-Item -LiteralPath $EncryptedKey).FullName
$publicPath = (Get-Item -LiteralPath $PublicDer).FullName
$outputPath = if ($Out) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
} else {
    "$manifestPath.sig"
}
if (Test-Path -LiteralPath $outputPath) {
    throw "Output already exists: $outputPath"
}
$outputDir = Split-Path -LiteralPath $outputPath
if (-not (Test-Path -LiteralPath $outputDir -PathType Container)) {
    throw "Output directory does not exist: $outputDir"
}
$opensslExe = (Get-Command -Name $OpenSsl -CommandType Application | Select-Object -First 1).Source

$trusted = @{
    '25683393de1f2666' = 'BoSuOrlNWtmZkbgnJRC62miIHkmuHIPqf40P7AfsLuU='
    '9f43ec52417e5fcb' = 'nOVaef0ziT9rRyh/IuNmvSiBK+YyiD17wTsP6hQeKrc='
}
$der = [IO.File]::ReadAllBytes($publicPath)
if ($der.Length -ne 44 -or [BitConverter]::ToString($der, 0, 12) -ne '30-2A-30-05-06-03-2B-65-70-03-21-00') {
    throw 'Expected a DER Ed25519 SubjectPublicKeyInfo public key.'
}
$rawPublic = [byte[]]($der[12..43])
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $fingerprint = [BitConverter]::ToString($sha256.ComputeHash($rawPublic)).Replace('-', '').ToLowerInvariant()
} finally {
    $sha256.Dispose()
}
$keyId = $fingerprint.Substring(0, 16)
if ($trusted[$keyId] -cne [Convert]::ToBase64String($rawPublic)) {
    throw "Public key is not trusted by WinShield: $keyId"
}

$tempDir = Join-Path $outputDir ('.winshield-sign-' + [Guid]::NewGuid().ToString('N'))
$tempPublic = Join-Path $tempDir 'public.der'
$tempSig = Join-Path $tempDir 'signature.bin'
$tempSidecar = Join-Path $tempDir 'sidecar.json'
$manifestLock = $null
$keyLock = $null
[IO.Directory]::CreateDirectory($tempDir) | Out-Null
try {
    $manifestLock = [IO.File]::Open($manifestPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    if ($manifestLock.Length -le 0 -or $manifestLock.Length -gt 256KB) {
        throw 'Manifest is empty or larger than 256 KiB.'
    }
    $before = (Get-FileHash -InputStream $manifestLock -Algorithm SHA256).Hash
    $manifestLock.Position = 0
    $reader = [IO.StreamReader]::new($manifestLock, [Text.UTF8Encoding]::new($false, $true), $false, 1024, $true)
    try {
        $json = $reader.ReadToEnd().TrimStart([char]0xFEFF) | ConvertFrom-Json
    } finally {
        $reader.Dispose()
    }
    if ($null -eq $json -or $json -isnot [pscustomobject]) { throw 'Manifest must be a JSON object.' }
    foreach ($field in @('signature_alg', 'key_id', 'signature')) {
        if ($json.PSObject.Properties[$field]) { throw "Manifest contains inline signature field: $field" }
    }

    $keyLock = [IO.File]::Open($keyPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $header = '-----BEGIN ENCRYPTED PRIVATE KEY-----'
    $prefix = [byte[]]::new($header.Length + 1)
    $count = $keyLock.Read($prefix, 0, $prefix.Length)
    if ($count -ne $prefix.Length -or [Text.Encoding]::ASCII.GetString($prefix, 0, $header.Length) -cne $header -or
        $prefix[-1] -notin @(10, 13)) {
        throw 'Expected a passphrase-encrypted PKCS#8 PEM key.'
    }

    [IO.File]::WriteAllBytes($tempPublic, $der)
    & $opensslExe pkeyutl -sign -rawin -keyform PEM -inkey $keyPath -in $manifestPath -out $tempSig
    if ($LASTEXITCODE -ne 0) { throw 'OpenSSL signing failed.' }
    $signature = [IO.File]::ReadAllBytes($tempSig)
    if ($signature.Length -ne 64) { throw 'Expected a 64-byte Ed25519 signature.' }
    & $opensslExe pkeyutl -verify -rawin -pubin -keyform DER -inkey $tempPublic -in $manifestPath -sigfile $tempSig
    if ($LASTEXITCODE -ne 0) { throw 'Local verification failed. Check that the public key matches the signing key.' }

    $manifestLock.Position = 0
    $after = (Get-FileHash -InputStream $manifestLock -Algorithm SHA256).Hash
    if ($after -cne $before) { throw 'Manifest bytes changed during signing.' }
    $sidecar = [ordered]@{
        signature_alg = 'ed25519'
        key_id = $keyId
        signature = [Convert]::ToBase64String($signature)
    } | ConvertTo-Json -Compress
    [IO.File]::WriteAllText($tempSidecar, "$sidecar`n", [Text.UTF8Encoding]::new($false))
    # A same-volume rename publishes the complete sidecar and fails if it exists.
    [IO.File]::Move($tempSidecar, $outputPath)
    Write-Output "Signed $outputPath key_id=$keyId manifest_sha256=$($after.ToLowerInvariant())"
} finally {
    if ($null -ne $keyLock) { $keyLock.Dispose() }
    if ($null -ne $manifestLock) { $manifestLock.Dispose() }
    foreach ($temp in @($tempSidecar, $tempSig, $tempPublic)) { [IO.File]::Delete($temp) }
    [IO.Directory]::Delete($tempDir)
}
