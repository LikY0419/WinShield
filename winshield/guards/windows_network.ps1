param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('inspect','install','dns','undo-dns','remove','red-firewall','red-adapter','red-restore','recover')]
    [string] $Action,
    [string] $Payload
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$data = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\data'))
if ((Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\WinShield.exe')) -or
    (Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\.winshield-installed'))) {
    $data = Join-Path $env:LOCALAPPDATA 'WinShield\data'
}
$guard = Join-Path $data 'claude_guard_windows.json'
$lease = Join-Path $data 'claude_guard_lease'
$red = Join-Path $data 'code_red_state.json'
$prefix = 'WinShield_ClaudeGuard_'
$redPrefix = $prefix + 'CodeRed_'
$dnsKey = 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
$dnsValue = 'DisableSmartNameResolution'
$ranges = @('0.0.0.0-127.0.0.0', '127.0.0.2-255.255.255.255', '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')

function Read-State($path) {
    if (Test-Path -LiteralPath $path) {
        return Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    return [pscustomobject]@{ profiles = $null; dns = $null; programs = @(); generation = '' }
}

function Save-State($path, $state) {
    $temp = "$path.new"
    [IO.File]::WriteAllText($temp, (ConvertTo-Json -InputObject $state -Depth 8), [Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $path) {
        [IO.File]::Replace($temp, $path, [NullString]::Value)
    } else {
        [IO.File]::Move($temp, $path)
    }
}

function Profile-Snapshot {
    Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {
        @{ name = [string]$_.Name; enabled = [string]$_.Enabled }
    }
}

function Restore-Profiles($profiles) {
    foreach ($profile in $profiles) {
        Set-NetFirewallProfile -PolicyStore PersistentStore -Name $profile.name -Enabled $profile.enabled
    }
}

function Remove-Rules($namePrefix) {
    $owned = @(Get-NetFirewallRule -PolicyStore PersistentStore |
        Where-Object { $_.Name.StartsWith($namePrefix) -or $_.DisplayName.StartsWith($namePrefix) })
    if ($owned) { $owned | Remove-NetFirewallRule }
}

function Restore-Dns($state) {
    if (-not $state.dns) { return }
    $root = [Microsoft.Win32.Registry]::LocalMachine
    if ($state.dns.exists) {
        $key = $root.CreateSubKey($dnsKey)
        try { $key.SetValue($dnsValue, $state.dns.value, [Microsoft.Win32.RegistryValueKind]$state.dns.kind) }
        finally { $key.Dispose() }
    } else {
        $key = $root.OpenSubKey($dnsKey, $true)
        if ($key) {
            try {
                $key.DeleteValue($dnsValue, $false)
                $empty = $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0
            } finally { $key.Dispose() }
            if ($empty -and -not $state.dns.keyExists) { $root.DeleteSubKey($dnsKey, $false) }
        }
    }
    $state.dns = $null
}

function Remove-Guard {
    $state = Read-State $guard
    if (Test-Path -LiteralPath $guard) {
        $state | Add-Member -NotePropertyName generation -NotePropertyValue '' -Force
        Save-State $guard $state
    }
    if (Test-Path -LiteralPath $lease) { Remove-Item -LiteralPath $lease }
    Remove-Rules $prefix
    Restore-Dns $state
    Restore-Profiles $state.profiles
    if (Test-Path -LiteralPath $guard) { Remove-Item -LiteralPath $guard }
}

function Restore-Red {
    $state = Read-State $red
    # 旧版没有保存防火墙配置文件，只能恢复当时使用的默认策略。
    if ($state.active -and $state.mode -eq 'firewall' -and -not $state.profiles) {
        & (Join-Path $env:SystemRoot 'System32\netsh.exe') advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
        if ($LASTEXITCODE) { throw '旧版红色警戒防火墙策略恢复失败' }
    }
    if ($state.active -and $state.mode -eq 'adapter') {
        foreach ($name in $state.saved_adapters) {
            Get-NetAdapter | Where-Object Name -CEQ $name | Enable-NetAdapter -Confirm:$false
        }
    }
    Remove-Rules $redPrefix
    Restore-Profiles $state.profiles
    if (Test-Path -LiteralPath $red) { Remove-Item -LiteralPath $red }
}

if ($Action -eq 'inspect') {
    $state = Read-State $guard
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $enabled = $profiles.Count -eq 3 -and -not ($profiles | Where-Object {
        $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' -or
        ($_.DisabledInterfaceAliases | Where-Object { $_ -and $_ -ne 'NotConfigured' })
    })
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object {
        $_.Name.StartsWith($prefix) -and $_.Enabled -eq 'True' -and $_.Direction -eq 'Outbound' -and
        $_.Action -eq 'Block' -and $_.Profile -eq 'Any' -and $_.StatusCode -eq 65536
    })
    $verified = @(foreach ($rule in $rules) {
        $remote = @($rule | Get-NetFirewallAddressFilter | Select-Object -ExpandProperty RemoteAddress)
        if ($remote.Count -eq $ranges.Count -and -not (Compare-Object $remote $ranges)) {
            $rule | Get-NetFirewallApplicationFilter | Select-Object -ExpandProperty Program
        }
    })
    $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object Status -EQ 'Up' | ForEach-Object {
        @{ name = $_.Name; hardware = $_.HardwareInterface; description = $_.InterfaceDescription }
    })
    $physicalNames = @($adapters | Where-Object hardware | ForEach-Object { $_.name })
    $physicalDns = @(Get-DnsClientServerAddress | Where-Object { $_.InterfaceAlias -in $physicalNames } |
        Select-Object -ExpandProperty ServerAddresses | Sort-Object -Unique)
    $desktop = [string](Get-AppxPackage -Name '*Claude*' | Where-Object { $_.PublisherId -ne '' } |
        ForEach-Object { Join-Path $_.InstallLocation 'app\Claude.exe' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1)
    function Inspect-NativePackage($pattern) {
        $pkg = Get-AppxPackage -Name $pattern | Where-Object { -not $_.IsFramework } |
            Sort-Object Version -Descending | Select-Object -First 1
        if (-not $pkg -or -not $pkg.InstallLocation -or -not (Test-Path -LiteralPath $pkg.InstallLocation)) {
            return $null
        }
        $manifestPath = Join-Path $pkg.InstallLocation 'AppxManifest.xml'
        $fullTrust = $false
        if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
            $rawXml = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8
            $fullTrust = $rawXml -match 'Windows\.FullTrustApplication|runFullTrust'
        }
        $exes = @(Get-ChildItem -LiteralPath $pkg.InstallLocation -Filter '*.exe' -Recurse -ErrorAction SilentlyContinue |
            ForEach-Object { $_.FullName.Substring($pkg.InstallLocation.Length).TrimStart('\') })
        $webviewDll = Test-Path -LiteralPath (Join-Path $pkg.InstallLocation 'Microsoft.Web.WebView2.Core.dll') -PathType Leaf
        return @{
            name = [string]$pkg.Name
            family = [string]$pkg.PackageFamilyName
            fullName = [string]$pkg.PackageFullName
            location = [string]$pkg.InstallLocation
            fullTrust = [bool]$fullTrust
            webview2 = [bool]$webviewDll
            exes = $exes
        }
    }
    $musePkg = Inspect-NativePackage 'Facebook.Muse*'
    $chatgptPkg = Inspect-NativePackage 'OpenAI.ChatGPT*'
    if (-not $chatgptPkg) { $chatgptPkg = Inspect-NativePackage 'OpenAI.Codex*' }
    function Get-RegistryValueOrNull($path, $name) {
        # 干净系统上 ProxyServer 等值可能不存在；Get-ItemPropertyValue
        # 对缺失属性抛终止性异常，-ErrorAction 压不住，必须先查属性表。
        try {
            $item = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
            $prop = $item.PSObject.Properties[$name]
            if ($prop) { return $prop.Value }
        } catch { }
        return $null
    }
    $sysProxyKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $proxyEnable = [int](Get-RegistryValueOrNull $sysProxyKey 'ProxyEnable')
    $proxyServer = [string](Get-RegistryValueOrNull $sysProxyKey 'ProxyServer')
    $policy = Get-RegistryValueOrNull "HKLM:\$dnsKey" $dnsValue
    @{ firewall = $enabled; programs = $verified; configured = @($state.programs);
       ownedRules = [bool]@(Get-NetFirewallRule -PolicyStore PersistentStore -Name "$prefix*" -ErrorAction SilentlyContinue).Count;
       ownedDns = [bool]$state.dns; dns = ($policy -eq 1); adapters = $adapters;
       physicalDns = $physicalDns; desktop = $desktop; musePackage = $musePkg;
       chatgptPackage = $chatgptPkg; systemProxy = $(if ($proxyEnable -eq 1) { $proxyServer } else { '' });
       generation = [string]$state.generation } |
        ConvertTo-Json -Depth 6 -Compress
    exit 0
}

$mutex = [Threading.Mutex]::new($false, 'Global\WinShieldNetworkRecovery_v2')
$held = $false
try {
    try { $held = $mutex.WaitOne(20000) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (-not $held) { throw '其他网络设置操作尚未完成' }
    [IO.Directory]::CreateDirectory($data) | Out-Null
    $state = Read-State $guard
    $redState = Read-State $red
    if ($Action -in @('install','dns','undo-dns','remove') -and $redState.active -and $redState.mode -ne 'drill') {
        throw '请先解除红色警戒'
    }
    if ($Action -eq 'install') {
        $parsed = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Payload)) | ConvertFrom-Json
        $programs = @(foreach ($item in $parsed) { if ($null -ne $item -and "$item" -ne '') { [string]$item } })
        if (-not $programs) { throw '未提供需要保护的客户端程序路径' }
        foreach ($program in $programs) {
            if ($program -notmatch '^[A-Za-z]:\\[^*?%]+\.exe$' -or
                    -not (Test-Path -LiteralPath $program -PathType Leaf)) { throw '客户端程序路径无效' }
        }
        if (-not $state.profiles) { $state.profiles = @(Profile-Snapshot) }
        $pending = @($programs | Where-Object { $_ -notin $state.programs })
        $state.programs = @($state.programs) + $pending
        $state | Add-Member -NotePropertyName generation -NotePropertyValue '' -Force
        Save-State $guard $state
        Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain,Private,Public -Enabled True
        foreach ($program in $programs) {
            $identity = [Text.Encoding]::UTF8.GetBytes($program.ToUpperInvariant())
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $id = [BitConverter]::ToString($sha.ComputeHash($identity)).Replace('-', '') }
            finally { $sha.Dispose() }
            $name = $prefix + $id
            $existing = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -EQ $name)
            if ($existing) {
                Set-NetFirewallRule -PolicyStore PersistentStore -Name $name -Direction Outbound -Action Block `
                    -Enabled True -Profile Any -Program $program -RemoteAddress $ranges
            } else {
                New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName $name -Direction Outbound `
                    -Action Block -Enabled True -Profile Any -Program $program -RemoteAddress $ranges | Out-Null
            }
        }
        $state.generation = [guid]::NewGuid().ToString('N')
        Save-State $guard $state
    }
    if ($Action -eq 'dns') {
        $root = [Microsoft.Win32.Registry]::LocalMachine
        if (-not $state.dns) {
            $key = $root.OpenSubKey($dnsKey)
            $prior = @{ keyExists = [bool]$key; exists = $false; value = $null; kind = $null }
            if ($key) {
                try {
                    $prior.exists = $dnsValue -in $key.GetValueNames()
                    if ($prior.exists) {
                        $prior.value = $key.GetValue($dnsValue, $null, 'DoNotExpandEnvironmentNames')
                        $prior.kind = [string]$key.GetValueKind($dnsValue)
                        if ($prior.kind -ne 'DWord') { throw 'DNS 策略原值类型异常，未改动注册表' }
                    }
                } finally { $key.Dispose() }
            }
            $state.dns = $prior
            Save-State $guard $state
        }
        $key = $root.CreateSubKey($dnsKey)
        try { $key.SetValue($dnsValue, 1, 'DWord') } finally { $key.Dispose() }
    }
    if ($Action -eq 'undo-dns') {
        Restore-Dns $state
        if (Test-Path -LiteralPath $guard) { Save-State $guard $state }
    }
    if ($Action -eq 'remove') { Remove-Guard }
    if ($Action -in @('red-firewall','red-adapter')) {
        if ($redState.active -and $redState.mode -ne 'drill') { throw '已有红色警戒快照，请先恢复' }
        $snapshot = @{ active = $true; activated_at = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss');
                       mode = $Action.Substring(4); saved_adapters = @(); profiles = $null }
        if ($Action -eq 'red-firewall') {
            $snapshot.profiles = @(Profile-Snapshot)
            Save-State $red $snapshot
            if (Test-Path -LiteralPath $lease) { Remove-Item -LiteralPath $lease }
            Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain,Private,Public -Enabled True
            foreach ($dir in @('Inbound','Outbound')) {
                $name = $redPrefix + $dir
                New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName $name -Action Block `
                    -Enabled True -Direction $dir -Profile Any | Out-Null
            }
        } else {
            $online = @(Get-NetAdapter | Where-Object Status -EQ 'Up')
            if (-not $online) { throw '没有在线网卡' }
            $snapshot.saved_adapters = @($online | Select-Object -ExpandProperty Name)
            Save-State $red $snapshot
            if (Test-Path -LiteralPath $lease) { Remove-Item -LiteralPath $lease }
            $online | Disable-NetAdapter -Confirm:$false
        }
    }
    if ($Action -in @('red-restore','recover')) { Restore-Red }
    if ($Action -eq 'recover') {
        Remove-Guard
        Remove-Rules 'WinShield_Block_'
    }
} finally {
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
