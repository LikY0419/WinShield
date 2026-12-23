# Shared helpers for WinShield container scripts (M-6 / H-6 / H-1)
# Dot-sourced by provision-container.ps1, recreate-with-share.ps1, and smoke-test.ps1.

function Get-WinShieldAppCreateArgs {
    param(
        [Parameter(Mandatory = $true)] [string] $ContainerName,
        [Parameter(Mandatory = $true)] [string] $NetworkName,
        [Parameter(Mandatory = $true)] [string] $VolumeName,
        [Parameter(Mandatory = $true)] [string] $SeccompFile,
        [Parameter(Mandatory = $true)] [string] $SeccompSha256,
        [Parameter(Mandatory = $true)] [string] $AppImage,
        [string] $ShareDir = ""
    )
    $argsList = @(
        'create',
        '--pull', 'never',
        '--init',
        '--shm-size=1g',
        '--name', $ContainerName,
        '--network', $NetworkName,
        '--user', '0',
        '--workdir', '/home/tester',
        '-e', 'DISPLAY=:0',
        '-v', "${VolumeName}:/home/tester",
        '-v', '/run/desktop/mnt/host/wslg/.X11-unix:/tmp/.X11-unix:ro',
        '--log-driver', 'local',
        '--security-opt', "seccomp=$SeccompFile",
        '--label', "winshield.seccomp-sha256=$SeccompSha256"
    )
    if ($ShareDir) {
        $argsList += @('-v', "${ShareDir}:/home/tester/shared")
    }
    $argsList += @('--entrypoint', '/bin/sleep', $AppImage, 'infinity')
    return $argsList
}

function Invoke-DockerBuildSafe {
    # H-6: docker build writes all progress to stderr. Under PowerShell 5.1 with
    # $ErrorActionPreference = 'Stop', native stderr can abort on the first line.
    # Run docker build via System.Diagnostics.Process and judge strictly by exit code.
    param(
        [Parameter(Mandatory = $true)] [string[]] $BuildArgs
    )
    $dockerCmd = Get-Command docker -ErrorAction Stop
    $psi = [Diagnostics.ProcessStartInfo]::new($dockerCmd.Source)
    $quoted = $BuildArgs | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }
    $psi.Arguments = ($quoted -join ' ')
    $psi.WorkingDirectory = (Get-Location).ProviderPath
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['DOCKER_BUILDKIT'] = '1'
    $proc = [Diagnostics.Process]::Start($psi)
    try {
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        while (-not $proc.StandardError.EndOfStream) {
            $line = $proc.StandardError.ReadLine()
            if ($null -ne $line) { Write-Host $line }
        }
        $proc.WaitForExit()
        $outText = $stdoutTask.GetAwaiter().GetResult()
        if ($outText) { Write-Host $outText.TrimEnd() }
        return $proc.ExitCode
    } finally {
        $proc.Dispose()
    }
}
