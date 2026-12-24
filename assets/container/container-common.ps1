# Shared helpers & constants for WinShield container scripts (B-1 / B-2 / B-3 / H-1 / H-6 / M-6 / M-9)
# Dot-sourced by provision-container.ps1, recreate-with-share.ps1, rebuild-container.ps1, start-container.ps1, and smoke-test.ps1.

$script:WINSHIELD_DEFAULT_APP_IMAGE = "winshield-app:p1-v3"
$script:WINSHIELD_DEFAULT_EGRESS_IMAGE = "winshield-sidecar:p1-v1"
$script:WINSHIELD_REQUIRED_SECCOMP_SYSCALLS = @('unshare', 'setns', 'chroot', 'restart_syscall', 'copy_file_range')
$script:WINSHIELD_LAUNCH_FATAL_REGEX = 'Zygote process exited prematurely|Failed to move to new namespace|Operation not permitted|\bEPERM\b|\bpanic\b|futex facility|\bFATAL\b|Trace/breakpoint trap'

function Invoke-DockerSafe {
    # M-9: PowerShell 5.1 safe wrapper around native docker.exe so stderr never causes
    # terminating NativeCommandError under $ErrorActionPreference='Stop' and Select-Object never clobbers $LASTEXITCODE.
    param(
        [Parameter(Mandatory = $true)] [string[]] $ArgsList
    )
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $rawLines = @(& docker @ArgsList 2>&1)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $lines = @($rawLines | ForEach-Object { "$_" })
    return [pscustomobject]@{
        ExitCode = $code
        Lines    = $lines
        Text     = ($lines -join "`n").Trim()
    }
}

function Invoke-DockerStdoutSafe {
    # Same as Invoke-DockerSafe, discarding stderr cleanly without PS 5.1 NativeCommandError.
    param(
        [Parameter(Mandatory = $true)] [string[]] $ArgsList
    )
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $rawLines = @(& docker @ArgsList 2>$null)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $lines = @($rawLines | ForEach-Object { "$_" })
    return [pscustomobject]@{
        ExitCode = $code
        Lines    = $lines
        Text     = ($lines -join "`n").Trim()
    }
}

function Resolve-DockerHostBindPath {
    # R-3: Normalize Docker inspect Mounts[].Source so Windows host paths and Docker Desktop
    # WSL2 mount paths (/run/desktop/mnt/host/<drive>/... or /host_mnt/<drive>/...) resolve cleanly.
    param(
        [Parameter(Mandatory = $true)] [string] $SourcePath
    )
    $raw = $SourcePath.Trim()
    if (-not $raw) { return '' }
    if (Test-Path -LiteralPath $raw -PathType Container) {
        return $raw
    }
    if ($raw -match '^/(?:run/desktop/mnt/host|host_mnt)/([A-Za-z])(?:/(.*))?$') {
        $drive = $Matches[1].ToUpperInvariant()
        $sub = if ($Matches[2]) { ($Matches[2] -replace '/', '\').TrimStart('\') } else { '' }
        if ($sub) {
            return "${drive}:\${sub}"
        }
        return "${drive}:\"
    }
    if ($raw -match '^([A-Za-z]):/(.*)$') {
        $drive = $Matches[1].ToUpperInvariant()
        $sub = ($Matches[2] -replace '/', '\').TrimStart('\')
        if ($sub) {
            return "${drive}:\${sub}"
        }
        return "${drive}:\"
    }
    return $raw
}

function Get-WinShieldAppCreateArgs {
    param(
        [Parameter(Mandatory = $true)] [string] $ContainerName,
        [Parameter(Mandatory = $true)] [string] $NetworkName,
        [Parameter(Mandatory = $true)] [string] $VolumeName,
        [Parameter(Mandatory = $true)] [string] $SeccompFile,
        [Parameter(Mandatory = $true)] [string] $SeccompSha256,
        [Parameter(Mandatory = $true)] [string] $AppImage,
        [string] $ShareDir = "",
        [switch] $ShareReadOnly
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
        $shareMountSpec = if ($ShareReadOnly) { "${ShareDir}:/home/tester/shared:ro" } else { "${ShareDir}:/home/tester/shared" }
        $argsList += @('-v', $shareMountSpec)
    }
    $argsList += @('--entrypoint', '/bin/sleep', $AppImage, 'infinity')
    return $argsList
}

function Get-LocalDockerDriverBuilder {
    # M-6: Return the built-in local 'docker' driver builder matching the active context
    # (e.g. 'desktop-linux' on Docker Desktop Windows, 'default' on standard Linux) so
    # builds always read/write the local daemon image store and never route through an isolated buildx container.
    $ctxRes = Invoke-DockerStdoutSafe @('context', 'show')
    if ($ctxRes.ExitCode -eq 0 -and $ctxRes.Text) {
        return $ctxRes.Text.Trim()
    }
    return 'default'
}

function Invoke-DockerBuildSafe {
    # H-6 + M-6: Run docker build via System.Diagnostics.Process with explicit WorkingDirectory,
    # pinned local docker-driver builder, and judge strictly by exit code.
    param(
        [Parameter(Mandatory = $true)] [string[]] $BuildArgs
    )
    $finalArgs = @($BuildArgs)
    if ($finalArgs.Count -gt 0 -and $finalArgs[0] -eq 'build' -and -not ($finalArgs -contains '--builder')) {
        $localBuilder = Get-LocalDockerDriverBuilder
        $finalArgs = @('build', '--builder', $localBuilder) + $finalArgs[1..($finalArgs.Count - 1)]
    }
    $dockerCmd = Get-Command docker -ErrorAction Stop
    $psi = [Diagnostics.ProcessStartInfo]::new($dockerCmd.Source)
    $quoted = $finalArgs | ForEach-Object {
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

function Invoke-DockerWithStdinBytes {
    # B-2 / H-1: Write raw bytes + optional single LF (0x0A) with mandatory timeout (default 15s)
    # so a dead/exited reader (e.g. launch.sh crashing before opening unlock.fifo) never hangs forever.
    param(
        [Parameter(Mandatory = $true)] [string] $DockerPath,
        [Parameter(Mandatory = $true)] [string] $ArgsText,
        [Parameter(Mandatory = $true)] [byte[]] $Payload,
        [switch] $AppendLF,
        [int] $TimeoutMs = 15000
    )
    $psi = [Diagnostics.ProcessStartInfo]::new($DockerPath, $ArgsText)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $proc = [Diagnostics.Process]::Start($psi)
    try {
        try {
            $proc.StandardInput.BaseStream.Write($Payload, 0, $Payload.Length)
            if ($AppendLF) {
                $proc.StandardInput.BaseStream.WriteByte(10)
            }
            $proc.StandardInput.BaseStream.Flush()
            $proc.StandardInput.Close()
        } catch {
            # Reader may have already closed the pipe; WaitForExit below handles outcome
        }
        if (-not $proc.WaitForExit($TimeoutMs)) {
            try { $proc.Kill() } catch {}
            return 124
        }
        return $proc.ExitCode
    } finally {
        $proc.Dispose()
    }
}

function Get-WinShieldSyscallProbePython {
    # B-1 / B-2 / Appendix B: Tests restart_syscall(219) != EPERM, futex(202) STOP/CONT == ETIMEDOUT,
    # and copy_file_range != EPERM.
    return @'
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
cfr = "ERR"
src_p, dst_p = "/tmp/ws-cfr-src", "/tmp/ws-cfr-dst"
with open(src_p, "wb") as f:
    f.write(b"winshield-cfr-ok")
src = os.open(src_p, os.O_RDONLY)
dst = os.open(dst_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    n = os.copy_file_range(src, dst, 16)
    cfr = "OK" if n == 16 else f"SHORT_{n}"
except OSError as e:
    cfr = errno.errorcode.get(e.errno, str(e.errno))
finally:
    os.close(src)
    os.close(dst)
    for p in (src_p, dst_p):
        try:
            os.unlink(p)
        except OSError:
            pass
print(f"PROBE_219={r219} PROBE_202={r202} PROBE_CFR={cfr}")
if r219 == "EPERM" or r202 != "ETIMEDOUT" or cfr != "OK":
    sys.exit(1)
'@
}

function Get-ClaudeMainProcessSnapshot {
    # B-2 / Appendix A: MUST run as tester so /proc/PID/exe readlink succeeds.
    # Identifies real Claude Desktop main process (exe under /usr/lib/claude-desktop/, excluding --type= and crashpad),
    # NEVER counting outer dbus-run-session wrapper.
    param(
        [Parameter(Mandatory = $true)] [string] $ContainerName
    )
    $sh = @'
n=0
main_pid=""
main_start=""
nosb_n=0
for p in /proc/[0-9]*; do
    [ -r "$p/cmdline" ] || continue
    cmd="$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null || true)"
    case "$cmd" in *--no-sandbox*) nosb_n=$((nosb_n + 1)) ;; esac
    e="$(readlink "$p/exe" 2>/dev/null || true)"
    case "$e" in /usr/lib/claude-desktop/*) ;; *) continue ;; esac
    case "$cmd" in *--type=*|*crashpad*) continue ;; esac
    n=$((n + 1))
    main_pid="${p#/proc/}"
    main_start="$(awk '{print $22}' "$p/stat" 2>/dev/null || true)"
done
x11_n=0
for s in /tmp/.X11-unix/X*; do
    [ -e "$s" ] && x11_n=$((x11_n + 1))
done
echo "CLAUDE_MAIN=$n"
echo "MAIN_PID=$main_pid"
echo "MAIN_START=$main_start"
echo "NO_SANDBOX_HITS=$nosb_n"
echo "X11_SOCKETS=$x11_n"
'@
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $out = (($sh -replace "`r", '') | & docker exec -i -u tester $ContainerName /bin/sh 2>&1) | Out-String
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $count = 0; $pidVal = ''; $startVal = ''; $nosb = 0; $x11 = 0
    if ($out -match 'CLAUDE_MAIN=(\d+)') { $count = [int]$Matches[1] }
    if ($out -match 'MAIN_PID=(\d+)') { $pidVal = $Matches[1] }
    if ($out -match 'MAIN_START=(\d+)') { $startVal = $Matches[1] }
    if ($out -match 'NO_SANDBOX_HITS=(\d+)') { $nosb = [int]$Matches[1] }
    if ($out -match 'X11_SOCKETS=(\d+)') { $x11 = [int]$Matches[1] }
    return [pscustomobject]@{
        ExitCode      = $code
        Raw           = $out.Trim()
        ClaudeMain    = $count
        MainPid       = $pidVal
        MainStart     = $startVal
        NoSandboxHits = $nosb
        X11Sockets    = $x11
    }
}

function Test-ContainerSeccompHasRequiredSyscalls {
    param(
        [Parameter(Mandatory = $true)] [string] $ContainerName,
        [Parameter(Mandatory = $true)] [string] $ExpectedSha256
    )
    $insp = Invoke-DockerStdoutSafe @('inspect', $ContainerName, '--format', '{{json .}}')
    if ($insp.ExitCode -ne 0 -or -not $insp.Text) {
        return [pscustomobject]@{ Ok = $false; Reason = "docker inspect failed (exit $($insp.ExitCode))"; Label = ''; Missing = @() }
    }
    $obj = $insp.Text | ConvertFrom-Json
    if ($obj.HostConfig.Privileged -eq $true) {
        return [pscustomobject]@{ Ok = $false; Reason = 'Container is privileged'; Label = ''; Missing = @() }
    }
    $secOpts = @($obj.HostConfig.SecurityOpt)
    $secStr = ($secOpts -join ' ')
    if ($secStr -match 'seccomp=unconfined') {
        return [pscustomobject]@{ Ok = $false; Reason = 'Container uses seccomp=unconfined'; Label = ''; Missing = @() }
    }
    $lbl = ''
    if ($obj.Config.Labels -and ($obj.Config.Labels.PSObject.Properties.Name -contains 'winshield.seccomp-sha256')) {
        $lbl = "$($obj.Config.Labels.'winshield.seccomp-sha256')"
    }
    if ($lbl -and $lbl.Equals($ExpectedSha256, [StringComparison]::OrdinalIgnoreCase)) {
        return [pscustomobject]@{ Ok = $true; Reason = 'label matched'; Label = $lbl; Missing = @() }
    }
    $missing = @()
    foreach ($sc in $script:WINSHIELD_REQUIRED_SECCOMP_SYSCALLS) {
        if ($secStr -notmatch ("`"name`"\s*:\s*`"" + [regex]::Escape($sc) + "`"")) {
            $missing += $sc
        }
    }
    if ($missing.Count -gt 0) {
        return [pscustomobject]@{
            Ok      = $false
            Reason  = "Missing required syscalls in active seccomp profile: $($missing -join ', ')"
            Label   = $lbl
            Missing = $missing
        }
    }
    return [pscustomobject]@{ Ok = $true; Reason = 'syscalls present (legacy label mismatch)'; Label = $lbl; Missing = @() }
}

function Initialize-WinShieldNativeSync {
    if (-not ('WinShield.NativeSync' -as [type])) {
        $cs = @'
using System;
using System.Runtime.InteropServices;

namespace WinShield {
    public static class NativeSync {
        private const uint SYNCHRONIZE = 0x00100000;
        private const uint EVENT_MODIFY_STATE = 0x0002;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const int ProcessCommandLineInformation = 60;

        [StructLayout(LayoutKind.Sequential)]
        private struct UNICODE_STRING {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenMutexW(uint dwDesiredAccess, bool bInheritHandle, string lpName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenEventW(uint dwDesiredAccess, bool bInheritHandle, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetEvent(IntPtr hEvent);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(
            IntPtr processHandle, int processInformationClass, IntPtr processInformation, int processInformationLength, out int returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static bool MutexExists(string name) {
            IntPtr h = OpenMutexW(SYNCHRONIZE, false, name);
            if (h != IntPtr.Zero) {
                CloseHandle(h);
                return true;
            }
            return false;
        }

        public static bool SignalStopEvent(string name) {
            IntPtr h = OpenEventW(EVENT_MODIFY_STATE, false, name);
            if (h != IntPtr.Zero) {
                try {
                    return SetEvent(h);
                } finally {
                    CloseHandle(h);
                }
            }
            return false;
        }

        public static string GetProcessCommandLine(int pid) {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return "";
            try {
                int needed = 0;
                NtQueryInformationProcess(h, ProcessCommandLineInformation, IntPtr.Zero, 0, out needed);
                if (needed <= 0) needed = 4096;
                IntPtr buf = Marshal.AllocHGlobal(needed);
                try {
                    int status = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, needed, out needed);
                    if (status != 0) return "";
                    UNICODE_STRING us = (UNICODE_STRING)Marshal.PtrToStructure(buf, typeof(UNICODE_STRING));
                    if (us.Buffer == IntPtr.Zero || us.Length == 0) return "";
                    return Marshal.PtrToStringUni(us.Buffer, us.Length / 2) ?? "";
                } finally {
                    Marshal.FreeHGlobal(buf);
                }
            } catch {
                return "";
            } finally {
                CloseHandle(h);
            }
        }
    }
}
'@
        Add-Type -TypeDefinition $cs -ErrorAction Stop
    }
}

function Test-WinShieldMutexExists {
    param([Parameter(Mandatory = $true)] [string] $Name)
    try {
        Initialize-WinShieldNativeSync
        return [WinShield.NativeSync]::MutexExists($Name)
    } catch {
        return $false
    }
}

function Send-WinShieldStopEvent {
    param([Parameter(Mandatory = $true)] [string] $Name)
    try {
        Initialize-WinShieldNativeSync
        return [WinShield.NativeSync]::SignalStopEvent($Name)
    } catch {
        return $false
    }
}

function Get-WinShieldProcessEntries {
    # Enumerate matching processes with CommandLine; falls back to NtQueryInformationProcess(60) if WMI/CIM is unavailable.
    param([Parameter(Mandatory = $true)] [string[]] $Names)
    $filter = ($Names | ForEach-Object { "Name='$_'" }) -join ' OR '
    try {
        return @(Get-CimInstance Win32_Process -Filter $filter -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                ProcessId   = [int]$_.ProcessId
                Name        = "$($_.Name)"
                CommandLine = "$($_.CommandLine)"
            }
        })
    } catch {
        try {
            Initialize-WinShieldNativeSync
            $baseNames = @($Names | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_) })
            $procs = @(Get-Process -Name $baseNames -ErrorAction SilentlyContinue)
            return @($procs | ForEach-Object {
                $cmdLine = [WinShield.NativeSync]::GetProcessCommandLine($_.Id)
                [pscustomobject]@{
                    ProcessId   = [int]$_.Id
                    Name        = "$($_.ProcessName).exe"
                    CommandLine = $cmdLine
                }
            })
        } catch {
            return @()
        }
    }
}

function Test-PythonWithPsutil {
    # P2-A G8: Actually execute `python -c "import psutil"` windowless with 5s timeout
    # to reject Microsoft Store App Execution Alias stubs and Python installs lacking psutil.
    param([Parameter(Mandatory = $true)] [string] $PythonExe)
    if (-not $PythonExe -or -not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) {
        return $false
    }
    try {
        $psi = [Diagnostics.ProcessStartInfo]::new($PythonExe, '-c "import psutil"')
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $proc = [Diagnostics.Process]::Start($psi)
        try {
            if (-not $proc.WaitForExit(5000)) {
                try { $proc.Kill() } catch {}
                return $false
            }
            return ($proc.ExitCode -eq 0)
        } finally {
            $proc.Dispose()
        }
    } catch {
        return $false
    }
}
