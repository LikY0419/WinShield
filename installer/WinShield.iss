#define AppVersion GetFileVersionString(SourcePath + "..\dist\WinShield\WinShield.exe")
#if AppVersion == ""
  #error Build the versioned WinShield.exe with installer/build.py before compiling this installer.
#endif

[Setup]
AppId={{134D5AA2-8645-4F62-BC5A-23BE811609AF}
AppName=神盾 WinShield
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}
VersionInfoProductTextVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\WinShield
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
MinVersion=10.0.19045
ArchitecturesAllowed=x64compatible
OutputDir=..\dist
OutputBaseFilename=WinShield-Setup-{#AppVersion}-x64
SetupIconFile=..\assets\winshield.ico
UninstallDisplayIcon={app}\WinShield.exe
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
; Online updates from v1.3.0 launch Setup silently before the old process quits
; ~500 ms later. Leaving AppMutex in [Setup] causes Inno to fail immediately
; with SetupAppRunningError (default Cancel under /SUPPRESSMSGBOXES), and
; CloseApplications=yes lets Restart Manager forcibly close running processes.
; Instead, PrepareToInstall performs a bounded, non-killing full-path wait for
; {app}\WinShield.exe (main app + frozen container guard), while
; InitializeUninstall retains the mutex guard for uninstall.
CloseApplications=no
RestartApplications=no
WizardStyle=modern

[Files]
Source: "..\dist\WinShield\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\build\vendor\Clash.Verge_2.6.0_x64-setup.exe"; DestDir: "{app}\vendor"; Flags: ignoreversion
Source: "..\build\vendor\Clash-Verge-LICENSE.txt"; DestDir: "{app}\vendor"; Flags: ignoreversion
Source: "third-party.txt"; DestDir: "{app}\vendor"; Flags: ignoreversion
Source: "licenses\*"; DestDir: "{app}\vendor\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\assets\container\*"; DestDir: "{app}\container"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\恢复网络_应急脚本.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\恢复网络_应急脚本.bat"; DestDir: "{userdesktop}"; Flags: onlyifdoesntexist uninsneveruninstall
Source: "..\恢复网络_应急脚本.bat"; DestDir: "{localappdata}\WinShield\data"; Flags: ignoreversion uninsneveruninstall
Source: "..\winshield\guards\windows_network.ps1"; DestDir: "{localappdata}\WinShield\recovery\winshield\guards"; Flags: ignoreversion uninsneveruninstall
Source: ".winshield-installed"; DestDir: "{localappdata}\WinShield\recovery"; Flags: ignoreversion uninsneveruninstall

[Run]
Filename: "{app}\WinShield.exe"; Parameters: "--deploy"; Description: "打开神盾一键部署向导"; Flags: nowait postinstall

[Code]
const
  WINSHIELD_SYNCHRONIZE = $00100000;
  WINSHIELD_EVENT_MODIFY_STATE = $0002;
  WINSHIELD_MAIN_MUTEX = 'Local\WinShield_SingleInstance_Mutex_v1';
  WINSHIELD_GUARD_MUTEX = 'Local\WinShield-ContainerGuard-winshield-p0-login-egress';
  WINSHIELD_GUARD_STOP_EVENT = 'Local\WinShield-ContainerGuard-Stop-winshield-p0-login-egress';
  TH32CS_SNAPPROCESS = $00000002;
  PROCESS_QUERY_LIMITED_INFORMATION = $1000;
  INVALID_HANDLE_VALUE = $FFFFFFFF;
  WINSHIELD_WAIT_TIMEOUT_MS = 60000;
  WINSHIELD_WAIT_POLL_MS = 500;
  WINSHIELD_POST_EXIT_SETTLE_MS = 200;

type
  TProcessEntry32W = record
    dwSize: DWORD;
    cntUsage: DWORD;
    th32ProcessID: DWORD;
    th32DefaultHeapID: DWORD;
    th32ModuleID: DWORD;
    cntThreads: DWORD;
    th32ParentProcessID: DWORD;
    pcPriClassBase: LongInt;
    dwFlags: DWORD;
    szExeFile: array[0..259] of WideChar;
  end;

function OpenMutexW(dwDesiredAccess: DWORD; bInheritHandle: Integer; lpName: String): THandle;
  external 'OpenMutexW@kernel32.dll stdcall';
function OpenEventW(dwDesiredAccess: DWORD; bInheritHandle: Integer; lpName: String): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SetEvent(hEvent: THandle): Integer;
  external 'SetEvent@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): Integer;
  external 'CloseHandle@kernel32.dll stdcall';
function CreateToolhelp32Snapshot(dwFlags, th32ProcessID: DWORD): THandle;
  external 'CreateToolhelp32Snapshot@kernel32.dll stdcall';
function Process32FirstW(hSnapshot: THandle; var lppe: TProcessEntry32W): BOOL;
  external 'Process32FirstW@kernel32.dll stdcall';
function Process32NextW(hSnapshot: THandle; var lppe: TProcessEntry32W): BOOL;
  external 'Process32NextW@kernel32.dll stdcall';
function OpenProcess(dwDesiredAccess: DWORD; bInheritHandle: BOOL; dwProcessId: DWORD): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function QueryFullProcessImageNameW(hProcess: THandle; dwFlags: DWORD; lpExeName: String; var lpdwSize: DWORD): BOOL;
  external 'QueryFullProcessImageNameW@kernel32.dll stdcall';

function IsMainWinShieldMutexHeld(): Boolean;
var
  H: THandle;
begin
  H := OpenMutexW(WINSHIELD_SYNCHRONIZE, 0, WINSHIELD_MAIN_MUTEX);
  if H <> 0 then
  begin
    CloseHandle(H);
    Result := True;
  end
  else
    Result := False;
end;

function IsContainerGuardRunning(): Boolean;
var
  H: THandle;
begin
  H := OpenMutexW(WINSHIELD_SYNCHRONIZE, 0, WINSHIELD_GUARD_MUTEX);
  if H <> 0 then
  begin
    CloseHandle(H);
    Result := True;
  end
  else
    Result := False;
end;

procedure StopRunningContainerGuards();
var
  StopScript: String;
  Status: Integer;
  H: THandle;
  Attempt: Integer;
begin
  if not IsContainerGuardRunning() then
    exit;
  StopScript := ExpandConstant('{app}\container\stop-container.ps1');
  if FileExists(StopScript) then
  begin
    Exec(
      'powershell.exe',
      '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + StopScript + '"',
      '',
      SW_HIDE,
      ewWaitUntilTerminated,
      Status
    );
  end;
  if IsContainerGuardRunning() then
  begin
    H := OpenEventW(WINSHIELD_EVENT_MODIFY_STATE, 0, WINSHIELD_GUARD_STOP_EVENT);
    if H <> 0 then
    begin
      SetEvent(H);
      CloseHandle(H);
    end;
    for Attempt := 1 to 25 do
    begin
      if not IsContainerGuardRunning() then
        break;
      Sleep(200);
    end;
  end;
end;

function WideCharArrayToString(const Arr: array of WideChar): String;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to GetArrayLength(Arr) - 1 do
  begin
    if Arr[I] = #0 then
      break;
    Result := Result + Arr[I];
  end;
end;

function NormalizeExePath(const P: String): String;
begin
  Result := Trim(P);
  if (Length(Result) > 4) and (Copy(Result, 1, 4) = '\\?\') then
    Delete(Result, 1, 4);
  Result := AnsiLowerCase(ExpandFileName(Result));
end;

function GetProcessImagePathByPid(Pid: DWORD; var ImagePath: String): Boolean;
var
  HProc: THandle;
  Buf: String;
  BufLen: DWORD;
begin
  Result := False;
  ImagePath := '';
  HProc := OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, Pid);
  if HProc = 0 then
    exit;
  try
    BufLen := 2048;
    SetLength(Buf, BufLen);
    if QueryFullProcessImageNameW(HProc, 0, Buf, BufLen) then
    begin
      SetLength(Buf, BufLen);
      ImagePath := Buf;
      Result := True;
    end;
  finally
    CloseHandle(HProc);
  end;
end;

function CountRunningTargetWinShield(const TargetExe: String; var PidList: String; LogDetails: Boolean): Integer;
var
  Snap: THandle;
  Entry: TProcessEntry32W;
  ExeName: String;
  ProcPath: String;
  NormTarget: String;
  HasMore: Boolean;
begin
  Result := 0;
  PidList := '';
  NormTarget := NormalizeExePath(TargetExe);
  Snap := CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if Snap = INVALID_HANDLE_VALUE then
  begin
    if LogDetails then
      Log('CreateToolhelp32Snapshot failed while checking running WinShield.exe.');
    exit;
  end;
  try
    Entry.dwSize := SizeOf(Entry);
    HasMore := Process32FirstW(Snap, Entry);
    while HasMore do
    begin
      ExeName := WideCharArrayToString(Entry.szExeFile);
      if CompareText(ExeName, 'WinShield.exe') = 0 then
      begin
        if GetProcessImagePathByPid(Entry.th32ProcessID, ProcPath) then
        begin
          if NormalizeExePath(ProcPath) = NormTarget then
          begin
            Inc(Result);
            if PidList <> '' then
              PidList := PidList + ', ';
            PidList := PidList + IntToStr(Entry.th32ProcessID);
          end
          else if LogDetails then
            Log('Ignoring WinShield.exe outside {app}: pid=' + IntToStr(Entry.th32ProcessID) + ' path=' + ProcPath);
        end
        else if LogDetails then
          Log('Unable to query full image path for WinShield.exe pid=' + IntToStr(Entry.th32ProcessID) + ' (already exited or inaccessible).');
      end;
      HasMore := Process32NextW(Snap, Entry);
    end;
  finally
    CloseHandle(Snap);
  end;
end;

function WaitForInstalledWinShieldToExit(const TargetExe: String; TimeoutMs, PollMs: Integer; var RemainingPids: String): Boolean;
var
  PidList: String;
  RunningCount: Integer;
  ElapsedMs: Integer;
  GuardStopAttempted: Boolean;
begin
  Result := True;
  RemainingPids := '';
  ElapsedMs := 0;
  GuardStopAttempted := False;

  if (not IsMainWinShieldMutexHeld()) and IsContainerGuardRunning() then
  begin
    Log('Main WinShield mutex not held while container guard is active; stopping container guard gracefully.');
    StopRunningContainerGuards();
    GuardStopAttempted := True;
  end;

  RunningCount := CountRunningTargetWinShield(TargetExe, PidList, True);
  if RunningCount = 0 then
  begin
    Log('No running target WinShield.exe found at ' + TargetExe + '.');
    exit;
  end;

  Log('Detected ' + IntToStr(RunningCount) + ' running instance(s) of ' + TargetExe +
      ' (PIDs: ' + PidList + '). Waiting up to ' + IntToStr(TimeoutMs) +
      ' ms (poll=' + IntToStr(PollMs) + ' ms) without terminating.');

  if (not WizardSilent) and (WizardForm <> nil) then
  begin
    WizardForm.PreparingLabel.Caption := '正在等待已运行的神盾 WinShield 退出（最多 60 秒）…';
    WizardForm.Update;
  end;

  while (RunningCount > 0) and (ElapsedMs < TimeoutMs) do
  begin
    Sleep(PollMs);
    ElapsedMs := ElapsedMs + PollMs;
    if (not GuardStopAttempted) and (not IsMainWinShieldMutexHeld()) and IsContainerGuardRunning() then
    begin
      Log('Main WinShield mutex released during wait; stopping active container guard gracefully.');
      StopRunningContainerGuards();
      GuardStopAttempted := True;
    end;
    RunningCount := CountRunningTargetWinShield(TargetExe, PidList, False);
  end;

  if RunningCount > 0 then
  begin
    RemainingPids := PidList;
    Log('Timed out after ' + IntToStr(ElapsedMs) + ' ms waiting for ' + TargetExe +
        ' to exit (remaining PIDs: ' + RemainingPids + '). Aborting installation without killing WinShield.');
    Result := False;
    exit;
  end;

  Log('All target WinShield.exe instances exited after ' + IntToStr(ElapsedMs) + ' ms.');
  Sleep(WINSHIELD_POST_EXIT_SETTLE_MS);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  TargetExe: String;
  RemainingPids: String;
begin
  Result := '';
  TargetExe := ExpandConstant('{app}\WinShield.exe');
  if not WaitForInstalledWinShieldToExit(TargetExe, WINSHIELD_WAIT_TIMEOUT_MS, WINSHIELD_WAIT_POLL_MS, RemainingPids) then
  begin
    Result := '检测到神盾 WinShield 仍在运行（等待 60 秒后仍未退出，PID: ' + RemainingPids +
              '）。为避免中断网络护盾，安装程序不会强制结束神盾进程。请先从系统托盘完全退出神盾后，再重新运行安装程序。';
    exit;
  end;
  StopRunningContainerGuards();
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  if IsMainWinShieldMutexHeld() then
  begin
    Log('Uninstall blocked: main WinShield mutex is still held (' + WINSHIELD_MAIN_MUTEX + ').');
    if not UninstallSilent then
      MsgBox('检测到神盾 WinShield 正在运行。请先从系统托盘完全退出神盾后，再重试卸载。', mbError, MB_OK);
    Result := False;
  end;
end;

function ReadUninstallCleanupError(): String;
var
  ErrFile: String;
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := '';
  ErrFile := ExpandConstant('{localappdata}\WinShield\data\uninstall_cleanup_error.txt');
  if FileExists(ErrFile) and LoadStringsFromFile(ErrFile, Lines) then
  begin
    for I := 0 to GetArrayLength(Lines) - 1 do
    begin
      if Result <> '' then
        Result := Result + #13#10;
      Result := Result + Lines[I];
    end;
    Result := Trim(Result);
  end;
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  Status: Integer;
  App: String;
  Detail: String;
begin
  if Step <> usUninstall then exit;
  StopRunningContainerGuards();
  App := ExpandConstant('{app}\WinShield.exe');
  if not Exec(App, '--uninstall-cleanup', '', SW_HIDE, ewWaitUntilTerminated, Status) then
  begin
    MsgBox('无法启动部署回滚。请打开神盾部署向导查看状态。', mbError, MB_OK);
    Abort;
  end;
  if Status = 3 then
  begin
    MsgBox('神盾正在运行，无法执行卸载清理。请先从系统托盘退出神盾后再重试卸载。', mbError, MB_OK);
    Abort;
  end;
  if Status = 4 then
  begin
    Detail := ReadUninstallCleanupError();
    if Detail = '' then
      Detail := '神盾已恢复扩展脚本，但自动清理 17896 专用入口未完成。请从系统托盘完全退出 Clash Verge 后重试卸载。';
    MsgBox(Detail, mbInformation, MB_OK);
    Abort;
  end;
  if Status <> 0 then
  begin
    Detail := ReadUninstallCleanupError();
    if Detail <> '' then
      MsgBox('无法完成卸载清理：' + #13#10 + Detail, mbError, MB_OK)
    else
      MsgBox('无法完成部署回滚。请从托盘退出神盾后重试。若仍失败，请打开一键部署向导查看回滚原因。', mbError, MB_OK);
    Abort;
  end;
end;
