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
CloseApplications=yes
RestartApplications=no
AppMutex=Local\WinShield_SingleInstance_Mutex_v1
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
