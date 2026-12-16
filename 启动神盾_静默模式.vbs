Option Explicit

Dim fso, shell, rootDir, pywPath, pyPath, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

rootDir = fso.GetParentFolderName(WScript.ScriptFullName)
shell.CurrentDirectory = rootDir

pywPath = shell.ExpandEnvironmentStrings("%LOCALAPPDATA%\Programs\Python\Python312\pythonw.exe")
pyPath = shell.ExpandEnvironmentStrings("%LOCALAPPDATA%\Programs\Python\Python312\python.exe")

If fso.FileExists(pywPath) Then
    ' pythonw.exe 本身无控制台黑框，传 1 (SW_SHOWNORMAL) 正常弹出主界面；传 0 会导致首个 Qt 主窗口被隐藏
    cmd = """" & pywPath & """ """ & rootDir & "\main.py"""
    shell.Run cmd, 1, False
ElseIf fso.FileExists(pyPath) Then
    cmd = """" & pyPath & """ """ & rootDir & "\main.py"""
    shell.Run cmd, 0, False
Else
    shell.Run "pythonw.exe """ & rootDir & "\main.py""", 1, False
End If
