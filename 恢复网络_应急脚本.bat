@echo off
chcp 65001 >nul
setlocal
set "WINSHIELD_RECOVERY=%~dp0winshield\guards\windows_network.ps1"
if not exist "%WINSHIELD_RECOVERY%" set "WINSHIELD_RECOVERY=%LOCALAPPDATA%\WinShield\recovery\winshield\guards\windows_network.ps1"
set "WINSHIELD_RECOVERY_BATCH=%~f0"
set "WINSHIELD_POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"

"%WINSHIELD_POWERSHELL%" -NoProfile -NonInteractive -Command "if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 0 }; exit 1"
if errorlevel 1 (
    "%WINSHIELD_POWERSHELL%" -NoProfile -NonInteractive -Command "Start-Process -FilePath $env:WINSHIELD_RECOVERY_BATCH -Verb RunAs"
    exit /b
)

"%WINSHIELD_POWERSHELL%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%WINSHIELD_RECOVERY%" -Action recover
if errorlevel 1 (
    echo [WinShield] Recovery failed. Saved snapshots were kept for retry.
    pause
    exit /b 1
)

echo [WinShield] Recovery completed.
pause
