@echo off
chcp 65001 >nul
title 神盾 WinShield - Windows 安全与 AI 防护中心
cd /d "%~dp0"

set "PY_EXE="
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" (
    set "PY_EXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
) else (
    where python >nul 2>nul
    if %errorlevel% equ 0 set "PY_EXE=python"
)

if "%PY_EXE%"=="" (
    echo [错误] 未检测到 Python 3 环境，请先安装 Python 3.10+。
    pause
    exit /b 1
)

echo [神盾 WinShield] 正在启动主程序 (调试控制台模式)...
"%PY_EXE%" -c "import PySide6, psutil" >nul 2>nul
if %errorlevel% neq 0 (
    echo [提示] 正在自动安装所需依赖 PySide6 与 psutil...
    "%PY_EXE%" -m pip install -r requirements.txt
)

"%PY_EXE%" main.py
if %errorlevel% neq 0 (
    echo.
    echo [异常退出] 程序返回错误码 %errorlevel%，请查看上方报错堆栈。
    pause
)
