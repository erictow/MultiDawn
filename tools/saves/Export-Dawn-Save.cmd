@echo off
setlocal DisableDelayedExpansion
if not "%~2"=="" (
    echo Drop one Dawn game folder at a time onto this file.
    pause
    exit /b 1
)
set "DAWN_SAVE_EXPORT_SOURCE=%~1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Export-Dawn-Save.ps1" -ShowInExplorer
if errorlevel 1 (
    pause
    exit /b 1
)
