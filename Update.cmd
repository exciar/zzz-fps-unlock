@echo off
rem Double-click to update to the latest release, or drag a downloaded .xapk/.apkm/.apks onto this file.
setlocal
cd /d "%~dp0"
if "%~1"=="" (
  py -3 update.py
) else (
  py -3 update.py --source "%~1"
)
set "UPDATE_EXIT=%ERRORLEVEL%"
echo.
pause
exit /b %UPDATE_EXIT%
