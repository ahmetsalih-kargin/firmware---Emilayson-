@echo off
setlocal
cd /d "%~dp0"
python -m gui %*
if errorlevel 1 (
  echo.
  echo Failed to start FirmAE Web GUI. Ensure Python 3.10+ is installed in PATH.
  pause
)
