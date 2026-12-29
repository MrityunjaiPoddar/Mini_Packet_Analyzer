@echo off
setlocal
title Mini Packet Analyzer - Setup and Launcher

cd /d "%~dp0"

echo.
echo ============================================
echo       MINI PACKET ANALYZER - LAUNCHER
echo ============================================
echo.

REM Step 1: Check Python
echo [1/6] Checking Python...

where py >nul 2>&1
if errorlevel 1 (
echo ERROR: Python Launcher was not found.
echo Please install Python 3 from:
echo https://www.python.org/downloads/windows/
echo Enable Python Launcher during installation.
pause
exit /b 1
)

py -3 --version
if errorlevel 1 (
echo ERROR: Python 3 is not available.
pause
exit /b 1
)

REM Step 2: Create virtual environment if necessary
echo.
echo [2/6] Preparing virtual environment...

if not exist ".venv\Scripts\python.exe" (
py -3 -m venv .venv
if errorlevel 1 (
echo ERROR: Could not create virtual environment.
pause
exit /b 1
)
) else (
echo Existing virtual environment found.
)

REM Step 3: Install dependencies
echo.
echo [3/6] Installing dependencies...

".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
echo ERROR: Dependency installation failed.
pause
exit /b 1
)

REM Step 4: Run parser tests
echo.
echo [4/6] Running parser tests...

".venv\Scripts\python.exe" test_parser.py
if errorlevel 1 (
echo ERROR: Parser tests failed.
pause
exit /b 1
)

REM Step 5: Run filter tests
echo.
echo [5/6] Running filter tests...

".venv\Scripts\python.exe" test_filters.py
if errorlevel 1 (
echo ERROR: Filter tests failed.
pause
exit /b 1
)

REM Step 6: Check Npcap and launch
echo.
echo [6/6] Checking packet capture prerequisites...

sc query npcap >nul 2>&1
if errorlevel 1 (
echo WARNING: Npcap service was not detected.
echo Live packet capture may not work.
echo Install Npcap from:
echo https://npcap.com/#download
echo.
)

echo.
echo ============================================
echo       SETUP COMPLETE - STARTING APP
echo ============================================
echo.

".venv\Scripts\python.exe" main.py

echo.
echo Mini Packet Analyzer has exited.
pause
endlocal
