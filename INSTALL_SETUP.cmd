@echo off
setlocal EnableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
set "REPO_ROOT=%cd%"
set "PYTHONPATH=%REPO_ROOT%;%PYTHONPATH%"
set "PYTHONUTF8=1"

set "PYTHON_EXE="
if defined ORCHESTRA_PYTHON (
    if exist "!ORCHESTRA_PYTHON!" (
        "!ORCHESTRA_PYTHON!" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 14) else 1)" >nul 2>&1
        if not errorlevel 1 set "PYTHON_EXE=!ORCHESTRA_PYTHON!"
    )
)
if not defined PYTHON_EXE (
    if exist "C:\Python314\python.exe" (
        "C:\Python314\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 14) else 1)" >nul 2>&1
        if not errorlevel 1 set "PYTHON_EXE=C:\Python314\python.exe"
    )
)
if not defined PYTHON_EXE (
    for /f "delims=" %%P in ('py -3.14 -c "import sys; print(sys.executable)" 2^>nul') do (
        if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
    )
)
if not defined PYTHON_EXE (
    python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 14) else 1)" >nul 2>&1
    if not errorlevel 1 set "PYTHON_EXE=python"
)
if not defined PYTHON_EXE (
    echo [ERROR] Python ^>= 3.14 is required ^(C:\Python314\python.exe or py -3.14^). >&2
    exit /b 1
)
if exist "!PYTHON_EXE!" (
    for %%D in ("!PYTHON_EXE!") do set "PATH=%%~dpD;%%~dpDScripts;!PATH!"
)

set "AUTO_YES=0"
set "HAS_ARGS=0"
if not "%~1"=="" set "HAS_ARGS=1"

for %%A in (%*) do (
    if /I "%%~A"=="--yes" set "AUTO_YES=1"
    if /I "%%~A"=="-y" set "AUTO_YES=1"
)

if "%AUTO_YES%"=="1" (
    "!PYTHON_EXE!" -m src.cli.main setup %*
    exit /b %ERRORLEVEL%
)

echo ============================================================================
echo  WebUI Control AI - Semi-Automated Installer (ติดตั้งระบบกึ่งอัตโนมัติ)
echo ============================================================================
echo.
"!PYTHON_EXE!" -m src.cli.main setup %*
set "EXIT_CODE=%ERRORLEVEL%"

if "%HAS_ARGS%"=="0" (
    echo.
    pause
)

exit /b %EXIT_CODE%
