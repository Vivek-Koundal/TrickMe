@echo off
setlocal
cd /d "%~dp0"

set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
set "PYTHON_ARGS="
if not exist "%PYTHON_EXE%" (
    where py.exe >nul 2>nul
    if errorlevel 1 (
        echo Python Launcher was not found. Install Python 3.11 or newer to build the helper.
        exit /b 1
    )
    set "PYTHON_EXE=py.exe"
    set "PYTHON_ARGS=-3"
)

if "%PYTHON_EXE%"=="py.exe" (
    py.exe %PYTHON_ARGS% -c "import PyInstaller" >nul 2>nul
) else (
    "%PYTHON_EXE%" -c "import PyInstaller" >nul 2>nul
)
if errorlevel 1 (
    echo PyInstaller is not installed in the selected Python environment.
    echo Install the project requirements in the selected Python environment first.
    exit /b 1
)

if "%PYTHON_EXE%"=="py.exe" (
    py.exe %PYTHON_ARGS% -m PyInstaller --noconfirm --clean --onefile --console ^
        --name IntegrityScannerAgent ^
        --distpath "%~dp0dist" ^
        --workpath "%~dp0build" ^
        --specpath "%~dp0." ^
        --hidden-import win32gui ^
        --hidden-import win32con ^
        --hidden-import win32process ^
        --hidden-import pycaw.pycaw ^
        --hidden-import comtypes.client ^
        agent_server.py
) else (
    "%PYTHON_EXE%" -m PyInstaller --noconfirm --clean --onefile --console ^
    --name IntegrityScannerAgent ^
    --distpath "%~dp0dist" ^
    --workpath "%~dp0build" ^
    --specpath "%~dp0." ^
    --hidden-import win32gui ^
    --hidden-import win32con ^
    --hidden-import win32process ^
    --hidden-import pycaw.pycaw ^
    --hidden-import comtypes.client ^
    agent_server.py
)
if errorlevel 1 (
    echo Helper build failed.
    exit /b 1
)

echo Built dist\IntegrityScannerAgent.exe
exit /b 0
