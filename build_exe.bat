@echo off
setlocal
cd /d "%~dp0"

set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
set "PYTHON_ARGS="
if not exist "%PYTHON_EXE%" (
    where py.exe >nul 2>nul
    if not errorlevel 1 (
        set "PYTHON_EXE=py.exe"
        set "PYTHON_ARGS=-3"
    ) else (
        where python.exe >nul 2>nul
        if errorlevel 1 (
            echo Python 3.11 or newer was not found. Install Python and add it to PATH.
            exit /b 1
        )
        set "PYTHON_EXE=python.exe"
    )
)

if "%PYTHON_EXE%"=="py.exe" (
    py.exe %PYTHON_ARGS% -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
) else (
    "%PYTHON_EXE%" -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
)
if errorlevel 1 (
    echo Python 3.11 or newer is required to build the helper.
    exit /b 1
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
