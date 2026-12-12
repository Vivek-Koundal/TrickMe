@echo off
setlocal
cd /d "%~dp0"

where cl.exe >nul 2>nul
if errorlevel 1 (
    echo MSVC cl.exe was not found. Install Visual Studio Build Tools with the C++ workload.
    echo The scanner will continue using its Python-based checks.
    exit /b 0
)

cl.exe /nologo /LD /EHsc /O2 /W4 native_guard.cpp /link wintrust.lib /out:native_guard.dll
if errorlevel 1 (
    echo Native helper build failed. Python-based checks remain available.
    exit /b 1
)

echo Built native_guard.dll successfully.
exit /b 0
