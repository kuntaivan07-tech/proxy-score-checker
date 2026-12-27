@echo off
chcp 65001 >nul
setlocal EnableExtensions

cd /d "%~dp0"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

title ShardX Proxy Checker

set "PYTHON_EXE="
set "PYTHON_ARGS="

if exist "%~dp0.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
) else if exist "%~dp0venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0venv\Scripts\python.exe"
) else (
    where python >nul 2>&1
    if not errorlevel 1 (
        set "PYTHON_EXE=python"
    ) else (
        where py >nul 2>&1
        if not errorlevel 1 (
            set "PYTHON_EXE=py"
            set "PYTHON_ARGS=-3"
        )
    )
)

if not defined PYTHON_EXE (
    echo [ERROR] Python не знайдено. Встановіть Python 3 та додайте його у PATH.
    echo.
    pause
    exit /b 1
)

if "%~1"=="" (
    "%PYTHON_EXE%" %PYTHON_ARGS% "%~dp0main.py"
) else if exist "%~1\" (
    "%PYTHON_EXE%" %PYTHON_ARGS% "%~dp0main.py" %*
) else if exist "%~1" (
    "%PYTHON_EXE%" %PYTHON_ARGS% "%~dp0main.py" -i "%~1"
) else (
    "%PYTHON_EXE%" %PYTHON_ARGS% "%~dp0main.py" %*
)

set "EXIT_CODE=%ERRORLEVEL%"
echo.
if not "%EXIT_CODE%"=="0" (
    echo Перевірка завершилась із помилкою ^(код %EXIT_CODE%^).
)
pause
exit /b %EXIT_CODE%
