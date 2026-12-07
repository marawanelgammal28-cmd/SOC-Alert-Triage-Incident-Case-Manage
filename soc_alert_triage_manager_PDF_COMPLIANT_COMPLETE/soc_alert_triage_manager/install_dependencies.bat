@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating the local virtual environment...
    py -3 -m venv .venv
    if errorlevel 1 (
        echo Failed to create .venv. Confirm that Python 3 is installed.
        exit /b 1
    )
)

echo Installing project dependencies from requirements.txt...
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo Dependency installation failed. Check package access or your organization's approved installation policy.
    exit /b 1
)

echo Dependencies installed successfully.
exit /b 0
