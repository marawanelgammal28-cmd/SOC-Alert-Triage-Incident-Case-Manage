@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Virtual environment not found. Run install_dependencies.bat first.
    exit /b 1
)

".venv\Scripts\python.exe" -m streamlit run app.py
