@echo off
REM One-time setup for Windows
cd /d "%~dp0"
where python >nul 2>nul || (echo Python 3.10+ not found. Install from https://www.python.org/downloads/ and tick "Add python.exe to PATH". & pause & exit /b 1)
if not exist venv ( python -m venv venv )
call venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt || (echo Dependency install failed. & pause & exit /b 1)
if not exist .env copy .env.example .env >nul
python seed_demo.py
echo.
echo Setup complete. Start the app with run.bat
pause
