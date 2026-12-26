@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\pythonw.exe" (
  start "" ".venv\Scripts\pythonw.exe" "gui.py"
  exit /b 0
)
if exist ".build-venv\Scripts\pythonw.exe" (
  start "" ".build-venv\Scripts\pythonw.exe" "gui.py"
  exit /b 0
)
echo Create the virtual environment and install requirements first. See README.md.
pause
exit /b 1
