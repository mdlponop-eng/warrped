@echo off
setlocal
cd /d "%~dp0"

rem Use Python 3.12 with Tk. Install per-user via winget if missing.
set "BASEPY="
py -3.12 -c "import sys, tkinter; print(sys.executable)" >nul 2>&1
if not errorlevel 1 (
  for /f "delims=" %%P in ('py -3.12 -c "import sys; print(sys.executable)"') do set "BASEPY=%%P"
)
if defined BASEPY goto :python_ready
if exist "%LocalAppData%\Programs\Python\Python312\python.exe" set "BASEPY=%LocalAppData%\Programs\Python\Python312\python.exe"
if defined BASEPY goto :python_ready
where winget >nul 2>&1
if errorlevel 1 goto :no_python
echo Installing Python 3.12 using winget...
winget install --id Python.Python.3.12 --exact --scope user --accept-package-agreements --accept-source-agreements
if errorlevel 1 goto :no_python
if exist "%LocalAppData%\Programs\Python\Python312\python.exe" set "BASEPY=%LocalAppData%\Programs\Python\Python312\python.exe"
if not defined BASEPY (
  for /f "delims=" %%P in ('py -3.12 -c "import sys; print(sys.executable)" 2^>nul') do set "BASEPY=%%P"
)
if not defined BASEPY goto :no_python

:python_ready
"%BASEPY%" -c "import sys, tkinter; assert sys.version_info[:2] == (3,12)" >nul 2>&1
if errorlevel 1 goto :no_python
if exist ".build-venv\Scripts\python.exe" goto :install
"%BASEPY%" -m venv .build-venv
if errorlevel 1 goto :failed

:install
set "VPY=.build-venv\Scripts\python.exe"
"%VPY%" -c "import sys, tkinter; assert sys.version_info[:2] == (3,12)" >nul 2>&1
if errorlevel 1 goto :bad_venv
echo Installing build dependencies...
"%VPY%" -m pip install --upgrade pip
if errorlevel 1 goto :failed
"%VPY%" -m pip install -r requirements.txt "PyInstaller>=6.11,<7"
if errorlevel 1 goto :failed
"%VPY%" -m unittest -v
if errorlevel 1 goto :failed

rem Each build gets a new directory; existing builds are never overwritten.
:choose_output
set "OUT=release-%RANDOM%-%RANDOM%"
if exist "%OUT%" goto :choose_output
mkdir "%OUT%"
if errorlevel 1 goto :failed

set "APPVER=1.0.0"
if exist "VERSION" set /p APPVER=<VERSION

echo Building CLI...
"%VPY%" tools\make_version.py "%APPVER%" "%OUT%\cli-version.txt" WarrpedCLI WarrpedCLI.exe "WarrpedCLI - console proxy for Cloudflare WARP"
if errorlevel 1 goto :failed
"%VPY%" -m PyInstaller --noconfirm --onedir --console --name WarrpedCLI --icon "%~dp0assets\warrped.ico" --version-file "%CD%\%OUT%\cli-version.txt" --distpath "%OUT%\cli-build" --workpath "%OUT%\work-cli" --specpath "%OUT%\spec" --add-data "%~dp0default_config.yaml;." --add-data "%~dp0assets\tunnel;assets\tunnel" warrped.py
if errorlevel 1 goto :failed

echo Building GUI...
"%VPY%" tools\make_version.py "%APPVER%" "%OUT%\gui-version.txt" Warrped Warrped.exe "Warrped - selective proxy for Cloudflare WARP"
if errorlevel 1 goto :failed
"%VPY%" -m PyInstaller --noconfirm --onedir --windowed --name Warrped --icon "%~dp0assets\warrped.ico" --version-file "%CD%\%OUT%\gui-version.txt" --hidden-import pystray._win32 --distpath "%OUT%\app" --workpath "%OUT%\work-gui" --specpath "%OUT%\spec" --add-data "%~dp0default_config.yaml;." --add-data "%~dp0assets\icons;assets\icons" --add-data "%~dp0assets\tunnel;assets\tunnel" gui.py
if errorlevel 1 goto :failed

echo Assembling application...
xcopy "%OUT%\cli-build\WarrpedCLI" "%OUT%\app\Warrped\cli\" /E /I /Y >nul
if errorlevel 1 goto :failed

echo Signing application...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\sign.ps1" -Root "%OUT%\app\Warrped"
if errorlevel 1 goto :failed

echo.
echo Build complete: %CD%\%OUT%\app\Warrped\Warrped.exe
echo Keep the entire Warrped folder together when copying it.
echo To create an installer, run build-installer.bat after this build.
echo WARP is not installed or configured by this script.
pause
exit /b 0

:bad_venv
echo Existing .build-venv must use Python 3.12 with Tk. Remove it manually and retry.
goto :failed
:no_python
echo Python 3.12 with Tk is required. Install it and run build.bat again.
goto :failed
:failed
echo Build failed. See the error above.
pause
exit /b 1
