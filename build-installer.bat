@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "APPVER=1.0.0"
if exist "VERSION" set /p APPVER=<VERSION

rem Source folder: first argument, or the newest release-*\app\Warrped build.
set "SRC=%~1"
if defined SRC goto :have_src
for /f "delims=" %%D in ('dir /b /ad /o-d "release-*" 2^>nul') do (
  if exist "%%D\app\Warrped\Warrped.exe" (
    set "SRC=%CD%\%%D\app\Warrped"
    goto :have_src
  )
)
echo No release build found. Run build.bat first, or pass the app folder:
echo   build-installer.bat "release-XXXXX-XXXXX\app\Warrped"
pause
exit /b 1

:have_src
if not exist "%SRC%\Warrped.exe" (
  echo Warrped.exe not found in "%SRC%". Run build.bat first.
  pause
  exit /b 1
)
for %%I in ("%SRC%") do set "SRC=%%~fI"
echo Using application folder: %SRC%
echo Version: %APPVER%

rem Locate Inno Setup 6 compiler (per-user or machine-wide), install via winget if missing.
set "ISCC="
if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if defined ISCC goto :compile
where winget >nul 2>&1
if errorlevel 1 goto :no_inno
echo Installing Inno Setup 6 using winget...
winget install --id JRSoftware.InnoSetup --exact --scope user --accept-package-agreements --accept-source-agreements
if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC goto :no_inno

:compile
echo Compiling installer with "%ISCC%"...
"%ISCC%" /Qp /DSourceDir="%SRC%" /DAppVersion="%APPVER%" "installer\warrped.iss"
if errorlevel 1 goto :failed
echo Signing installer...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\sign.ps1" -Path "%CD%\dist\Warrped-Setup-%APPVER%.exe" -Description "Warrped Setup"
if errorlevel 1 goto :failed
echo.
echo Installer created: %CD%\dist\Warrped-Setup-%APPVER%.exe
echo Per-user install, no admin rights needed. Silent: Warrped-Setup-%APPVER%.exe /VERYSILENT
pause
exit /b 0

:no_inno
echo Inno Setup 6 is required. Install it from https://jrsoftware.org/isdl.php and run this script again.
pause
exit /b 1
:failed
echo Installer build failed. See the error above.
pause
exit /b 1
