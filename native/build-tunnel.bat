@echo off
setlocal
rem Build the Warrped tunnel DLLs (x64 and x86) and the entry-point bootstrap stubs
rem into assets\tunnel.
cd /d "%~dp0"
set "VS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build"
if not exist "%VS%\vcvars64.bat" (
  set "VS=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build"
)
if not exist "%VS%\vcvars64.bat" (
  echo Visual Studio Build Tools not found.
  exit /b 1
)
set "OUT=%~dp0..\assets\tunnel"
set "OBJ=%~dp0_build"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OBJ%" mkdir "%OBJ%"
set "PY=%~dp0..\.build-venv\Scripts\python.exe"
if not exist "%PY%" set "PY=py -3.12"

call "%VS%\vcvars64.bat" >nul 2>&1
if errorlevel 1 goto :failed
pushd "%OBJ%"
cl /nologo /O2 /MT /LD "%~dp0tunnel.c" /Fe:"%OUT%\warrped_tunnel_x64.dll" /link ws2_32.lib /IGNORE:4199
if errorlevel 1 (popd & goto :failed)
cl /nologo /c /O1 /GS- /GR- /Gy- /guard:cf- /TC "%~dp0stub.c" /Fo:stub_x64.obj
if errorlevel 1 (popd & goto :failed)
%PY% "%~dp0extract_stub.py" stub_x64.obj "%OUT%\stub_x64.bin" "%OUT%\stub_x64.json"
if errorlevel 1 (popd & goto :failed)
del /q *.obj *.exp *.lib 2>nul
popd

call "%VS%\vcvars32.bat" >nul 2>&1
if errorlevel 1 goto :failed
pushd "%OBJ%"
cl /nologo /O2 /MT /LD "%~dp0tunnel.c" /Fe:"%OUT%\warrped_tunnel_x86.dll" /link ws2_32.lib /IGNORE:4199
if errorlevel 1 (popd & goto :failed)
cl /nologo /c /O1 /GS- /GR- /Gy- /guard:cf- /TC "%~dp0stub.c" /Fo:stub_x86.obj
if errorlevel 1 (popd & goto :failed)
%PY% "%~dp0extract_stub.py" stub_x86.obj "%OUT%\stub_x86.bin" "%OUT%\stub_x86.json"
if errorlevel 1 (popd & goto :failed)
del /q *.obj *.exp *.lib 2>nul
popd

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\tools\sign.ps1" "%OUT%\warrped_tunnel_x64.dll" "%OUT%\warrped_tunnel_x86.dll"
if errorlevel 1 goto :failed

rmdir "%OBJ%" 2>nul
echo BUILT and signed tunnel DLLs and bootstrap stubs in "%OUT%"
exit /b 0

:failed
echo Tunnel build failed.
exit /b 1
