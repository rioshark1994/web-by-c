@echo off
rem Builds web.exe with the Visual Studio C compiler (Build Tools are enough).
setlocal
cd /d "%~dp0"

where cl >nul 2>nul && goto compile

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto missing
set "VS="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
if not defined VS goto missing
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>nul || exit /b 1

:compile
if not exist build mkdir build
cl /nologo /std:c11 /utf-8 /W4 /wd5105 /O2 /Fo:build\ /Fe:web.exe src\main.c
exit /b %errorlevel%

:missing
echo Could not find the Visual Studio C++ tools. Install "Build Tools for Visual Studio"
echo with the "Desktop development with C++" workload, then try again.
exit /b 1
