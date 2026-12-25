@echo off
setlocal
set "ROOT=%~dp0.."
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
  echo vswhere.exe not found; install Visual Studio Build Tools with the C++ workload.
  exit /b 1
)
set "VSINSTALL="
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -all -products * -property installationPath`) do (
  if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VSINSTALL=%%i"
)
if not defined VSINSTALL (
  echo Visual Studio C++ build tools not found.
  exit /b 1
)
call "%VSINSTALL%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist "%ROOT%\tools\build" mkdir "%ROOT%\tools\build"
cl /nologo /std:c++17 /O2 /EHsc /W3 /D_CRT_SECURE_NO_WARNINGS ^
  /I"%ROOT%\tools\vendor\openh264-2.5.0\include" ^
  /Fe:"%ROOT%\tools\bin\openh264_decode.exe" ^
  /Fo:"%ROOT%\tools\build\openh264_decode.obj" ^
  "%ROOT%\tools\openh264_decode.cpp"
exit /b %errorlevel%
