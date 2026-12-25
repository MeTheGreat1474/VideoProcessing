@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
set "PATH=C:\Users\ahmad\AppData\Roaming\Python\Python314\Scripts;C:\Python314;%PATH%"
cd /d "C:\Users\ahmad\AppData\Local\Temp\scss264_tools\openh264-2.5.0"
meson setup buildtrace --backend=ninja -Ddefault_library=shared -Dtests=disabled
if errorlevel 1 exit /b 1
meson compile -C buildtrace
