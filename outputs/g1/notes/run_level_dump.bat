@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cl /nologo /O2 /Fe:outputs\g1\notes\level_tab_dump.exe outputs\g1\notes\level_tab_dump.c >nul
if errorlevel 1 exit /b 1
outputs\g1\notes\level_tab_dump.exe
