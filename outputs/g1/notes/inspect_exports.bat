@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
dumpbin /exports "C:\Users\ahmad\AppData\Local\Temp\scss264_tools\openh264-2.5.0-win64.dll" > "C:\Users\ahmad\Documents\Programming\VideoProcessing\outputs\g1\notes\openh264_exports.txt"
