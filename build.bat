@echo off
setlocal
cd /d "%~dp0"
set VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VS=%%i
if not defined VS (
  echo No se encuentra Visual Studio con las herramientas de C++.
  exit /b 1
)
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist build mkdir build

set DEFS=/DUNICODE /D_UNICODE /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS /DMINIZ_NO_STDIO /DMINIZ_NO_ZLIB_COMPATIBLE_NAMES
cl /nologo /c /MT /O2 /W1 %DEFS% /Fobuild\miniz.obj third_party\miniz\miniz.c
if errorlevel 1 exit /b 1

cl /nologo /std:c++20 /permissive- /utf-8 /MT /O2 /EHsc /W4 /wd4100 %DEFS% /Fobuild\ /Febuild\ss_collector.exe ^
  src\main.cpp src\artifacts.cpp src\dlls.cpp src\i30.cpp src\efi.cpp src\dma.cpp src\hive.cpp src\espacio.cpp src\ntfs.cpp src\snapshot.cpp src\dumps.cpp src\manifest.cpp src\sysinfo.cpp src\tpm.cpp src\source.cpp src\zipout.cpp src\log.cpp src\util.cpp ^
  build\miniz.obj ^
  advapi32.lib shell32.lib ole32.lib bcrypt.lib propsys.lib vssapi.lib setupapi.lib cfgmgr32.lib wintrust.lib crypt32.lib ^
  /link /MANIFEST:EMBED /MANIFESTUAC:"level='requireAdministrator' uiAccess='false'" /DEPENDENTLOADFLAG:0x800
