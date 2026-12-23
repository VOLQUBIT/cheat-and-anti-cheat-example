@rem Copyright VOLQUBIT Inc.
@rem For educational use only. Do not misuse.
@rem VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

@echo off
setlocal
cd /d "%~dp0"
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do set "VSDIR=%%i"
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
if not exist "%~dp0..\..\bin" mkdir "%~dp0..\..\bin"
if not exist "%~dp0..\..\obj" mkdir "%~dp0..\..\obj"
ml64 /nologo /c /Fo"%~dp0..\..\obj\runtime_hook.obj" ^
  "%~dp0..\runtime\runtime_hook.asm" || exit /b 1
cl /nologo /c /std:c++17 /O1 /GS- /Gs1000000 /W4 /utf-8 /Zl /EHs-c- /GR- ^
  "%~dp0..\runtime\runtime_install.cpp" /Fo"%~dp0..\..\obj\runtime_install.obj" || exit /b 1
cl /nologo /c /std:c++17 /O1 /GS- /Gs1000000 /W4 /utf-8 /Zl /EHs-c- /GR- ^
  bootkit.cpp /Fo"%~dp0..\..\obj\bootkit.obj" || exit /b 1
link /nologo /SUBSYSTEM:EFI_APPLICATION /ENTRY:EfiMain /NODEFAULTLIB /MACHINE:X64 ^
  "%~dp0..\..\obj\bootkit.obj" ^
  "%~dp0..\..\obj\runtime_install.obj" ^
  "%~dp0..\..\obj\runtime_hook.obj" ^
  /OUT:"%~dp0..\..\bin\bootkit.efi" || exit /b 1
echo built bootkit.efi
