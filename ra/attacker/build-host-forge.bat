@rem Copyright VOLQUBIT Inc.
@rem For educational use only. Do not misuse.
@rem VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

@echo off
setlocal
cd /d "%~dp0"

for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do set "VSDIR=%%i"
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1

set "CLIENT=%~dp0..\obj\azure-attestation-client\expanded"
if not exist "%CLIENT%\inc\att_manager.h" (
    set "CLIENT=C:\Users\agent\ac-strict-build\obj\azure-attestation-client\expanded"
)

cl /nologo /std:c++17 /EHsc /O2 /W4 /utf-8 /MT /DUNICODE /D_UNICODE ^
   /I"%CLIENT%\inc" host-forge.cpp /Fe:host-forge.exe ^
   winhttp.lib tbs.lib bcrypt.lib crypt32.lib ncrypt.lib ^
   azure-attest-manager.lib /link /LIBPATH:"%CLIENT%\lib\amd64" || exit /b 1

echo built host-forge.exe
