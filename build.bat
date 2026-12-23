@rem Copyright VOLQUBIT Inc.
@rem For educational use only. Do not misuse.
@rem VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

@echo off
setlocal
cd /d "%~dp0"

for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do set "VSDIR=%%i"
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1

set "OUT=%~dp0bin"
set "OBJ=%~dp0obj"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OBJ%" mkdir "%OBJ%"
set UFLAGS=/nologo /std:c++17 /EHsc /O2 /W4 /utf-8 /MT /DUNICODE /D_UNICODE /Fo"%OBJ%\\" /Fd"%OBJ%\\"

cl %UFLAGS% game\game.cpp /Fe"%OUT%\game.exe" || exit /b 1

cl %UFLAGS% userland\scanner\scanner.cpp /Fe"%OUT%\scanner.exe" || exit /b 1

cl %UFLAGS% kernel\monitor\acmon.cpp /Fe"%OUT%\acmon.exe" || exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0ra\fetch-azure-attestation-client.ps1" -Destination "%OBJ%\azure-attestation-client" -BinDir "%OUT%" || exit /b 1
cl %UFLAGS% /I"%OBJ%\azure-attestation-client\expanded\inc" ra\agent\acra.cpp ^
   /Fe"%OUT%\acra.exe" winhttp.lib tbs.lib bcrypt.lib crypt32.lib ncrypt.lib ^
   azure-attest-manager.lib /link /LIBPATH:"%OBJ%\azure-attestation-client\expanded\lib\amd64" ^
   /MANIFEST:EMBED /MANIFESTINPUT:"%~dp0ra\agent\acra.manifest" || exit /b 1

set "KMINC=%WindowsSdkDir%Include\%WindowsSDKVersion%km"
set "KMLIB=%WindowsSdkDir%Lib\%WindowsSDKVersion%km\x64"
cl /nologo /c /kernel /std:c++17 /O2 /W4 /WX /Zi /GS /Gy /utf-8 ^
   /D_AMD64_ /DAMD64 /D_WIN64 /DPOOL_NX_OPTIN=1 /I"%KMINC%" ^
   kernel\driver\acdrv.cpp /Fo"%OBJ%\acdrv.obj" /Fd"%OBJ%\acdrv_c.pdb" || exit /b 1
link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:GsDriverEntry /NODEFAULTLIB /INTEGRITYCHECK ^
     /RELEASE /DEBUG /OPT:REF /OPT:ICF /LIBPATH:"%KMLIB%" ^
     ntoskrnl.lib hal.lib wdmsec.lib bufferoverflowfastfailk.lib ksecdd.lib ^
     "%OBJ%\acdrv.obj" /OUT:"%OUT%\acdrv.sys" /PDB:"%OUT%\acdrv.pdb" || exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0kernel\sign.ps1" "%OUT%\acdrv.sys" || exit /b 1

cl /nologo /c /std:c++17 /O1 /GS- /Gs1000000 /W4 /utf-8 /Zl /EHs-c- /GR- ^
   uefi\preboot\preboot.cpp /Fo"%OBJ%\preboot.obj" || exit /b 1
link /nologo /SUBSYSTEM:EFI_APPLICATION /ENTRY:EfiMain /NODEFAULTLIB /MACHINE:X64 ^
     "%OBJ%\preboot.obj" /OUT:"%OUT%\preboot.efi" || exit /b 1

ml64 /nologo /c /Fo"%OBJ%\runtime_hook.obj" uefi\runtime\runtime_hook.asm || exit /b 1
cl /nologo /c /std:c++17 /O1 /GS- /Gs1000000 /W4 /utf-8 /Zl /EHs-c- /GR- ^
   uefi\runtime\runtime_install.cpp /Fo"%OBJ%\runtime_install.obj" || exit /b 1
cl /nologo /c /std:c++17 /O1 /GS- /Gs1000000 /W4 /utf-8 /Zl /EHs-c- /GR- ^
   uefi\runtime\preboot_runtime.cpp /Fo"%OBJ%\preboot_runtime.obj" || exit /b 1
link /nologo /SUBSYSTEM:EFI_APPLICATION /ENTRY:EfiMain /NODEFAULTLIB /MACHINE:X64 ^
     "%OBJ%\preboot_runtime.obj" "%OBJ%\runtime_install.obj" "%OBJ%\runtime_hook.obj" ^
     /OUT:"%OUT%\preboot-runtime.efi" || exit /b 1

cl /nologo /c /std:c++17 /O1 /GS- /Gs1000000 /W4 /utf-8 /Zl /EHs-c- /GR- ^
   uefi\bootkit\bootkit.cpp /Fo"%OBJ%\bootkit.obj" || exit /b 1
link /nologo /SUBSYSTEM:EFI_APPLICATION /ENTRY:EfiMain /NODEFAULTLIB /MACHINE:X64 ^
     "%OBJ%\bootkit.obj" "%OBJ%\runtime_install.obj" "%OBJ%\runtime_hook.obj" ^
     /OUT:"%OUT%\bootkit.efi" || exit /b 1
cl %UFLAGS% uefi\runtime\runtime_probe.cpp /Fe"%OUT%\runtime-probe.exe" ^
   advapi32.lib psapi.lib || exit /b 1
cl %UFLAGS% uefi\runtime\bootkit_game.cpp /Fe"%OUT%\bootkit-game.exe" ^
   advapi32.lib ntdll.lib psapi.lib || exit /b 1
cl %UFLAGS% uefi\bootcheck\bootcheck.cpp /Fe"%OUT%\bootcheck.exe" || exit /b 1

echo.
echo build ok: %OUT%
