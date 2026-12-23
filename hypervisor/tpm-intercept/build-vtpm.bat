@rem Copyright VOLQUBIT Inc.
@rem For educational use only. Do not misuse.
@rem VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

@echo off
setlocal
cd /d "%~dp0vtpm"
go build -o "%~dp0acdemo-vtpm.exe" .
if errorlevel 1 exit /b 1
echo built acdemo-vtpm.exe
