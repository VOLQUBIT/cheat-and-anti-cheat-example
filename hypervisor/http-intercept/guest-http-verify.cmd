@rem Copyright VOLQUBIT Inc.
@rem For educational use only. Do not misuse.
@rem VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

@echo off
setlocal
del /f /q C:\Users\Public\guest-http-verify.log 2>nul
del /f /q C:\Users\Public\guest-http-verify-task.log 2>nul
schtasks /Delete /TN AcHttpVerify /F >nul 2>&1
schtasks /Create /TN AcHttpVerify /TR "C:\Users\Public\guest-http-verify-run.cmd" ^
  /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /F ^
  > C:\Users\Public\guest-http-verify-task.log 2>&1
schtasks /Run /TN AcHttpVerify >> C:\Users\Public\guest-http-verify-task.log 2>&1
