@rem Copyright VOLQUBIT Inc.
@rem For educational use only. Do not misuse.
@rem VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

@echo off
schtasks /Delete /TN AcHttpVerify /F >nul 2>&1
del /f /q C:\Users\Public\guest-http-verify.log 2>nul
del /f /q C:\Users\Public\guest-http-verify-task.log 2>nul
del /f /q C:\Users\Public\guest-status.json 2>nul
