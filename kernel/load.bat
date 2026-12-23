@rem Copyright VOLQUBIT Inc.
@rem For educational use only. Do not misuse.
@rem VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

@echo off
sc.exe create acdemo type= kernel start= demand binPath= "%~dp0..\bin\acdrv.sys"
sc.exe start acdemo
