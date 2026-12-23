@rem Copyright VOLQUBIT Inc.
@rem For educational use only. Do not misuse.
@rem VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

@echo off
powershell.exe -NoProfile -Command "$d=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard; [pscustomobject]@{VBS=$d.VirtualizationBasedSecurityStatus;HVCI=($d.SecurityServicesRunning -contains 2);DSE=$d.CodeIntegrityPolicyEnforcementStatus} | ConvertTo-Json -Compress" > C:\Users\Public\guest-status.json
netsh winhttp set proxy 10.0.2.2:19080 > C:\Users\Public\guest-proxy.log 2>&1
"C:\Users\Public\acdemo-current\acra.exe" verify http://100.110.5.125:18080 company-pc ^
  > C:\Users\Public\guest-http-verify.log 2>&1
set "ACRA_EXIT=%ERRORLEVEL%"
netsh winhttp reset proxy >> C:\Users\Public\guest-proxy.log 2>&1
echo EXIT=%ACRA_EXIT% >> C:\Users\Public\guest-http-verify.log
