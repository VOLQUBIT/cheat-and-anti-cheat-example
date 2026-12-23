@rem Copyright VOLQUBIT Inc.
@rem For educational use only. Do not misuse.
@rem VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

@echo off
powershell.exe -NoProfile -Command "$d=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard; [pscustomobject]@{VBS=$d.VirtualizationBasedSecurityStatus;HVCI=($d.SecurityServicesRunning -contains 2);DSE=$d.CodeIntegrityPolicyEnforcementStatus} | ConvertTo-Json -Compress | Set-Content C:\Users\Public\guest-status.json -Encoding ASCII"
