@echo off
setlocal EnableExtensions
title TriageLens One-Click Launcher

set "LLAMA_DIR=D:\AI\llama"
set "MODEL_DIR=D:\AI"
set "MODEL_HOST=192.168.227.1"
set "MODEL_PORT=8080"
set "KALI_USER=kali"
set "KALI_PROJECT=/home/kali/csp-triage"

if not exist "%LLAMA_DIR%\llama-server.exe" (
    echo [ERROR] llama-server.exe not found in "%LLAMA_DIR%"
    goto :failed
)

echo ====================================================
echo TriageLens one-click startup
echo ====================================================
echo This starts llama.cpp on Windows and the dashboard in Kali.
echo Kali must have SSH enabled and your SSH key authorized.
echo The dashboard will be tunneled to this PC on 127.0.0.1:8000.
echo.

set /p "KALI_USER=Kali SSH username [kali]: "
if not defined KALI_USER set "KALI_USER=kali"
set /p "KALI_HOST=Kali VM host-only IPv4 address: "
if not defined KALI_HOST goto :missing_host
set /p "KALI_PROJECT=Project folder on Kali [/home/kali/csp-triage]: "
if not defined KALI_PROJECT set "KALI_PROJECT=/home/kali/csp-triage"
set /p "MODEL_HOST=Windows host-only IPv4 address [192.168.227.1]: "
if not defined MODEL_HOST set "MODEL_HOST=192.168.227.1"

powershell -NoProfile -Command "$ErrorActionPreference='Stop'; try { foreach($name in 'KALI_HOST','MODEL_HOST') { $ip=[System.Net.IPAddress]::Parse([Environment]::GetEnvironmentVariable($name)); if($ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { exit 1 }; $b=$ip.GetAddressBytes(); $private=($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168); if(-not $private) { exit 1 } }; if($env:KALI_USER -notmatch '^[A-Za-z0-9_.-]+$' -or $env:KALI_PROJECT -notmatch '^/[A-Za-z0-9._/-]+$') { exit 1 }; if(-not (Get-NetIPAddress -IPAddress $env:MODEL_HOST -ErrorAction SilentlyContinue)) { exit 1 }; exit 0 } catch { exit 1 }"
if errorlevel 1 (
    echo [ERROR] Check the Kali username/path and use private IPv4 addresses.
    echo The Windows model address must be assigned to a host-only adapter.
    goto :failed
)

choice /C YN /M "Confirm Windows Firewall restricts TCP 8080 to Kali and this is a host-only network"
if errorlevel 2 goto :cancelled

where.exe ssh >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Windows OpenSSH client was not found. Enable the OpenSSH Client optional feature.
    goto :failed
)

ssh -o BatchMode=yes -o ConnectTimeout=8 "%KALI_USER%@%KALI_HOST%" "test -x %KALI_PROJECT%/.venv/bin/python"
if errorlevel 1 (
    echo [ERROR] Could not connect to Kali with your SSH key, or the project/venv path is wrong.
    echo Test manually: ssh %KALI_USER%@%KALI_HOST%
    goto :failed
)

powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue) { exit 1 }"
if not errorlevel 1 goto :port_free
echo [ERROR] Local port 8000 is already in use. Stop that service and try again.
goto :failed

:port_free
set "MODEL="
for %%F in ("%MODEL_DIR%\*.gguf") do if exist "%%~fF" if not defined MODEL set "MODEL=%%~fF"
if not defined MODEL (
    echo [ERROR] No .gguf model found in "%MODEL_DIR%"
    goto :failed
)

echo.
echo Model:     %MODEL%
echo Model API: http://%MODEL_HOST%:%MODEL_PORT%
echo Kali:      %KALI_USER%@%KALI_HOST%:%KALI_PROJECT%
echo.

powershell -NoProfile -Command "try { $null=Invoke-RestMethod -Uri ('http://' + $env:MODEL_HOST + ':' + $env:MODEL_PORT + '/v1/models') -TimeoutSec 3; exit 0 } catch { exit 1 }"
if not errorlevel 1 (
    echo Reusing the model server already running.
    goto :model_ready
)

echo Starting llama.cpp. Its server log will appear in a separate window.
start "TriageLens Model - llama.cpp" /D "%LLAMA_DIR%" "%LLAMA_DIR%\llama-server.exe" -m "%MODEL%" -ngl 99 -c 8192 -np 1 --port %MODEL_PORT% --host %MODEL_HOST% --jinja --reasoning-budget 0 --alias qwen3.5-9b

:wait_model
powershell -NoProfile -Command "$deadline=(Get-Date).AddSeconds(240); do { try { $null=Invoke-RestMethod -Uri ('http://' + $env:MODEL_HOST + ':' + $env:MODEL_PORT + '/v1/models') -TimeoutSec 2; exit 0 } catch { Start-Sleep -Seconds 2 } } while ((Get-Date) -lt $deadline); exit 1"
if errorlevel 1 (
    echo [ERROR] llama.cpp did not become ready within 4 minutes.
    echo Check the model server window and GPU memory.
    goto :failed
)

:model_ready
echo Starting the Kali dashboard through an SSH tunnel...
start "TriageLens Dashboard - Kali" ssh -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -L 127.0.0.1:8000:127.0.0.1:8000 "%KALI_USER%@%KALI_HOST%" "cd %KALI_PROJECT% && export TRIAGE_LLM_API=openai TRIAGE_LLM_URL=http://%MODEL_HOST%:%MODEL_PORT% TRIAGE_LLM_HOSTONLY=%MODEL_HOST% TRIAGE_MODEL=qwen3.5-9b TRIAGE_THINK=off TRIAGE_NUM_CTX=8192 && exec .venv/bin/python -m triage.web serve"

powershell -NoProfile -Command "$deadline=(Get-Date).AddSeconds(90); do { try { $r=Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8000/login' -TimeoutSec 2; if($r.StatusCode -eq 200) { exit 0 } } catch { Start-Sleep -Seconds 2 } } while ((Get-Date) -lt $deadline); exit 1"
if errorlevel 1 (
    echo [ERROR] Dashboard did not respond. Check the Kali dashboard window.
    echo If no admin exists, create one with: python -m triage.web add-user YOUR_NAME --admin
    goto :failed
)

echo.
echo TriageLens is ready: http://127.0.0.1:8000
echo Close the Kali SSH window to stop the dashboard.
echo Stop llama.cpp with Ctrl+C in its server window.
start "" "http://127.0.0.1:8000"
pause
exit /b 0

:missing_host
echo [ERROR] Enter the Kali VM's private host-only IPv4 address.
goto :failed

:cancelled
echo Startup cancelled.
exit /b 1

:failed
pause
exit /b 1
