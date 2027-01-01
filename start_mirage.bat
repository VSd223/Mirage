@echo off
cd /d "%~dp0"

if not "%~1"=="" (
    set "PROF=%~1"
    goto :run
)

echo ==========================================
echo   MIRAGE v1 - Select Profile
echo ==========================================
echo   1. turbo    - Phantom-UDP + Happy Eyeballs
echo   2. xhttp    - Yandex Translate GET+POST
echo   3. video    - Video Stream strm.yandex.ru
echo   4. download - File Download mirror.yandex.ru
echo   5. voip     - VoIP Call RTP/SRTP calls.vk.com
echo   6. stealth  - Mirror-TLS
echo   7. mobile   - Mobile UDP
echo   8. direct   - ByeDPI Direct (No VPS, Direct Ping)
echo ==========================================
set "CHOICE="
set /p "CHOICE=Enter number 1-8 [default 1]: "

set "PROF=turbo"
if "%CHOICE%"=="1" set "PROF=turbo"
if "%CHOICE%"=="2" set "PROF=xhttp"
if "%CHOICE%"=="3" set "PROF=video"
if "%CHOICE%"=="4" set "PROF=download"
if "%CHOICE%"=="5" set "PROF=voip"
if "%CHOICE%"=="6" set "PROF=stealth"
if "%CHOICE%"=="7" set "PROF=mobile"
if "%CHOICE%"=="8" set "PROF=direct"

:run
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start_mirage.ps1" -Profile %PROF% -SystemProxy
pause
