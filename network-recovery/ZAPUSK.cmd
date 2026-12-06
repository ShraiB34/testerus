@echo off
chcp 65001 >nul
title Diagnostika seti
cd /d "%~dp0"

echo.
echo   ================================================
echo    DIAGNOSTIKA SETI - ZAPUSK
echo   ================================================
echo.
echo   Papka: %CD%
echo.

if not exist "%~dp0ZAPUSK.ps1" (
    echo   [OSHIBKA] Ryadom net faila ZAPUSK.ps1
    echo.
    echo   Nuzhno skachat DVA faila v odnu papku:
    echo      1^) ZAPUSK.cmd
    echo      2^) ZAPUSK.ps1
    echo.
    echo   Oni dolzhny lezhat vmeste, v odnoy papke.
    echo.
    pause
    exit /b 1
)

echo   Zapuskayu... Eto 1-2 minuty. Ne zakryvayte okno.
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0ZAPUSK.ps1"
set ERR=%ERRORLEVEL%

echo.
echo   ================================================
if not "%ERR%"=="0" echo   Zaversheno s oshibkoy. Kod: %ERR%
if "%ERR%"=="0"  echo   Gotovo. Otchet na rabochem stole: otchet-diagnostika.txt
echo   ================================================
echo.
pause
exit /b %ERR%
