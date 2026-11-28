@echo off
rem Set the console to UTF-8.
chcp 65001 >nul 2>&1
rem FORGE daemon launcher (Windows)
rem
rem Usage:
rem   start.bat                  Run in the foreground (Ctrl-C stops it)
rem   start.bat -addr :9000      Pass additional arguments through to forge
rem
rem Runs forge.exe and restarts it after abnormal exits.
rem
rem   0      Normal user stop  -> end loop
rem   other  Abnormal exit     -> restart with backoff (1, 2, 4 ... max 60 seconds)
rem

setlocal enabledelayedexpansion
cd /d "%~dp0"

set "BIN=forge.exe"
if not exist "%BIN%" (
	rem build.ps1 writes dist\<arch>\forge.exe; fall back to it.
	set "ARCH=%FORGE_GOARCH%"
	if not defined ARCH (
		for /f "delims=" %%i in ('go env GOARCH 2^>nul') do if not defined ARCH set "ARCH=%%i"
	)
	if not defined ARCH set "ARCH=amd64"
	set "BIN=dist\!ARCH!\forge.exe"
)
if not exist "%BIN%" (
	echo [forge] executable not found: %BIN% 1>&2
	exit /b 1
)

set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
	echo [forge] stopped normally
	exit /b 0
)


echo [forge] abnormal exit ^(code=!code!^), restarting in !delay!s 1>&2
rem timeout fails in redirected consoles; ping provides N seconds with N+1 requests.
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
