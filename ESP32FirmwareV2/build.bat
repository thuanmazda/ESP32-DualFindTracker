@echo off
setlocal

set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=esp32"

set "VALID_TARGET="
for %%T in (esp32 esp32c2 esp32c3 esp32c6 esp32h2 esp32s3) do (
    if /i "%TARGET%"=="%%T" set "VALID_TARGET=1"
)
if not defined VALID_TARGET (
    echo ERROR: Unsupported target "%TARGET%". Supported targets: esp32, esp32c2, esp32c3, esp32c6, esp32h2, esp32s3.
    exit /b 1
)

set "ACTION=%~2"
if "%ACTION%"=="" set "ACTION=build"

set "PORT=%~3"
if "%IDF_PATH%"=="" set "IDF_PATH=C:\esp\v5.2.7\esp-idf"

if not exist "%IDF_PATH%\export.bat" (
    echo ERROR: "%IDF_PATH%\export.bat" not found. Set IDF_PATH and retry.
    exit /b 1
)

pushd "%~dp0"
call "%IDF_PATH%\export.bat" || goto :fail

set "PORT_ARG="
if not "%PORT%"=="" set "PORT_ARG=-p %PORT%"

if /i "%ACTION%"=="monitor" (
    idf.py %PORT_ARG% monitor || goto :fail
    goto :ok
)

idf.py set-target %TARGET% || goto :fail
idf.py build || goto :fail

if /i "%ACTION%"=="flash" (
    idf.py %PORT_ARG% flash || goto :fail
) else if /i "%ACTION%"=="flash-monitor" (
    idf.py %PORT_ARG% flash monitor || goto :fail
) else if /i not "%ACTION%"=="build" (
    echo ERROR: Unknown action "%ACTION%". Use build, flash, monitor, or flash-monitor.
    goto :fail
)

:ok
popd
exit /b 0

:fail
popd
exit /b 1
