@echo off
setlocal
set "VARIANT="
for %%A in (%*) do (
  if /I "%%~A"=="-BYOVD" set "VARIANT=BYOVD"
  if /I "%%~A"=="-testsigning" set "VARIANT=testsigning"
  if /I "%%~A"=="-testsigning-cer" set "VARIANT=testsigning-cer"
)
if not defined VARIANT (
  echo Usage: build.bat -BYOVD ^| -testsigning ^| -testsigning-cer
  exit /b 2
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build.ps1" -Variant %VARIANT%
exit /b %ERRORLEVEL%
