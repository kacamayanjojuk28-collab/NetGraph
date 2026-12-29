@echo off
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Baslat.ps1" %*
if errorlevel 1 (
  echo.
  echo NetGraph baslatilamadi veya durdu. Hata mesaji yukarida.
  pause
)
