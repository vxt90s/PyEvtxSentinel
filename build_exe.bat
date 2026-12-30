@echo off
setlocal
echo [*] Installing build dependencies (PyInstaller, PyYAML, python-evtx)...
python -m pip install --upgrade pip pyinstaller PyYAML python-evtx

echo [*] Building standalone PyEvtxSentinel.exe...
python -m PyInstaller ^
  --noconfirm ^
  --clean ^
  --onefile ^
  --windowed ^
  --name "PyEvtxSentinel" ^
  --icon "assets\logo.ico" ^
  --add-data "assets;assets" ^
  --add-data "rules;rules" ^
  --hidden-import "yaml" ^
  --hidden-import "Evtx" ^
  --hidden-import "Evtx.Evtx" ^
  gui.py

if %errorlevel% neq 0 (
    echo [-] Build failed!
    pause
    exit /b 1
)

echo.
echo [+] Build complete! Standalone executable is ready at:
echo     dist\PyEvtxSentinel.exe
echo.
pause
