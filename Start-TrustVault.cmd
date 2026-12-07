@echo off
cd /d "%~dp0"
where python >nul 2>&1
if errorlevel 1 (
  echo Install Python 3.10 or newer and add it to PATH.
  pause
  exit /b 1
)
python -c "import documents; raise SystemExit(not documents.pdf_available())" >nul 2>&1
if errorlevel 1 (
  python -m pip install -r requirements.txt
  if errorlevel 1 (
    python -c "import PIL" >nul 2>&1
    if errorlevel 1 (
      pause
      exit /b 1
    )
    echo PDF support is unavailable. TXT, PNG and JPEG are still enabled.
  )
)
echo Open http://127.0.0.1:8000 in Chrome.
python run.py
pause

