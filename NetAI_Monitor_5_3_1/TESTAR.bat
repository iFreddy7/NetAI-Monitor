@echo off
set "PYTHONUTF8=1"
cd /d "%~dp0"
.venv\Scripts\python.exe -m unittest discover -s tests -v
pause
