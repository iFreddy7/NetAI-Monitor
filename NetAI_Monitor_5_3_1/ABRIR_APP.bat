@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\pythonw.exe" (
 start "" ".venv\Scripts\pythonw.exe" iniciar_app.py
) else (
 echo Execute PREPARAR_WINDOWS.bat uma vez antes de abrir.
 pause
)
