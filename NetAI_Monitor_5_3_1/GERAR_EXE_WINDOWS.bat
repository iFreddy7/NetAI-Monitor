@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" goto erro
.venv\Scripts\python.exe -m pip install pyinstaller
if errorlevel 1 goto erro
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onedir --windowed --name NetAI_Monitor iniciar_app.py
if errorlevel 1 goto erro
echo Aplicativo em dist\NetAI_Monitor\NetAI_Monitor.exe.
echo Distribua a pasta inteira NetAI_Monitor, nao apenas o exe.
pause
exit /b 0
:erro
echo Falha. Execute PREPARAR_WINDOWS.bat e confira as mensagens.
pause
exit /b 1
