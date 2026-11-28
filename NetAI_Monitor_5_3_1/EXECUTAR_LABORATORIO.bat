@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" goto erro
.venv\Scripts\python.exe experimento_local.py
if errorlevel 1 goto erro
echo Ensaio concluido. A pasta das evidencias aparece acima.
pause
exit /b 0
:erro
echo Falha. Execute PREPARAR_WINDOWS.bat e guarde a mensagem de erro.
pause
exit /b 1
