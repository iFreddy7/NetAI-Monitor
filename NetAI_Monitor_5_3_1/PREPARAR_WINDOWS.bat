@echo off
cd /d "%~dp0"
py -3.12 -m venv .venv
if errorlevel 1 goto erro
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto erro
echo Pronto. Use ABRIR_APP.bat ou GERAR_EXE_WINDOWS.bat.
pause
exit /b 0
:erro
echo Falha. Instale Python 3.12 de 64 bits pelo site oficial. Confira sua conexao.
pause
exit /b 1
