@echo off
set "PYTHONUTF8=1"
cd /d "%~dp0"
echo Este teste abre a interface e mede TCP/443 em 1.1.1.1 e 1.0.0.1.
echo Nao altera firewall, adaptadores ou DNS. Aguarde aproximadamente 1 a 3 minutos.
if exist ".venv\Scripts\python.exe" goto venv
py -3.12 --version >nul 2>&1
if errorlevel 1 goto sem_python
py -3.12 diagnostico_windows.py
goto fim
:venv
.venv\Scripts\python.exe diagnostico_windows.py
goto fim
:sem_python
if not exist "%USERPROFILE%\NetAI_Monitor_Deteccao\Diagnosticos" mkdir "%USERPROFILE%\NetAI_Monitor_Deteccao\Diagnosticos"
(
 echo Python 3.12 nao encontrado. Testes Windows NAO EXECUTADOS.
 echo Instale Python 3.12 de 64 bits pelo site oficial e execute PREPARAR_WINDOWS.bat.
 echo Sistema informado pelo Windows:
 ver
) > "%USERPROFILE%\NetAI_Monitor_Deteccao\Diagnosticos\ERRO_PREPARACAO.txt"
notepad "%USERPROFILE%\NetAI_Monitor_Deteccao\Diagnosticos\ERRO_PREPARACAO.txt"
:fim
pause
