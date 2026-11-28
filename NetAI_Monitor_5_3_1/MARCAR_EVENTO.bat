@echo off
chcp 65001 >nul
set "PASTA=%USERPROFILE%\NetAI_Monitor_Deteccao"
if not exist "%PASTA%" mkdir "%PASTA%"
set "ARQ=%PASTA%\eventos_coleta.txt"
echo Registro de eventos da coleta. Arquivo: %ARQ%
echo Digite o evento ANTES de agir e aperte Enter NO MOMENTO da acao.
echo Exemplos: INICIO COLETA / DESLIGUEI WIFI / RELIGUEI WIFI / FIM COLETA
echo.
:loop
set "ev="
set /p "ev=Evento: "
if "%ev%"=="" goto loop
>>"%ARQ%" echo %date% %time% ^| %ev%
echo    registrado: %date% %time% ^| %ev%
goto loop
