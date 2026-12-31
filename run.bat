@echo off
rem Avvia CyberDash su Windows con un solo comando: e' l'equivalente di run.sh (aggiornarli insieme).
rem Opzioni: run.bat --help. I dati in data\ non vengono toccati.
rem Testi senza lettere accentate e fine riga CRLF (vedi .gitattributes): cmd puo' sbagliare con UTF-8 e con i fine riga Unix.
setlocal EnableExtensions DisableDelayedExpansion

set "OUT=%TEMP%\cyberdash-%RANDOM%%RANDOM%.txt"
set "RC=0"
for %%v in (MSG PAUSA MANCANTI INDIRIZZO MODELLO NO_ADMIN NO_CVE NO_RETI NO_MODELLO DA_FARE) do set "%%v="

rem Con il doppio clic la finestra si chiuderebbe subito: alla fine si aspetta un tasto.
setlocal EnableDelayedExpansion
set "RIGA=!cmdcmdline:"=!"
if /i not "!RIGA:%~nx0=!"=="!RIGA!" (endlocal & set "PAUSA=1") else endlocal

pushd "%~dp0" || (echo [X] Non riesco ad aprire la cartella di CyberDash. & exit /b 1)

if not "%~2"=="" set "MSG=Si puo' usare una sola opzione alla volta (vedi run.bat --help)" & goto fail
if "%~1"=="" goto docker
if "%~1"=="--rete-docker" goto docker
if "%~1"=="--rete-host" set "MSG=La rete del PC e' disponibile solo su Linux: con Docker Desktop gli scanner usano la rete di Docker. Avvia run.bat senza opzioni." & goto fail
if "%~1"=="-h" goto aiuto
if "%~1"=="--help" goto aiuto
if "%~1"=="/?" goto aiuto
set "MSG=Opzione sconosciuta: %~1 (vedi run.bat --help)"
goto fail

:aiuto
echo Avvia CyberDash con un solo comando: prima installazione, riavvio o aggiornamento dopo "git pull".
echo   run.bat                 costruisce cio' che e' cambiato, avvia tutto e dice cosa resta da configurare
echo   run.bat --rete-docker   uguale: su Windows gli scanner usano sempre la rete di Docker
echo I dati in data\ non vengono toccati.
goto fine

rem ------------- Docker -------------
:docker
where docker >nul 2>&1
if errorlevel 1 set "MSG=Docker non e' installato: https://docs.docker.com/desktop/setup/install/windows-install/" & goto fail
docker compose version >nul 2>&1
if errorlevel 1 set "MSG=Manca il plugin Docker Compose: aggiorna Docker Desktop." & goto fail
docker info --format "{{.OSType}}" >"%OUT%" 2>&1
if not errorlevel 1 goto docker_attivo
findstr /i /c:"denied" /c:"accesso negato" "%OUT%" >nul
if not errorlevel 1 set "MSG=Il tuo utente non puo' usare Docker: fallo aggiungere al gruppo docker-users da un amministratore, poi esci e rientra in Windows." & goto fail
set "MSG=Docker non e' in esecuzione: apri Docker Desktop, aspetta che sia pronto e riprova."
goto fail

:docker_attivo
findstr /b /i /c:"windows" "%OUT%" >nul
if not errorlevel 1 set "MSG=Docker Desktop usa i container Windows: dal menu della sua icona scegli Switch to Linux containers e riprova." & goto fail

docker compose config --images >nul
if errorlevel 1 set "MSG=Configurazione non valida: controlla il file .env." & goto fail

rem ------------- avvio -------------
echo(
echo ==^> Preparo i componenti (la prima volta servono alcuni minuti)
docker compose build
if not errorlevel 1 goto avvio
docker compose config --images >"%OUT%"
for /f "usebackq delims=" %%i in ("%OUT%") do docker image inspect "%%i" >nul 2>&1 || set "MANCANTI=1"
if defined MANCANTI set "MSG=Preparazione non riuscita: leggi l'errore qui sopra e controlla Internet e lo spazio su disco." & goto fail
echo(
echo [!] Preparazione non riuscita (errore qui sopra): avvio la versione gia' presente, senza eventuali aggiornamenti.

:avvio
echo(
echo ==^> Avvio i servizi e aspetto che siano pronti
docker compose up -d --no-build --wait --wait-timeout 300
if not errorlevel 1 goto pronto
docker compose ps -a
rem cmd non sa mostrare e salvare insieme l'output: per riconoscere l'errore si riprova con i soli servizi
rem che usano la porta e la sottorete configurabili, senza aspettare gli altri.
docker compose up -d --no-build --no-deps scanner-nmap dashboard >"%OUT%" 2>&1
findstr /i /c:"port is already allocated" /c:"address already in use" /c:"ports are not available" "%OUT%" >nul
if not errorlevel 1 set "MSG=La porta della dashboard e' occupata o riservata da Windows: chiudi il programma che la usa o scrivi DASHBOARD_PORT=3001 nel file .env, poi riprova." & goto fail
findstr /i /c:"Pool overlaps" "%OUT%" >nul
if not errorlevel 1 set "MSG=La rete degli scanner coincide con un'altra: scrivi per esempio SCAN_SUBNET=172.30.88.0/24 nel file .env, poi riprova." & goto fail
set "MSG=Avvio non riuscito. Per i dettagli: docker compose logs --tail 50 backend dashboard ollama"
goto fail

rem ------------- cosa manca -------------
:pronto
docker compose port dashboard 3000 >"%OUT%" 2>nul
for /f "usebackq delims=" %%a in ("%OUT%") do set "INDIRIZZO=%%a"
if not defined INDIRIZZO set "INDIRIZZO=127.0.0.1:3000"
echo(
echo ==^> CyberDash e' pronto: http://%INDIRIZZO%

docker compose exec -T backend python -c "from sqlmodel import Session, select; from app import models; from app.cve.db import cve_count, cve_engine; from app.db import engine; s = Session(engine); c = s.get(models.Settings, 1); print('MODELLO', c.ollama_model); print('NO_ADMIN' if s.exec(select(models.User.id).limit(1)).first() is None else ''); print('NO_CVE' if cve_count(cve_engine) == 0 else ''); print('' if c.target_subnets else 'NO_RETI')" >"%OUT%" 2>nul <nul
for /f "usebackq tokens=1,2" %%a in ("%OUT%") do (
  if "%%a"=="MODELLO" set "MODELLO=%%b"
  if "%%a"=="NO_ADMIN" set "NO_ADMIN=1" & set "DA_FARE=1"
  if "%%a"=="NO_CVE" set "NO_CVE=1" & set "DA_FARE=1"
  if "%%a"=="NO_RETI" set "NO_RETI=1" & set "DA_FARE=1"
)
if not defined MODELLO goto elenco
docker compose exec -T ollama ollama show "%MODELLO%" >nul 2>&1 <nul
if errorlevel 1 set "NO_MODELLO=1" & set "DA_FARE=1"

:elenco
if defined DA_FARE echo Resta da fare, dalla dashboard:
if defined NO_ADMIN echo - crea l'amministratore: la pagina lo chiede alla prima apertura
if defined NO_CVE echo - scarica le vulnerabilita' note: Impostazioni ^> Vulnerabilita' note
if defined NO_RETI echo - autorizza la tua rete: Impostazioni ^> Sottoreti autorizzate
if defined NO_MODELLO echo - scarica il modello %MODELLO% (o un altro): Impostazioni ^> Modello linguistico locale
echo Per fermarlo: docker compose stop
goto fine

:fail
set "RC=1"
>&2 echo(
>&2 echo [X] %MSG%

:fine
popd
if exist "%OUT%" del "%OUT%"
if defined PAUSA pause
exit /b %RC%
