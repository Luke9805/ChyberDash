#!/bin/sh
# Scanner Nikto di CyberDash.
#
# Con argomenti si comporta come nikto.pl (uso manuale, come prima):
#   docker compose run --rm scanner-nikto -h lab-nginx -p 80 -Format xml -output /data/scans/nikto/test.xml
#
# Senza argomenti è un servizio sempre attivo che esegue SOLO le scansioni richieste
# dal backend in /data/jobs/nikto/<id>.json ({"host": "...", "port": 8080, "ssl": false}).
# Il backend le crea solo per i servizi web nuovi o modificati (RS-1.4): Nikto è invasivo
# e non deve mai girare sull'intera rete.
#
# -ssl / -nossl è sempre esplicito: senza, Nikto 2.1.6 può scambiare una porta HTTP
# per HTTPS e produrre falsi positivi (verificato sul laboratorio).
#
# Avanzamento e blocco (dashboard, "Scansioni in corso"): il job attivo è nel campo "scan" di
# /data/status/nikto.json, la percentuale in nikto-progress.log (-Display P). Per bloccarlo il
# backend crea /data/jobs/nikto/<id>.cancel: l'incident prosegue senza i rilievi di Nikto.
set -u

if [ "$#" -gt 0 ]; then
  exec nikto.pl "$@"
fi

DATA=${DATA_DIR:-/data}
JOBS="$DATA/jobs/nikto"
OUT="$DATA/scans/nikto"
STATUS="$DATA/status"
POLL=${POLL_SECONDS:-5}
MAXTIME=${NIKTO_MAXTIME:-300}
# Nikto fa una richiesta alla volta: con tutte le categorie sono circa 7.400, cioè 20 minuti su un dispositivo
# lento. "x..." esclude le prove su vecchie applicazioni PHP/CGI (inclusione remota, XSS, SQL injection, comandi...):
# ne restano circa 3.600, su file esposti, configurazione, informazioni, accessi e console. "tutte" non esclude nulla.
TUNING=${NIKTO_TUNING:-x0456789cd}
case "$TUNING" in *[!0-9a-ex]*) TUNING="" ;; esac # anche "tutte"
REQUEST_TIMEOUT=4 # secondi per richiesta (default di Nikto: 10): su una LAN chi non risponde in 4 s non risponde

mkdir -p "$JOBS/done" "$JOBS/failed" "$JOBS/cancelled" "$OUT" "$STATUS"

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [nikto] $*"; }

# Ripresa dopo un riavvio (RNF-6): un job rimasto "in corso" quando il container è stato fermato
# torna in coda, e si buttano gli output temporanei lasciati a metà.
recover() {
  for running in "$JOBS"/*.running; do
    [ -e "$running" ] || break
    id=$(basename "$running" .running)
    if [ -e "$JOBS/$id.cancel" ]; then
      mv "$running" "$JOBS/cancelled/$id.json" && log "job $id bloccato prima del riavvio: non riparte"
    else
      mv "$running" "$JOBS/$id.json" && log "job $id rimesso in coda dopo un riavvio"
    fi
  done
  rm -f "$OUT"/.*.tmp "$JOBS"/*.cancel
}

# docker stop manda SIGTERM al PID 1: si esce subito invece di aspettare i 10 s del SIGKILL.
# Comandi lunghi e attese girano in background con "wait", che il segnale interrompe.
# L'heartbeat torna "in attesa": la dashboard non deve mostrare una scansione che non gira più.
trap 'log "arresto richiesto"; heartbeat "in attesa"; exit 0' TERM INT

# $1 stato, $2 (facoltativo) scansione attiva in JSON
heartbeat() {
  printf '{"state":"%s","updated":%s,"scan":%s}\n' "$1" "$(date +%s)" "${2:-null}" >"$STATUS/.nikto.json.tmp" &&
    mv "$STATUS/.nikto.json.tmp" "$STATUS/nikto.json"
}

valid_host() {
  case "$1" in '' | -*) return 1 ;; esac
  printf '%s' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.:_-]*$'
}

valid_port() {
  case "$1" in '' | *[!0-9]*) return 1 ;; esac
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

# Termina il processo $1 appena compare il file $2. Gira in background accanto alla scansione.
watch_cancel() {
  while kill -0 "$1" 2>/dev/null; do
    if [ -e "$2" ]; then
      kill "$1" 2>/dev/null
      return
    fi
    sleep 1
  done
}

# Restituisce 0 se completato, 1 se fallito o rifiutato, 2 se bloccato dall'utente.
run_job() {
  id=$1
  running=$2
  host=$(jq -r '.host // empty' "$running" 2>/dev/null)
  port=$(jq -r '.port // empty' "$running" 2>/dev/null)
  ssl=$(jq -r '.ssl // false' "$running" 2>/dev/null)
  if ! valid_host "$host" || ! valid_port "$port"; then
    log "job $id rifiutato: host o porta non validi"
    return 1
  fi
  [ "$ssl" = "true" ] && ssl_flag="-ssl" || ssl_flag="-nossl"

  tmp="$OUT/.$id.xml.tmp"
  cancel="$JOBS/$id.cancel"
  : >"$STATUS/nikto-progress.log" # prima dell'heartbeat: il backend non deve leggere l'avanzamento del job precedente
  heartbeat "scansione $host:$port" "$(jq -cn --arg id "$id" --arg target "$host:$port" --argjson started "$(date +%s)" \
    '{id: $id, kind: "nikto", target: $target, started: $started}')"
  log "job $id: $host:$port ($ssl_flag)"
  nikto.pl -h "$host" -p "$port" "$ssl_flag" -maxtime "${MAXTIME}s" -timeout "$REQUEST_TIMEOUT" ${TUNING:+-Tuning "$TUNING"} -nointeractive -Display P \
    -Format xml -output "$tmp" </dev/null >"$STATUS/nikto-progress.log" 2>"$STATUS/nikto-last-error.log" &
  scan_pid=$!
  watch_cancel "$scan_pid" "$cancel" &
  watch_pid=$!
  wait "$scan_pid"
  kill "$watch_pid" 2>/dev/null
  # Il codice di uscita di Nikto non è affidabile: conta che l'XML sia completo.
  if grep -q '</niktoscan>' "$tmp" 2>/dev/null; then
    rm -f "$cancel" # richiesta arrivata a scansione già finita
    mv "$tmp" "$OUT/$id.xml"
    return 0
  fi
  rm -f "$tmp"
  if [ -e "$cancel" ]; then
    rm -f "$cancel"
    return 2
  fi
  return 1
}

recover
heartbeat "in attesa"
log "avviato: job in $JOBS"
while :; do
  for job in "$JOBS"/*.json; do
    [ -e "$job" ] || break
    id=$(basename "$job" .json)
    case "$id" in *[!A-Za-z0-9_-]*) mv "$job" "$JOBS/failed/"; continue ;; esac
    running="$JOBS/$id.running"
    mv "$job" "$running" 2>/dev/null || continue
    run_job "$id" "$running"
    case $? in
      0)
        mv "$running" "$JOBS/done/$id.json"
        log "job $id completato"
        ;;
      2)
        mv "$running" "$JOBS/cancelled/$id.json"
        log "job $id bloccato dalla dashboard"
        ;;
      *)
        mv "$running" "$JOBS/failed/$id.json"
        log "job $id fallito"
        ;;
    esac
    heartbeat "in attesa"
  done
  rm -f "$JOBS"/*.cancel # nessuna scansione attiva: eventuali richieste sono arrivate troppo tardi
  heartbeat "in attesa"
  sleep "$POLL" &
  wait $!
done
