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
set -u

if [ "$#" -gt 0 ]; then
  exec nikto.pl "$@"
fi

DATA=${DATA_DIR:-/data}
JOBS="$DATA/jobs/nikto"
OUT="$DATA/scans/nikto"
STATUS="$DATA/status"
POLL=${POLL_SECONDS:-5}
MAXTIME=${NIKTO_MAXTIME:-600}

mkdir -p "$JOBS/done" "$JOBS/failed" "$OUT" "$STATUS"

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [nikto] $*"; }

# Ripresa dopo un riavvio (RNF-6): un job rimasto "in corso" quando il container è stato fermato
# torna in coda, e si buttano gli output temporanei lasciati a metà.
recover() {
  for running in "$JOBS"/*.running; do
    [ -e "$running" ] || break
    mv "$running" "${running%.running}.json" && log "job $(basename "$running" .running) rimesso in coda dopo un riavvio"
  done
  rm -f "$OUT"/.*.tmp
}

# docker stop manda SIGTERM al PID 1: si esce subito invece di aspettare i 10 s del SIGKILL.
# Comandi lunghi e attese girano in background con "wait", che il segnale interrompe.
trap 'log "arresto richiesto"; exit 0' TERM INT

heartbeat() {
  printf '{"state":"%s","updated":%s}\n' "$1" "$(date +%s)" >"$STATUS/.nikto.json.tmp" &&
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
  heartbeat "scansione $host:$port"
  log "job $id: $host:$port ($ssl_flag)"
  nikto.pl -h "$host" -p "$port" "$ssl_flag" -maxtime "${MAXTIME}s" -nointeractive \
    -Format xml -output "$tmp" >/dev/null 2>"$STATUS/nikto-last-error.log" &
  wait $!
  # Il codice di uscita di Nikto non è affidabile: conta che l'XML sia completo.
  if grep -q '</niktoscan>' "$tmp" 2>/dev/null; then
    mv "$tmp" "$OUT/$id.xml"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

recover
log "avviato: job in $JOBS"
while :; do
  for job in "$JOBS"/*.json; do
    [ -e "$job" ] || break
    id=$(basename "$job" .json)
    case "$id" in *[!A-Za-z0-9_-]*) mv "$job" "$JOBS/failed/"; continue ;; esac
    running="$JOBS/$id.running"
    mv "$job" "$running" 2>/dev/null || continue
    if run_job "$id" "$running"; then
      mv "$running" "$JOBS/done/$id.json"
      log "job $id completato"
    else
      mv "$running" "$JOBS/failed/$id.json"
      log "job $id fallito"
    fi
  done
  heartbeat "in attesa"
  sleep "$POLL" &
  wait $!
done
