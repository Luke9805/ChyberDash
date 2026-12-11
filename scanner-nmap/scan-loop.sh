#!/bin/sh
# Scanner Nmap di CyberDash.
#
# Con argomenti si comporta come il comando nmap (uso manuale, come prima):
#   docker compose run --rm scanner-nmap -sV -oX /data/scans/incoming/test.xml lab-nginx
#
# Senza argomenti è un servizio sempre attivo (RS-1.1):
#   - scansione periodica delle sottoreti in /data/config/scan.json (scritto dal backend);
#   - scansioni manuali richieste dalla dashboard tramite /data/jobs/nmap/<id>.json.
# Gli XML vengono scritti in /data/scans/incoming/ con un file temporaneo nascosto
# e poi rinominati: il backend non legge mai un file a metà.
#
# Sicurezza: dai file arrivano solo bersagli (validati) e il NOME del profilo.
# Le opzioni di Nmap sono fisse qui sotto: non si possono iniettare --script, -oN, -iL...
set -u

if [ "$#" -gt 0 ]; then
  exec nmap "$@"
fi

DATA=${DATA_DIR:-/data}
CONFIG="$DATA/config/scan.json"
JOBS="$DATA/jobs/nmap"
OUT="$DATA/scans/incoming"
STATUS="$DATA/status"
POLL=${POLL_SECONDS:-5}

mkdir -p "$JOBS/done" "$JOBS/failed" "$OUT" "$STATUS"

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [nmap] $*"; }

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

# Profilo → opzioni fisse.
flags_for() {
  case "$1" in
    rapida) echo "-sV -F" ;;
    completa) echo "-sV -p-" ;;
    *) echo "-sV" ;;
  esac
}

safe_profile() {
  case "$1" in
    rapida | servizi | completa) echo "$1" ;;
    *) echo "servizi" ;;
  esac
}

# Bersagli ammessi: IP, reti CIDR, intervalli e hostname semplici.
# Niente che inizi con "-" (sarebbe un'opzione) e niente caratteri di shell o glob.
valid_targets() {
  [ -n "$1" ] || return 1
  for target in $1; do
    case "$target" in -*) return 1 ;; esac
    printf '%s' "$target" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.:/_-]*$' || return 1
  done
}

heartbeat() {
  printf '{"state":"%s","next_run":%s,"updated":%s}\n' "$1" "$2" "$(date +%s)" >"$STATUS/.nmap.json.tmp" &&
    mv "$STATUS/.nmap.json.tmp" "$STATUS/nmap.json"
}

# $1 nome del file di output, $2 profilo, $3 bersagli separati da spazi
run_nmap() {
  tmp="$OUT/.$1.tmp"
  # Bersagli e opzioni vanno divisi sugli spazi: sono già stati validati.
  # shellcheck disable=SC2046,SC2086
  nmap $(flags_for "$2") -oX "$tmp" $3 >/dev/null 2>"$STATUS/nmap-last-error.log" &
  if wait $!; then
    mv "$tmp" "$OUT/$1"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

process_jobs() {
  for job in "$JOBS"/*.json; do
    [ -e "$job" ] || return 0
    id=$(basename "$job" .json)
    case "$id" in *[!A-Za-z0-9_-]*) mv "$job" "$JOBS/failed/" ; continue ;; esac
    running="$JOBS/$id.running"
    mv "$job" "$running" 2>/dev/null || continue # un altro processo l'ha già preso
    target=$(jq -r '.target // empty' "$running" 2>/dev/null)
    profile=$(jq -r '.profile // "servizi"' "$running" 2>/dev/null)
    heartbeat "scansione manuale" "$next"
    # Un job con un profilo sconosciuto è sospetto: si rifiuta invece di "correggerlo".
    if [ "$(safe_profile "$profile")" = "$profile" ] && valid_targets "$target" &&
      run_nmap "manuale-$profile-$id.xml" "$profile" "$target"; then
      mv "$running" "$JOBS/done/$id.json"
      log "scansione manuale $id completata ($target, $profile)"
    else
      mv "$running" "$JOBS/failed/$id.json"
      log "scansione manuale $id fallita o rifiutata ($target, $profile)"
    fi
  done
}

next=0
last_config=""
waiting_logged=""
recover
log "avviato: configurazione in $CONFIG, job in $JOBS"

while :; do
  process_jobs

  # Se la configurazione cambia (nuove sottoreti, nuovo intervallo) si riparte subito.
  config_sum=$( [ -f "$CONFIG" ] && md5sum "$CONFIG" | cut -d' ' -f1 )
  if [ "$config_sum" != "$last_config" ]; then
    last_config=$config_sum
    next=0
  fi

  now=$(date +%s)
  if [ "$now" -ge "$next" ]; then
    targets=$( [ -f "$CONFIG" ] && jq -r '(.targets // []) | join(" ")' "$CONFIG" 2>/dev/null )
    interval=$( [ -f "$CONFIG" ] && jq -r '.interval_min // 30' "$CONFIG" 2>/dev/null )
    profile=$(safe_profile "$( [ -f "$CONFIG" ] && jq -r '.profile // "servizi"' "$CONFIG" 2>/dev/null )")
    case "$interval" in '' | *[!0-9]*) interval=30 ;; esac
    [ "$interval" -lt 5 ] && interval=5

    if [ -z "$targets" ]; then
      # Default sicuro: nessuna rete autorizzata, nessuna scansione.
      [ -z "$waiting_logged" ] && log "nessuna sottorete autorizzata: in attesa della configurazione"
      waiting_logged=1
      next=$((now + POLL))
    elif ! valid_targets "$targets"; then
      log "bersagli non validi in $CONFIG: scansione periodica sospesa"
      next=$((now + interval * 60))
    else
      waiting_logged=""
      heartbeat "scansione periodica" "$now"
      started=$(date +%s)
      if run_nmap "periodica-$profile-$started.xml" "$profile" "$targets"; then
        log "scansione periodica completata in $(($(date +%s) - started)) s ($targets)"
      else
        log "scansione periodica fallita, vedi $STATUS/nmap-last-error.log"
      fi
      next=$((started + interval * 60))
    fi
  fi

  heartbeat "in attesa" "$next"
  sleep "$POLL" &
  wait $!
done
