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
# Avanzamento e blocco (dashboard, "Scansioni in corso"):
#   - la scansione attiva è descritta nel campo "scan" di /data/status/nmap.json; la percentuale
#     la ricava il backend dai <taskprogress> che Nmap scrive nell'XML temporaneo;
#   - per bloccarla il backend crea /data/jobs/nmap/<id>.cancel. L'XML parziale viene buttato:
#     importarlo farebbe risultare spenti gli host non ancora controllati.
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
WAKE_DELAY=15 # dopo lo standby del PC: il tempo di ricollegarsi alla rete

mkdir -p "$JOBS/done" "$JOBS/failed" "$JOBS/cancelled" "$OUT" "$STATUS"

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [nmap] $*"; }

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
trap 'log "arresto richiesto"; heartbeat "in attesa" "${next:-0}"; exit 0' TERM INT

# Nome degli host che non sono nel DNS: mDNS (script nostro) e NetBIOS (se SMB è aperto).
NAME_SCRIPTS=cyberdash-name,nbstat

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

# $1 stato, $2 prossima scansione periodica, $3 (facoltativo) scansione attiva in JSON
heartbeat() {
  printf '{"state":"%s","next_run":%s,"updated":%s,"scan":%s}\n' "$1" "$2" "$(date +%s)" "${3:-null}" >"$STATUS/.nmap.json.tmp" &&
    mv "$STATUS/.nmap.json.tmp" "$STATUS/nmap.json"
}

# Scansione attiva per l'heartbeat: $1 id, $2 tipo, $3 bersagli, $4 profilo, $5 ora di inizio.
scan_json() {
  jq -cn --arg id "$1" --arg kind "$2" --arg target "$3" --arg profile "$4" --argjson started "$5" \
    '{id: $id, kind: $kind, target: $target, profile: $profile, started: $started}'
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

# $1 id, $2 nome del file di output, $3 profilo, $4 bersagli separati da spazi (già validati:
# niente caratteri di shell, quindi si possono inserire nel comando di "script").
# Restituisce 0 se completata, 1 se fallita, 2 se bloccata dall'utente.
run_nmap() {
  tmp="$OUT/.$2.tmp"
  cancel="$JOBS/$1.cancel"
  # Nmap scrive l'avanzamento solo se ha un terminale: glielo dà "script". --stats-every va con "=":
  # con lo spazio il parser del backend scambierebbe il valore per un bersaglio.
  script -qec "exec nmap $(flags_for "$3") --script=$NAME_SCRIPTS --stats-every=2s -oX '$tmp' $4" /dev/null \
    </dev/null >"$STATUS/nmap-last-output.log" 2>&1 &
  scan_pid=$!
  watch_cancel "$scan_pid" "$cancel" &
  watch_pid=$!
  wait "$scan_pid"
  kill "$watch_pid" 2>/dev/null
  # Conta l'XML, non il codice di uscita: "script" potrebbe non riportarlo dopo un segnale.
  if grep -q '<finished .*exit="success"' "$tmp" 2>/dev/null; then
    rm -f "$cancel" # richiesta arrivata a scansione già finita
    mv "$tmp" "$OUT/$2"
    return 0
  fi
  rm -f "$tmp"
  if [ -e "$cancel" ]; then
    rm -f "$cancel"
    return 2
  fi
  cp "$STATUS/nmap-last-output.log" "$STATUS/nmap-last-error.log" 2>/dev/null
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
    # Un job con un profilo sconosciuto è sospetto: si rifiuta invece di "correggerlo".
    result=1
    if [ "$(safe_profile "$profile")" = "$profile" ] && valid_targets "$target"; then
      heartbeat "scansione manuale" "$next" "$(scan_json "$id" manuale "$target" "$profile" "$(date +%s)")"
      run_nmap "$id" "manuale-$profile-$id.xml" "$profile" "$target"
      result=$?
    fi
    case "$result" in
      0)
        mv "$running" "$JOBS/done/$id.json"
        log "scansione manuale $id completata ($target, $profile)"
        ;;
      2)
        mv "$running" "$JOBS/cancelled/$id.json"
        log "scansione manuale $id bloccata dalla dashboard ($target, $profile)"
        ;;
      *)
        mv "$running" "$JOBS/failed/$id.json"
        log "scansione manuale $id fallita o rifiutata ($target, $profile)"
        ;;
    esac
    heartbeat "in attesa" "$next"
  done
}

next=0
last_config=""
waiting_logged=""
recover
heartbeat "in attesa" 0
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
      started=$(date +%s)
      heartbeat "scansione periodica" "$now" "$(scan_json "p$started" periodica "$targets" "$profile" "$started")"
      run_nmap "p$started" "periodica-$profile-$started.xml" "$profile" "$targets"
      case $? in
        0) log "scansione periodica completata in $(($(date +%s) - started)) s ($targets)" ;;
        2) log "scansione periodica bloccata dalla dashboard: la prossima parte all'orario previsto" ;;
        *) log "scansione periodica fallita, vedi $STATUS/nmap-last-error.log" ;;
      esac
      next=$((started + interval * 60))
    fi
  fi

  rm -f "$JOBS"/*.cancel # nessuna scansione attiva: eventuali richieste sono arrivate troppo tardi
  heartbeat "in attesa" "$next"
  before=$(date +%s)
  sleep "$POLL" &
  wait $!
  # Un'attesa molto più lunga del previsto vuol dire che il PC era in standby. Al risveglio il Wi-Fi non è
  # ancora collegato: una scansione immediata darebbe per spenti gli host accesi.
  if [ $(($(date +%s) - before)) -gt $((POLL + 20)) ]; then
    log "ripresa dopo uno standby: attendo $WAKE_DELAY s che torni la rete"
    sleep "$WAKE_DELAY" &
    wait $!
  fi
done
