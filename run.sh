#!/bin/sh
# Avvia CyberDash con un solo comando: prima installazione, riavvio o aggiornamento dopo "git pull".
#   ./run.sh                 costruisce ciò che è cambiato, avvia tutto e dice cosa resta da configurare
#   ./run.sh --rete-host     come sopra, con gli scanner sulla rete del PC (solo Linux, risultati più precisi)
#   ./run.sh --rete-docker   torna alla rete di Docker
# La scelta della rete resta valida anche per i lanci successivi. I dati in data/ non vengono toccati.
set -u
cd "$(dirname "$0")" || exit 1

say() { printf '\n==> %s\n' "$*"; }
warn() { printf '\n[!] %s\n' "$*" >&2; }
fail() { printf '\n[X] %s\n' "$*" >&2; exit 1; }

NETWORK=""
case "${1:-}" in
  "") ;;
  --rete-host) NETWORK=host ;;
  --rete-docker) NETWORK=docker ;;
  -h | --help) sed -n '2,6s/^# \{0,1\}//p' "$0"; exit 0 ;;
  *) fail "Opzione sconosciuta: $1 (vedi ./run.sh --help)" ;;
esac
[ "$#" -le 1 ] || fail "Si può usare una sola opzione alla volta (vedi ./run.sh --help)"

# ───────────── Docker ─────────────
command -v docker >/dev/null 2>&1 || fail "Docker non è installato: https://docs.docker.com/get-docker/"
docker compose version >/dev/null 2>&1 || fail "Manca il plugin Docker Compose: https://docs.docker.com/compose/install/"
if ! error=$(docker info 2>&1 >/dev/null); then
  case "$error" in
    *"permission denied"*) fail "Il tuo utente non può usare Docker. Esegui: sudo usermod -aG docker \"\$USER\", poi esci e rientra nella sessione." ;;
  esac
  [ "$(uname -s)" = Linux ] && fail "Docker non è in esecuzione. Avvialo con: sudo systemctl start docker (o apri Docker Desktop)."
  fail "Docker non è in esecuzione: apri Docker Desktop, aspetta che sia pronto e riprova."
fi

# ───────────── rete degli scanner ─────────────
if [ -z "$NETWORK" ]; then # come l'ultima volta
  scanner=$(docker compose ps -aq scanner-nmap 2>/dev/null | head -n 1)
  [ -n "$scanner" ] && NETWORK=$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$scanner" 2>/dev/null)
fi
if [ "$NETWORK" = host ]; then
  [ "$(uname -s)" = Linux ] || fail "La rete del PC è disponibile solo su Linux: usa ./run.sh --rete-docker"
  say "Scanner sulla rete del PC (per tornare indietro: ./run.sh --rete-docker)"
  compose() { docker compose -f docker-compose.yml -f docker-compose.hostnet.yml "$@"; }
else
  compose() { docker compose "$@"; }
fi

images=$(compose config --images) || fail "Configurazione non valida: controlla il file .env."

# ───────────── avvio ─────────────
say "Preparo i componenti (la prima volta servono alcuni minuti)"
if ! compose build; then
  for image in $images; do
    docker image inspect "$image" >/dev/null 2>&1 || fail "Preparazione non riuscita: leggi l'errore qui sopra e controlla Internet e lo spazio su disco."
  done
  warn "Preparazione non riuscita (errore qui sopra): avvio la versione già presente, senza eventuali aggiornamenti."
fi

say "Avvio i servizi e aspetto che siano pronti"
output=$(mktemp) || exit 1
trap 'rm -f "$output"' EXIT
compose up -d --no-build --wait --wait-timeout 300 >"$output" 2>&1 &
up=$!
tail -n +1 -f "$output" & follow=$!
trap 'kill "$up" "$follow" 2>/dev/null; exit 130' INT TERM
wait "$up"; result=$?
sleep 1
kill "$follow" 2>/dev/null
if [ "$result" -ne 0 ]; then
  compose ps -a
  case "$(cat "$output")" in
    *"port is already allocated"* | *"address already in use"* | *"ports are not available"*)
      fail "La porta della dashboard è occupata: chiudi il programma che la usa o scrivi DASHBOARD_PORT=3001 nel file .env, poi riprova." ;;
    *"Pool overlaps"*)
      fail "La rete degli scanner coincide con un'altra: scrivi per esempio SCAN_SUBNET=172.30.88.0/24 nel file .env, poi riprova." ;;
  esac
  fail "Avvio non riuscito. Per i dettagli: docker compose logs --tail 50 backend dashboard ollama"
fi

# ───────────── cosa manca ─────────────
missing=$(compose exec -T backend python - 2>/dev/null <<'PY'
from sqlmodel import Session, select
from app import models
from app.cve.db import cve_count, cve_engine
from app.db import engine
with Session(engine) as session:
    settings = session.get(models.Settings, 1)
    if session.exec(select(models.User.id).limit(1)).first() is None:
        print("- crea l'amministratore: la pagina lo chiede alla prima apertura")
    print("MODELLO", settings.ollama_model)
    if cve_count(cve_engine) == 0:
        print("- scarica le vulnerabilità note: Impostazioni → Vulnerabilità note")
    if not settings.target_subnets:
        print("- autorizza la tua rete: Impostazioni → Sottoreti autorizzate")
PY
)
address=$(compose port dashboard 3000 2>/dev/null)
say "CyberDash è pronto: http://${address:-127.0.0.1:3000}"
model=$(printf '%s\n' "$missing" | sed -n 's/^MODELLO //p')
missing=$(printf '%s\n' "$missing" | grep -v '^MODELLO ')
if [ -n "$model" ] && ! compose exec -T ollama ollama show "$model" >/dev/null 2>&1; then
  missing="$missing
- scarica il modello $model (o un altro): Impostazioni → Modello linguistico locale"
fi
missing=$(printf '%s\n' "$missing" | sed '/^$/d')
[ -n "$missing" ] && printf 'Resta da fare, dalla dashboard:\n%s\n' "$missing"
printf 'Per fermarlo: docker compose stop\n'
