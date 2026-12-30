#!/usr/bin/env python3
"""Prova end-to-end di CyberDash e misure dei requisiti (Fase 12).

Scenario (sullo stack avviato, vedi e2e/README.md):
 1. baseline: scansione manuale della sottorete del laboratorio;
 2. compaiono due servizi "nuovi": nginx 1.19 (web) e PostgreSQL 12 (non web);
 3. nuova scansione → incident → Nikto solo per il web → CVE → LLM → email sopra soglia;
 4. scansione senza variazioni → niente Nikto, niente LLM, niente incident (RS-1.3);
 5. misure: tempi dell'LLM (RNF-1), caricamento delle pagine (RNF-2), isolamento (RNF-4, RNF-5),
    riavvio dopo un crash e ripresa dei job (RNF-6), conservazione (RNF-10).

Usa solo la libreria standard: python3 e2e/scenario.py [--json risultati.json] [--skip-crash]
"""

import argparse
import html
import json
import os
import shlex
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SEVERITY = ("bassa", "media", "alta", "critica")
LAB = ("lab-web-vecchio", "lab-db")
PAGES = ("/", "/incident", "/scansioni", "/storico", "/impostazioni")


def read_env() -> dict[str, str]:
    """Variabili del .env (come le legge Docker Compose), sovrascrivibili dall'ambiente."""
    values: dict[str, str] = {}
    env_file = REPO / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip("'\"")
    values.update({key: value for key, value in os.environ.items() if key in values or key.startswith(("CYBERDASH_", "COMPOSE"))})
    return values


ENV = read_env()
COMPOSE = shlex.split(os.environ.get("COMPOSE", "docker compose")) + ["-f", "docker-compose.yml", "-f", "docker-compose.debug.yml"]
API = f"http://127.0.0.1:{ENV.get('BACKEND_PORT') or 18000}"
DASHBOARD = f"http://127.0.0.1:{ENV.get('DASHBOARD_PORT') or 3000}"
MAILPIT = f"http://127.0.0.1:{ENV.get('MAILPIT_PORT') or 8025}"
SUBNET = ENV.get("SCAN_SUBNET") or "172.30.77.0/24"


# ───────────── risultati ─────────────

@dataclass
class Check:
    requirement: str
    description: str
    ok: bool
    measure: str = ""


RESULTS: list[Check] = []


def check(requirement: str, description: str, ok: bool, measure: str = "") -> bool:
    RESULTS.append(Check(requirement, description, bool(ok), measure))
    print(f"  {'OK  ' if ok else 'FAIL'} {requirement:7} {description}" + (f" — {measure}" if measure else ""), flush=True)
    return bool(ok)


def step(text: str) -> None:
    print(f"\n▶ {text}", flush=True)


class Abort(Exception):
    """Errore che impedisce di proseguire con lo scenario."""


# ───────────── HTTP, Docker ─────────────

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http(method: str, url: str, body=None, *, token: str | None = None, cookie: str | None = None, timeout: float = 30, follow=True):
    """Restituisce (stato, corpo come testo). Non solleva eccezioni sugli errori HTTP."""
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    if cookie:
        request.add_header("Cookie", cookie)
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


class Api:
    def __init__(self, token: str):
        self.token = token

    def __call__(self, method: str, path: str, body=None):
        status, text = http(method, API + path, body, token=self.token)
        if status >= 400:
            raise Abort(f"{method} {path}: HTTP {status} {text[:200]}")
        return json.loads(text) if text else None


def compose(*args: str, check_rc=True, timeout=600) -> str:
    result = subprocess.run(COMPOSE + list(args), cwd=REPO, capture_output=True, text=True, timeout=timeout)
    if check_rc and result.returncode != 0:
        raise Abort(f"docker compose {' '.join(args)}: {result.stderr.strip()[-300:]}")
    return result.stdout


def docker(*args: str, check_rc=True) -> str:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300)
    if check_rc and result.returncode != 0:
        raise Abort(f"docker {' '.join(args)}: {result.stderr.strip()[-300:]}")
    return result.stdout.strip()


def container(service: str) -> str:
    cid = compose("ps", "-q", service).strip()
    if not cid:
        raise Abort(f"servizio {service} non avviato")
    return cid


def ips(cid: str) -> dict[str, str]:
    """Rete → IP del container."""
    data = json.loads(docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", cid))
    return {name: info["IPAddress"] for name, info in data.items()}


def lab_ip(service: str) -> str:
    """IP sulla rete degli scanner (default), l'unica a cui sono collegati i servizi del laboratorio."""
    return next(ip for network, ip in ips(container(service)).items() if network.endswith("_default"))


def wait(what: str, condition, timeout: float, interval: float = 2):
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        value = condition()
        if value:
            return value
        time.sleep(interval)
    raise Abort(f"timeout ({timeout:.0f} s) in attesa di: {what}")


def rank(level: str) -> int:
    return SEVERITY.index(level)


# ───────────── fasi dello scenario ─────────────

def preflight() -> Api:
    step("Controlli preliminari")
    for name, url in (("backend (docker-compose.debug.yml)", f"{API}/health"), ("dashboard", f"{DASHBOARD}/login"), ("Mailpit (--profile test)", f"{MAILPIT}/api/v1/info")):
        try:
            status, _ = http("GET", url, timeout=5)
        except OSError as error:
            status = str(error)
        if status != 200:
            raise Abort(
                f"{name} non raggiungibile su {url} ({status}). Avviare lo stack con:\n"
                "  docker compose -f docker-compose.yml -f docker-compose.debug.yml --profile test up -d --build"
            )
    user, password = ENV.get("ADMIN_USER"), ENV.get("ADMIN_PASSWORD")
    if not user or not password:
        raise Abort("ADMIN_USER e ADMIN_PASSWORD devono essere nel .env (o nell'ambiente)")
    status, text = http("POST", f"{API}/auth/login", {"username": user, "password": password})
    if status != 200:
        raise Abort(f"login fallito: HTTP {status} {text[:200]}")
    api = Api(json.loads(text)["token"])
    print(f"  stack raggiungibile, login come {user}")
    return api


def ensure_cve_db(api: Api) -> None:
    cve = next((row for row in api("GET", "/engine") if row["container"] == "database CVE"), None)
    if cve and cve["status"] == "attivo":
        print(f"  database CVE: {cve['detail']}")
        return
    print("  database CVE vuoto: importo il feed NVD 2021 (serve per nginx 1.19)…", flush=True)
    compose("exec", "-T", "backend", "python", "-m", "app.cve.update", "--years", "2021", timeout=900)


def manual_scan(api: Api, target: str, timeout: float = 900) -> dict:
    job = api("POST", "/scans", {"target": target, "profile": "servizi"})
    started = time.monotonic()

    def done():
        current = api("GET", f"/scans/{job['id']}")
        return current if current["status"] in ("completata", "fallita", "interrotta") else None

    result = wait(f"scansione {job['id']}", done, timeout)
    if result["status"] != "completata":
        raise Abort(f"scansione {job['id']} fallita")
    result["seconds"] = time.monotonic() - started
    return result


def wait_pipeline_idle(api: Api, timeout: float) -> None:
    wait("fine delle analisi in corso", lambda: all(i["llm"] for i in api("GET", "/incidents?pending=true&limit=50")), timeout, 3)


def incident_number(incident: dict) -> int:
    return int(incident["id"].split("-")[1])


def scenario(api: Api, args) -> None:
    ensure_cve_db(api)

    step("Preparazione: impostazioni di prova e laboratorio pulito")
    original = api("GET", "/settings")
    settings = original | {"targetSubnets": [SUBNET], "notifyThreshold": "alta", "notifyChannel": "email", "notifyTarget": "e2e@lab.local"}
    api("PUT", "/settings", settings)
    try:
        compose("rm", "-sf", *LAB)
        http("DELETE", f"{MAILPIT}/api/v1/messages")
        run_scenario(api, settings, args)
    finally:
        api("PUT", "/settings", original)
        if not args.keep_lab:
            compose("rm", "-sf", *LAB, check_rc=False)
        print("\n  impostazioni originali ripristinate" + ("" if args.keep_lab else ", laboratorio di prova rimosso"))


def run_scenario(api: Api, settings: dict, args) -> None:
    step(f"1. Baseline: scansione manuale di {SUBNET}")
    baseline = manual_scan(api, SUBNET)
    wait_pipeline_idle(api, args.llm_timeout)
    before = max((incident_number(i) for i in api("GET", "/incidents?pending=true&limit=1")), default=0)
    print(f"  snapshot {baseline['snapshotId']} in {baseline['seconds']:.0f} s; ultimo incident esistente: {before}")

    step("2. Compaiono due servizi nuovi: nginx 1.19 (web) e PostgreSQL 12 (non web)")
    compose("--profile", "e2e", "up", "-d", "--no-deps", *LAB)
    web_ip, db_ip = (lab_ip(service) for service in LAB)
    print(f"  lab-web-vecchio {web_ip}, lab-db {db_ip}")

    step("3. Nuova scansione: variazione → incident → Nikto (solo web) → CVE → LLM → email")
    changed = manual_scan(api, SUBNET)
    print(f"  snapshot {changed['snapshotId']} in {changed['seconds']:.0f} s")
    analysis_started = time.monotonic()

    def finished():
        found = {}
        for ip in (web_ip, db_ip):
            mine = [i for i in api("GET", f"/incidents?pending=true&host={ip}") if incident_number(i) > before]
            if not mine or not mine[0]["llm"]:
                return None
            found[ip] = mine[0]
        return found

    incidents = wait("valutazione degli incident", finished, args.llm_timeout, 3)
    web, db = incidents[web_ip], incidents[db_ip]
    print(f"  analisi completate in {time.monotonic() - analysis_started:.0f} s: {web['id']} ({web['severity']}), {db['id']} ({db['severity']})")

    history = {entry["snapshot"]["id"]: entry for entry in api("GET", "/history?limit=50")}
    entry = history.get(web["snapshotId"])
    check("RS-1.2", "snapshot salvato e confrontato con il precedente", entry is not None and entry["diff"]["hasChanges"], f"{web['snapshotId']}, {len(entry['diff']['hosts']) if entry else 0} host variati")
    check("RS-2.1", "un incident per ogni host con servizi nuovi", 80 in web["ports"] and 5432 in db["ports"], f"{web['id']} porta 80, {db['id']} porta 5432")
    check("RS-1.4", "Nikto eseguito sul servizio web", web["niktoRun"] and len(web["nikto"]) > 0, f"{len(web['nikto'])} rilievi")
    check("RS-1.4", "Nikto non eseguito sul servizio non web", not db["niktoRun"] and not db["nikto"])
    cves = sorted(c["cveId"] for c in web["cves"])
    check("RS-2.2", "CVE correlate dal database offline", "CVE-2021-23017" in cves, ", ".join(cves[:4]) + (" …" if len(cves) > 4 else ""))
    model = settings["ollamaModel"]
    for incident in (web, db):
        llm = incident["llm"]
        check("RS-2.3", f"{incident['id']} valutato dall'LLM locale", llm["model"] == model and llm["riskDescription"] and llm["mitigations"], f"{llm['model']}, {len(llm['mitigations'])} mitigazioni")
        check("RNF-1", f"{incident['id']} inferenza ≤ 60 s", 0 < llm["durationS"] <= 60, f"{llm['durationS']:.1f} s")

    expected = [i for i in (web, db) if rank(i["severity"]) >= rank(settings["notifyThreshold"])]
    skipped = [i for i in (web, db) if i not in expected]

    def mails():
        status, text = http("GET", f"{MAILPIT}/api/v1/messages")
        subjects = [m["Subject"] for m in json.loads(text)["messages"]] if status == 200 else []
        return subjects if all(any(i["id"] in s for s in subjects) for i in expected) else None

    try:
        subjects = wait("email in Mailpit", mails, 120, 3)
    except Abort:
        subjects = []
    check("RS-3.3", "email per gli incident sopra soglia", bool(expected) and all(any(i["id"] in s for s in subjects) for i in expected), "; ".join(s for s in subjects if "CyberDash" in s)[:120])
    check("RS-3.3", "nessuna email sotto soglia", not any(any(i["id"] in s for s in subjects) for i in skipped), ", ".join(f"{i['id']} {i['severity']}" for i in skipped) or "nessun incident sotto soglia")

    step("4. Scansione senza variazioni: niente Nikto, niente LLM (RS-1.3)")
    nikto_before = len(list((REPO / "data" / "jobs" / "nikto" / "done").glob("*.json")))
    same = manual_scan(api, SUBNET)
    time.sleep(10)  # tempo al watcher per (non) aprire incident
    entry = next((e for e in api("GET", "/history?limit=10") if e["snapshot"]["id"] == same["snapshotId"]), None)
    stages = {s["name"]: s["status"] for s in entry["pipeline"]["stages"]} if entry else {}
    new_incidents = [i for i in api("GET", "/incidents?pending=true&limit=5") if incident_number(i) > max(incident_number(web), incident_number(db))]
    nikto_after = len(list((REPO / "data" / "jobs" / "nikto" / "done").glob("*.json")))
    check("RS-1.3", "nessuna variazione rilevata", entry is not None and not entry["diff"]["hasChanges"], same["snapshotId"])
    check("RS-1.3", "Nikto, CVE e LLM saltati", stages.get("Nikto") == stages.get("LLM") == "saltata" and not new_incidents and nikto_after == nikto_before, ", ".join(f"{k}: {v}" for k, v in stages.items()))

    measure_pages(api, web)
    check_isolation()
    if not args.skip_crash:
        check_restarts(api)
    check_stop_scan(api)
    check_retention(api)


def measure_pages(api: Api, incident: dict) -> None:
    step("5. RS-3.1, RNF-2, RNF-3: accesso, tempi di caricamento e percorso fino alle mitigazioni")
    status, _ = http("GET", f"{DASHBOARD}/", follow=False)
    check("RS-3.1", "dashboard senza sessione → login", status in (302, 303, 307, 308))
    status, _ = http("GET", f"{API}/incidents")
    check("RS-3.1", "API senza token → 401", status == 401)

    cookie = f"cyberdash_session={api.token}"
    # RNF-3 (verifica automatica di supporto, la prova vera è con persone): dalla Panoramica un solo clic
    # porta all'incident aperto più grave, e la sua pagina mostra le mitigazioni dell'LLM.
    open_incidents = api("GET", "/incidents?status=aperto")
    worst = max(open_incidents, key=lambda i: (rank(i["severity"]), i["score"]), default=None)
    _, overview = http("GET", DASHBOARD + "/", cookie=cookie)
    linked = worst is not None and f"/incident?id={worst['id']}" in overview
    _, page = http("GET", f"{DASHBOARD}/incident?id={worst['id']}", cookie=cookie) if worst else (0, "")
    titles = [m["title"] for m in (worst or {}).get("llm", {}).get("mitigations", [])]
    shown = bool(titles) and all(title in html.unescape(page) for title in titles)
    check("RNF-3", "incident più grave e mitigazioni a 1 clic dalla Panoramica", linked and shown, f"{worst['id']} ({worst['severity']}), {len(titles)} mitigazioni" if worst else "nessun incident aperto")

    for page in PAGES:
        http("GET", DASHBOARD + page, cookie=cookie)  # primo accesso: riempie le cache del server
    # RNF-2: "la vista principale entro 2 secondi nel 95% delle richieste": 100 richieste per la Panoramica,
    # 20 per le altre pagine. Si misura la risposta completa, con i dati del backend già nell'HTML.
    for page in PAGES:
        times, statuses = [], set()
        for _ in range(100 if page == "/" else 20):
            started = time.perf_counter()
            status, body = http("GET", DASHBOARD + page, cookie=cookie)
            times.append(time.perf_counter() - started)
            statuses.add(status)
        p95 = statistics.quantiles(times, n=20)[-1]  # 95° percentile
        ok = statuses == {200} and p95 < 2
        if page == "/incident":
            ok = ok and incident["id"] in body
        name = "vista principale" if page == "/" else f"pagina {page}"
        check("RNF-2", f"{name}: 95% delle richieste < 2 s ({len(times)} richieste)", ok,
              f"mediana {statistics.median(times) * 1000:.0f} ms, p95 {p95 * 1000:.0f} ms, max {max(times) * 1000:.0f} ms")


def check_isolation() -> None:
    step("6. RNF-4, RNF-5: isolamento delle reti")
    backend = ips(container("backend"))
    ollama = ips(container("ollama"))
    targets = sorted(set(backend.values()) | set(ollama.values()))
    out = compose("exec", "-T", "scanner-nmap", "nmap", "-Pn", "-n", "-p", "8000,11434", "--max-retries", "1", *targets, check_rc=False)
    open_ports = [line for line in out.splitlines() if "/tcp" in line and " open " in line]
    check("RNF-5", "dagli scanner backend e Ollama non sono raggiungibili", "/tcp" in out and not open_ports, f"{len(targets)} indirizzi, porte 8000/11434 filtered")
    names = compose("exec", "-T", "scanner-nmap", "getent", "hosts", "backend", check_rc=False)
    check("RNF-5", "dagli scanner il nome 'backend' non si risolve", not names.strip())
    out = compose("exec", "-T", "ollama", "getent", "hosts", "registry.ollama.ai", check_rc=False)
    check("RNF-4", "Ollama non raggiunge Internet (nessun dato verso il cloud)", not out.strip())
    ports = compose("port", "dashboard", "3000", check_rc=False).strip()
    check("RNF-5", "dashboard pubblicata solo su 127.0.0.1", ports.startswith("127.0.0.1:"), ports)


def host_kill(cid: str) -> None:
    """SIGKILL al processo principale, come un crash o l'OOM killer.

    `docker kill` non va bene: per Docker è un arresto manuale e la policy unless-stopped non riavvia.
    Il segnale parte da un container con il PID namespace dell'host (serve solo il permesso di usare Docker).
    """
    pid = docker("inspect", "-f", "{{.State.Pid}}", cid)
    docker("run", "--rm", "--pid=host", "alpine:3", "kill", "-9", pid)


def docker_time(value: str) -> float:
    """Data di docker inspect (RFC 3339 con nanosecondi) → secondi epoch."""
    from datetime import datetime

    head, _, rest = value.partition(".")
    fraction = "".join(ch for ch in rest if ch.isdigit())[:6] or "0"
    return datetime.fromisoformat(head + "+00:00").timestamp() + int(fraction) / 10 ** len(fraction)


def restart_time(cid: str, restarts_before: int, timeout: float = 60) -> float:
    """Secondi tra la morte del processo e il nuovo avvio, secondo i tempi registrati da Docker."""
    wait("riavvio", lambda: docker("inspect", "-f", "{{.State.Running}} {{.RestartCount}}", cid) == f"true {restarts_before + 1}", timeout, 0.2)
    finished, started = docker("inspect", "-f", "{{.State.FinishedAt}} {{.State.StartedAt}}", cid).split()
    return docker_time(started) - docker_time(finished)


def check_restarts(api: Api) -> None:
    step("7. RNF-6: riavvio dopo un crash, dati e job conservati")
    snapshots = len(api("GET", "/snapshots?limit=100"))
    probes = {"backend": f"{API}/health", "dashboard": f"{DASHBOARD}/login"}  # servizio di nuovo utilizzabile
    for service in ("scanner-nmap", "scanner-nikto", "backend", "dashboard"):
        cid = container(service)
        restarts = int(docker("inspect", "-f", "{{.RestartCount}}", cid))
        host_kill(cid)
        seconds = restart_time(cid, restarts)
        measure = f"processo di nuovo attivo in {seconds:.1f} s"
        if service in probes:
            wait(f"{service} di nuovo raggiungibile", lambda url=probes[service]: _reachable(url), 60, 0.1)
            crashed = docker_time(docker("inspect", "-f", "{{.State.FinishedAt}}", cid))
            seconds = time.time() - crashed
            measure += f", risponde dopo {seconds:.1f} s"
        check("RNF-6", f"{service} riparte da solo dopo un crash (≤ 10 s)", seconds <= 10, measure)
    wait("backend di nuovo pronto", _reachable, 60, 1)
    check("RNF-6", "storico conservato dopo il riavvio del backend", len(api("GET", "/snapshots?limit=100")) == snapshots, f"{snapshots} snapshot")

    # Crash durante una scansione manuale: il job deve ripartire da solo (scan-loop.sh, recover).
    job = api("POST", "/scans", {"target": SUBNET, "profile": "servizi"})
    wait("scansione in corso", lambda: api("GET", f"/scans/{job['id']}")["status"] == "in corso", 300, 0.5)
    cid = container("scanner-nmap")
    host_kill(cid)
    wait("scansione ripresa e completata", lambda: api("GET", f"/scans/{job['id']}")["status"] in ("completata", "fallita"), 600, 2)
    status = api("GET", f"/scans/{job['id']}")["status"]
    check("RNF-6", "scansione interrotta da un crash ripresa al riavvio", status == "completata", status)


def _reachable(url: str = f"{API}/health") -> bool:
    try:
        return http("GET", url, timeout=3)[0] == 200
    except OSError:
        return False


def check_stop_scan(api: Api) -> None:
    step("8. Scansione in corso: avanzamento e blocco")
    before = {snapshot["id"] for snapshot in api("GET", "/snapshots?limit=100")}
    # Tutte le porte dell'intera sottorete: dura abbastanza da poterla bloccare a metà.
    job = api("POST", "/scans", {"target": SUBNET, "profile": "completa"})

    def active():
        return next((scan for scan in api("GET", "/scans") if scan["id"] == job["id"]), None)

    percent = wait("avanzamento della scansione", lambda: (active() or {}).get("progress"), 300, 0.5)
    check("RS-3.2", "avanzamento della scansione in corso", 0 < percent < 100, f"{percent}%")
    started = time.monotonic()
    api("POST", f"/scans/{job['id']}/stop")
    status = wait("scansione bloccata", lambda: (s := api("GET", f"/scans/{job['id']}")["status"]) != "in corso" and s, 30, 0.2)
    seconds = time.monotonic() - started
    time.sleep(6)  # un giro del watcher: un eventuale XML parziale verrebbe importato ora
    # Intanto può essere finita una periodica (qui servizi): conta solo il profilo della scansione bloccata.
    partial = [snapshot["id"] for snapshot in api("GET", "/snapshots?limit=100") if snapshot["id"] not in before and snapshot["profile"] == "completa"]
    check("RS-3.2", "scansione bloccata senza salvare snapshot", status == "interrotta" and not partial and active() is None,
          f"{status} in {seconds:.1f} s")


def check_retention(api: Api) -> None:
    step("9. RNF-10: conservazione dei dati")
    days = api("GET", "/settings")["retentionDays"]
    status, text = http("PUT", f"{API}/settings", api("GET", "/settings") | {"retentionDays": 120}, token=api.token)
    check("RNF-10", "conservazione massima 90 giorni (120 rifiutato)", days <= 90 and status == 422, f"impostato: {days} giorni")
    out = compose("exec", "-T", "backend", "python", "-m", "app.retention", "--dry-run", check_rc=False)
    check("RNF-10", "pulizia dei dati vecchi disponibile e attiva", "oltre" in out, out.strip().splitlines()[-1][:110] if out.strip() else "nessuna risposta")


# ───────────── main ─────────────

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", type=Path, help="salva i risultati in questo file")
    parser.add_argument("--skip-crash", action="store_true", help="non simulare i crash dei container (RNF-6)")
    parser.add_argument("--keep-lab", action="store_true", help="lascia accesi i servizi di prova alla fine")
    parser.add_argument("--llm-timeout", type=float, default=1200, help="attesa massima per la valutazione degli incident (s)")
    args = parser.parse_args()

    started = time.monotonic()
    error = None
    try:
        scenario(preflight(), args)
    except Abort as exc:
        error = str(exc)
        print(f"\n✗ scenario interrotto: {error}", file=sys.stderr)

    failed = [c for c in RESULTS if not c.ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} controlli superati in {time.monotonic() - started:.0f} s")
    for c in failed:
        print(f"  FAIL {c.requirement} {c.description} {c.measure}")
    if args.json:
        args.json.write_text(json.dumps({"checks": [asdict(c) for c in RESULTS], "error": error, "subnet": SUBNET}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 1 if failed or error else 0


if __name__ == "__main__":
    sys.exit(main())
