"""Coda su file tra backend e scanner (Fase 2).

Il volume condiviso /data è l'unico canale tra i container:

    /data/config/scan.json        backend → scanner-nmap   sottoreti, intervallo, profilo
    /data/jobs/nmap/<id>.json     backend → scanner-nmap   scansioni manuali dalla dashboard
    /data/jobs/nikto/<id>.json    backend → scanner-nikto  servizi web da analizzare (RS-1.4)
    /data/scans/incoming/*.xml    scanner-nmap → backend   letti da watcher.py
    /data/scans/nikto/*.xml       scanner-nikto → backend  letti da watcher.py
    /data/status/*.json           scanner → backend        heartbeat per lo stato dei container (e scansione attiva)
    /data/jobs/*/<id>.cancel      backend → scanner        richiesta di bloccare la scansione in corso

Ogni file viene scritto con un nome temporaneo nascosto e poi rinominato:
chi legge non vede mai un file scritto a metà.
"""

import ipaddress
import json
import os
import re
import secrets
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from . import models
from .progress import Progress, nikto_progress, nmap_progress

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
PROFILES = ("rapida", "servizi", "completa")
PERIODIC_PROFILE = "servizi"
NIKTO_MAXTIME_S = float(os.environ.get("NIKTO_MAXTIME", "300"))  # oltre, Nikto si ferma e consegna i rilievi trovati
SCAN_MAX_AGE_S = 3 * 3600  # durante una scansione l'heartbeat non si aggiorna: oltre questo tempo è sospetto

# Id ammessi per scanner: manuali (enqueue_nmap), periodiche (scan-loop.sh) e Nikto (new_nikto_name).
SCAN_IDS = {"nmap": re.compile(r"m\d+-[0-9a-f]{6}|p\d+"), "nikto": re.compile(r"nikto-[0-9a-f]{12}")}


class UnauthorizedTarget(ValueError):
    """Bersaglio non valido o fuori dalle sottoreti autorizzate nelle impostazioni."""


def write_json_atomic(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def scan_config(settings: models.Settings) -> dict:
    return {
        "targets": list(settings.target_subnets),
        "interval_min": settings.interval_min,
        "profile": PERIODIC_PROFILE,
    }


def sync_scan_config(settings: models.Settings, data_dir: Path = DATA_DIR) -> bool:
    """Aggiorna /data/config/scan.json se le impostazioni sono cambiate. Restituisce True se l'ha riscritto."""
    path = data_dir / "config" / "scan.json"
    payload = scan_config(settings)
    try:
        current = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        current = None
    if current == payload:
        return False
    write_json_atomic(path, payload)
    return True


def authorize_target(target: str, subnets: Iterable[str]) -> str:
    """Accetta solo un IP o una rete CIDR contenuti in una sottorete autorizzata.

    Gli hostname non sono ammessi: potrebbero risolversi in indirizzi fuori dal perimetro.
    """
    try:
        wanted = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError as error:
        raise UnauthorizedTarget("Bersaglio non valido: indica un indirizzo IP o una rete CIDR") from error
    for subnet in subnets:
        try:
            allowed = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            continue
        if wanted.version == allowed.version and wanted.subnet_of(allowed):
            return str(wanted.network_address) if wanted.num_addresses == 1 else str(wanted)
    raise UnauthorizedTarget(f"{target.strip()} non rientra nelle sottoreti autorizzate")


def enqueue_nmap(target: str, profile: str, subnets: Iterable[str], data_dir: Path = DATA_DIR) -> str:
    """Chiede allo scanner una scansione manuale. Restituisce l'id del job.

    Lo scanner salverà l'XML come scans/incoming/manuale-<profilo>-<id>.xml.
    """
    if profile not in PROFILES:
        raise ValueError(f"Profilo sconosciuto: {profile}")
    target = authorize_target(target, subnets)
    job_id = f"m{int(time.time())}-{secrets.token_hex(3)}"
    write_json_atomic(data_dir / "jobs" / "nmap" / f"{job_id}.json", {"target": target, "profile": profile})
    return job_id


def new_nikto_name() -> str:
    return f"nikto-{secrets.token_hex(6)}"


def enqueue_nikto(run: models.NiktoRun, data_dir: Path = DATA_DIR) -> None:
    """Scrive il job per scanner-nikto, che salverà l'XML come scans/nikto/<name>.xml."""
    write_json_atomic(data_dir / "jobs" / "nikto" / f"{run.name}.json", {"host": run.host, "port": run.port, "ssl": run.ssl})


def enqueue_nikto_runs(runs: Iterable[models.NiktoRun], data_dir: Path = DATA_DIR) -> None:
    """Come enqueue_nikto, ma se il job non si può scrivere segna il fallimento: l'incident prosegue senza Nikto."""
    for run in runs:
        try:
            enqueue_nikto(run, data_dir)
        except OSError as error:
            run.state, run.error, run.finished_at = "fallito", f"job non scritto: {error}", models.utcnow()


# ───────────── scansioni attive ─────────────

class UnknownScan(LookupError):
    """Nessuna scansione con questo id."""


class ScanFinished(RuntimeError):
    """La scansione è già terminata: non c'è più nulla da bloccare."""


@dataclass(frozen=True)
class ActiveScan:
    id: str
    scanner: str  # nmap | nikto
    kind: str  # manuale | periodica | nikto
    target: str
    profile: str | None  # None per Nikto
    status: str  # in corso | in coda
    progress: Progress = Progress()
    started_at: float | None = None
    stopping: bool = False  # blocco richiesto, lo scanner non l'ha ancora eseguito


def _read_json(path: Path) -> dict | None:
    """None se il file non c'è (più); {} se non è leggibile."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        return None
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def read_heartbeat(scanner: str, data_dir: Path = DATA_DIR) -> dict | None:
    return _read_json(data_dir / "status" / f"{scanner}.json") or None


def _scanner_of(scan_id: str) -> str | None:
    return next((scanner for scanner, pattern in SCAN_IDS.items() if pattern.fullmatch(scan_id)), None)


def _reported_scan(scanner: str, data_dir: Path) -> dict | None:
    """Scansione che lo scanner dichiara di eseguire nell'heartbeat."""
    beat = read_heartbeat(scanner, data_dir) or {}
    scan = beat.get("scan")
    if not isinstance(scan, dict) or not SCAN_IDS[scanner].fullmatch(str(scan.get("id", ""))):
        return None
    # Container fermo da ore senza essersi chiuso bene: la scansione non è più in corso.
    return scan if time.time() - float(beat.get("updated", 0)) <= SCAN_MAX_AGE_S else None


def _describe(scanner: str, scan_id: str, job: dict, status: str, data_dir: Path) -> ActiveScan:
    """job: contenuto del file del job, oppure il campo "scan" dell'heartbeat."""
    if scanner == "nikto":
        target = job.get("target") or f"{job.get('host', '')}:{job.get('port', '')}"
        kind, profile = "nikto", None
    else:
        target = ", ".join(str(job.get("target", "")).split())
        kind = "periodica" if scan_id.startswith("p") else "manuale"
        profile = job.get("profile") if job.get("profile") in PROFILES else PERIODIC_PROFILE

    started = job.get("started")
    progress = Progress()
    if started is not None:
        if scanner == "nikto":
            progress = nikto_progress(data_dir / "status" / "nikto-progress.log", (time.time() - started) / NIKTO_MAXTIME_S)
        else:
            name = scan_id.removeprefix("p")  # periodica-<profilo>-<ora>.xml, manuale-<profilo>-<id>.xml
            progress = nmap_progress(data_dir / "scans" / "incoming" / f".{kind}-{profile}-{name}.xml.tmp")
    return ActiveScan(
        id=scan_id, scanner=scanner, kind=kind, target=str(target), profile=profile, status=status,
        progress=progress, started_at=started,
        stopping=(data_dir / "jobs" / scanner / f"{scan_id}.cancel").exists(),
    )


def active_scans(data_dir: Path = DATA_DIR) -> list[ActiveScan]:
    """Scansioni in corso e in coda di entrambi gli scanner, prima quelle in corso."""
    running: list[ActiveScan] = []
    queued: list[ActiveScan] = []
    for scanner, pattern in SCAN_IDS.items():
        jobs = data_dir / "jobs" / scanner
        reported = _reported_scan(scanner, data_dir)
        seen = set()
        if reported is not None:
            seen.add(reported["id"])
            running.append(_describe(scanner, reported["id"], reported, "in corso", data_dir))
        # Job preso in carico ma non ancora dichiarato, oppure interrotto da un arresto e pronto a ripartire.
        for suffix, status, scans in ((".running", "in corso", running), (".json", "in coda", queued)):
            for path in sorted(jobs.glob(f"*{suffix}")):
                scan_id = path.name.removesuffix(suffix)
                if scan_id in seen or not pattern.fullmatch(scan_id):
                    continue
                job = _read_json(path)
                if job is not None:  # None: nel frattempo lo scanner l'ha spostato
                    seen.add(scan_id)
                    scans.append(_describe(scanner, scan_id, job, status, data_dir))
    return running + queued


OUTPUT_MAX_BYTES = 64 * 1024
CONTROL_CHARS = re.compile(r"[^\t\n\x20-\x7e\xa0-\U0010ffff]")


def nikto_output(scan_id: str, data_dir: Path = DATA_DIR) -> str:
    """Ciò che Nikto ha scritto finora (al massimo gli ultimi 64 KB). Il file è uno solo: vale per la scansione in corso."""
    try:
        with (data_dir / "status" / "nikto-progress.log").open("rb") as log:
            size = log.seek(0, os.SEEK_END)
            log.seek(max(0, size - OUTPUT_MAX_BYTES))
            text = log.read().decode("utf-8", errors="replace")
    except FileNotFoundError:
        text = ""
    # Controllo dopo la lettura: nel frattempo potrebbe essere partita la scansione successiva.
    if (_reported_scan("nikto", data_dir) or {}).get("id") != scan_id:
        raise UnknownScan(scan_id)
    # Contiene testo scelto dal dispositivo scansionato: niente caratteri di controllo.
    return CONTROL_CHARS.sub("", text)


def request_stop(scan_id: str, data_dir: Path = DATA_DIR) -> str:
    """Blocca una scansione. Restituisce "interrotta" se era in coda, "in corso" se lo scanner la sta fermando."""
    scanner = _scanner_of(scan_id)
    if scanner is None:  # niente percorsi arbitrari nel volume
        raise UnknownScan(scan_id)
    jobs = data_dir / "jobs" / scanner
    cancelled = jobs / "cancelled"
    try:
        # In coda: si toglie dalla coda. Lo spostamento è atomico: o lo prende lo scanner o lo prendiamo noi.
        cancelled.mkdir(parents=True, exist_ok=True)
        os.replace(jobs / f"{scan_id}.json", cancelled / f"{scan_id}.json")
        return "interrotta"
    except FileNotFoundError:
        pass
    if (jobs / f"{scan_id}.running").exists() or (_reported_scan(scanner, data_dir) or {}).get("id") == scan_id:
        write_json_atomic(jobs / f"{scan_id}.cancel", {"requested": int(time.time())})
        return "in corso"
    if any((jobs / place / f"{scan_id}.json").exists() for place in ("done", "failed", "cancelled")) or scan_id.startswith("p"):
        raise ScanFinished(scan_id)  # delle periodiche non resta un file del job
    raise UnknownScan(scan_id)
