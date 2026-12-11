"""Coda su file tra backend e scanner (Fase 2).

Il volume condiviso /data è l'unico canale tra i container:

    /data/config/scan.json        backend → scanner-nmap   sottoreti, intervallo, profilo
    /data/jobs/nmap/<id>.json     backend → scanner-nmap   scansioni manuali dalla dashboard
    /data/jobs/nikto/<id>.json    backend → scanner-nikto  servizi web da analizzare (RS-1.4)
    /data/scans/incoming/*.xml    scanner-nmap → backend   letti da watcher.py
    /data/scans/nikto/*.xml       scanner-nikto → backend  letti da watcher.py
    /data/status/*.json           scanner → backend        heartbeat per lo stato dei container

Ogni file viene scritto con un nome temporaneo nascosto e poi rinominato:
chi legge non vede mai un file scritto a metà.
"""

import ipaddress
import json
import os
import secrets
import time
from collections.abc import Iterable
from pathlib import Path

from . import models

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
PROFILES = ("rapida", "servizi", "completa")
PERIODIC_PROFILE = "servizi"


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
