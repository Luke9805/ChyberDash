"""Correlazione tra i servizi rilevati da Nmap e il database CVE offline (RS-2.2).

Si parte dal CPE che Nmap associa al servizio (es. cpe:/a:igor_sysoev:nginx:1.19.10)
e si cercano i criteri NVD con lo stesso prodotto, confrontando la versione con
quella esatta o con l'intervallo indicato.

Limiti noti (da citare nella relazione):
- serve il CPE di Nmap con una versione: senza, il servizio non viene correlato;
- le distribuzioni Linux applicano patch di sicurezza senza cambiare versione: per i pacchetti Debian
  riconoscibili si usa la valutazione di Debian (debian.py), per gli altri (es. Ubuntu) restano possibili falsi positivi;
- delle configurazioni NVD "applicazione AND sistema operativo" si considera solo l'applicazione.
"""

import logging
from dataclasses import dataclass
from urllib.parse import unquote

from sqlalchemy import select as sa_select
from sqlalchemy.engine import Connection
from sqlmodel import Session, select

from .. import models
from ..severity import severity_from_cvss
from . import debian, versions
from .db import cpe_match, cve

log = logging.getLogger("cyberdash.cve")

# Stesso prodotto, vendor diversi tra il dizionario di Nmap e quello di NVD (o cambiati negli anni).
VENDOR_ALIASES: dict[str, set[str]] = {
    "nginx": {"igor_sysoev", "nginx", "f5"},
    "mysql": {"mysql", "oracle"},
    "vsftpd": {"vsftpd", "beasts", "vsftpd_project"},
    "jetty": {"mortbay", "eclipse"},
}

# Oltre questo numero di CVE per servizio si tengono le più gravi (software molto vecchio).
MAX_PER_SERVICE = 50


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str


@dataclass(frozen=True)
class CveHit:
    cve_id: str
    cvss: float | None
    summary: str
    published: str
    fixed_in: str | None = None  # prima versione non vulnerabile, se NVD la indica (versionEndExcluding)


def parse_cpe(value: str | None) -> Cpe | None:
    """Accetta sia il formato URI di Nmap (cpe:/a:...) sia il formato 2.3 (cpe:2.3:a:...)."""
    if not value:
        return None
    value = value.strip().lower()
    if value.startswith("cpe:2.3:"):
        parts = value.split(":")[2:]
    elif value.startswith("cpe:/"):
        parts = [unquote(part) for part in value[5:].split(":")]
    else:
        return None
    parts += [""] * (4 - len(parts))
    part, vendor, product, version = parts[:4]
    if not vendor or not product:
        return None
    return Cpe(part=part, vendor=vendor, product=product, version="" if version in {"*", "-"} else version)


def rule_matches(rule, version: str) -> bool:
    exact = rule.version
    if exact == "-":
        return False  # "non applicabile": non dice nulla sulla versione
    if exact != "*":
        update = rule.version_update if rule.version_update not in {"*", "-", ""} else ""
        if update:
            return versions.compare(version, exact + update) == 0
        # "8.2" con aggiornamento qualsiasi comprende anche "8.2p1"
        if versions.compare(version, exact) == 0:
            return True
        return version.startswith(exact) and version[len(exact):len(exact) + 1].isalpha()
    return versions.in_range(
        version, start_incl=rule.start_incl, start_excl=rule.start_excl, end_incl=rule.end_incl, end_excl=rule.end_excl
    )


def find_cves(connection: Connection, cpe: Cpe, version: str) -> list[CveHit]:
    """CVE che colpiscono quel prodotto in quella versione, dalla più grave."""
    vendors = {cpe.vendor} | VENDOR_ALIASES.get(cpe.product, set())
    rows = connection.execute(
        sa_select(cpe_match, cve.c.cvss, cve.c.summary, cve.c.published)
        .join(cve, cve.c.cve_id == cpe_match.c.cve_id)
        .where(cpe_match.c.product == cpe.product, cpe_match.c.vendor.in_(vendors))
    ).all()
    hits: dict[str, CveHit] = {}
    for row in rows:
        if not rule_matches(row, version):
            continue
        hit = hits.get(row.cve_id)
        fixed = row.end_excl if row.version == "*" else None
        if hit is None:
            hits[row.cve_id] = CveHit(cve_id=row.cve_id, cvss=row.cvss, summary=row.summary, published=row.published, fixed_in=fixed)
        elif fixed and (hit.fixed_in is None or versions.compare(fixed, hit.fixed_in) > 0):
            hits[row.cve_id] = CveHit(cve_id=hit.cve_id, cvss=hit.cvss, summary=hit.summary, published=hit.published, fixed_in=fixed)
    return sorted(hits.values(), key=lambda hit: (hit.cvss or 0, hit.published), reverse=True)


def service_cpe(port: models.Port) -> tuple[Cpe, str] | None:
    """CPE applicativo del servizio e versione da confrontare (quella del CPE o, in mancanza, quella di Nmap)."""
    cpe = parse_cpe(port.cpe)
    if cpe is None or cpe.part != "a":
        return None
    version = versions.clean(cpe.version or port.version)
    return (cpe, version) if version else None


def correlate_incident(session: Session, connection: Connection, incident: models.Incident) -> int:
    """Assegna all'incident le CVE dei suoi servizi, al posto di quelle di un'analisi precedente. Restituisce quante sono."""
    host_scan = session.exec(
        select(models.HostScan).where(models.HostScan.snapshot_id == incident.snapshot_id, models.HostScan.ip == incident.host)
    ).first()
    if host_scan is None:
        return 0
    incident.cves.clear()
    known: set[str] = set()
    excluded: set[str] = set()
    for port in host_scan.ports:
        if port.port not in incident.ports:
            continue
        service = service_cpe(port)
        if service is None:
            log.info("INC-%04d porta %s: nessun CPE con versione, correlazione CVE non possibile", incident.id, port.port)
            continue
        cpe, version = service
        hits = find_cves(connection, cpe, version)
        banner = debian.parse_banner(port.version)
        verdicts: dict[str, debian.Verdict] = {}
        if installed := debian.find_installed(connection, cpe.product, port.version):
            verdicts = {hit.cve_id: installed.verdict(hit.cve_id, hit.published) for hit in hits}
            excluded |= {cve_id for cve_id, verdict in verdicts.items() if verdict == "esclusa"}
            hits = [hit for hit in hits if verdicts[hit.cve_id] != "esclusa"]
        if len(hits) > MAX_PER_SERVICE:
            log.info("INC-%04d porta %s: %d CVE, salvate le %d più gravi", incident.id, port.port, len(hits), MAX_PER_SERVICE)
        for hit in hits[:MAX_PER_SERVICE]:
            if hit.cve_id in known:
                continue
            known.add(hit.cve_id)
            incident.cves.append(
                models.CveMatch(
                    cve_id=hit.cve_id,
                    cvss=hit.cvss or 0.0,
                    severity=severity_from_cvss(hit.cvss),
                    product=port.product or cpe.product,
                    version=version,
                    summary=hit.summary,
                    # Un pacchetto si aggiorna con la distribuzione, non installando la versione indicata da NVD.
                    fixed_version=None if banner else hit.fixed_in,
                    distro=banner.distro if banner else None,
                    minor=verdicts.get(hit.cve_id) == "minore",
                )
            )
    incident.cves_excluded = sorted(excluded - known)
    return len(incident.cves)
