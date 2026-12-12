"""Salvataggio delle scansioni come snapshot e confronto con lo storico (RS-1.2, RS-1.3).

Flusso: XML di Nmap → parsers.nmap → save_scan() → (snapshot salvato, variazioni)
→ pipeline.plan_pipeline() decide se servono Nikto, CVE e LLM.
"""

import dataclasses
import ipaddress
from collections.abc import Iterable

from sqlalchemy import and_, func, or_
from sqlmodel import Session, col, select

from . import models
from .diff import diff_scan
from .domain import UNIDENTIFIED_SERVICES, Coverage, HostInfo, NmapScan, PortInfo, SnapshotDiff, coverage_from_specs

# Scansioni di un host lette per volta, e al massimo, per ricostruirne l'ultimo stato noto.
_STATE_BATCH = 50
_STATE_MAX_SCANS = 2000


def to_port_info(port: models.Port) -> PortInfo:
    return PortInfo(
        port=port.port, protocol=port.protocol, state=port.state, service=port.service,
        product=port.product, version=port.version, cpe=port.cpe, tunnel=port.tunnel,
    )


def to_host_info(scan: models.HostScan) -> HostInfo:
    return HostInfo(ip=scan.ip, status=scan.status, hostname=scan.hostname, latency_ms=scan.latency_ms, ports=[to_port_info(port) for port in scan.ports])


def _networks(targets: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Bersagli Nmap interpretabili come reti o singoli IP (hostname e intervalli vengono ignorati)."""
    networks = []
    for target in targets:
        try:
            networks.append(ipaddress.ip_network(target, strict=False))
        except ValueError:
            continue
    return networks


def latest_scans_before(session: Session, ips: Iterable[str], taken_at) -> dict[str, models.HostScan]:
    """Per ogni IP, la scansione più recente precedente a `taken_at` (da qualunque snapshot).

    Una sottoquery trova la data più recente per IP: non si carica tutto lo storico
    (con 90 giorni di conservazione sarebbero migliaia di righe per host).
    """
    ips = list(set(ips))
    if not ips:
        return {}
    newest = (
        select(models.HostScan.ip, func.max(models.Snapshot.taken_at).label("taken_at"))
        .join(models.Snapshot)
        .where(col(models.HostScan.ip).in_(ips), models.Snapshot.taken_at < taken_at)
        .group_by(models.HostScan.ip)
        .subquery()
    )
    rows = session.exec(
        select(models.HostScan)
        .join(models.Snapshot)
        .join(newest, and_(models.HostScan.ip == newest.c.ip, models.Snapshot.taken_at == newest.c.taken_at))
        .order_by(col(models.HostScan.id).desc())
    ).all()
    latest: dict[str, models.HostScan] = {}
    for row in rows:
        latest.setdefault(row.ip, row)
    return latest


def last_identified(session: Session, ip: str, port: PortInfo, taken_at) -> PortInfo | None:
    """Ultima rilevazione della porta in cui Nmap aveva riconosciuto il servizio, se c'è."""
    row = session.exec(
        select(models.Port)
        .join(models.HostScan)
        .join(models.Snapshot)
        .where(
            models.HostScan.ip == ip, models.Port.port == port.port, models.Port.protocol == port.protocol,
            models.Port.state == "open", models.Snapshot.taken_at < taken_at,
            or_(models.Port.product != "", models.Port.version != "", col(models.Port.service).not_in(UNIDENTIFIED_SERVICES)),
        )
        .order_by(col(models.Snapshot.taken_at).desc(), col(models.Port.id).desc())
        .limit(1)
    ).first()
    return to_port_info(row) if row is not None else None


def comparable(session: Session, host: HostInfo, taken_at) -> HostInfo:
    """Stato precedente da usare nel confronto: le porte aperte con il servizio non riconosciuto
    (es. "tcpwrapped" per un momento di sovraccarico) prendono l'ultima rilevazione riconosciuta.
    Così, quando il servizio torna riconoscibile, non sembra un servizio nuovo."""
    ports = []
    for port in host.ports:
        if port.state == "open" and not port.identified:
            port = last_identified(session, host.ip, port, taken_at) or port
        ports.append(port)
    return dataclasses.replace(host, ports=ports)


def known_state(session: Session, ip: str, taken_at, wanted: Coverage = None) -> HostInfo | None:
    """Ultimo stato noto di un host prima di `taken_at`: è il termine di confronto di una nuova scansione.

    - Stato, nome e latenza vengono dall'ultima scansione dell'host.
    - Le porte vengono dall'ultima scansione in cui l'host era **online**: un dispositivo che si spegne
      (telefono o portatile in standby) e si riaccende con gli stessi servizi non sembra un host con porte nuove.
    - Una porta che una scansione non ha controllato (es. 8443 in una "rapida", che ne controlla 100) resta
      com'era nell'ultima scansione che l'aveva controllata, invece di sparire.
    - Le porte aperte con il servizio non riconosciuto prendono l'ultima rilevazione riconosciuta (comparable).

    `wanted` sono le porte controllate dalla scansione da confrontare: basta che lo stato sia esatto su
    quelle, quindi la lettura dello storico si ferma appena sono tutte coperte (di solito alla prima
    scansione online con lo stesso profilo). None = tutte le porte.
    Restituisce None se l'host non era mai stato visto.
    """
    latest: models.HostScan | None = None
    ports: dict[tuple[int, str], PortInfo] = {}
    covered: dict[str, set[int]] = {}

    def is_covered(key: tuple[int, str]) -> bool:
        return key[0] in covered.get(key[1], ())

    offset = 0
    complete = False
    while not complete and offset < _STATE_MAX_SCANS:
        rows = session.exec(
            select(models.HostScan, models.Snapshot)
            .join(models.Snapshot)
            .where(models.HostScan.ip == ip, models.Snapshot.taken_at < taken_at)
            .order_by(col(models.Snapshot.taken_at).desc(), col(models.HostScan.id).desc())
            .offset(offset)
            .limit(_STATE_BATCH)
        ).all()
        for scan, snapshot in rows:
            latest = latest or scan
            if scan.status != "online":
                continue
            for port in scan.ports:
                key = (port.port, port.protocol)
                if key not in ports and not is_covered(key):
                    ports[key] = to_port_info(port)
            coverage = coverage_from_specs(snapshot.scanned_ports)
            if coverage is None:  # copertura sconosciuta = tutte le porte: niente di più vecchio conta
                complete = True
                break
            for protocol, numbers in coverage.items():
                covered.setdefault(protocol, set()).update(numbers)
            if wanted is not None and all(numbers <= covered.get(protocol, set()) for protocol, numbers in wanted.items()):
                complete = True
                break
        if len(rows) < _STATE_BATCH:
            break
        offset += _STATE_BATCH

    if latest is None:
        return None
    ordered = sorted(ports.values(), key=lambda port: (port.protocol, port.port))
    state = HostInfo(ip=ip, status=latest.status, hostname=latest.hostname, latency_ms=latest.latency_ms, ports=ordered)
    return comparable(session, state, taken_at)


def compare_with_history(
    session: Session, hosts: list[HostInfo], taken_at, *, coverage: Coverage = None, baseline: bool = False
) -> SnapshotDiff:
    """Confronta gli host di una scansione con l'ultimo stato noto di ciascuno (vedi known_state).

    Lo usano sia l'import di una scansione sia le API dello storico, così la dashboard mostra
    esattamente le variazioni che hanno deciso Nikto, CVE e LLM.
    """
    if baseline:
        return diff_scan(hosts, {}, baseline=True)
    previous = {}
    for ip in dict.fromkeys(host.ip for host in hosts):
        state = known_state(session, ip, taken_at, coverage)
        if state is not None:
            previous[ip] = state
    return diff_scan(hosts, previous, coverage=coverage)


def save_scan(
    session: Session,
    scan: NmapScan,
    *,
    kind: str = "periodica",
    profile: str = "servizi",
    source_file: str | None = None,
    commit: bool = True,
) -> tuple[models.Snapshot, SnapshotDiff]:
    """Salva una scansione Nmap come snapshot e la confronta con lo storico.

    Con commit=False lo snapshot riceve l'id ma la transazione resta aperta: il watcher
    salva snapshot e incident insieme, così un riavvio a metà non lascia dati parziali.

    Nmap non riporta gli host spenti: gli host già noti che rientrano nei bersagli
    della scansione ma non compaiono nell'XML vengono registrati come offline.
    """
    hosts = list(scan.hosts)
    seen = {host.ip for host in hosts}
    networks = _networks(scan.targets)
    for known in session.exec(select(models.Host)).all():
        if known.ip not in seen and any(ipaddress.ip_address(known.ip) in network for network in networks):
            hosts.append(HostInfo(ip=known.ip, status="offline", hostname=known.hostname))

    baseline = session.exec(select(models.Snapshot.id).limit(1)).first() is None
    diff = compare_with_history(session, hosts, scan.started_at, coverage=scan.coverage, baseline=baseline)

    snapshot = models.Snapshot(
        taken_at=scan.started_at,
        kind=kind,
        profile=profile,
        target=" ".join(scan.targets),
        duration_s=scan.duration_s,
        source_file=source_file,
        scanned_ports=dict(scan.scanned) or None,
        has_changes=diff.has_changes,
        hosts=[
            models.HostScan(
                ip=host.ip, hostname=host.hostname, status=host.status, latency_ms=host.latency_ms,
                ports=[
                    models.Port(
                        port=port.port, protocol=port.protocol, state=port.state, service=port.service,
                        product=port.product, version=port.version, cpe=port.cpe, tunnel=port.tunnel, is_web=port.is_web,
                    )
                    for port in host.ports
                ],
            )
            for host in hosts
        ],
    )
    session.add(snapshot)
    _update_inventory(session, hosts, scan.started_at)
    if commit:
        session.commit()
        session.refresh(snapshot)
    else:
        session.flush()
    return snapshot, diff


def _update_inventory(session: Session, hosts: list[HostInfo], seen_at) -> None:
    for host in hosts:
        record = session.get(models.Host, host.ip)
        if record is None:
            session.add(models.Host(ip=host.ip, hostname=host.hostname, first_seen=seen_at, last_seen=seen_at))
            continue
        if host.status == "online":
            record.last_seen = seen_at
            record.hostname = host.hostname or record.hostname
