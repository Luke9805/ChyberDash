"""Salvataggio delle scansioni come snapshot e confronto con lo storico (RS-1.2, RS-1.3).

Flusso: XML di Nmap → parsers.nmap → save_scan() → (snapshot salvato, variazioni)
→ pipeline.plan_pipeline() decide se servono Nikto, CVE e LLM.
"""

import ipaddress
from collections.abc import Iterable

from sqlalchemy import and_, func
from sqlmodel import Session, col, select

from . import models
from .diff import diff_scan
from .domain import HostInfo, NmapScan, PortInfo, SnapshotDiff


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
    previous = {ip: to_host_info(row) for ip, row in latest_scans_before(session, (host.ip for host in hosts), scan.started_at).items()}
    diff = diff_scan(hosts, previous, baseline=baseline)

    snapshot = models.Snapshot(
        taken_at=scan.started_at,
        kind=kind,
        profile=profile,
        target=" ".join(scan.targets),
        duration_s=scan.duration_s,
        source_file=source_file,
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
