"""Salvataggio delle scansioni come snapshot e confronto con lo storico (RS-1.2, RS-1.3).

Flusso: XML di Nmap → parsers.nmap → save_scan() → (snapshot salvato, variazioni)
→ pipeline.plan_pipeline() decide se servono Nikto, CVE e LLM.
"""

import dataclasses
import ipaddress
from collections.abc import Callable, Iterable

from sqlalchemy import and_, func, or_
from sqlalchemy.orm import selectinload
from sqlmodel import Session, col, select

from . import models
from .diff import diff_scan
from .domain import UNIDENTIFIED_SERVICES, Coverage, HostInfo, NmapScan, PortInfo, SnapshotDiff, coverage_from_specs, covers

# Ricostruzione dell'ultimo stato noto: righe di storico lette per blocco (per host ancora da completare,
# di solito ne bastano 1-2) e massimo di scansioni lette per host.
_STATE_ROWS_PER_HOST = 2
_STATE_MIN_ROWS = 20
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


def comparable(host: HostInfo, find_identified: Callable[[str, PortInfo], PortInfo | None]) -> HostInfo:
    """Stato precedente da usare nel confronto: le porte aperte con il servizio non riconosciuto
    (es. "tcpwrapped" per un momento di sovraccarico) prendono l'ultima rilevazione riconosciuta.
    Così, quando il servizio torna riconoscibile, non sembra un servizio nuovo.
    `find_identified(ip, porta)` restituisce quella rilevazione, se c'è (vedi last_identified)."""
    ports = []
    for port in host.ports:
        if port.state == "open" and not port.identified:
            port = find_identified(host.ip, port) or port
        ports.append(port)
    return dataclasses.replace(host, ports=ports)


@dataclasses.dataclass
class _StateBuilder:
    """Stato in costruzione di un host mentre si scorre il suo storico (vedi known_states)."""

    ports: dict[tuple[int, str], PortInfo] = dataclasses.field(default_factory=dict)
    covered: dict[str, set[int]] = dataclasses.field(default_factory=dict)
    scans: int = 0
    complete: bool = False

    def add(self, scan: models.HostScan, coverage: Coverage, wanted: Coverage) -> None:
        """Aggiunge una scansione in cui l'host era online (le altre non dicono nulla sulle porte)."""
        self.scans += 1
        for port in scan.ports:
            key = (port.port, port.protocol)
            if key not in self.ports and key[0] not in self.covered.get(key[1], ()):
                self.ports[key] = to_port_info(port)
        if coverage is None:  # copertura sconosciuta = tutte le porte: niente di più vecchio conta
            self.complete = True
            return
        for protocol, numbers in coverage.items():
            self.covered.setdefault(protocol, set()).update(numbers)
        if wanted is not None and all(numbers <= self.covered.get(protocol, set()) for protocol, numbers in wanted.items()):
            self.complete = True
            return
        if self.scans >= _STATE_MAX_SCANS:
            self.complete = True


def known_states(session: Session, ips: Iterable[str], taken_at, wanted: Coverage = None) -> dict[str, HostInfo]:
    """Ultimo stato noto di ogni host prima di `taken_at`: è il termine di confronto di una nuova scansione.

    - Stato, nome e latenza vengono dall'ultima scansione dell'host.
    - Le porte vengono dall'ultima scansione in cui l'host era **online**: un dispositivo che si spegne
      (telefono o portatile in standby) e si riaccende con gli stessi servizi non sembra un host con porte nuove.
    - Una porta che una scansione non ha controllato (es. 8443 in una "rapida", che ne controlla 100) resta
      com'era nell'ultima scansione che l'aveva controllata, invece di sparire.
    - Le porte aperte con il servizio non riconosciuto prendono l'ultima rilevazione riconosciuta (comparable).

    `wanted` sono le porte controllate dalla scansione da confrontare: basta che lo stato sia esatto su
    quelle, quindi la lettura dello storico si ferma appena sono tutte coperte (di solito alla prima
    scansione online con lo stesso profilo). None = tutte le porte.

    Lo storico di tutti gli host si legge insieme, a blocchi, dal più recente: poche query anche per una
    LAN intera. Le scansioni con l'host spento si saltano già nella query: per un dispositivo spento da
    settimane si arriva subito all'ultima volta online, senza rileggere tutto lo storico.
    Gli host mai visti prima non compaiono nel risultato.
    """
    latest = latest_scans_before(session, ips, taken_at)
    builders = {ip: _StateBuilder() for ip in latest}
    coverages: dict[int, Coverage] = {}  # copertura di ogni snapshot letto, calcolata una volta sola
    cursor: tuple | None = None  # (taken_at, id) dell'ultima riga letta: le righe più recenti sono già state viste
    while True:
        pending = [ip for ip, builder in builders.items() if not builder.complete]
        if not pending:
            break
        batch = max(_STATE_MIN_ROWS, _STATE_ROWS_PER_HOST * len(pending))
        query = (
            select(models.HostScan, models.Snapshot)
            .join(models.Snapshot)
            .where(col(models.HostScan.ip).in_(pending), models.HostScan.status == "online", models.Snapshot.taken_at < taken_at)
            .options(selectinload(models.HostScan.ports))
            .order_by(col(models.Snapshot.taken_at).desc(), col(models.HostScan.id).desc())
            .limit(batch)
        )
        if cursor is not None:
            query = query.where(or_(
                models.Snapshot.taken_at < cursor[0],
                and_(models.Snapshot.taken_at == cursor[0], col(models.HostScan.id) < cursor[1]),
            ))
        rows = session.exec(query).all()
        for scan, snapshot in rows:
            builder = builders[scan.ip]
            if not builder.complete:
                if snapshot.id not in coverages:
                    coverages[snapshot.id] = coverage_from_specs(snapshot.scanned_ports)
                builder.add(scan, coverages[snapshot.id], wanted)
        if len(rows) < batch:
            break  # storico finito
        cursor = (rows[-1][1].taken_at, rows[-1][0].id)

    states = {}
    for ip, builder in builders.items():
        last = latest[ip]
        ordered = sorted(builder.ports.values(), key=lambda port: (port.protocol, port.port))
        state = HostInfo(ip=ip, status=last.status, hostname=last.hostname, latency_ms=last.latency_ms, ports=ordered)
        states[ip] = comparable(state, lambda host_ip, port: last_identified(session, host_ip, port, taken_at))
    return states


def known_state(session: Session, ip: str, taken_at, wanted: Coverage = None) -> HostInfo | None:
    """Ultimo stato noto di un solo host (vedi known_states); None se non era mai stato visto."""
    return known_states(session, [ip], taken_at, wanted).get(ip)


def _with_ports(coverage: Coverage, hosts: Iterable[HostInfo]) -> Coverage:
    """Porte su cui lo stato precedente deve essere esatto: quelle controllate più quelle trovate aperte
    (con Nmap coincidono, ma così il confronto resta esatto anche con un XML senza <scaninfo> completo)."""
    if coverage is None:
        return None
    wanted = {protocol: set(numbers) for protocol, numbers in coverage.items()}
    for host in hosts:
        for port in host.ports:
            wanted.setdefault(port.protocol, set()).add(port.port)
    return {protocol: frozenset(numbers) for protocol, numbers in wanted.items()}


def compare_with_history(
    session: Session, hosts: list[HostInfo], taken_at, *, coverage: Coverage = None, baseline: bool = False
) -> SnapshotDiff:
    """Confronta gli host di una scansione con l'ultimo stato noto di ciascuno (vedi known_state).

    Lo usano sia l'import di una scansione sia le API dello storico, così la dashboard mostra
    esattamente le variazioni che hanno deciso Nikto, CVE e LLM.
    """
    if baseline:
        return diff_scan(hosts, {}, baseline=True)
    previous = known_states(session, (host.ip for host in hosts), taken_at, _with_ports(coverage, hosts))
    return diff_scan(hosts, previous, coverage=coverage)


def _advance(state: HostInfo | None, scan: HostInfo, coverage: Coverage) -> HostInfo:
    """Ultimo stato noto dopo una scansione dell'host: stessa regola di known_states, un passo alla volta.

    Online: le porte della scansione più quelle dello stato precedente che la scansione non ha controllato.
    Offline: restano le porte dell'ultima volta online, cambia solo lo stato.
    """
    if scan.status != "online":
        ports = state.ports if state is not None else []
        return dataclasses.replace(scan, ports=list(ports))
    seen = {port.key for port in scan.ports}
    kept = [] if state is None or coverage is None else [
        port for port in state.ports if port.key not in seen and not covers(coverage, port.key)
    ]
    return dataclasses.replace(scan, ports=sorted([*scan.ports, *kept], key=lambda port: (port.protocol, port.port)))


def history_diffs(session: Session, snapshots: list[models.Snapshot]) -> dict[int, SnapshotDiff]:
    """Confronti di più snapshot (per l'API dello storico), identici a quelli di compare_with_history.

    Invece di ricostruire lo stato di ogni host per ogni snapshot, lo ricostruisce una volta prima del più
    vecchio e lo fa avanzare snapshot per snapshot: il costo non dipende da quanto sono vecchi i dati.
    Allo stesso modo tiene in memoria l'ultima rilevazione riconosciuta di ogni porta: il database si
    interroga al massimo un paio di volte per porta, non a ogni snapshot.
    Gli snapshot devono avere host e porte già caricati (selectinload), come in views.snapshots_query.
    """
    ordered = sorted(snapshots, key=lambda snapshot: (snapshot.taken_at, snapshot.id))
    if not ordered:
        return {}
    first = ordered[0]
    is_first_ever = session.exec(
        select(models.Snapshot.id).where(models.Snapshot.taken_at < first.taken_at).limit(1)
    ).first() is None

    coverages = {snapshot.id: coverage_from_specs(snapshot.scanned_ports) for snapshot in ordered}
    hosts_of = {snapshot.id: [to_host_info(scan) for scan in snapshot.hosts] for snapshot in ordered}
    # Porte su cui lo stato iniziale deve essere esatto: quelle di tutti gli snapshot della finestra.
    wanted: Coverage = {}
    for snapshot in ordered:
        needed = _with_ports(coverages[snapshot.id], hosts_of[snapshot.id])
        if needed is None:
            wanted = None
            break
        for protocol, numbers in needed.items():
            wanted[protocol] = wanted.get(protocol, frozenset()) | numbers
    ips = dict.fromkeys(scan.ip for snapshot in ordered for scan in snapshot.hosts)
    states: dict[str, HostInfo] = known_states(session, ips, first.taken_at, wanted)

    PortKey = tuple[str, int, str]  # (ip, porta, protocollo)
    identified: dict[PortKey, PortInfo | None] = {}  # ultima rilevazione riconosciuta prima dello snapshot corrente
    recent: dict[PortKey, PortInfo] = {}  # rilevazioni dell'istante corrente: contano solo per gli snapshot successivi

    def find_identified(ip: str, port: PortInfo) -> PortInfo | None:
        key = (ip, *port.key)
        if key not in identified:  # non ancora riconosciuta nella finestra: si cerca nello storico
            identified[key] = last_identified(session, ip, port, snapshot.taken_at)
        return identified[key]

    diffs = {}
    for index, snapshot in enumerate(ordered):
        if index and snapshot.taken_at != ordered[index - 1].taken_at:
            if ordered[index - 1].taken_at == first.taken_at:
                identified.clear()  # fuori dalla finestra può esserci uno snapshot con la stessa data del primo
            identified.update(recent)
            recent.clear()
        hosts = hosts_of[snapshot.id]
        coverage = coverages[snapshot.id]
        if index == 0 and is_first_ever:
            diffs[snapshot.id] = diff_scan(hosts, {}, baseline=True)
        else:
            previous = {
                host.ip: comparable(states[host.ip], find_identified) for host in hosts if host.ip in states
            }
            diffs[snapshot.id] = diff_scan(hosts, previous, coverage=coverage)
        for host in hosts:
            states[host.ip] = _advance(states.get(host.ip), host, coverage)
            recent.update({(host.ip, *port.key): port for port in host.ports if port.state == "open" and port.identified})
    return diffs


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
