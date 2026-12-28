"""Strutture dati interne della pipeline, indipendenti dal database.

I parser producono questi oggetti; il confronto tra snapshot e le regole della
pipeline lavorano su di essi. Così la logica si testa senza database e senza XML.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from typing import Optional

# Nomi di servizio Nmap che indicano un'applicazione web (RS-1.4: solo questi vanno a Nikto).
WEB_SERVICES = {"http", "https", "http-proxy", "http-alt", "https-alt", "http-mgmt", "https-wmgmt", "ssl/http", "ssl/https"}


def is_web_service(service: str, tunnel: Optional[str] = None) -> bool:
    name = service.lower()
    return name in WEB_SERVICES or name.startswith("http") or (tunnel == "ssl" and "http" in name)


UNIDENTIFIED_SERVICES = {"", "tcpwrapped", "unknown"}

# Porte controllate da una scansione, per protocollo (dall'elemento <scaninfo> di Nmap): una "rapida" ne
# controlla 100, una "servizi" 1000. None = copertura sconosciuta (snapshot salvati prima che venisse
# registrata, XML senza <scaninfo>): si assume che la scansione abbia controllato tutte le porte.
Coverage = Optional[dict[str, frozenset[int]]]


# In cache: ogni profilo produce sempre la stessa stringa (circa 4 KB per "servizi") e lo storico la rilegge a ogni snapshot.
@lru_cache(maxsize=16)
def parse_port_ranges(spec: str) -> frozenset[int]:
    """"1,3-4,80" → {1, 3, 4, 80}. Solleva ValueError se il formato non è quello di Nmap."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        first, _, last = part.partition("-")
        start, end = int(first), int(last or first)
        if not 0 <= start <= end <= 65535:
            raise ValueError(f"intervallo di porte non valido: {part}")
        ports.update(range(start, end + 1))
    return frozenset(ports)


def coverage_from_specs(specs: Optional[Mapping[str, str]]) -> Coverage:
    """Copertura da {"tcp": "1,3-4,..."}; vuota o illeggibile = sconosciuta."""
    if not specs:
        return None
    try:
        return {protocol: parse_port_ranges(spec) for protocol, spec in specs.items()}
    except (ValueError, AttributeError):
        return None


def covers(coverage: Coverage, key: tuple[int, str]) -> bool:
    """La scansione ha controllato questa porta (numero, protocollo)?"""
    port, protocol = key
    return coverage is None or port in coverage.get(protocol, frozenset())


@dataclass(frozen=True)
class PortInfo:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    cpe: Optional[str] = None
    tunnel: Optional[str] = None  # "ssl" se Nmap ha rilevato TLS davanti al servizio

    @property
    def key(self) -> tuple[int, str]:
        return (self.port, self.protocol)

    @property
    def is_web(self) -> bool:
        return is_web_service(self.service, self.tunnel)

    @property
    def uses_tls(self) -> bool:
        return self.tunnel == "ssl" or self.service.lower() in {"https", "https-alt", "ssl/http", "ssl/https"}

    @property
    def identified(self) -> bool:
        """Nmap ha riconosciuto il servizio? "tcpwrapped" (connessione accettata e chiusa senza dati) e "unknown"
        senza prodotto né versione non dicono nulla: capita con servizi sovraccarichi, in arresto o dietro
        un rate limit, e non vanno scambiati per un servizio diverso."""
        return bool(self.product or self.version) or self.service.lower() not in UNIDENTIFIED_SERVICES

    def same_service(self, other: "PortInfo") -> bool:
        """Due rilevazioni della stessa porta descrivono lo stesso servizio?"""
        return (self.service, self.product, self.version, self.state, self.tunnel) == (
            other.service, other.product, other.version, other.state, other.tunnel,
        )


@dataclass
class HostInfo:
    ip: str
    status: str = "online"  # online | offline
    hostname: Optional[str] = None
    latency_ms: Optional[float] = None
    ports: list[PortInfo] = field(default_factory=list)


@dataclass
class NmapScan:
    """Contenuto di un XML di Nmap."""

    started_at: datetime
    duration_s: float
    args: str
    targets: list[str]
    hosts: list[HostInfo]
    # Porte controllate, per protocollo, come le scrive Nmap: {"tcp": "1,3-4,6-7,..."}. Vuoto se manca <scaninfo>.
    scanned: dict[str, str] = field(default_factory=dict)

    @property
    def coverage(self) -> Coverage:
        return coverage_from_specs(self.scanned)


@dataclass(frozen=True)
class NiktoItem:
    test_id: str  # ID del test Nikto (es. "999957")
    path: str
    description: str
    method: str = "GET"
    osvdb: Optional[str] = None


@dataclass
class NiktoScan:
    """Contenuto di un XML di Nikto."""

    ip: str
    hostname: str
    port: int
    url: str
    banner: Optional[str]
    duration_s: Optional[float]
    items: list[NiktoItem]


# ───────────── Confronto ─────────────

@dataclass(frozen=True)
class PortChange:
    before: PortInfo
    after: PortInfo


@dataclass
class HostDiff:
    ip: str
    added: list[PortInfo] = field(default_factory=list)
    removed: list[PortInfo] = field(default_factory=list)
    changed: list[PortChange] = field(default_factory=list)
    status_change: Optional[tuple[str, str]] = None  # (prima, dopo)
    new_host: bool = False  # host mai visto prima

    @property
    def opened(self) -> list[PortInfo]:
        """Porte da analizzare: appena aperte o con un servizio diverso da prima."""
        return [*self.added, *(change.after for change in self.changed)]

    @property
    def change_count(self) -> int:
        return len(self.added) + len(self.removed) + len(self.changed) + (1 if self.status_change else 0) + (1 if self.new_host else 0)


@dataclass
class SnapshotDiff:
    hosts: list[HostDiff]
    baseline: bool = False  # primo snapshot in assoluto: niente con cui confrontarlo

    @property
    def has_changes(self) -> bool:
        return bool(self.hosts)

    @property
    def change_count(self) -> int:
        return sum(host.change_count for host in self.hosts)
