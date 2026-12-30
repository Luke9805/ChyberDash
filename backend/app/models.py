"""Tabelle del database (SQLModel).

Rispecchiano il flusso della relazione:
Nmap periodico → snapshot → confronto → Nikto (solo servizi web) → CVE → incident valutato dall'LLM.
I nomi dei campi sono in snake_case; le API li espongono in camelCase (vedi schemas.py),
nello stesso formato dei tipi della dashboard (ui/cyberdash/lib/types.ts).
"""

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, Column, UniqueConstraint
from sqlmodel import Field, Relationship, SQLModel


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# Elimina i figli insieme al padre: serve alla rotazione dei dati dopo 90 giorni (RNF-10).
CASCADE = {"cascade": "all, delete-orphan"}


# ───────────── Inventario e scansioni ─────────────

class Host(SQLModel, table=True):
    """Inventario degli host visti almeno una volta. Il ruolo è modificabile dall'amministratore."""

    ip: str = Field(primary_key=True, max_length=45)
    hostname: Optional[str] = None
    role: str = ""
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)


class Snapshot(SQLModel, table=True):
    """Fotografia della rete salvata a ogni scansione Nmap (RS-1.2)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    taken_at: datetime = Field(default_factory=utcnow, index=True)
    kind: str = "periodica"  # periodica | manuale
    profile: str = "servizi"  # rapida | servizi | completa
    target: str
    duration_s: float = 0.0
    source_file: Optional[str] = None  # XML di Nmap da cui è stato ricavato
    # Porte controllate per protocollo, come le scrive Nmap: {"tcp": "1,3-4,..."}. None = sconosciute
    # (snapshot precedenti a questo campo): il confronto le tratta come "tutte le porte".
    scanned_ports: Optional[dict] = Field(default=None, sa_column=Column(JSON, nullable=True))
    # Esito del confronto con lo snapshot precedente: None finché non è stato calcolato.
    has_changes: Optional[bool] = None

    hosts: list["HostScan"] = Relationship(back_populates="snapshot", sa_relationship_kwargs=CASCADE)


class HostScan(SQLModel, table=True):
    """Risultato Nmap di un host dentro uno snapshot."""

    __table_args__ = (UniqueConstraint("snapshot_id", "ip"),)

    id: Optional[int] = Field(default=None, primary_key=True)
    snapshot_id: int = Field(foreign_key="snapshot.id", index=True, ondelete="CASCADE")
    ip: str = Field(index=True, max_length=45)
    hostname: Optional[str] = None
    status: str = "online"  # online | offline (Nmap non conosce lo stato "attenzione")
    latency_ms: Optional[float] = None

    snapshot: Optional[Snapshot] = Relationship(back_populates="hosts")
    ports: list["Port"] = Relationship(back_populates="host_scan", sa_relationship_kwargs=CASCADE)


class Port(SQLModel, table=True):
    __table_args__ = (UniqueConstraint("host_scan_id", "port", "protocol"),)

    id: Optional[int] = Field(default=None, primary_key=True)
    host_scan_id: int = Field(foreign_key="hostscan.id", index=True, ondelete="CASCADE")
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    cpe: Optional[str] = None  # usato per la correlazione CVE (Fase 4)
    tunnel: Optional[str] = None  # "ssl" se c'è TLS davanti al servizio: decide -ssl/-nossl per Nikto
    is_web: bool = False  # HTTP/HTTPS: abilita Nikto (RS-1.4)

    host_scan: Optional[HostScan] = Relationship(back_populates="ports")


# ───────────── Incident ─────────────

NIKTO_STOPPED = "scansione Nikto interrotta dall'utente"  # NiktoRun.error dei job bloccati dalla dashboard


class Incident(SQLModel, table=True):
    """Pacchetto "incident" generato dal backend e valutato dall'LLM (RS-2.3)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=utcnow, index=True)
    snapshot_id: int = Field(foreign_key="snapshot.id", index=True, ondelete="CASCADE")
    host: str = Field(index=True, max_length=45)
    ports: list[int] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    title: str
    severity: str  # critica | alta | media | bassa
    score: int = 0  # 0-100, calcolato dal backend e non dall'LLM
    status: str = Field(default="aperto", index=True)  # aperto | in analisi | risolto
    nikto_run: bool = False
    raw_nikto: Optional[str] = None
    # False: database CVE vuoto, quindi "0 CVE" non significa "nessuna vulnerabilità". None: non ancora
    # controllato, oppure incident precedente a questo campo.
    cve_checked: Optional[bool] = None
    # CVE che NVD associa alla versione, ma già corrette o non rilevanti nel pacchetto Debian installato.
    cves_excluded: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False, server_default="[]"))
    notified: bool = False
    # Notifica email (RS-3.3): quando è partita, ultimo errore e tentativi falliti (vedi app/notify.py).
    notified_at: Optional[datetime] = None
    notify_error: Optional[str] = None
    notify_attempts: int = Field(default=0, sa_column_kwargs={"server_default": "0"})
    # Porte già aperte alla prima scansione (analizzate allora o, più tardi, su richiesta): non sono servizi nuovi.
    requested: bool = Field(default=False, sa_column_kwargs={"server_default": "0"})
    # A che punto è l'analisi: nikto (attende lo scanner) → cve → llm → completo.
    # Serve al backend per riprendere il lavoro dopo un riavvio; la dashboard mostra solo gli incident completi.
    stage: str = Field(default="completo", index=True)

    # Host dell'inventario: serve solo per leggerne il nome.
    inventory: Optional[Host] = Relationship(sa_relationship_kwargs={
        "primaryjoin": "foreign(Incident.host) == Host.ip", "viewonly": True, "uselist": False, "lazy": "selectin",
    })
    nikto_runs: list["NiktoRun"] = Relationship(back_populates="incident", sa_relationship_kwargs=CASCADE)
    nikto: list["NiktoFinding"] = Relationship(back_populates="incident", sa_relationship_kwargs=CASCADE)
    cves: list["CveMatch"] = Relationship(back_populates="incident", sa_relationship_kwargs=CASCADE)
    llm: Optional["LlmReport"] = Relationship(back_populates="incident", sa_relationship_kwargs={**CASCADE, "uselist": False})

    @property
    def hostname(self) -> Optional[str]:
        return self.inventory.hostname if self.inventory else None

    @property
    def nikto_status(self) -> str:
        """Com'è andato Nikto: la dashboard deve distinguere "non serviva" da "interrotto" o "fallito"."""
        runs = self.nikto_runs
        if not runs:
            return "non previsto"  # nessun servizio web (RS-1.4)
        if any(run.state == "in coda" for run in runs):
            return "in attesa"
        done = sum(run.state == "completato" for run in runs)
        if done:
            return "completato" if done == len(runs) else "parziale"
        return "interrotto" if any(run.error == NIKTO_STOPPED for run in runs) else "fallito"


class NiktoRun(SQLModel, table=True):
    """Scansione Nikto chiesta allo scanner tramite la coda su file (/data/jobs/nikto/<name>.json)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True)  # nome del job e dell'XML prodotto (nikto-<esadecimale>)
    incident_id: int = Field(foreign_key="incident.id", index=True, ondelete="CASCADE")
    host: str = Field(max_length=45)
    port: int
    ssl: bool = False
    state: str = Field(default="in coda", index=True)  # in coda | completato | fallito
    created_at: datetime = Field(default_factory=utcnow)
    finished_at: Optional[datetime] = None
    error: Optional[str] = None

    incident: Optional[Incident] = Relationship(back_populates="nikto_runs")


class NiktoFinding(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    incident_id: int = Field(foreign_key="incident.id", index=True, ondelete="CASCADE")
    port: int
    path: str = "/"
    description: str
    reference: Optional[str] = None

    incident: Optional[Incident] = Relationship(back_populates="nikto")


class CveMatch(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    incident_id: int = Field(foreign_key="incident.id", index=True, ondelete="CASCADE")
    cve_id: str = Field(index=True)
    cvss: float
    severity: str
    product: str
    version: str
    summary: str
    fixed_version: Optional[str] = None  # prima versione corretta secondo NVD, se nota; None per i pacchetti
    distro: Optional[str] = None  # Debian | Raspbian | Ubuntu: il servizio è un pacchetto della distribuzione
    minor: bool = Field(default=False, sa_column_kwargs={"server_default": "0"})  # "Minor issue" per Debian: pesa meno

    incident: Optional[Incident] = Relationship(back_populates="cves")


class LlmReport(SQLModel, table=True):
    """Report prodotto dal modello locale via Ollama (RS-2.4)."""

    incident_id: int = Field(foreign_key="incident.id", primary_key=True, ondelete="CASCADE")
    model: str
    generated_at: datetime = Field(default_factory=utcnow)
    duration_s: float  # tempo di inferenza, per verificare RNF-1 (≤ 60 s)
    risk_description: str
    # [{"level": "alta", "title": "...", "text": "..."}]
    mitigations: list[dict] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))

    incident: Optional[Incident] = Relationship(back_populates="llm")


# ───────────── Configurazione e accesso ─────────────

class Settings(SQLModel, table=True):
    """Impostazioni di sistema: una sola riga (id = 1)."""

    id: int = Field(default=1, primary_key=True)
    interval_min: int = 30
    # Vuoto di default: nessuna rete viene scansionata finché l'amministratore non la autorizza.
    target_subnets: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    notify_threshold: str = "alta"
    notify_channel: str = "email"
    notify_target: str = ""
    ollama_model: str = "qwen3.5:9b"
    retention_days: int = 90  # massimo 90 (RNF-10)


class User(SQLModel, table=True):
    """Utenti della dashboard (RS-3.1). Si salva solo l'hash della password, mai la password in chiaro."""

    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    password_hash: str
    # Solo l'amministratore può ripristinare CyberDash (app/reset.py). È il primo utente creato.
    is_admin: bool = Field(default=False, sa_column_kwargs={"server_default": "0"})
    created_at: datetime = Field(default_factory=utcnow)
