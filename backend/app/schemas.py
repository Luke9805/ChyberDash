"""Schemi delle API (Pydantic).

Sono il "contratto" tra backend e dashboard: i campi, in camelCase, corrispondono
uno a uno ai tipi di ui/cyberdash/lib/types.ts. Il test tests/test_contract.py
controlla che i due lati restino allineati.
"""

import ipaddress
from datetime import datetime, timezone
from typing import Annotated, Literal, Optional

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator
from pydantic.alias_generators import to_camel


Severity = Literal["critica", "alta", "media", "bassa"]
HostStatus = Literal["online", "warning", "offline"]
IncidentStatus = Literal["aperto", "in analisi", "risolto"]
ScanKind = Literal["periodica", "manuale"]
ScanProfile = Literal["rapida", "servizi", "completa"]
NotifyChannel = Literal["email", "telegram", "webhook"]


def _as_utc(value: datetime) -> datetime:
    # SQLite non conserva il fuso orario: le date salvate in UTC tornano "naive".
    # Senza fuso la dashboard le interpreterebbe come ora locale.
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


UtcDatetime = Annotated[datetime, AfterValidator(_as_utc)]


class ApiModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, from_attributes=True)


# ───────────── Codici leggibili degli ID ─────────────

def snapshot_code(snapshot_id: int) -> str:
    return f"S-{snapshot_id}"


def incident_code(incident_id: int) -> str:
    return f"INC-{incident_id:04d}"


def parse_code(code: str, prefix: str) -> Optional[int]:
    """'INC-0042' → 42. Restituisce None se il codice non è valido."""
    head, _, number = code.partition("-")
    return int(number) if head == prefix and number.isdigit() else None


# ───────────── Scansioni ─────────────

class PortOut(ApiModel):
    port: int
    protocol: Literal["tcp", "udp"]
    state: Literal["open", "filtered"]
    service: str
    product: str
    version: str
    is_web: bool


class HostOut(ApiModel):
    ip: str
    hostname: Optional[str] = None
    role: str


class HostScanOut(ApiModel):
    ip: str
    status: HostStatus
    latency_ms: Optional[float] = None
    ports: list[PortOut]


class SnapshotOut(ApiModel):
    id: str
    taken_at: UtcDatetime
    kind: ScanKind
    profile: ScanProfile
    target: str
    duration_s: float
    hosts: list[HostScanOut]

    @field_validator("id", mode="before")
    @classmethod
    def _id_to_code(cls, value):
        return snapshot_code(value) if isinstance(value, int) else value


# ───────────── Incident ─────────────

class NiktoFindingOut(ApiModel):
    id: str
    port: int
    path: str
    description: str
    reference: Optional[str] = None

    @field_validator("id", mode="before")
    @classmethod
    def _id_to_code(cls, value):
        return f"N-{value}" if isinstance(value, int) else value


class CveMatchOut(ApiModel):
    cve_id: str
    cvss: float
    severity: Severity
    product: str
    version: str
    summary: str
    fixed_version: Optional[str] = None
    distro: Optional[str] = None
    minor: bool = False  # minore secondo Debian: nel punteggio pesa meno del CVSS


class Mitigation(ApiModel):
    level: Severity
    title: str
    text: str


class LlmReportOut(ApiModel):
    model: str
    generated_at: UtcDatetime
    duration_s: float
    risk_description: str
    mitigations: list[Mitigation]


class IncidentOut(ApiModel):
    id: str
    created_at: UtcDatetime
    snapshot_id: str
    host: str
    hostname: Optional[str] = None
    ports: list[int]
    title: str
    severity: Severity
    score: int = Field(ge=0, le=100)
    status: IncidentStatus
    nikto_run: bool
    nikto_status: Literal["non previsto", "in attesa", "completato", "parziale", "interrotto", "fallito"]
    nikto: list[NiktoFindingOut]
    raw_nikto: Optional[str] = None
    cves: list[CveMatchOut]
    cves_excluded: list[str] = []  # già corrette o non rilevanti nel pacchetto Debian installato
    cve_checked: Optional[bool] = None  # False: database CVE vuoto al momento dell'analisi
    llm: Optional[LlmReportOut] = None  # None finché Ollama non ha risposto
    notified: bool
    notified_at: Optional[UtcDatetime] = None
    notify_error: Optional[str] = None  # perché la notifica non è (ancora) partita

    @field_validator("id", mode="before")
    @classmethod
    def _id_to_code(cls, value):
        return incident_code(value) if isinstance(value, int) else value

    @field_validator("snapshot_id", mode="before")
    @classmethod
    def _snapshot_to_code(cls, value):
        return snapshot_code(value) if isinstance(value, int) else value


class IncidentStatusIn(ApiModel):
    status: IncidentStatus


# ───────────── Impostazioni ─────────────

class SettingsSchema(ApiModel):
    """Usato sia in lettura (GET /settings) sia in scrittura (PUT /settings)."""

    interval_min: int = Field(ge=5, le=1440)
    target_subnets: list[str]
    notify_threshold: Severity
    notify_channel: NotifyChannel
    notify_target: str
    ollama_model: str = Field(min_length=1)
    retention_days: int = Field(ge=1, le=90)  # RNF-10: massimo 90 giorni

    @field_validator("notify_target")
    @classmethod
    def _valid_recipients(cls, target: str, info) -> str:
        """Per il canale email: uno o più indirizzi separati da virgola. Vuoto = notifiche disattivate."""
        if info.data.get("notify_channel") != "email":
            return target.strip()
        from .notify import parse_recipients  # import locale: notify importa questo modulo

        return ", ".join(parse_recipients(target))

    @field_validator("target_subnets")
    @classmethod
    def _valid_cidr(cls, subnets: list[str]) -> list[str]:
        normalized = []
        for subnet in subnets:
            try:
                normalized.append(str(ipaddress.ip_network(subnet.strip(), strict=False)))
            except ValueError as error:
                raise ValueError(f"Sottorete non valida: {subnet!r}. Usa la notazione CIDR, ad es. 192.168.1.0/24.") from error
        return normalized


# ───────────── Viste composte per la dashboard ─────────────

class PortCheckOut(ApiModel):
    """Cosa si sa davvero di una porta aperta: "nessun incident" non vuol dire "sicura"."""

    port: int
    # non analizzata: mai passata dalla pipeline (prima scansione fatta con una versione precedente).
    # non verificata: Nikto interrotto o fallito, oppure database CVE vuoto.
    status: Literal["verificata", "in analisi", "non verificata", "non analizzata"]
    nikto: bool  # Nikto ha controllato questa porta
    severity: Optional[Severity] = None  # dell'incident più recente sulla porta, se non è risolto


class HostOverviewOut(ApiModel):
    """HostOverview della dashboard: Host + ultima HostScan + riepilogo degli incident."""

    ip: str
    hostname: Optional[str] = None
    role: str
    status: HostStatus
    latency_ms: Optional[float] = None
    ports: list[PortOut]
    last_seen: UtcDatetime
    open_incidents: int
    max_severity: Optional[Severity] = None
    port_checks: list[PortCheckOut]  # una voce per ogni porta di `ports`


class HostRoleIn(ApiModel):
    role: str = Field(max_length=80)


class PortChangeOut(ApiModel):
    before: PortOut
    after: PortOut


class StatusChangeOut(ApiModel):
    before: HostStatus
    after: HostStatus


class HostDiffOut(ApiModel):
    ip: str
    added: list[PortOut]
    removed: list[PortOut]
    changed: list[PortChangeOut]
    status_change: Optional[StatusChangeOut] = None


class SnapshotDiffOut(ApiModel):
    from_id: Optional[str] = None
    to_id: str
    hosts: list[HostDiffOut]
    has_changes: bool


StageName = Literal["Nmap", "Confronto", "Nikto", "CVE", "LLM", "Notifica"]
StageStatus = Literal["ok", "saltata", "in corso", "in risposta", "errore"]  # in risposta: solo LLM


class PipelineStageOut(ApiModel):
    name: StageName
    status: StageStatus
    note: str


class IncidentAnalysisOut(ApiModel):
    """Incident non ancora completo: a che punto sono Nikto, CVE e LLM."""

    id: str
    host: str
    hostname: Optional[str] = None
    title: str
    stages: list[PipelineStageOut]


class PipelineRunOut(ApiModel):
    snapshot_id: str
    stages: list[PipelineStageOut]


class HistoryEntryOut(ApiModel):
    snapshot: SnapshotOut
    diff: SnapshotDiffOut
    pipeline: PipelineRunOut
    incident: Optional[IncidentOut] = None  # il più grave dello snapshot (compatibile con la UI attuale)
    incidents: list[IncidentOut]  # tutti gli incident completati dello snapshot (uno per host)


class EngineStatusOut(ApiModel):
    container: str
    status: Literal["attivo", "in attesa", "da configurare", "arrestato"]
    detail: str


# ───────────── Scansione manuale ─────────────

class ScanRequestIn(ApiModel):
    target: str = Field(min_length=1, max_length=100)
    profile: ScanProfile = "servizi"


class ScanJobOut(ApiModel):
    id: str
    target: str
    profile: ScanProfile
    status: Literal["in coda", "in corso", "completata", "fallita", "interrotta"]
    snapshot_id: Optional[str] = None  # disponibile quando la scansione è stata importata


# ───────────── Scansioni in corso ─────────────

class ActiveScanOut(ApiModel):
    """Scansione in corso o in coda, di qualunque tipo."""

    id: str
    scanner: Literal["nmap", "nikto"]
    kind: Literal["periodica", "manuale", "nikto"]
    target: str
    profile: Optional[ScanProfile] = None  # None per Nikto
    status: Literal["in coda", "in corso"]
    progress: Optional[int] = Field(default=None, ge=0, le=100)  # stima; None finché lo scanner non ne fornisce una
    phase: Optional[str] = None
    started_at: Optional[UtcDatetime] = None
    stopping: bool = False  # blocco richiesto ma non ancora eseguito


class ScanOutputOut(ApiModel):
    text: str


class OllamaModelOut(ApiModel):
    """Modello di Ollama nella pagina Impostazioni."""

    name: str
    description: str
    size_bytes: Optional[int] = None
    status: Literal["scaricato", "non scaricato", "in download", "in verifica", "annullamento"]
    in_use: bool
    progress: Optional[int] = Field(default=None, ge=0, le=100)
    downloaded_bytes: Optional[int] = None
    error: Optional[str] = None  # ultimo download non riuscito


class CveStatusOut(ApiModel):
    """Database CVE nella pagina Impostazioni."""

    count: int
    updated_at: Optional[UtcDatetime] = None
    complete: bool  # False: manca qualche annata
    status: Literal["fermo", "in corso", "annullamento"]
    current_feed: Optional[str] = None  # annata, oppure "modified"
    done: int
    total: int
    error: Optional[str] = None  # perché l'ultimo aggiornamento non è riuscito


class CveCheckOut(ApiModel):
    available: bool
    size_bytes: int


class ScanStopOut(ApiModel):
    id: str
    status: Literal["in corso", "interrotta"]  # in corso: lo scanner la sta fermando
