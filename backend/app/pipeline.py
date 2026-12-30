"""Regole che decidono cosa fare dopo il confronto tra snapshot.

Seguono i requisiti della relazione (la dashboard le mostra tramite GET /history):
- prima scansione in assoluto: si analizzano tutte le porte aperte, perché non è detto che siano sicure;
- RS-1.3: nessuna variazione → si aggiorna solo lo storico, niente Nikto né LLM;
- RS-1.4: porta web aperta o modificata → scansione mirata con Nikto;
          porta non web → direttamente alla correlazione CVE;
- variazioni che non aprono servizi (porte chiuse, host spento) → solo storico.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field

from .domain import HostInfo, PortInfo, SnapshotDiff


@dataclass(frozen=True)
class NiktoJob:
    """Richiesta di scansione Nikto per un servizio web (scritta nella coda su file, Fase 2)."""

    host: str
    port: int
    ssl: bool  # Nikto va lanciato con -ssl o -nossl esplicito (vedi parsers/nikto.py)


@dataclass(frozen=True)
class AnalysisTarget:
    """Servizio da passare alla correlazione CVE e poi all'LLM."""

    host: str
    port: PortInfo
    via_nikto: bool  # True: si aspetta prima il risultato di Nikto


@dataclass
class PipelinePlan:
    nikto_jobs: list[NiktoJob] = field(default_factory=list)
    analysis: list[AnalysisTarget] = field(default_factory=list)
    reason: str = ""

    @property
    def needs_analysis(self) -> bool:
        return bool(self.analysis)


def plan_pipeline(diff: SnapshotDiff, hosts: Iterable[HostInfo] = ()) -> PipelinePlan:
    """`hosts`: quelli della scansione, usati solo se è la prima (non c'è nulla con cui confrontarli)."""
    if not diff.baseline and not diff.has_changes:
        return PipelinePlan(reason="Nessuna variazione: storico aggiornato")

    plan = PipelinePlan()
    if diff.baseline:
        opened = [(host.ip, port) for host in hosts for port in host.ports if port.state == "open"]
    else:
        opened = [(host.ip, port) for host in diff.hosts for port in host.opened]
    for ip, port in opened:
        if port.is_web:
            plan.nikto_jobs.append(NiktoJob(host=ip, port=port.port, ssl=port.uses_tls))
        plan.analysis.append(AnalysisTarget(host=ip, port=port, via_nikto=port.is_web))

    if not plan.analysis:
        plan.reason = "Prima scansione: nessuna porta aperta" if diff.baseline else "Nessun nuovo servizio da analizzare (porte chiuse o host offline): storico aggiornato"
    else:
        web = len(plan.nikto_jobs)
        other = len(plan.analysis) - web
        parts = []
        if web:
            parts.append(f"{web} servizi web → Nikto")
        if other:
            parts.append(f"{other} servizi non web → CVE diretto")
        plan.reason = ("Prima scansione, analisi di tutte le porte: " if diff.baseline else "") + ", ".join(parts)
    return plan
