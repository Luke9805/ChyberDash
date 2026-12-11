"""Regole che decidono cosa fare dopo il confronto tra snapshot.

Seguono i requisiti della relazione (stesse regole di ui/cyberdash/lib/pipeline.ts):
- RS-1.3: nessuna variazione → si aggiorna solo lo storico, niente Nikto né LLM;
- RS-1.4: porta web aperta o modificata → scansione mirata con Nikto;
          porta non web → direttamente alla correlazione CVE;
- variazioni che non aprono servizi (porte chiuse, host spento) → solo storico.
"""

from dataclasses import dataclass, field

from .domain import PortInfo, SnapshotDiff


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


def plan_pipeline(diff: SnapshotDiff) -> PipelinePlan:
    if diff.baseline:
        return PipelinePlan(reason="Snapshot iniziale: nessun confronto possibile")
    if not diff.has_changes:
        return PipelinePlan(reason="Nessuna variazione: storico aggiornato")

    plan = PipelinePlan()
    for host in diff.hosts:
        for port in host.opened:
            if port.is_web:
                plan.nikto_jobs.append(NiktoJob(host=host.ip, port=port.port, ssl=port.uses_tls))
            plan.analysis.append(AnalysisTarget(host=host.ip, port=port, via_nikto=port.is_web))

    if not plan.analysis:
        plan.reason = "Nessun nuovo servizio da analizzare (porte chiuse o host offline): storico aggiornato"
    else:
        web = len(plan.nikto_jobs)
        other = len(plan.analysis) - web
        parts = []
        if web:
            parts.append(f"{web} servizi web → Nikto")
        if other:
            parts.append(f"{other} servizi non web → CVE diretto")
        plan.reason = ", ".join(parts)
    return plan
