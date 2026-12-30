"""Punteggio (0-100) e gravità di un incident, calcolati dal backend (RS-2.3).

Il numero non viene chiesto all'LLM, che potrebbe inventarlo: l'LLM riceve il
punteggio già calcolato e lo spiega. La regola è volutamente semplice, per
poterla spiegare nella relazione e nella dashboard:

- esposizione: un servizio nuovo vale 10 punti, più 5 per ogni rilievo di Nikto,
  fino a 45 (al massimo gravità "media": Nikto non indica la gravità dei rilievi);
- CVE: il CVSS più alto × 10, più 2 punti per ogni altra CVE con CVSS ≥ 7 (fino a +10);
  una CVE che Debian considera minore conta al massimo 5;
- punteggio = il maggiore dei due, al massimo 100;
- gravità = stesse fasce del CVSS applicate al punteggio / 10 (≥ 90 critica, ≥ 70 alta, ≥ 40 media).
"""

from . import models
from .severity import severity_from_cvss

EXPOSURE_BASE = 10
PER_NIKTO_FINDING = 5
NIKTO_CAP = 35
PER_EXTRA_HIGH_CVE = 2
EXTRA_CVE_CAP = 10
MINOR_CVSS = 5.0


def weight(match: models.CveMatch) -> float:
    """CVSS usato per il punteggio."""
    return min(match.cvss, MINOR_CVSS) if match.minor else match.cvss


def compute_score(cvss_values: list[float], nikto_findings: int) -> int:
    exposure = EXPOSURE_BASE + min(NIKTO_CAP, PER_NIKTO_FINDING * nikto_findings)
    if not cvss_values:
        return exposure
    ordered = sorted(cvss_values, reverse=True)
    high = sum(1 for value in ordered if value >= 7)
    cve_part = ordered[0] * 10 + min(EXTRA_CVE_CAP, PER_EXTRA_HIGH_CVE * max(0, high - 1))
    return min(100, round(max(cve_part, exposure)))


def severity_from_score(score: int) -> str:
    return severity_from_cvss(score / 10)


def apply_score(incident: models.Incident) -> None:
    incident.score = compute_score([weight(match) for match in incident.cves], len(incident.nikto))
    incident.severity = severity_from_score(incident.score)


def explain_score(incident: models.Incident) -> str:
    """Spiegazione in una riga, passata all'LLM e utile nella relazione."""
    skipped = len(incident.cves_excluded or [])
    excluded = f" ({skipped} escluse: già corrette o non rilevanti nel pacchetto Debian)" if skipped else ""
    if incident.cves:
        top = max(incident.cves, key=lambda match: (weight(match), match.cvss))
        minor = f", minore secondo Debian: conta al massimo {MINOR_CVSS:g}" if top.minor else ""
        return f"punteggio {incident.score}/100 ({incident.severity}): CVSS massimo {top.cvss} ({top.cve_id}{minor}), {len(incident.cves)} CVE{excluded}, {len(incident.nikto)} rilievi Nikto"
    cves = ", CVE non controllate perché il database CVE è vuoto" if incident.cve_checked is False else f" senza CVE note{excluded}"
    return f"punteggio {incident.score}/100 ({incident.severity}): {'servizio' if incident.requested else 'nuovo servizio'} esposto{cves}, {len(incident.nikto)} rilievi Nikto"
