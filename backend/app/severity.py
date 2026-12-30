"""Livelli di gravità: stesse fasce della dashboard (ui/cyberdash/lib/severity.ts)."""

SEVERITY_ORDER = ("bassa", "media", "alta", "critica")


def severity_from_cvss(cvss: float | None) -> str:
    """Fasce CVSS v3: ≥ 9 critica, ≥ 7 alta, ≥ 4 media, altrimenti bassa."""
    if cvss is None:
        return "bassa"
    if cvss >= 9:
        return "critica"
    if cvss >= 7:
        return "alta"
    if cvss >= 4:
        return "media"
    return "bassa"


def severity_rank(level: str) -> int:
    return SEVERITY_ORDER.index(level)


def exceeds_threshold(level: str, threshold: str) -> bool:
    """RS-3.3: si notifica solo se la gravità raggiunge la soglia configurata."""
    return severity_rank(level) >= severity_rank(threshold)
