"""Confronto differenziale tra scansioni (snapshot comparison, RS-1.2).

Versione Python di ui/cyberdash/lib/diff.ts: ora il calcolo ufficiale lo fa il backend.
"""

from collections.abc import Iterable, Mapping

from .domain import HostDiff, HostInfo, PortChange, PortInfo, SnapshotDiff


def _inconclusive(before: PortInfo, after: PortInfo) -> bool:
    """La porta resta aperta ma Nmap questa volta non ha riconosciuto il servizio: non è una variazione.

    Il caso inverso (servizio riconosciuto dopo una rilevazione vuota) è gestito da snapshots.py, che
    confronta con l'ultima rilevazione riconosciuta della porta: conta come variazione solo se il servizio
    non era mai stato identificato o è davvero diverso.
    """
    return before.state == after.state == "open" and not after.identified


def diff_host(previous: HostInfo | None, current: HostInfo) -> HostDiff | None:
    """Confronta la scansione attuale di un host con la sua scansione precedente.

    `previous` è None se l'host non era mai stato visto: tutte le sue porte sono nuove.
    Restituisce None se non è cambiato nulla.
    """
    before = {port.key: port for port in (previous.ports if previous else [])}
    after = {port.key: port for port in current.ports}

    added = [port for key, port in after.items() if key not in before]
    removed = [port for key, port in before.items() if key not in after]
    changed = [
        PortChange(before[key], port)
        for key, port in after.items()
        if key in before and not before[key].same_service(port) and not _inconclusive(before[key], port)
    ]

    status_change = None
    if previous is not None and previous.status != current.status:
        status_change = (previous.status, current.status)

    new_host = previous is None
    if not (added or removed or changed or status_change or (new_host and current.status == "online")):
        return None
    return HostDiff(ip=current.ip, added=added, removed=removed, changed=changed, status_change=status_change, new_host=new_host)


def diff_scan(current: Iterable[HostInfo], previous: Mapping[str, HostInfo], *, baseline: bool = False) -> SnapshotDiff:
    """Confronta gli host di una nuova scansione con l'ultima scansione nota di ciascuno.

    - `previous` contiene, per IP, l'ultima scansione conosciuta di quell'host (anche da
      snapshot diversi: così una scansione manuale di un solo host si confronta correttamente).
    - `baseline=True` per il primo snapshot in assoluto: non c'è nulla con cui confrontarlo,
      quindi nessuna variazione e nessuna analisi approfondita.
    """
    if baseline:
        return SnapshotDiff(hosts=[], baseline=True)
    hosts = [diff for host in current if (diff := diff_host(previous.get(host.ip), host)) is not None]
    return SnapshotDiff(hosts=hosts)
