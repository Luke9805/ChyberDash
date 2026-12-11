"""Rilevazioni senza servizio riconosciuto ("tcpwrapped", "unknown") e falsi positivi.

Trovato con la prova end-to-end (Fase 12): durante l'arresto di un container Nmap ha visto nginx e PostgreSQL
come "tcpwrapped" e il backend ha aperto due incident "servizio modificato". Lo stesso succede in una rete
vera con servizi sovraccarichi, in riavvio o dietro un rate limit.
"""

from datetime import datetime, timedelta, timezone

from app.diff import diff_host
from app.domain import HostInfo, NmapScan, PortInfo
from app.pipeline import plan_pipeline
from app.snapshots import save_scan

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
NGINX_119 = PortInfo(port=80, service="http", product="nginx", version="1.19.10")
NGINX_121 = PortInfo(port=80, service="http", product="nginx", version="1.21.0")
WRAPPED_80 = PortInfo(port=80, service="tcpwrapped")


def scan(minutes: int, *ports: PortInfo) -> NmapScan:
    return NmapScan(
        started_at=T0 + timedelta(minutes=minutes), duration_s=1.0, args="nmap -sV 10.0.0.0/24",
        targets=["10.0.0.0/24"], hosts=[HostInfo(ip="10.0.0.5", ports=list(ports))],
    )


def changes(session, minutes: int, *ports: PortInfo):
    _snapshot, diff = save_scan(session, scan(minutes, *ports))
    return diff


def test_identified():
    assert NGINX_119.identified
    assert not WRAPPED_80.identified
    assert not PortInfo(port=1, service="unknown").identified
    assert PortInfo(port=1, service="unknown", product="Qualcosa").identified
    assert PortInfo(port=22, service="ssh").identified


def test_unidentified_observation_is_not_a_change():
    before = HostInfo(ip="10.0.0.5", ports=[NGINX_119])
    assert diff_host(before, HostInfo(ip="10.0.0.5", ports=[WRAPPED_80])) is None


def test_closed_port_is_still_a_change_even_if_unidentified():
    before = HostInfo(ip="10.0.0.5", ports=[NGINX_119])
    closed = PortInfo(port=80, service="tcpwrapped", state="closed")
    diff = diff_host(before, HostInfo(ip="10.0.0.5", ports=[closed]))
    assert diff is not None and diff.changed


def test_transient_tcpwrapped_opens_no_incident_before_or_after(session):
    assert changes(session, 0, NGINX_119).baseline
    # Servizio in arresto o sovraccarico: Nmap non lo riconosce.
    transient = changes(session, 30, WRAPPED_80)
    assert not transient.has_changes
    # Torna riconoscibile: si confronta con l'ultima rilevazione riconosciuta, non con "tcpwrapped".
    back = changes(session, 60, NGINX_119)
    assert not back.has_changes
    assert not plan_pipeline(back).analysis


def test_real_update_after_a_transient_is_still_detected(session):
    changes(session, 0, NGINX_119)
    changes(session, 30, WRAPPED_80)
    updated = changes(session, 60, NGINX_121)
    assert updated.has_changes
    (host,) = updated.hosts
    assert [(c.before.version, c.after.version) for c in host.changed] == [("1.19.10", "1.21.0")]


def test_new_port_is_reported_even_if_unidentified(session):
    changes(session, 0, NGINX_119)
    diff = changes(session, 30, NGINX_119, PortInfo(port=5432, service="tcpwrapped"))
    (host,) = diff.hosts
    assert [p.port for p in host.added] == [5432]


def test_first_identification_counts_as_a_change(session):
    # La porta era sempre stata "tcpwrapped": quando Nmap riconosce il servizio serve l'analisi (CVE).
    changes(session, 0, NGINX_119)
    changes(session, 30, NGINX_119, PortInfo(port=5432, service="tcpwrapped"))
    identified = changes(session, 60, NGINX_119, PortInfo(port=5432, service="postgresql", product="PostgreSQL DB", version="12.14 - 12.18"))
    (host,) = identified.hosts
    assert [(c.before.service, c.after.service) for c in host.changed] == [("tcpwrapped", "postgresql")]
    assert plan_pipeline(identified).analysis
