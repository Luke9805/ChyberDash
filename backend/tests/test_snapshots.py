"""Flusso completo su database con le scansioni reali del laboratorio:

1. nmap-baseline   → due nginx sulla porta 80 (primo snapshot: baseline)
2. nmap-changed    → web1 apre la porta 8080, web2 è spento
3. nmap-unchanged  → stessa situazione del punto 2
"""

from pathlib import Path

from sqlmodel import select

from app import models
from app.parsers.nmap import parse_nmap_xml
from app.pipeline import plan_pipeline
from app.snapshots import save_scan

FIXTURES = Path(__file__).parent / "fixtures"


def load(session, name, **kwargs):
    return save_scan(session, parse_nmap_xml(FIXTURES / name), source_file=name, **kwargs)


def test_lab_scenario_end_to_end(session):
    # 1. Baseline: nessun confronto possibile, quindi nessuna analisi (anche se c'è un servizio web).
    first, diff = load(session, "nmap-baseline.xml")
    assert diff.baseline and first.has_changes is False
    assert not plan_pipeline(diff).needs_analysis
    assert {host.ip for host in session.exec(select(models.Host)).all()} == {"172.30.99.10", "172.30.99.11"}

    # 2. Variazione: nuova porta web su web1, web2 offline.
    second, diff = load(session, "nmap-changed.xml")
    assert second.has_changes is True
    by_ip = {item.ip: item for item in diff.hosts}
    assert [port.port for port in by_ip["172.30.99.10"].added] == [8080]
    assert by_ip["172.30.99.11"].status_change == ("online", "offline")

    # Lo snapshot contiene anche l'host spento, anche se Nmap non l'ha riportato.
    stored = {scan.ip: scan for scan in second.hosts}
    assert stored["172.30.99.11"].status == "offline" and stored["172.30.99.11"].ports == []
    assert [port.port for port in stored["172.30.99.10"].ports] == [80, 8080]
    assert all(port.is_web for port in stored["172.30.99.10"].ports)

    plan = plan_pipeline(diff)
    assert [(job.host, job.port, job.ssl) for job in plan.nikto_jobs] == [("172.30.99.10", 8080, False)]
    assert len(plan.analysis) == 1

    # 3. Nessuna variazione: solo storico (RS-1.3).
    third, diff = load(session, "nmap-unchanged.xml")
    assert third.has_changes is False and not diff.has_changes
    assert not plan_pipeline(diff).needs_analysis

    # L'host spento conserva l'ultima volta in cui è stato visto online.
    web2 = session.get(models.Host, "172.30.99.11")
    assert web2.last_seen.replace(tzinfo=None) == first.taken_at.replace(tzinfo=None)
    assert web2.hostname == "cd-lab-web2.cd-lab"


def test_manual_scan_of_one_host_does_not_mark_others_offline(session):
    load(session, "nmap-baseline.xml")
    # Una scansione manuale di un solo host (bersaglio esplicito) dopo la baseline.
    manual = (FIXTURES / "nmap-unchanged.xml").read_text().replace("172.30.99.10 172.30.99.11", "172.30.99.10")
    snapshot, diff = save_scan(session, parse_nmap_xml(manual.encode()), kind="manuale")

    assert snapshot.kind == "manuale"
    assert [scan.ip for scan in snapshot.hosts] == ["172.30.99.10"]
    assert [item.ip for item in diff.hosts] == ["172.30.99.10"]  # web2 non è "sparito"
    assert [port.port for port in diff.hosts[0].added] == [8080]


def test_tls_information_survives_the_database(session):
    """Senza la colonna tunnel una porta HTTPS risulterebbe "modificata" a ogni scansione."""
    xml = (FIXTURES / "nmap-baseline.xml").read_text()
    tls = xml.replace('<service name="http" product="nginx"', '<service name="http" tunnel="ssl" product="nginx"')
    load_text = lambda text: save_scan(session, parse_nmap_xml(text.encode()))
    load_text(tls)
    later = tls.replace('start="', 'start="1', 1)  # stessa scansione, ma successiva nel tempo
    _, diff = load_text(later)
    assert not diff.has_changes
