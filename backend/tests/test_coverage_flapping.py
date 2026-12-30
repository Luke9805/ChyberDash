"""Confronto con l'ultimo stato noto: host che si spengono e scansioni con porte diverse.

Casi tipici di una rete reale, che il laboratorio Docker non mostrava:
- un dispositivo in standby (telefono, portatile) non risponde, viene salvato "offline" senza porte e, quando torna,
  tutte le sue porte sembravano nuove → incident falso con Nikto, CVE, LLM ed email;
- una scansione "rapida" (100 porte) dopo una "servizi" (1000) faceva sembrare chiuse le porte che non aveva
  controllato, e la "servizi" successiva le rivedeva come nuove → altro incident falso.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import models
from app.api.views import snapshot_diff
from app.diff import diff_host
from app.domain import HostInfo, NmapScan, PortInfo, coverage_from_specs, covers, parse_port_ranges
from app.parsers.nmap import parse_nmap_xml
from app.pipeline import plan_pipeline
from app.snapshots import known_state, save_scan

FIXTURES = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
IP = "10.0.0.17"

SERVIZI = {"tcp": "1-10000"}  # nei test: la "servizi" controlla 1-10000
RAPIDA = {"tcp": "1-100"}  # e la "rapida" solo 1-100

HTTP = PortInfo(port=80, service="http", product="nginx", version="1.25.0")
WEB_ALT = PortInfo(port=8008, service="http", product="lighttpd", version="1.4.76")
WEB_TLS = PortInfo(port=8443, service="https-alt", tunnel="ssl", product="lighttpd", version="1.4.76")
TELNET = PortInfo(port=23, service="telnet", product="BusyBox telnetd")


def scan(minutes: int, *hosts: HostInfo, scanned: dict | None = None) -> NmapScan:
    return NmapScan(
        started_at=T0 + timedelta(minutes=minutes), duration_s=1.0, args="nmap -sV 10.0.0.0/24",
        targets=["10.0.0.0/24"], hosts=list(hosts), scanned=dict(scanned if scanned is not None else SERVIZI),
    )


def online(*ports: PortInfo) -> HostInfo:
    return HostInfo(ip=IP, ports=list(ports))


def save(session, minutes: int, *hosts: HostInfo, scanned: dict | None = None):
    _snapshot, diff = save_scan(session, scan(minutes, *hosts, scanned=scanned))
    return diff


def host_diff(diff):
    return next((h for h in diff.hosts if h.ip == IP), None)


# ───────────── copertura ─────────────

def test_parse_port_ranges():
    assert parse_port_ranges("1,3-4,80") == {1, 3, 4, 80}
    assert parse_port_ranges("") == frozenset()
    with pytest.raises(ValueError):
        parse_port_ranges("80-20")
    with pytest.raises(ValueError):
        parse_port_ranges("70000")


def test_coverage_unknown_or_invalid_means_every_port():
    assert coverage_from_specs(None) is None
    assert coverage_from_specs({}) is None
    assert coverage_from_specs({"tcp": "abc"}) is None
    assert covers(None, (8443, "tcp"))
    coverage = coverage_from_specs(RAPIDA)
    assert covers(coverage, (80, "tcp"))
    assert not covers(coverage, (8443, "tcp"))
    assert not covers(coverage, (53, "udp"))  # protocollo non controllato


def test_parser_reads_scaninfo():
    scan = parse_nmap_xml(FIXTURES / "nmap-baseline.xml")
    assert set(scan.scanned) == {"tcp"}
    assert len(scan.coverage["tcp"]) == 1000  # profilo "servizi": le 1000 porte più comuni
    assert covers(scan.coverage, (8443, "tcp")) and not covers(scan.coverage, (8444, "tcp"))


def test_parser_without_scaninfo_has_unknown_coverage():
    xml = (FIXTURES / "nmap-baseline.xml").read_text()
    start = xml.index("<scaninfo")
    stripped = xml[:start] + xml[xml.index("/>", start) + 2:]
    assert parse_nmap_xml(stripped).coverage is None


def test_saved_snapshot_keeps_the_coverage(session):
    snapshot, _ = save_scan(session, scan(0, online(HTTP), scanned=RAPIDA))
    assert session.get(models.Snapshot, snapshot.id).scanned_ports == RAPIDA


# ───────────── diff_host ─────────────

def test_port_not_checked_is_not_removed():
    diff = diff_host(online(HTTP, WEB_TLS), online(HTTP), coverage_from_specs(RAPIDA))
    assert diff is None


def test_port_checked_and_missing_is_removed():
    diff = diff_host(online(HTTP, WEB_TLS), online(HTTP), coverage_from_specs(SERVIZI))
    assert [port.port for port in diff.removed] == [8443]


def test_host_going_offline_records_only_the_status_change():
    # Un host irraggiungibile non ha porte verificate: non risultano chiuse, cambia solo lo stato.
    diff = diff_host(online(HTTP, WEB_TLS), HostInfo(ip=IP, status="offline"), coverage_from_specs(RAPIDA))
    assert diff.removed == [] and diff.added == []
    assert diff.status_change == ("online", "offline")


def test_host_still_offline_is_not_a_change():
    before = HostInfo(ip=IP, status="offline", ports=[HTTP])  # ultimo stato noto: porte dell'ultima volta online
    assert diff_host(before, HostInfo(ip=IP, status="offline")) is None


# ───────────── host che vanno e vengono ─────────────

def test_device_waking_up_with_the_same_ports_opens_no_incident(session):
    assert save(session, 0, online(WEB_ALT, WEB_TLS)).baseline
    asleep = host_diff(save(session, 30))  # in standby: non compare nell'XML
    assert asleep.status_change == ("online", "offline")
    assert not plan_pipeline(save(session, 60)).needs_analysis  # ancora spento
    back = save(session, 90, online(WEB_ALT, WEB_TLS))
    assert host_diff(back).status_change == ("offline", "online")
    assert not host_diff(back).added
    assert not plan_pipeline(back).needs_analysis


def test_device_waking_up_with_a_new_port_analyses_only_that_port(session):
    save(session, 0, online(WEB_ALT))
    save(session, 30)
    back = save(session, 60, online(WEB_ALT, TELNET))
    assert [port.port for port in host_diff(back).added] == [23]
    assert [target.port.port for target in plan_pipeline(back).analysis] == [23]


def test_device_waking_up_without_a_port_reports_it_closed(session):
    save(session, 0, online(WEB_ALT, WEB_TLS))
    save(session, 30)
    back = save(session, 60, online(WEB_ALT))
    assert [port.port for port in host_diff(back).removed] == [8443]


def test_offline_record_stays_in_history_without_invented_ports(session):
    save(session, 0, online(WEB_ALT))
    snapshot, _ = save_scan(session, scan(30))
    stored = next(h for h in snapshot.hosts if h.ip == IP)
    assert stored.status == "offline" and stored.ports == []


# ───────────── profili diversi ─────────────

def test_quick_scan_between_full_scans_opens_no_incident(session):
    save(session, 0, online(HTTP, WEB_TLS))
    quick = save(session, 30, online(HTTP), scanned=RAPIDA)  # 8443 non controllata
    assert not quick.has_changes
    full = save(session, 60, online(HTTP, WEB_TLS))
    assert not full.has_changes


def test_port_closed_while_only_quick_scans_ran_is_seen_by_the_next_full_scan(session):
    save(session, 0, online(HTTP, WEB_TLS))
    save(session, 30, online(HTTP), scanned=RAPIDA)
    full = save(session, 60, online(HTTP))
    assert [port.port for port in host_diff(full).removed] == [8443]


def test_known_state_combines_quick_and_full_scans(session):
    save(session, 0, online(HTTP, WEB_TLS))
    save(session, 30, online(TELNET), scanned=RAPIDA)  # 80 chiusa, 23 aperta; 8443 non controllata
    state = known_state(session, IP, T0 + timedelta(minutes=45), coverage_from_specs(SERVIZI))
    assert {port.port for port in state.ports} == {23, 8443}


def test_old_snapshots_without_coverage_behave_as_before(session):
    save(session, 0, online(HTTP, WEB_TLS), scanned={})
    diff = save(session, 30, online(HTTP), scanned={})
    assert [port.port for port in host_diff(diff).removed] == [8443]


# ───────────── storico nella dashboard ─────────────

def test_history_api_shows_the_same_changes_as_the_pipeline(session):
    save(session, 0, online(WEB_ALT, WEB_TLS))
    save(session, 30)
    snapshot, diff = save_scan(session, scan(60, online(WEB_ALT, WEB_TLS, TELNET)))
    recomputed, _previous_id = snapshot_diff(session, snapshot)
    assert [(h.ip, [p.port for p in h.added], h.status_change) for h in recomputed.hosts] == [
        (h.ip, [p.port for p in h.added], h.status_change) for h in diff.hosts
    ]
    assert [p.port for p in host_diff(recomputed).added] == [23]


def _normalized(diff):
    return (
        diff.baseline,
        sorted(
            (h.ip, sorted(p.key for p in h.added), sorted(p.key for p in h.removed),
             sorted((c.before.key, c.before.service, c.after.service) for c in h.changed), h.status_change, h.new_host)
            for h in diff.hosts
        ),
    )


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_history_api_diffs_match_the_import_on_a_random_lan(session, seed):
    """L'API dello storico calcola i confronti in modo incrementale: devono essere identici a quelli
    decisi all'import, anche con host intermittenti, scansioni rapide, tcpwrapped e una finestra parziale."""
    import random

    from sqlmodel import select

    from app.api.views import SNAPSHOT_LOAD
    from app.snapshots import history_diffs

    rng = random.Random(seed)
    catalog = [HTTP, WEB_ALT, WEB_TLS, TELNET, PortInfo(port=22, service="ssh", product="OpenSSH", version="9.6"),
               PortInfo(port=80, service="tcpwrapped"), PortInfo(port=8443, service="tcpwrapped")]
    expected = {}
    for n in range(40):
        hosts = []
        for i in range(6):
            if rng.random() < 0.25:
                continue  # in standby: assente dall'XML
            chosen = {}
            for port in rng.sample(catalog, rng.randint(0, 3)):
                chosen.setdefault(port.key, port)
            hosts.append(HostInfo(ip=f"10.0.0.{10 + i}", ports=list(chosen.values())))
        profile = rng.choice([SERVIZI, SERVIZI, RAPIDA, {}])
        snapshot, diff = save_scan(session, scan(30 * n, *hosts, scanned=profile))
        expected[snapshot.id] = _normalized(diff)

    snapshots = session.exec(select(models.Snapshot).options(SNAPSHOT_LOAD)).all()
    for window in (snapshots, snapshots[-15:], snapshots[-1:]):
        diffs = history_diffs(session, list(window))
        assert {sid: _normalized(d) for sid, d in diffs.items()} == {s.id: expected[s.id] for s in window}


def _count_queries(session, action) -> int:
    from sqlalchemy import event

    statements = []
    listener = lambda _conn, _cursor, statement, *_rest: statements.append(statement)  # noqa: E731
    event.listen(session.get_bind(), "before_cursor_execute", listener)
    try:
        action()
    finally:
        event.remove(session.get_bind(), "before_cursor_execute", listener)
    return len(statements)


def test_history_queries_do_not_grow_with_the_number_of_snapshots(session):
    """Una porta sempre "tcpwrapped" e un host spento da tempo non devono costare una query a snapshot."""
    from sqlmodel import select

    from app.api.views import SNAPSHOT_LOAD
    from app.snapshots import history_diffs

    wrapped = HostInfo(ip="10.0.0.20", ports=[PortInfo(port=80, service="tcpwrapped")])
    save(session, 0, online(HTTP), wrapped)
    for n in range(1, 60):
        save(session, 30 * n, wrapped)  # IP resta spento
    snapshots = list(session.exec(select(models.Snapshot).options(SNAPSHOT_LOAD).order_by(models.Snapshot.taken_at)).all())

    assert _count_queries(session, lambda: history_diffs(session, snapshots[-5:])) <= 10
    assert _count_queries(session, lambda: history_diffs(session, snapshots[-50:])) <= 10


def test_known_state_of_a_device_off_for_a_long_time(session):
    save(session, 0, online(WEB_ALT, WEB_TLS))
    for n in range(1, 60):
        save(session, 30 * n)
    state = known_state(session, IP, T0 + timedelta(days=3), coverage_from_specs(SERVIZI))
    assert state.status == "offline"
    assert {port.port for port in state.ports} == {8008, 8443}
