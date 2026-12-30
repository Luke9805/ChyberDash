"""Confronto tra scansioni e regole della pipeline (logica pura, senza database)."""

from app.diff import diff_host, diff_scan
from app.domain import HostInfo, PortInfo
from app.pipeline import plan_pipeline

SSH = PortInfo(22, service="ssh", product="OpenSSH", version="9.6p1")
HTTP = PortInfo(80, service="http", product="nginx", version="1.24.0")
HTTPS = PortInfo(443, service="http", product="nginx", version="1.24.0", tunnel="ssl")
SMB = PortInfo(445, service="microsoft-ds", product="Samba smbd", version="4.15.2")


def host(*ports, ip="10.0.0.5", status="online"):
    return HostInfo(ip=ip, status=status, ports=list(ports))


# ───────────── diff_host ─────────────

def test_no_change():
    assert diff_host(host(SSH, HTTP), host(SSH, HTTP)) is None


def test_latency_or_hostname_alone_is_not_a_change():
    before = HostInfo("10.0.0.5", latency_ms=1.0, hostname="a", ports=[SSH])
    after = HostInfo("10.0.0.5", latency_ms=9.0, hostname="b", ports=[SSH])
    assert diff_host(before, after) is None


def test_added_removed_and_changed_ports():
    upgraded = PortInfo(80, service="http", product="nginx", version="1.27.5")
    diff = diff_host(host(SSH, HTTP), host(upgraded, SMB))
    assert diff.added == [SMB]
    assert diff.removed == [SSH]
    assert [(change.before, change.after) for change in diff.changed] == [(HTTP, upgraded)]
    assert diff.opened == [SMB, upgraded]
    assert diff.change_count == 3


def test_same_port_number_different_protocol_is_a_different_port():
    dns_udp = PortInfo(53, protocol="udp", service="domain")
    dns_tcp = PortInfo(53, protocol="tcp", service="domain")
    diff = diff_host(host(dns_tcp), host(dns_tcp, dns_udp))
    assert diff.added == [dns_udp]


def test_host_going_offline():
    # Le porte di un host irraggiungibile non sono verificate: si registra solo il cambio di stato.
    diff = diff_host(host(SSH, HTTP), host(status="offline"))
    assert diff.status_change == ("online", "offline")
    assert diff.removed == []
    assert diff.opened == []


def test_new_host_has_all_ports_added():
    diff = diff_host(None, host(HTTP))
    assert diff.new_host and diff.added == [HTTP]


def test_unknown_host_that_is_offline_is_ignored():
    assert diff_host(None, host(status="offline")) is None


def test_diff_scan_compares_each_host_with_its_own_history():
    previous = {"10.0.0.5": host(SSH), "10.0.0.6": host(HTTP, ip="10.0.0.6")}
    # Scansione manuale di un solo host: l'altro non deve risultare "sparito".
    diff = diff_scan([host(SSH, SMB)], previous)
    assert [item.ip for item in diff.hosts] == ["10.0.0.5"]
    assert diff.hosts[0].added == [SMB]


def test_baseline_has_no_changes():
    diff = diff_scan([host(SSH, HTTP)], {}, baseline=True)
    assert diff.baseline and not diff.has_changes


# ───────────── plan_pipeline (RS-1.3, RS-1.4) ─────────────

def test_no_changes_skips_deep_analysis():
    plan = plan_pipeline(diff_scan([host(SSH)], {"10.0.0.5": host(SSH)}))
    assert not plan.nikto_jobs and not plan.needs_analysis
    assert "Nessuna variazione" in plan.reason


def test_first_scan_analyses_every_open_port():
    hosts = [host(SSH, HTTP), host(ip="10.0.0.6")]
    plan = plan_pipeline(diff_scan(hosts, {}, baseline=True), hosts)
    assert [(target.host, target.port.port, target.via_nikto) for target in plan.analysis] == [("10.0.0.5", 22, False), ("10.0.0.5", 80, True)]
    assert [job.port for job in plan.nikto_jobs] == [80] and "Prima scansione" in plan.reason
    assert not plan_pipeline(diff_scan(hosts[1:], {}, baseline=True), hosts[1:]).needs_analysis


def test_new_web_port_goes_to_nikto_then_cve():
    plan = plan_pipeline(diff_scan([host(SSH, HTTP)], {"10.0.0.5": host(SSH)}))
    assert [(job.host, job.port, job.ssl) for job in plan.nikto_jobs] == [("10.0.0.5", 80, False)]
    assert [(target.port.port, target.via_nikto) for target in plan.analysis] == [(80, True)]


def test_https_port_is_scanned_with_ssl():
    plan = plan_pipeline(diff_scan([host(HTTPS)], {"10.0.0.5": host()}))
    assert plan.nikto_jobs[0].ssl is True


def test_new_non_web_port_goes_directly_to_cve():
    plan = plan_pipeline(diff_scan([host(SSH, SMB)], {"10.0.0.5": host(SSH)}))
    assert plan.nikto_jobs == []
    assert [(target.port.port, target.via_nikto) for target in plan.analysis] == [(445, False)]
    assert "CVE diretto" in plan.reason


def test_changed_service_version_is_analysed_again():
    upgraded = PortInfo(22, service="ssh", product="OpenSSH", version="8.2p1")
    plan = plan_pipeline(diff_scan([host(upgraded)], {"10.0.0.5": host(SSH)}))
    assert [target.port for target in plan.analysis] == [upgraded]


def test_only_closed_ports_or_offline_hosts_update_history_only():
    plan = plan_pipeline(diff_scan([host(status="offline")], {"10.0.0.5": host(SSH, HTTP)}))
    assert not plan.needs_analysis and not plan.nikto_jobs
    assert "Nessun nuovo servizio" in plan.reason
