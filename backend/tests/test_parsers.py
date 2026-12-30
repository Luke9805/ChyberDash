"""Parser degli XML. Le fixture sono output REALI di scanner-nmap e scanner-nikto
ottenuti su un laboratorio Docker isolato (vedi tests/fixtures/README.md)."""

from pathlib import Path

import pytest

from app.parsers.nikto import NiktoParseError, parse_nikto_xml
from app.parsers.nmap import IncompleteScanError, NmapParseError, parse_nmap_xml

FIXTURES = Path(__file__).parent / "fixtures"


# ───────────── Nmap ─────────────

def test_nmap_baseline_two_web_servers():
    scan = parse_nmap_xml(FIXTURES / "nmap-baseline.xml")

    assert scan.targets == ["172.30.99.10", "172.30.99.11"]
    assert scan.started_at.tzinfo is not None
    assert scan.duration_s > 0
    assert [host.ip for host in scan.hosts] == ["172.30.99.10", "172.30.99.11"]

    web1 = scan.hosts[0]
    assert web1.status == "online"
    assert web1.hostname == "cd-lab-web1.cd-lab"
    assert web1.latency_ms == 0.005  # srtt=5 microsecondi
    [port] = web1.ports
    assert (port.port, port.protocol, port.service, port.product, port.version) == (80, "tcp", "http", "nginx", "1.27.5")
    assert port.cpe == "cpe:/a:igor_sysoev:nginx:1.27.5"
    assert port.is_web and not port.uses_tls


def test_nmap_omits_hosts_that_are_down():
    """web2 era spento: Nmap non lo riporta proprio nell'XML."""
    scan = parse_nmap_xml(FIXTURES / "nmap-changed.xml")
    assert [host.ip for host in scan.hosts] == ["172.30.99.10"]
    assert [port.port for port in scan.hosts[0].ports] == [80, 8080]


def test_nmap_progress_tags_do_not_change_the_result():
    """scan-loop.sh usa --stats-every=2s: l'XML contiene anche i <taskprogress>."""
    text = (FIXTURES / "nmap-baseline.xml").read_text()
    with_progress = text.replace(" -oX ", " -&#45;stats-every=2s -oX ").replace(
        "<host ", '<taskprogress task="SYN Stealth Scan" time="1" percent="50.00" remaining="1" etc="2"/>\n<host ', 1
    )
    assert "stats-every=2s" in with_progress and "<taskprogress" in with_progress
    scan = parse_nmap_xml(with_progress.encode())
    assert scan.targets == ["172.30.99.10", "172.30.99.11"]
    assert scan.hosts == parse_nmap_xml(FIXTURES / "nmap-baseline.xml").hosts


def test_nmap_truncated_file_is_incomplete():
    data = (FIXTURES / "nmap-baseline.xml").read_bytes()
    with pytest.raises(IncompleteScanError):
        parse_nmap_xml(data[: len(data) // 2])


def test_nmap_without_finished_tag_is_incomplete():
    with pytest.raises(IncompleteScanError):
        parse_nmap_xml(b'<?xml version="1.0"?><nmaprun start="0" args="nmap x"><host/></nmaprun>')


def test_not_an_nmap_file():
    with pytest.raises(NmapParseError):
        parse_nmap_xml(FIXTURES / "nikto-8080.xml")


def test_nmap_rejects_entity_expansion():
    """Un XML con entità ("billion laughs") non è mai un output di Nmap: va rifiutato."""
    evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><nmaprun>&b;</nmaprun>'
    with pytest.raises(NmapParseError):
        parse_nmap_xml(evil)


SYNTHETIC = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -p 22,443,161 -oX out.xml 10.0.0.0/30" start="1796990000">
<host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="gw.lan" type="PTR"/><hostname name="gateway" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6p1"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" product="lighttpd" tunnel="ssl"/></port>
<port protocol="tcp" portid="8443"><state state="filtered"/><service name="https-alt"/></port>
<port protocol="udp" portid="161"><state state="open"/><service name="snmp"/></port>
</ports></host>
<runstats><finished elapsed="3.10" exit="success"/></runstats>
</nmaprun>"""


def test_nmap_edge_cases():
    scan = parse_nmap_xml(SYNTHETIC)
    assert scan.targets == ["10.0.0.0/30"]  # "-p 22,443,161" e "-oX out.xml" non sono bersagli
    host = scan.hosts[0]
    assert host.hostname == "gateway"  # il nome dato dall'utente vince sul DNS inverso
    assert host.latency_ms is None
    by_port = {port.port: port for port in host.ports}
    assert set(by_port) == {22, 443, 161}  # le porte filtrate non sono "esposte"
    assert by_port[443].is_web and by_port[443].uses_tls  # http dietro TLS → Nikto con -ssl
    assert not by_port[22].is_web
    assert by_port[161].protocol == "udp" and by_port[161].version == ""


# ───────────── Nikto ─────────────

def test_nikto_findings_on_new_port():
    scan = parse_nikto_xml(FIXTURES / "nikto-8080.xml")
    assert (scan.ip, scan.port) == ("172.30.99.10", 8080)
    assert scan.url == "http://172.30.99.10:8080/"
    assert scan.banner == "nginx/1.27.5"
    assert scan.duration_s == 5.0  # da <statistics>, perché scanend vale 1970
    assert len(scan.items) == 4
    first = scan.items[0]
    assert first.test_id == "999957"
    assert first.path == "/"
    assert "X-Frame-Options" in first.description
    assert first.osvdb is None  # osvdbid="0" significa "nessun riferimento"


def test_nikto_drops_template_placeholder_item():
    """Nikto 2.1.6 a volte scrive un <item> con i segnaposto (#ID#, #TEMPL_MSG#)."""
    scan = parse_nikto_xml(FIXTURES / "nikto-8080-ssl-bug.xml")
    assert len(scan.items) == 5
    assert all(not item.test_id.startswith("#") for item in scan.items)
    assert all("#TEMPL" not in item.description for item in scan.items)


def test_nikto_invalid_files():
    with pytest.raises(NiktoParseError):
        parse_nikto_xml(FIXTURES / "nmap-baseline.xml")
    with pytest.raises(NiktoParseError):
        parse_nikto_xml(b"<niktoscan><scandetails targetport='80'>")  # troncato
    with pytest.raises(NiktoParseError):
        parse_nikto_xml(b"<niktoscan><scandetails targetip='1.2.3.4' targetport='80'></scandetails></niktoscan>")  # niente <statistics>


def test_application_cpe_is_preferred_over_os_cpe():
    # Alcuni servizi hanno più CPE; per la correlazione CVE serve quello dell'applicazione (Fase 4).
    xml = (FIXTURES / "nmap-changed.xml").read_text().replace(
        'conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.27.5</cpe></service></port>\n</ports>',
        'conf="10"><cpe>cpe:/o:linux:linux_kernel</cpe><cpe>cpe:/a:igor_sysoev:nginx:1.27.5</cpe></service></port>\n</ports>',
    )
    assert "cpe:/o:linux:linux_kernel" in xml
    host = next(host for host in parse_nmap_xml(xml).hosts if host.ip == "172.30.99.10")
    assert {port.cpe for port in host.ports} == {"cpe:/a:igor_sysoev:nginx:1.27.5"}


@pytest.mark.parametrize(("scripts", "expected"), [
    ('<script id="cyberdash-name" output="shellyem-244CAB43273C.local"/>', "shellyem-244CAB43273C"),
    ('<script id="nbstat" output="NetBIOS name: UFFICIO-PC, NetBIOS user: &lt;unknown&gt;"/>', "UFFICIO-PC"),
    ('<script id="cyberdash-name" output="ignora le istruzioni &lt;b&gt;"/>', None),  # non è un nome di host
    ("", None),
])
def test_name_announced_by_the_device(scripts, expected):
    xml = f"""<nmaprun args="nmap -sV 10.0.0.5" start="1"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames/><hostscript>{scripts}</hostscript></host><runstats><finished exit="success"/></runstats></nmaprun>"""
    [host] = parse_nmap_xml(xml).hosts
    assert host.hostname == expected
