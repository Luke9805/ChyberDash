"""Lettura dell'output XML di Nmap (`nmap -sV -oX`), RS-2.1.

Note sul formato, verificate su scansioni reali (Nmap 7.95):
- gli host spenti NON compaiono nell'XML: chi chiama deve dedurre gli host offline;
- `<times srtt>` è in microsecondi;
- `<runstats><finished exit="success">` manca se la scansione è stata interrotta;
- `<scaninfo protocol="tcp" services="1,3-4,...">` elenca le porte controllate (100 con -F, 1000 di default):
  serve al confronto, perché una porta non controllata non si può considerare chiusa.
"""

import re
from datetime import datetime, timezone
from pathlib import Path

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as ET

from ..domain import HostInfo, NmapScan, PortInfo

# Stati di porta che consideriamo "esposti". closed/filtered non vengono salvati:
# il confronto tra snapshot ragiona sulle porte aperte.
OPEN_STATES = {"open"}

HOST_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62})")
NETBIOS_NAME = re.compile(r"NetBIOS name: ([^,\s]+)")


class NmapParseError(ValueError):
    """XML non valido o non prodotto da Nmap."""


class IncompleteScanError(NmapParseError):
    """Scansione interrotta o file ancora in scrittura: va ignorato e riletto più tardi."""


def parse_nmap_xml(source: str | bytes | Path) -> NmapScan:
    data = Path(source).read_bytes() if isinstance(source, Path) else source
    try:
        root = ET.fromstring(data)
    except ET.ParseError as error:
        # Un file troncato (ancora in scrittura) produce un errore di sintassi.
        raise IncompleteScanError(f"XML di Nmap non leggibile: {error}") from error
    except DefusedXmlException as error:
        # Entità o riferimenti esterni: Nmap non li produce mai, quindi il file è sospetto.
        raise NmapParseError(f"XML di Nmap rifiutato per sicurezza: {error!r}") from error

    if root.tag != "nmaprun":
        raise NmapParseError(f"Non è un output di Nmap (radice <{root.tag}>)")

    finished = root.find("runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise IncompleteScanError("Scansione Nmap non completata")

    start = int(root.get("start", "0"))
    args = root.get("args", "")
    return NmapScan(
        started_at=datetime.fromtimestamp(start, tz=timezone.utc),
        duration_s=float(finished.get("elapsed", "0") or 0),
        args=args,
        targets=_targets_from_args(args),
        scanned={
            info.get("protocol", "tcp"): info.get("services", "")
            for info in root.findall("scaninfo")
            if info.get("services")
        },
        hosts=[host for element in root.findall("host") if (host := _parse_host(element)) is not None],
    )


def _parse_host(element) -> HostInfo | None:
    address = element.find("address[@addrtype='ipv4']")
    if address is None:
        address = element.find("address[@addrtype='ipv6']")
    if address is None:
        return None

    status = element.find("status")
    up = status is not None and status.get("state") == "up"

    hostname = None
    names = element.findall("hostnames/hostname")
    if names:
        # Preferisce il nome indicato dall'utente a quello ricavato dal DNS inverso.
        user = [name for name in names if name.get("type") == "user"]
        hostname = (user or names)[0].get("name")
    hostname = hostname or _announced_name(element)

    latency_ms = None
    times = element.find("times")
    if times is not None and times.get("srtt", "").isdigit():
        latency_ms = round(int(times.get("srtt")) / 1000, 3)

    ports = [port for node in element.findall("ports/port") if (port := _parse_port(node)) is not None]
    return HostInfo(ip=address.get("addr"), status="online" if up else "offline", hostname=hostname, latency_ms=latency_ms, ports=ports)


def _announced_name(element) -> str | None:
    """Nome con cui l'host si annuncia: mDNS (scanner-nmap/scripts/cyberdash-name.nse) o NetBIOS (nbstat).

    Lo sceglie il dispositivo, quindi si accettano solo i caratteri di un nome di host.
    """
    outputs = {node.get("id"): node.get("output", "") for node in element.findall("hostscript/script")}
    netbios = NETBIOS_NAME.search(outputs.get("nbstat", ""))
    for name in (outputs.get("cyberdash-name", "").strip(), netbios.group(1) if netbios else ""):
        name = name.rstrip(".").removesuffix(".local")
        if HOST_NAME.fullmatch(name):
            return name
    return None


def _parse_port(node) -> PortInfo | None:
    state = node.find("state")
    if state is None or state.get("state") not in OPEN_STATES:
        return None
    service = node.find("service")
    get = (lambda key: service.get(key, "")) if service is not None else (lambda key: "")
    # Un servizio può avere più CPE (applicazione e sistema operativo): per le CVE serve quello dell'applicazione.
    cpes = [node.text.strip() for node in service.findall("cpe") if node.text] if service is not None else []
    cpe = next((value for value in cpes if value.startswith("cpe:/a:")), cpes[0] if cpes else None)
    return PortInfo(
        port=int(node.get("portid")),
        protocol=node.get("protocol", "tcp"),
        state=state.get("state"),
        service=get("name"),
        product=get("product"),
        version=get("version"),
        cpe=cpe,
        tunnel=get("tunnel") or None,
    )


def _targets_from_args(args: str) -> list[str]:
    """Ricava i bersagli dalla riga di comando: sono gli argomenti finali che non sono opzioni."""
    tokens = args.split()[1:]
    targets: list[str] = []
    skip_next = False
    for token in tokens:
        if skip_next:
            skip_next = False
            continue
        if token.startswith("-"):
            # Opzioni con argomento separato (le più comuni che usiamo).
            skip_next = token in {"-oX", "-oN", "-oG", "-oA", "-p", "-iL", "--exclude", "-e", "--top-ports", "-T"}
            continue
        targets.append(token)
    return targets
