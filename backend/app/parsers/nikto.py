"""Lettura dell'output XML di Nikto (`-Format xml`), RS-2.1.

Particolarità di Nikto 2.1.6 (pacchetto Alpine), verificate su scansioni reali:
- a volte compare un <item> con i segnaposto del template non sostituiti
  (id="#ID#", descrizione "#TEMPL_MSG#"): va scartato;
- `scanend` vale 1970 e `scanelapsed` è vuoto: la durata va letta da <statistics elapsed>;
- l'XML non contiene codici CVE (osvdbid è quasi sempre 0): le CVE si ricavano
  dalla versione rilevata da Nmap (Fase 4);
- senza -ssl/-nossl esplicito Nikto può scambiare una porta HTTP per HTTPS e
  produrre falsi positivi sugli header TLS: lo scanner va lanciato con l'opzione giusta.
"""

from pathlib import Path

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as ET

from ..domain import NiktoItem, NiktoScan


class NiktoParseError(ValueError):
    """XML non valido, incompleto o non prodotto da Nikto."""


def parse_nikto_xml(source: str | bytes | Path) -> NiktoScan:
    data = Path(source).read_bytes() if isinstance(source, Path) else source
    try:
        root = ET.fromstring(data)
    except ET.ParseError as error:
        raise NiktoParseError(f"XML di Nikto non leggibile: {error}") from error
    except DefusedXmlException as error:
        raise NiktoParseError(f"XML di Nikto rifiutato per sicurezza: {error!r}") from error

    # Nikto 2.1.6 usa <niktoscan> come radice; le versioni 2.5 la racchiudono in <niktoscans>.
    details = root.find(".//scandetails")
    if root.tag not in {"niktoscan", "niktoscans"} or details is None:
        raise NiktoParseError("Non è un output di Nikto (manca <scandetails>)")

    statistics = details.find("statistics")
    if statistics is None:
        raise NiktoParseError("Scansione Nikto non completata (manca <statistics>)")
    elapsed = statistics.get("elapsed", "")

    return NiktoScan(
        ip=details.get("targetip", ""),
        hostname=details.get("targethostname", ""),
        port=int(details.get("targetport", "0")),
        url=details.get("sitename", ""),
        banner=details.get("targetbanner") or None,
        duration_s=float(elapsed) if elapsed.replace(".", "", 1).isdigit() else None,
        items=[item for node in details.findall("item") if (item := _parse_item(node)) is not None],
    )


def _text(node, tag: str) -> str:
    child = node.find(tag)
    return (child.text or "").strip() if child is not None else ""


def _parse_item(node) -> NiktoItem | None:
    test_id = node.get("id", "")
    description = _text(node, "description")
    if test_id.startswith("#") or "#TEMPL_" in description or not description:
        return None  # segnaposto del template di Nikto, non è un rilievo reale
    osvdb = node.get("osvdbid", "0")
    return NiktoItem(
        test_id=test_id,
        path=_text(node, "uri") or "/",
        description=description,
        method=node.get("method", "GET"),
        osvdb=osvdb if osvdb not in {"", "0"} else None,
    )
