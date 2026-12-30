"""Confronto tollerante tra numeri di versione dei software.

Le versioni reali non seguono uno standard unico: "1.27.5", "8.2p1", "2.4.49",
"1.0.2k", "3.0.0-rc1", "5.7.36-log". Il confronto avviene a blocchi:
- i numeri si confrontano come numeri (1.10 > 1.9);
- le lettere si confrontano come testo (1.0.2k > 1.0.2j);
- a parità di prefisso, le pre-release (alpha, beta, rc, dev…) precedono la versione finale
  (3.0.0-rc1 < 3.0.0), mentre gli altri suffissi la seguono (8.2p1 > 8.2).
"""

import re

_TOKEN = re.compile(r"\d+|[a-z]+")
PRE_RELEASE = {"a", "alpha", "b", "beta", "c", "rc", "pre", "preview", "dev", "snapshot", "m", "milestone"}

Token = int | str


def tokens(version: str) -> list[Token]:
    return [int(part) if part.isdigit() else part for part in _TOKEN.findall(version.lower())]


def _cmp_token(a: Token, b: Token) -> int:
    if isinstance(a, int) and isinstance(b, int):
        return (a > b) - (a < b)
    if isinstance(a, str) and isinstance(b, str):
        return (a > b) - (a < b)
    return 1 if isinstance(a, int) else -1  # 1.0.1 > 1.0.beta


def compare(a: str, b: str) -> int:
    """-1 se a < b, 0 se uguali, 1 se a > b."""
    ta, tb = tokens(a), tokens(b)
    for x, y in zip(ta, tb):
        result = _cmp_token(x, y)
        if result:
            return result
    if len(ta) == len(tb):
        return 0
    # Una versione è il prefisso dell'altra: conta il primo blocco in più.
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    extra = longer[min(len(ta), len(tb))]
    if isinstance(extra, str) and extra in PRE_RELEASE:
        return -sign
    if extra == 0 and all(token == 0 for token in longer[min(len(ta), len(tb)):]):
        return 0  # 1.2 == 1.2.0
    return sign


def clean(version: str) -> str:
    """Prende la parte di versione utile da quanto riporta Nmap: "8.2p1 Ubuntu 4ubuntu0.5" → "8.2p1"."""
    return version.strip().split(" ")[0] if version else ""


def in_range(version: str, *, start_incl=None, start_excl=None, end_incl=None, end_excl=None) -> bool:
    if start_incl and compare(version, start_incl) < 0:
        return False
    if start_excl and compare(version, start_excl) <= 0:
        return False
    if end_incl and compare(version, end_incl) > 0:
        return False
    if end_excl and compare(version, end_excl) >= 0:
        return False
    return True
