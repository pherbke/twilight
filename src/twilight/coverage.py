"""Compatibility diagnostics on authenticated, same-scope identities; never trust."""
from dataclasses import dataclass
from typing import Iterable

Identity = tuple[str, int, str]

@dataclass(frozen=True)
class Coverage:
    common: int
    verifier: float | None
    holder: float | None
    jaccard: float | None

def coverage(holder: Iterable[Identity], offered: Iterable[Identity]) -> Coverage:
    h, v = set(holder), set(offered)
    if len({i[0] for i in h | v}) > 1:
        raise ValueError('coverage requires one issuer/status scope')
    common = len(h & v)
    return Coverage(common, common / len(v) if v else None,
                    common / len(h) if h else None,
                    common / len(h | v) if h | v else None)
