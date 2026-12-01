"""CVSS v3.0 / v3.1 base score calculator (FIRST specification)."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CvssError(ValueError):
    pass


@dataclass(frozen=True)
class CvssScore:
    vector: str
    base: float
    severity: str
    impact: float
    exploitability: float


def _roundup_31(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def _roundup_30(x: float) -> float:
    return math.ceil(x * 10) / 10


def severity(score: float) -> str:
    if score == 0:
        return "NONE"
    return "LOW" if score < 4 else "MEDIUM" if score < 7 else "HIGH" if score < 9 else "CRITICAL"


def parse_vector(vector: str) -> tuple:
    parts = vector.strip().split("/")
    if not parts or parts[0] not in ("CVSS:3.1", "CVSS:3.0"):
        raise CvssError("vector must start with CVSS:3.1 or CVSS:3.0")
    m: Dict[str, str] = {}
    for p in parts[1:]:
        k, sep, v = p.partition(":")
        if not sep or k in m:
            raise CvssError(f"malformed or duplicate metric: {p!r}")
        m[k] = v
    if set(m) != set(_ORDER):
        raise CvssError("base metrics must be exactly AV/AC/PR/UI/S/C/I/A")
    allowed = {**_W, "PR": _PR["U"], "S": {"U": 0, "C": 0}}
    for k, v in m.items():
        if v not in allowed[k]:
            raise CvssError(f"invalid value {v!r} for metric {k}")
    return parts[0][5:], m


def base_score(vector: str) -> CvssScore:
    ver, m = parse_vector(vector)
    rnd = _roundup_31 if ver == "3.1" else _roundup_30
    changed = m["S"] == "C"
    iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * _PR["C" if changed else "U"][m["PR"]] * _W["UI"][m["UI"]]
    if impact <= 0:
        score = 0.0
    elif changed:
        score = rnd(min(1.08 * (impact + expl), 10))
    else:
        score = rnd(min(impact + expl, 10))
    canon = f"CVSS:{ver}/" + "/".join(f"{k}:{m[k]}" for k in _ORDER)
    return CvssScore(canon, score, severity(score), round(impact, 1), round(expl, 1))
