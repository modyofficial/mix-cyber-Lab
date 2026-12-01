"""Explainable risk prioritization.

Every point in the score is attributed to a named factor with a human-readable
explanation. Missing inputs are reported as data gaps, never silently guessed.
Weights are deliberately simple and documented (docs/RISK_MODEL in M3).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

W_SEVERITY, W_EXPLOIT, W_CRITICALITY = 35.0, 30.0, 20.0
EXPOSURE_POINTS = {"internet": 15.0, "internal": 7.0, "isolated": 0.0}
CONTROL_REDUCTION_CAP = 0.30
BANDS = (("critical", 80.0), ("high", 60.0), ("medium", 35.0), ("low", 0.0))


class RiskInputError(ValueError):
    pass


@dataclass(frozen=True)
class Contribution:
    factor: str
    points: float
    explanation: str


@dataclass(frozen=True)
class RiskScore:
    score: float
    band: str
    contributions: Sequence[Contribution]
    data_gaps: Sequence[str]


def _band(score: float) -> str:
    return next(name for name, floor in BANDS if score >= floor)


def assess(*, cvss_base: float, asset_criticality: int, exposure: str,
           epss: Optional[float] = None, kev: bool = False,
           controls: Optional[Dict[str, float]] = None) -> RiskScore:
    """controls: {name: fractional reduction 0..1}; total reduction capped at 30%."""
    if not 0 <= cvss_base <= 10:
        raise RiskInputError("cvss_base must be within 0..10")
    if asset_criticality not in (1, 2, 3, 4, 5):
        raise RiskInputError("asset_criticality must be 1..5")
    if exposure not in EXPOSURE_POINTS:
        raise RiskInputError(f"exposure must be one of {sorted(EXPOSURE_POINTS)}")
    if epss is not None and not 0 <= epss <= 1:
        raise RiskInputError("epss must be within 0..1")

    gaps: List[str] = []
    c: List[Contribution] = [
        Contribution("severity", cvss_base / 10 * W_SEVERITY, f"CVSS base {cvss_base} scaled to {W_SEVERITY:.0f} points")]
    if kev:
        c.append(Contribution("exploitation", W_EXPLOIT, "listed as known exploited (CISA KEV): full exploitation weight"))
    elif epss is not None:
        c.append(Contribution("exploitation", epss * W_EXPLOIT, f"EPSS probability {epss:.3f} of {W_EXPLOIT:.0f} points"))
    else:
        c.append(Contribution("exploitation", 0.0, "no KEV listing and no EPSS value available"))
        gaps.append("epss")
    c.append(Contribution("asset_criticality", (asset_criticality - 1) / 4 * W_CRITICALITY,
                          f"asset criticality {asset_criticality}/5"))
    c.append(Contribution("exposure", EXPOSURE_POINTS[exposure], f"asset exposure: {exposure}"))

    before = sum(x.points for x in c)
    reduction = min(CONTROL_REDUCTION_CAP, sum(max(0.0, min(1.0, v)) for v in (controls or {}).values()))
    if reduction > 0:
        names = ", ".join(sorted(controls or {}))
        c.append(Contribution("compensating_controls", -before * reduction,
                              f"{reduction:.0%} reduction for verified controls: {names}"))
    score = round(sum(x.points for x in c), 1)
    band = _band(score)
    if kev and exposure == "internet" and band in ("low", "medium"):
        band = "high"
        c.append(Contribution("policy_floor", 0.0, "known-exploited + internet-exposed: band raised to at least high"))
    rounded = tuple(Contribution(x.factor, round(x.points, 2), x.explanation) for x in c)
    return RiskScore(score, band, rounded, tuple(gaps))
