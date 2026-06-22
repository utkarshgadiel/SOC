"""
Risk Scoring Engine for the Gadiel SOC Bhakti layer.

``RiskScoringEngine`` computes a composite risk score in [0, 100] for an
enriched Incident from four weighted signals:

    severity_weight — derived from incident severity (0–100).
    ioc_weight      — derived from IOC reputation results (0–100).
    mitre_weight    — derived from MITRE technique criticality (0–100).
    volume_weight   — derived from correlated alert/event count (0–100).

Default weights (configurable via environment variables):
    GADIEL_RISK_W_SEVERITY  = 35
    GADIEL_RISK_W_IOC       = 30
    GADIEL_RISK_W_MITRE     = 20
    GADIEL_RISK_W_VOLUME    = 15

The composite score is:
    score = round(
        (severity_signal * w_sev +
         ioc_signal      * w_ioc +
         mitre_signal    * w_mit +
         volume_signal   * w_vol) / 100
    )

Where each signal is already in [0, 100] and weights sum to 100.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone

from schemas.enums import RiskLevel, Severity
from schemas.incident import Incident, IocReputationResult, MitreTechnique, RiskScore

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Weight helpers
# ---------------------------------------------------------------------------


def _weight(env_var: str, default: int) -> int:
    raw = os.environ.get(env_var, str(default)).strip()
    try:
        w = int(raw)
        if not (0 <= w <= 100):
            raise ValueError("Weight out of range.")
        return w
    except ValueError:
        logger.warning(
            "Invalid weight env var; using default.",
            extra={"env_var": env_var, "raw": raw, "default": default},
        )
        return default


# Severity signal: maps Severity enum to a 0-100 base score.
_SEVERITY_SCORE: dict[Severity, int] = {
    Severity.INFORMATIONAL: 5,
    Severity.LOW: 20,
    Severity.MEDIUM: 45,
    Severity.HIGH: 75,
    Severity.CRITICAL: 100,
}

# RiskLevel thresholds derived from final composite score.
_RISK_LEVEL_THRESHOLDS: list[tuple[int, RiskLevel]] = [
    (75, RiskLevel.CRITICAL),
    (50, RiskLevel.HIGH),
    (20, RiskLevel.MEDIUM),
    (0, RiskLevel.LOW),
]


def _score_to_level(score: int) -> RiskLevel:
    for threshold, level in _RISK_LEVEL_THRESHOLDS:
        if score >= threshold:
            return level
    return RiskLevel.LOW


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class RiskScoringEngine:
    """Computes a composite risk score for an enriched Incident."""

    def __init__(self) -> None:
        self._w_sev: int = _weight("GADIEL_RISK_W_SEVERITY", 35)
        self._w_ioc: int = _weight("GADIEL_RISK_W_IOC", 30)
        self._w_mit: int = _weight("GADIEL_RISK_W_MITRE", 20)
        self._w_vol: int = _weight("GADIEL_RISK_W_VOLUME", 15)

    async def score(
        self,
        incident: Incident,
        mitre: list[MitreTechnique],
        intel: list[IocReputationResult],
    ) -> RiskScore:
        """Compute a composite risk score for the Incident.

        Args:
            incident: The correlated Incident (pre-enrichment write).
            mitre: MITRE techniques from ``MitreMapper``.
            intel: IOC reputation results from ``VirusTotalClient``.

        Returns:
            A populated ``RiskScore`` schema object.
        """
        severity_signal = _SEVERITY_SCORE.get(incident.severity, 20)
        ioc_signal = self._ioc_signal(intel)
        mitre_signal = self._mitre_signal(mitre)
        volume_signal = self._volume_signal(incident.event_count)

        raw_score = (
            severity_signal * self._w_sev
            + ioc_signal * self._w_ioc
            + mitre_signal * self._w_mit
            + volume_signal * self._w_vol
        ) / 100

        composite = max(0, min(100, round(raw_score)))
        level = _score_to_level(composite)

        explanation = self._build_explanation(
            severity_signal=severity_signal,
            ioc_signal=ioc_signal,
            mitre_signal=mitre_signal,
            volume_signal=volume_signal,
            composite=composite,
            level=level,
            incident=incident,
            mitre=mitre,
            intel=intel,
        )

        risk_score = RiskScore(
            score=composite,
            level=level,
            severity_weight=severity_signal,
            ioc_weight=ioc_signal,
            mitre_weight=mitre_signal,
            volume_weight=volume_signal,
            scored_at=datetime.now(tz=timezone.utc),
            explanation=explanation,
        )

        logger.info(
            "Risk score computed.",
            extra={
                "incident_id": str(incident.incident_id),
                "score": composite,
                "level": level.value,
                "severity_signal": severity_signal,
                "ioc_signal": ioc_signal,
                "mitre_signal": mitre_signal,
                "volume_signal": volume_signal,
            },
        )
        return risk_score

    # ------------------------------------------------------------------
    # Signal computation
    # ------------------------------------------------------------------

    def _ioc_signal(self, intel: list[IocReputationResult]) -> int:
        """Compute IOC signal [0-100] from reputation results.

        Logic:
        - No IOCs → 0.
        - Fraction of malicious IOCs * 100, clamped to [0, 100].
        - Highest malicious_ratio amplifies the signal.
        """
        if not intel:
            return 0
        malicious_count = sum(1 for r in intel if r.is_malicious)
        fraction = malicious_count / len(intel)
        max_ratio = max((r.malicious_ratio or 0.0) for r in intel)
        signal = (fraction * 70) + (max_ratio * 30)
        return max(0, min(100, round(signal)))

    def _mitre_signal(self, mitre: list[MitreTechnique]) -> int:
        """Compute MITRE signal [0-100] from technique count and confidence.

        Logic:
        - No techniques → 0.
        - Average confidence * technique_count_factor * 100, clamped.
        - More unique techniques → higher score (capped at 10 for full score).
        """
        if not mitre:
            return 0
        avg_confidence = sum(t.confidence for t in mitre) / len(mitre)
        # Technique count factor: 1 technique = 0.3, 10+ = 1.0.
        count_factor = min(1.0, len(mitre) / 10)
        signal = avg_confidence * count_factor * 100
        return max(0, min(100, round(signal)))

    def _volume_signal(self, event_count: int) -> int:
        """Compute volume signal [0-100] from correlated event count.

        Thresholds:
        - 1–2 events   →  10
        - 3–5 events   →  25
        - 6–15 events  →  50
        - 16–50 events →  75
        - 51+ events   → 100
        """
        if event_count <= 2:
            return 10
        if event_count <= 5:
            return 25
        if event_count <= 15:
            return 50
        if event_count <= 50:
            return 75
        return 100

    # ------------------------------------------------------------------
    # Explanation builder
    # ------------------------------------------------------------------

    def _build_explanation(
        self,
        severity_signal: int,
        ioc_signal: int,
        mitre_signal: int,
        volume_signal: int,
        composite: int,
        level: RiskLevel,
        incident: Incident,
        mitre: list[MitreTechnique],
        intel: list[IocReputationResult],
    ) -> str:
        malicious_iocs = [r for r in intel if r.is_malicious]
        high_conf_techniques = [t for t in mitre if t.confidence >= 0.9]

        lines = [
            f"Composite risk score: {composite}/100 ({level.value.upper()}).",
            f"Severity signal ({self._w_sev}% weight): {severity_signal}/100 "
            f"— incident severity is {incident.severity.value}.",
            f"IOC signal ({self._w_ioc}% weight): {ioc_signal}/100 "
            f"— {len(malicious_iocs)} of {len(intel)} IOCs flagged malicious.",
            f"MITRE signal ({self._w_mit}% weight): {mitre_signal}/100 "
            f"— {len(mitre)} techniques mapped "
            f"({len(high_conf_techniques)} high-confidence).",
            f"Volume signal ({self._w_vol}% weight): {volume_signal}/100 "
            f"— {incident.event_count} correlated events.",
        ]
        if malicious_iocs:
            labels = sorted(
                {label for r in malicious_iocs for label in r.threat_labels}
            )[:5]
            if labels:
                lines.append(f"Threat labels identified: {', '.join(labels)}.")
        if high_conf_techniques:
            tech_names = [t.technique_name for t in high_conf_techniques[:3]]
            lines.append(
                f"High-confidence ATT&CK techniques: {', '.join(tech_names)}."
            )
        return " ".join(lines)
