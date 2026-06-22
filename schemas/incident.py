"""
Incident Schema for the Gadiel SOC Bhakti layer.

An Incident is the primary output contract of Phase 1 (detection + correlation
+ enrichment).  It is produced by ``CorrelationEngine`` + ``IncidentBuilder``
when a group of Alerts sharing the same entity within the correlation time
window reaches the configured threshold.

Incidents are also the primary *input* contract for Phase 2 (AI investigation):
``InvestigationService.investigate`` accepts a fully-enriched Incident and
returns an ``AIOutput``.

Enrichment (Phase 1 step 3) populates ``mitre_techniques``, ``risk_score``,
``risk_level``, and ``ioc_results`` in-place after the Incident is first
created.  The model is therefore not frozen — services call
``model_copy(update=...)`` to produce updated versions.

Downstream contract: Anshika's API layer reads ``Incident`` objects directly
from this schema.  No transformation layer exists between this model and the
REST response shape.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from schemas.enums import (
    EntityType,
    IncidentStatus,
    IncidentType,
    IocType,
    RiskLevel,
    Severity,
)


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------


class MitreTechnique(BaseModel):
    """A single MITRE ATT&CK technique mapped to this Incident.

    Attributes:
        technique_id: ATT&CK technique identifier (e.g. ``"T1078"`` or
            ``"T1021.002"`` for a sub-technique).
        technique_name: Human-readable technique name from the ATT&CK dataset.
        tactic_ids: One or more tactic IDs this technique belongs to
            (e.g. ``["TA0001", "TA0003"]``).
        tactic_names: Human-readable tactic names corresponding to
            ``tactic_ids``.
        url: ATT&CK permalink for this technique.
        confidence: Mapping confidence score in the range [0.0, 1.0].
            1.0 means the rule explicitly tagged this technique; lower values
            indicate heuristic inference by ``MitreMapper``.
    """

    model_config = ConfigDict(frozen=True)

    technique_id: str = Field(
        max_length=16,
        description="ATT&CK technique ID, e.g. 'T1078' or 'T1021.002'.",
    )
    technique_name: str = Field(max_length=256)
    tactic_ids: list[str] = Field(
        default_factory=list,
        description="Tactic IDs this technique belongs to.",
        examples=[["TA0001", "TA0003"]],
    )
    tactic_names: list[str] = Field(default_factory=list)
    url: str | None = Field(
        default=None,
        max_length=512,
        description="ATT&CK permalink for this technique.",
    )
    confidence: float = Field(
        default=1.0,
        ge=0.0,
        le=1.0,
        description="Mapping confidence in [0.0, 1.0].",
    )

    @field_validator("technique_id", mode="before")
    @classmethod
    def _normalise_technique_id(cls, v: str) -> str:
        """Upper-case the technique ID and strip whitespace.

        Args:
            v: Raw technique ID string.

        Returns:
            Upper-cased, stripped string.
        """
        return v.strip().upper()

    @field_validator("tactic_ids", mode="before")
    @classmethod
    def _normalise_tactic_ids(cls, v: list[str]) -> list[str]:
        """Upper-case and deduplicate tactic IDs.

        Args:
            v: Raw list of tactic ID strings.

        Returns:
            Deduplicated upper-cased list.
        """
        seen: set[str] = set()
        result: list[str] = []
        for tid in v:
            normalised = tid.strip().upper()
            if normalised not in seen:
                seen.add(normalised)
                result.append(normalised)
        return result


class IocReputationResult(BaseModel):
    """Reputation data returned for a single Indicator of Compromise.

    Populated by ``IntelEnrichmentService`` via ``VirusTotalClient`` (v1).
    The ``raw_response`` field preserves the full vendor payload so that
    analysts can inspect vendor-specific fields not modelled here.

    Attributes:
        ioc_value: The indicator string (IP, domain, hash, or URL).
        ioc_type: Category of the indicator.
        source: Intel provider that returned this result.
        malicious_votes: Number of AV engines / vendors that flagged this IOC
            as malicious.
        total_votes: Total number of engines / vendors that evaluated the IOC.
        malicious_ratio: ``malicious_votes / total_votes``; ``None`` if
            ``total_votes`` is zero.
        is_malicious: Authoritative verdict derived from the ratio and
            provider-specific thresholds.
        threat_labels: Free-form threat category labels from the provider
            (e.g. ``["trojan", "ransomware"]``).
        last_seen: Most recent timestamp the IOC was observed in provider data.
        fetched_at: UTC timestamp when this result was retrieved (or read from
            the cache).
        cached: Whether this result came from ``ioc_reputation_cache``.
        raw_response: Full vendor JSON payload preserved for audit.
    """

    model_config = ConfigDict(frozen=True)

    ioc_value: str = Field(max_length=2048)
    ioc_type: IocType
    source: str = Field(max_length=32, description="Intel provider identifier.")
    malicious_votes: int = Field(default=0, ge=0)
    total_votes: int = Field(default=0, ge=0)
    malicious_ratio: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="malicious_votes / total_votes; None when total_votes is 0.",
    )
    is_malicious: bool = Field(default=False)
    threat_labels: list[str] = Field(default_factory=list)
    last_seen: datetime | None = None
    fetched_at: datetime = Field(
        description="UTC timestamp when this result was retrieved.",
    )
    cached: bool = Field(
        default=False,
        description="True if this result was served from ioc_reputation_cache.",
    )
    raw_response: dict = Field(
        default_factory=dict,
        description="Full vendor JSON payload preserved for audit.",
    )

    @field_validator("fetched_at", mode="before")
    @classmethod
    def _require_timezone_aware(cls, v: datetime) -> datetime:
        """Reject naive datetimes.

        Args:
            v: The datetime value.

        Returns:
            The datetime unchanged if timezone-aware.

        Raises:
            ValueError: tzinfo is None.
        """
        if isinstance(v, datetime) and v.tzinfo is None:
            raise ValueError(
                "fetched_at must be timezone-aware (UTC)."
            )
        return v

    @model_validator(mode="after")
    def _compute_malicious_ratio(self) -> "IocReputationResult":
        """Ensure malicious_ratio is consistent with vote counts.

        If the caller did not supply ``malicious_ratio`` it is derived from
        the vote counts.  If it was supplied, it is validated for consistency.

        Returns:
            Self with malicious_ratio populated.

        Raises:
            ValueError: malicious_votes exceeds total_votes.
        """
        if self.malicious_votes > self.total_votes and self.total_votes > 0:
            raise ValueError(
                f"malicious_votes ({self.malicious_votes}) cannot exceed "
                f"total_votes ({self.total_votes})."
            )
        if self.malicious_ratio is None and self.total_votes > 0:
            object.__setattr__(
                self,
                "malicious_ratio",
                round(self.malicious_votes / self.total_votes, 4),
            )
        return self


class RiskScore(BaseModel):
    """Composite risk score assigned to an Incident by ``RiskScoringEngine``.

    Attributes:
        score: Numeric score in [0, 100].
        level: Categorical risk label derived from the score.
        severity_weight: Contribution from Incident severity (0–100).
        ioc_weight: Contribution from IOC reputation results (0–100).
        mitre_weight: Contribution from MITRE technique criticality (0–100).
        volume_weight: Contribution from correlated event/alert volume (0–100).
        scored_at: UTC timestamp when this score was computed.
        explanation: Human-readable explanation of how the score was derived,
            suitable for analyst display.
    """

    model_config = ConfigDict(frozen=True)

    score: int = Field(ge=0, le=100, description="Composite risk score [0, 100].")
    level: RiskLevel
    severity_weight: int = Field(ge=0, le=100)
    ioc_weight: int = Field(ge=0, le=100)
    mitre_weight: int = Field(ge=0, le=100)
    volume_weight: int = Field(ge=0, le=100)
    scored_at: datetime = Field(
        description="UTC timestamp when this score was computed.",
    )
    explanation: str = Field(
        max_length=4096,
        description="Human-readable scoring rationale for analyst display.",
    )

    @field_validator("scored_at", mode="before")
    @classmethod
    def _require_timezone_aware(cls, v: datetime) -> datetime:
        """Reject naive datetimes.

        Args:
            v: The datetime value.

        Returns:
            The datetime unchanged if timezone-aware.

        Raises:
            ValueError: tzinfo is None.
        """
        if isinstance(v, datetime) and v.tzinfo is None:
            raise ValueError("scored_at must be timezone-aware (UTC).")
        return v


# ---------------------------------------------------------------------------
# Root model
# ---------------------------------------------------------------------------


class Incident(BaseModel):
    """Correlated security incident — the primary output of Phase 1.

    Created by ``IncidentBuilder`` when the ``CorrelationEngine`` determines
    that a group of Alerts targeting the same entity within the configured time
    window has reached the correlation threshold.

    Enrichment fields (``mitre_techniques``, ``risk_score``, ``risk_level``,
    ``ioc_results``) start empty/None and are populated by
    ``IntelEnrichmentService`` in Phase 1 step 3.  The model is not frozen so
    ``model_copy(update=...)`` can produce enriched versions cleanly.

    This model is also the input contract for Phase 2:
    ``InvestigationService.investigate`` expects a fully-enriched Incident.

    Attributes:
        incident_id: UUID generated at Incident creation time.
        title: Short human-readable title (auto-generated by IncidentBuilder
            from entity and rule data; may be overridden by an analyst).
        description: Longer narrative generated by IncidentBuilder; updated
            after enrichment and AI investigation.
        incident_type: High-level threat category.
        severity: Highest severity among all correlated Alerts.
        status: Current lifecycle status; starts as ``open``.
        entity_type: Category of the entity that was the correlation pivot.
        entity_value: Canonical value for ``entity_type``.
        alert_ids: UUIDs of all Alerts correlated into this Incident.
        event_count: Total number of Events across all correlated Alerts.
        related_events: UUIDs of all Events that contributed (denormalised for
            fast access without joining through Alerts).
        source_ips: Superset of all source IPs across correlated Alerts.
        file_hashes: Superset of all file hashes across correlated Alerts.
        domains: Superset of all domain names across correlated Alerts.
        mitre_techniques: ATT&CK techniques mapped by ``MitreMapper``
            (empty until enrichment completes).
        ioc_results: IOC reputation results from ``IntelEnrichmentService``
            (empty until enrichment completes).
        risk_score: Composite risk score from ``RiskScoringEngine``
            (``None`` until enrichment completes).
        risk_level: Categorical level derived from ``risk_score``
            (``None`` until enrichment completes).
        enriched_at: UTC timestamp when enrichment last completed;
            ``None`` until first enrichment run.
        created_at: UTC timestamp when the Incident was first created.
        updated_at: UTC timestamp of the last modification.
        assigned_to: Username of the analyst assigned to this Incident.
        tags: Analyst or system labels attached to the Incident.
    """

    model_config = ConfigDict(populate_by_name=True)

    # Identity
    incident_id: UUID = Field(
        default_factory=uuid4,
        description="UUID generated at Incident creation time.",
    )
    title: str = Field(
        max_length=512,
        description="Short human-readable title.",
    )
    description: str = Field(
        max_length=8192,
        description="Longer narrative; updated after enrichment and investigation.",
    )

    # Classification
    incident_type: IncidentType = Field(
        default=IncidentType.UNKNOWN,
        description="High-level threat category.",
    )
    severity: Severity = Field(
        description="Highest severity among all correlated Alerts.",
    )
    status: IncidentStatus = Field(
        default=IncidentStatus.OPEN,
        description="Current lifecycle status.",
    )

    # Correlation pivot
    entity_type: EntityType = Field(
        description="Category of the entity used as the correlation pivot.",
    )
    entity_value: str = Field(
        max_length=512,
        description="Canonical value for entity_type.",
    )

    # Correlated artefacts
    alert_ids: list[UUID] = Field(
        default_factory=list,
        description="UUIDs of all Alerts correlated into this Incident.",
        min_length=1,
    )
    event_count: int = Field(
        default=0,
        ge=0,
        description="Total Events across all correlated Alerts.",
    )
    related_events: list[UUID] = Field(
        default_factory=list,
        description="UUIDs of all contributing Events (denormalised).",
    )

    # IOC pivot fields (superset across all correlated Alerts)
    source_ips: list[str] = Field(
        default_factory=list,
        description="All source IPs across correlated Alerts.",
    )
    file_hashes: list[str] = Field(
        default_factory=list,
        description="All file hashes across correlated Alerts.",
    )
    domains: list[str] = Field(
        default_factory=list,
        description="All domain names across correlated Alerts.",
    )

    # Enrichment fields (populated by IntelEnrichmentService; empty at creation)
    mitre_techniques: list[MitreTechnique] = Field(
        default_factory=list,
        description="ATT&CK techniques mapped by MitreMapper; empty until enrichment.",
    )
    ioc_results: list[IocReputationResult] = Field(
        default_factory=list,
        description="IOC reputation results; empty until enrichment.",
    )
    risk_score: RiskScore | None = Field(
        default=None,
        description="Composite risk score; None until enrichment completes.",
    )
    risk_level: RiskLevel | None = Field(
        default=None,
        description="Categorical risk label; None until enrichment completes.",
    )
    enriched_at: datetime | None = Field(
        default=None,
        description="UTC timestamp when enrichment last completed.",
    )

    # Timestamps
    created_at: datetime = Field(
        description="UTC timestamp when the Incident was created. Must be timezone-aware.",
    )
    updated_at: datetime = Field(
        description="UTC timestamp of the last modification. Must be timezone-aware.",
    )

    # Analyst metadata
    assigned_to: str | None = Field(
        default=None,
        max_length=255,
        description="Username of the assigned analyst.",
    )
    tags: list[str] = Field(
        default_factory=list,
        description="Analyst or system labels.",
    )

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @field_validator("created_at", "updated_at", mode="before")
    @classmethod
    def _require_timezone_aware(cls, v: datetime) -> datetime:
        """Reject naive datetimes — all timestamps in this system are UTC.

        Args:
            v: The datetime value.

        Returns:
            The datetime unchanged if timezone-aware.

        Raises:
            ValueError: tzinfo is None.
        """
        if isinstance(v, datetime) and v.tzinfo is None:
            raise ValueError(
                "Datetime must be timezone-aware (UTC). "
                "Received a naive datetime with no tzinfo."
            )
        return v

    @field_validator("enriched_at", mode="before")
    @classmethod
    def _require_enriched_at_tz_aware(cls, v: datetime | None) -> datetime | None:
        """Reject naive enriched_at if supplied.

        Args:
            v: Optional datetime value.

        Returns:
            The datetime or None.

        Raises:
            ValueError: tzinfo is None on a non-None value.
        """
        if v is not None and isinstance(v, datetime) and v.tzinfo is None:
            raise ValueError("enriched_at must be timezone-aware (UTC).")
        return v

    @field_validator("entity_value", mode="before")
    @classmethod
    def _strip_entity_value(cls, v: str) -> str:
        """Strip whitespace from entity_value; reject blank strings.

        Args:
            v: Raw entity_value string.

        Returns:
            Stripped string.

        Raises:
            ValueError: String is blank after stripping.
        """
        stripped = v.strip()
        if not stripped:
            raise ValueError("entity_value must not be blank.")
        return stripped

    @field_validator("tags", mode="before")
    @classmethod
    def _deduplicate_tags(cls, v: list[str]) -> list[str]:
        """Remove duplicate tags while preserving insertion order."""
        seen: set[str] = set()
        result: list[str] = []
        for tag in v:
            if tag not in seen:
                seen.add(tag)
                result.append(tag)
        return result

    @model_validator(mode="after")
    def _updated_at_not_before_created_at(self) -> "Incident":
        """Ensure updated_at is not before created_at.

        Returns:
            Self if the constraint holds.

        Raises:
            ValueError: updated_at precedes created_at.
        """
        if self.updated_at < self.created_at:
            raise ValueError(
                f"updated_at ({self.updated_at.isoformat()}) must not be "
                f"before created_at ({self.created_at.isoformat()})."
            )
        return self

    @model_validator(mode="after")
    def _risk_score_and_level_are_paired(self) -> "Incident":
        """Enforce that risk_score and risk_level are both set or both None.

        They are populated together by RiskScoringEngine; an Incident with one
        but not the other indicates a partial-enrichment bug.

        Returns:
            Self if constraint holds.

        Raises:
            ValueError: Exactly one of risk_score / risk_level is set.
        """
        has_score = self.risk_score is not None
        has_level = self.risk_level is not None
        if has_score != has_level:
            raise ValueError(
                "risk_score and risk_level must both be set or both be None. "
                f"Got risk_score={self.risk_score!r}, risk_level={self.risk_level!r}."
            )
        return self

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    @property
    def is_enriched(self) -> bool:
        """Return True if enrichment has completed for this Incident.

        Returns:
            ``True`` when ``risk_score``, ``risk_level``, and ``enriched_at``
            are all populated.
        """
        return (
            self.risk_score is not None
            and self.risk_level is not None
            and self.enriched_at is not None
        )

    @property
    def alert_count(self) -> int:
        """Return the number of Alerts correlated into this Incident.

        Returns:
            Length of ``alert_ids``.
        """
        return len(self.alert_ids)
