"""
AI Output Schema for the Gadiel SOC Bhakti layer.

``AIOutput`` is the output contract of Phase 2 (AI Security Analyst).
``ReportAssembler.assemble`` is the *only* place in the codebase that
constructs an ``AIOutput`` — it maps an ``InvestigationResult`` (the
aggregated output of the four sub-agents) onto this exact shape.

Downstream contract: Anshika's API layer reads ``AIOutput`` objects directly
from this schema and serialises them into REST responses.  No transformation
layer exists between this model and the response shape.

Sub-agent output types are also defined here because they are part of the
``ai_output_schema`` contract, not internal implementation details:

- ``TimelineEvent``      — produced by ``TimelineAgent``
- ``RiskAssessment``     — produced by ``RiskAgent``
- ``ReportSections``     — produced by ``ReportAgent``
- ``InvestigationResult``— aggregated by ``InvestigationAgent``, consumed by
                           ``ReportAssembler``
- ``AIOutput``           — final contract shape, written to ``investigations``
                           table and returned to Anshika's layer
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from schemas.enums import LLMProviderName, RiskLevel, Severity


# ---------------------------------------------------------------------------
# TimelineAgent output
# ---------------------------------------------------------------------------


class TimelineEvent(BaseModel):
    """A single reconstructed event in the attack timeline.

    ``TimelineAgent`` produces an ordered list of these from the ``AIInput``.
    The list is passed to ``RootCauseAgent`` and ``RiskAgent`` as additional
    context, and ultimately embedded in the final report.

    Attributes:
        sequence: 1-based ordering index within the timeline.
        timestamp: The (possibly approximate) UTC time this activity occurred.
            ``None`` when the agent cannot determine a timestamp from available
            data.
        event_type: Short label describing the category of activity
            (e.g. ``"initial_access"``, ``"lateral_movement"``).
        description: Human-readable description of what happened at this step.
        entity: The user, host, or IP that performed or was affected by this
            activity.
        mitre_technique_id: ATT&CK technique ID if the agent could map this
            step to a specific technique; ``None`` otherwise.
        mitre_technique_name: Human-readable name corresponding to
            ``mitre_technique_id``; ``None`` when ``mitre_technique_id`` is
            ``None``.
        confidence: Agent's confidence that this timeline step is accurate,
            in [0.0, 1.0].
        supporting_alert_ids: UUIDs of the Alerts that support this timeline
            step; allows analysts to drill down to raw evidence.
    """

    model_config = ConfigDict(frozen=True)

    sequence: int = Field(ge=1, description="1-based ordering index.")
    timestamp: datetime | None = Field(
        default=None,
        description="Approximate UTC time of this activity; None if undetermined.",
    )
    event_type: str = Field(
        max_length=128,
        description="Short category label (e.g. 'initial_access').",
    )
    description: str = Field(
        max_length=4096,
        description="Human-readable description of this timeline step.",
    )
    entity: str = Field(
        max_length=512,
        description="User, host, or IP involved in this step.",
    )
    mitre_technique_id: str | None = Field(
        default=None,
        max_length=16,
        description="ATT&CK technique ID if mappable; None otherwise.",
    )
    mitre_technique_name: str | None = Field(
        default=None,
        max_length=256,
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Agent confidence for this step in [0.0, 1.0].",
    )
    supporting_alert_ids: list[UUID] = Field(
        default_factory=list,
        description="Alert UUIDs that support this timeline step.",
    )

    @field_validator("timestamp", mode="before")
    @classmethod
    def _require_timezone_aware(cls, v: datetime | None) -> datetime | None:
        """Reject naive datetimes if supplied.

        Args:
            v: Optional datetime value.

        Returns:
            The datetime or None.

        Raises:
            ValueError: tzinfo is None on a non-None value.
        """
        if v is not None and isinstance(v, datetime) and v.tzinfo is None:
            raise ValueError("TimelineEvent.timestamp must be timezone-aware (UTC).")
        return v

    @field_validator("mitre_technique_id", mode="before")
    @classmethod
    def _normalise_technique_id(cls, v: str | None) -> str | None:
        """Upper-case and strip the technique ID if supplied.

        Args:
            v: Raw technique ID string or None.

        Returns:
            Upper-cased stripped string, or None.
        """
        if v is None:
            return None
        return v.strip().upper()

    @model_validator(mode="after")
    def _technique_id_and_name_are_paired(self) -> "TimelineEvent":
        """Enforce that technique ID and name are both set or both None.

        Args:
            Returns:
                Self if constraint holds.

        Raises:
            ValueError: Exactly one of the two technique fields is set.
        """
        has_id = self.mitre_technique_id is not None
        has_name = self.mitre_technique_name is not None
        if has_id != has_name:
            raise ValueError(
                "mitre_technique_id and mitre_technique_name must both be set "
                "or both be None. "
                f"Got id={self.mitre_technique_id!r}, name={self.mitre_technique_name!r}."
            )
        return self


# ---------------------------------------------------------------------------
# RiskAgent output
# ---------------------------------------------------------------------------


class RiskAssessment(BaseModel):
    """Risk assessment produced by ``RiskAgent``.

    Distinct from ``RiskScore`` (which is a numeric score computed by
    ``RiskScoringEngine`` from structured data).  ``RiskAssessment`` is the
    *AI-generated narrative* that contextualises the numeric score for an
    analyst or executive audience.

    Attributes:
        risk_level: The agent's categorical risk verdict.
        risk_score_override: If the agent's narrative assessment leads it to
            recommend a score different from ``RiskScoringEngine``'s numeric
            output, it is recorded here.  ``ReportAssembler`` uses the numeric
            engine score as authoritative; this field is informational.
        narrative: Detailed risk narrative (2–5 paragraphs) explaining the
            agent's assessment.
        immediate_threats: Specific immediate threats identified, in priority
            order.
        potential_impact: Description of potential business / operational
            impact if the incident is not contained.
        affected_assets: List of assets the agent identified as at risk.
        confidence: Agent's overall confidence in this assessment, in
            [0.0, 1.0].
    """

    model_config = ConfigDict(frozen=True)

    risk_level: RiskLevel
    risk_score_override: int | None = Field(
        default=None,
        ge=0,
        le=100,
        description="Agent-recommended score if it differs from engine score; informational only.",
    )
    narrative: str = Field(
        max_length=16384,
        description="Detailed risk narrative for analyst / executive audience.",
    )
    immediate_threats: list[str] = Field(
        default_factory=list,
        description="Specific immediate threats in priority order.",
    )
    potential_impact: str = Field(
        max_length=4096,
        description="Potential business / operational impact if not contained.",
    )
    affected_assets: list[str] = Field(
        default_factory=list,
        description="Assets the agent identified as at risk.",
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Agent confidence in this assessment in [0.0, 1.0].",
    )


# ---------------------------------------------------------------------------
# ReportAgent output
# ---------------------------------------------------------------------------


class Recommendation(BaseModel):
    """A single actionable recommendation from the ``ReportAgent``.

    Attributes:
        priority: Ordering index (1 = highest priority).
        action: Short imperative action statement
            (e.g. ``"Isolate host CORP-WS-042 immediately"``).
        rationale: Why this action is recommended.
        effort: Estimated effort level (``"low"`` | ``"medium"`` | ``"high"``).
        owner: Suggested owner team or role (e.g. ``"IR Team"``, ``"IT Ops"``).
        mitre_technique_id: ATT&CK technique this recommendation addresses;
            ``None`` if not technique-specific.
    """

    model_config = ConfigDict(frozen=True)

    priority: int = Field(ge=1, description="1-based priority ordering.")
    action: str = Field(max_length=512)
    rationale: str = Field(max_length=2048)
    effort: str = Field(
        max_length=16,
        description="Effort estimate: 'low' | 'medium' | 'high'.",
    )
    owner: str | None = Field(default=None, max_length=128)
    mitre_technique_id: str | None = Field(default=None, max_length=16)

    @field_validator("effort", mode="before")
    @classmethod
    def _normalise_effort(cls, v: str) -> str:
        """Normalise effort to lower case and validate against allowed values.

        Args:
            v: Raw effort string.

        Returns:
            Lower-cased effort string.

        Raises:
            ValueError: Value is not one of ``low``, ``medium``, ``high``.
        """
        normalised = v.strip().lower()
        allowed = {"low", "medium", "high"}
        if normalised not in allowed:
            raise ValueError(
                f"effort must be one of {sorted(allowed)!r}; got '{v}'."
            )
        return normalised

    @field_validator("mitre_technique_id", mode="before")
    @classmethod
    def _normalise_technique_id(cls, v: str | None) -> str | None:
        """Upper-case and strip technique ID if supplied."""
        if v is None:
            return None
        return v.strip().upper()


class ReportSections(BaseModel):
    """Structured report sections produced by ``ReportAgent``.

    Attributes:
        summary: Technical summary (1–3 paragraphs) for SOC analysts.
        executive_summary: Non-technical summary (1–2 paragraphs) for
            business stakeholders.
        recommendations: Ordered list of actionable remediation steps.
        confidence_score: Agent's overall confidence in the full report, in
            [0.0, 1.0].  ``ReportAssembler`` records this on the
            ``investigations`` table row.
    """

    model_config = ConfigDict(frozen=True)

    summary: str = Field(
        max_length=16384,
        description="Technical summary for SOC analysts.",
    )
    executive_summary: str = Field(
        max_length=8192,
        description="Non-technical summary for business stakeholders.",
    )
    recommendations: list[Recommendation] = Field(
        default_factory=list,
        description="Ordered actionable remediation steps.",
    )
    confidence_score: float = Field(
        ge=0.0,
        le=1.0,
        description="Agent's overall confidence in the full report.",
    )

    @model_validator(mode="after")
    def _recommendations_priorities_are_unique(self) -> "ReportSections":
        """Validate that no two recommendations share the same priority value.

        Returns:
            Self if all priority values are distinct.

        Raises:
            ValueError: Duplicate priority values detected.
        """
        priorities = [r.priority for r in self.recommendations]
        if len(priorities) != len(set(priorities)):
            seen: set[int] = set()
            duplicates: list[int] = []
            for p in priorities:
                if p in seen:
                    duplicates.append(p)
                seen.add(p)
            raise ValueError(
                f"Recommendation priorities must be unique. "
                f"Duplicate values found: {sorted(set(duplicates))}."
            )
        return self


# ---------------------------------------------------------------------------
# InvestigationAgent aggregate output
# consumed by ReportAssembler, not returned to Anshika directly
# ---------------------------------------------------------------------------


class InvestigationResult(BaseModel):
    """Aggregated output of all four sub-agents, assembled by ``InvestigationAgent``.

    This is an *internal* type: ``InvestigationAgent.run`` returns it, and
    ``ReportAssembler.assemble`` consumes it to produce the final ``AIOutput``.
    Anshika's layer never sees this type directly.

    Attributes:
        incident_id: UUID of the source Incident, carried through for
            traceability.
        ai_input_id: UUID of the ``AIInput`` used for this investigation,
            carried through for reproducibility.
        timeline: Ordered list of reconstructed attack timeline events.
        root_cause: Root-cause analysis narrative from ``RootCauseAgent``.
        risk: Risk assessment from ``RiskAgent``.
        report: Report sections from ``ReportAgent``.
        investigated_at: UTC timestamp when ``InvestigationAgent.run``
            completed.
        llm_provider: Identifier of the LLM provider used.
    """

    model_config = ConfigDict(frozen=True)

    incident_id: UUID
    ai_input_id: UUID
    timeline: list[TimelineEvent] = Field(
        description="Ordered attack timeline from TimelineAgent.",
    )
    root_cause: str = Field(
        max_length=16384,
        description="Root-cause analysis narrative from RootCauseAgent.",
    )
    risk: RiskAssessment = Field(
        description="Risk assessment from RiskAgent.",
    )
    report: ReportSections = Field(
        description="Report sections from ReportAgent.",
    )
    investigated_at: datetime = Field(
        description="UTC timestamp when InvestigationAgent.run completed.",
    )
    llm_provider: LLMProviderName

    @field_validator("investigated_at", mode="before")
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
            raise ValueError("investigated_at must be timezone-aware (UTC).")
        return v

    @model_validator(mode="after")
    def _timeline_sequences_are_contiguous(self) -> "InvestigationResult":
        """Validate that timeline sequence numbers are contiguous from 1.

        A gap (e.g. 1, 2, 4) or duplicate indicates an agent output defect.

        Returns:
            Self if sequences are contiguous from 1.

        Raises:
            ValueError: Sequence numbers are not contiguous starting at 1.
        """
        if not self.timeline:
            return self
        sequences = sorted(e.sequence for e in self.timeline)
        expected = list(range(1, len(sequences) + 1))
        if sequences != expected:
            raise ValueError(
                f"Timeline sequence numbers must be contiguous from 1. "
                f"Got {sequences}."
            )
        return self


# ---------------------------------------------------------------------------
# AIOutput — final contract shape
# ---------------------------------------------------------------------------


class AIOutput(BaseModel):
    """Final AI investigation output — the Phase 2 output contract.

    ``ReportAssembler.assemble`` is the *only* place that constructs this
    object.  It maps an ``InvestigationResult`` onto this exact shape and
    persists it to the ``investigations`` table.

    This model matches ``ai_output_schema.json`` exactly.  Any change here
    must be coordinated with Anshika's API layer.

    Attributes:
        investigation_id: UUID of the ``investigations`` table row.
        incident_id: UUID of the source Incident.
        severity: Severity carried through from the Incident for convenience
            (avoids a join in Anshika's API).
        summary: Technical summary for SOC analysts.
        executive_summary: Non-technical summary for business stakeholders.
        timeline: Ordered attack timeline.
        root_cause: Root-cause analysis narrative.
        risk_level: Categorical risk verdict from ``RiskAgent``.
        risk_narrative: Full risk narrative from ``RiskAgent``.
        immediate_threats: Immediate threats identified by ``RiskAgent``.
        recommendations: Ordered remediation recommendations.
        confidence_score: ``ReportAgent``'s overall confidence in [0.0, 1.0].
        mitre_technique_ids: Deduplicated ATT&CK technique IDs referenced
            anywhere in the investigation (timeline + risk assessment).
        affected_assets: Assets identified as at risk by ``RiskAgent``.
        llm_provider: LLM provider that produced this investigation.
        investigated_at: UTC timestamp when the investigation completed.
    """

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    investigation_id: UUID = Field(
        description="UUID of the investigations table row.",
    )
    incident_id: UUID = Field(
        description="UUID of the source Incident.",
    )
    severity: Severity = Field(
        description="Incident severity, carried through for API convenience.",
    )

    # Report content
    summary: str = Field(
        max_length=16384,
        description="Technical summary for SOC analysts.",
    )
    executive_summary: str = Field(
        max_length=8192,
        description="Non-technical summary for business stakeholders.",
    )
    timeline: list[TimelineEvent] = Field(
        description="Ordered attack timeline.",
    )
    root_cause: str = Field(
        max_length=16384,
        description="Root-cause analysis narrative.",
    )

    # Risk
    risk_level: RiskLevel
    risk_narrative: str = Field(
        max_length=16384,
        description="Full risk narrative from RiskAgent.",
    )
    immediate_threats: list[str] = Field(
        default_factory=list,
        description="Immediate threats in priority order.",
    )

    # Recommendations
    recommendations: list[Recommendation] = Field(
        default_factory=list,
        description="Ordered remediation recommendations.",
    )

    # Quality signal
    confidence_score: float = Field(
        ge=0.0,
        le=1.0,
        description="ReportAgent's overall confidence in this investigation.",
    )

    # Cross-cutting references
    mitre_technique_ids: list[str] = Field(
        default_factory=list,
        description="Deduplicated ATT&CK technique IDs referenced in this investigation.",
    )
    affected_assets: list[str] = Field(
        default_factory=list,
        description="Assets identified as at risk.",
    )

    # Provenance
    llm_provider: LLMProviderName
    investigated_at: datetime = Field(
        description="UTC timestamp when the investigation completed.",
    )

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @field_validator("investigated_at", mode="before")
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
            raise ValueError("investigated_at must be timezone-aware (UTC).")
        return v

    @field_validator("mitre_technique_ids", mode="before")
    @classmethod
    def _normalise_technique_ids(cls, v: list[str]) -> list[str]:
        """Upper-case, strip, and deduplicate MITRE technique IDs.

        Args:
            v: Raw list of technique ID strings.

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

    @model_validator(mode="after")
    def _timeline_not_empty(self) -> "AIOutput":
        """Require at least one timeline event in the final output.

        An empty timeline indicates the investigation pipeline failed to
        produce usable output and should have raised
        ``InvestigationIncompleteError`` before reaching ``ReportAssembler``.

        Returns:
            Self if timeline is non-empty.

        Raises:
            ValueError: Timeline list is empty.
        """
        if not self.timeline:
            raise ValueError(
                "AIOutput.timeline must contain at least one TimelineEvent. "
                "An empty timeline indicates an incomplete investigation."
            )
        return self

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    @property
    def is_high_confidence(self) -> bool:
        """Return True if the investigation confidence score is ≥ 0.75.

        Returns:
            ``True`` when ``confidence_score >= 0.75``.
        """
        return self.confidence_score >= 0.75

    @property
    def has_critical_risk(self) -> bool:
        """Return True if the risk level is CRITICAL.

        Returns:
            ``True`` when ``risk_level == RiskLevel.CRITICAL``.
        """
        return self.risk_level == RiskLevel.CRITICAL