"""
Alert Schema for the Gadiel SOC Bhakti layer.

An Alert is the internal artefact produced when the Sigma evaluation engine
matches a rule against a persisted Event.  Alerts are the unit of work passed
to the ``CorrelationEngine``; one or more correlated Alerts become an
``Incident``.

Lifecycle:
    new → acknowledged → resolved
    new → acknowledged → escalated → resolved
    new → resolved          (auto-close on low-confidence match)

Backwards transitions (e.g. resolved → new) are rejected by
``AlertService.update_status`` via ``InvalidStatusTransitionError``.

An Alert whose ``incident_id`` is ``None`` is uncorrelated — it sits in the
correlation window waiting for sibling Alerts from the same entity before an
Incident is created.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from schemas.enums import AlertStatus, EntityType, Severity


# ---------------------------------------------------------------------------
# Immutable transition table used by AlertService validation
# ---------------------------------------------------------------------------

#: Maps each status to the set of statuses it may legally transition to.
#: Defined here so ``AlertService`` can import and enforce it without
#: duplicating the logic.
ALERT_STATUS_TRANSITIONS: dict[AlertStatus, frozenset[AlertStatus]] = {
    AlertStatus.NEW: frozenset({AlertStatus.ACKNOWLEDGED, AlertStatus.RESOLVED}),
    AlertStatus.ACKNOWLEDGED: frozenset({AlertStatus.ESCALATED, AlertStatus.RESOLVED}),
    AlertStatus.ESCALATED: frozenset({AlertStatus.RESOLVED}),
    AlertStatus.RESOLVED: frozenset(),
}


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------


class SigmaRuleMatch(BaseModel):
    """Details of the Sigma rule that triggered an Alert.

    Captured at match time so the Alert record is self-contained — rule
    definitions may be updated or deleted after the fact, but the match
    evidence is preserved.

    Attributes:
        rule_id: UUID of the Sigma rule stored in ``sigma_rules`` table.
        rule_name: Human-readable rule name at the time of the match.
        rule_title: Sigma ``title`` field from the rule YAML.
        rule_severity: Severity declared in the Sigma rule (may differ from
            the Event's own severity; the higher of the two is used for the
            Alert's severity).
        tags: Sigma rule tags at match time (e.g. ``["attack.t1078", "attack.persistence"]``).
        matched_fields: Mapping of Sigma field names to the event values that
            satisfied the rule condition.  Used by analysts to understand
            exactly which data triggered the detection.
        rule_version: Semantic version string of the rule at match time
            (e.g. ``"1.0.3"``).
        mitre_technique_ids: MITRE ATT&CK technique IDs extracted from the
            rule's ``tags`` at match time (e.g. ``["T1078", "T1021.002"]``).
    """

    model_config = ConfigDict(frozen=True)

    rule_id: UUID
    rule_name: str = Field(max_length=255)
    rule_title: str = Field(max_length=512)
    rule_severity: Severity
    tags: list[str] = Field(default_factory=list)
    matched_fields: dict[str, str | int | float | bool | None] = Field(
        default_factory=dict,
        description="Sigma field → matched event value pairs.",
    )
    rule_version: str = Field(
        default="1.0.0",
        max_length=32,
        description="Semantic version of the rule at match time.",
    )
    mitre_technique_ids: list[str] = Field(
        default_factory=list,
        description="ATT&CK technique IDs extracted from rule tags.",
        examples=[["T1078", "T1021.002"]],
    )

    @field_validator("mitre_technique_ids", mode="before")
    @classmethod
    def _normalise_technique_ids(cls, v: list[str]) -> list[str]:
        """Upper-case and deduplicate MITRE technique IDs.

        Args:
            v: Raw list of technique ID strings.

        Returns:
            Deduplicated list with all IDs in upper case.
        """
        seen: set[str] = set()
        result: list[str] = []
        for tid in v:
            normalised = tid.strip().upper()
            if normalised not in seen:
                seen.add(normalised)
                result.append(normalised)
        return result


# ---------------------------------------------------------------------------
# Root model
# ---------------------------------------------------------------------------


class Alert(BaseModel):
    """Internal security alert produced by the Sigma detection pipeline.

    One Alert is created per (Event, Sigma rule) match.  A single Event may
    therefore produce multiple Alerts if more than one rule matches.

    The ``incident_id`` field is ``None`` until the ``CorrelationEngine``
    assigns this Alert to an Incident.  ``AlertService`` updates it in-place
    (via the ORM); the pydantic model is not frozen so the service layer can
    construct an updated copy using ``model_copy(update=...)``.

    Attributes:
        alert_id: UUID generated at Alert creation time.
        event_id: UUID of the triggering Event (foreign key to ``events``).
        rule_match: Full details of the Sigma rule that fired.
        severity: Effective severity — the higher of the Event severity and the
            rule severity at match time.
        status: Current lifecycle status; starts as ``new``.
        entity_type: The category of the primary observable used for correlation.
        entity_value: The canonical value for ``entity_type`` (e.g. username,
            hostname, or IP string).
        source_ips: All source IP addresses extracted from the triggering Event.
            Stored denormalised for fast enrichment look-ups.
        file_hashes: All file hashes (SHA-256 preferred) from the Event.
        domains: All domain names from the Event.
        incident_id: UUID of the parent Incident once correlated; ``None`` while
            the Alert is standalone.
        created_at: UTC timestamp when the Alert was created.
        updated_at: UTC timestamp of the last status change.
        acknowledged_by: Username of the analyst who acknowledged the Alert
            (populated by the API layer when status transitions to ``acknowledged``).
        notes: Free-text analyst notes attached during triage.
    """

    model_config = ConfigDict(populate_by_name=True)

    # Identity
    alert_id: UUID = Field(
        default_factory=uuid4,
        description="UUID generated at Alert creation time.",
    )
    event_id: UUID = Field(
        description="UUID of the triggering Event.",
    )

    # Detection evidence
    rule_match: SigmaRuleMatch = Field(
        description="Full details of the matched Sigma rule.",
    )

    # Severity is the max of event severity and rule severity; computed at
    # creation time by AlertService.create_alert and stored explicitly so that
    # downstream services (correlation, enrichment, UI) never have to re-derive it.
    severity: Severity = Field(
        description=(
            "Effective severity — the higher of the Event severity and rule severity."
        ),
    )

    # Lifecycle
    status: AlertStatus = Field(
        default=AlertStatus.NEW,
        description="Current lifecycle status.",
    )

    # Correlation pivot fields (denormalised from CorrelationHints for fast access)
    entity_type: EntityType | None = Field(
        default=None,
        description="Category of the primary observable used as the correlation pivot.",
    )
    entity_value: str | None = Field(
        default=None,
        max_length=512,
        description="Canonical value for entity_type.",
    )
    source_ips: list[str] = Field(
        default_factory=list,
        description="All source IPs from the triggering Event.",
    )
    file_hashes: list[str] = Field(
        default_factory=list,
        description="All file hashes from the triggering Event.",
    )
    domains: list[str] = Field(
        default_factory=list,
        description="All domain names from the triggering Event.",
    )

    # Correlation assignment (nullable until correlated)
    incident_id: UUID | None = Field(
        default=None,
        description="Parent Incident UUID; None while standalone.",
    )

    # Timestamps
    created_at: datetime = Field(
        description="UTC timestamp when this Alert was created. Must be timezone-aware.",
    )
    updated_at: datetime = Field(
        description="UTC timestamp of the last status change. Must be timezone-aware.",
    )

    # Analyst metadata
    acknowledged_by: str | None = Field(
        default=None,
        max_length=255,
        description="Username of the analyst who acknowledged this Alert.",
    )
    notes: str | None = Field(
        default=None,
        max_length=8192,
        description="Free-text analyst notes attached during triage.",
    )

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @field_validator("created_at", "updated_at", mode="before")
    @classmethod
    def _require_timezone_aware(cls, v: datetime) -> datetime:
        """Reject naive datetimes — all timestamps in this system are UTC.

        Args:
            v: The datetime value supplied by the caller.

        Returns:
            The datetime unchanged if it carries timezone information.

        Raises:
            ValueError: The supplied datetime has no tzinfo.
        """
        if isinstance(v, datetime) and v.tzinfo is None:
            raise ValueError(
                "Datetime must be timezone-aware (UTC). "
                "Received a naive datetime with no tzinfo."
            )
        return v

    @field_validator("entity_value", mode="before")
    @classmethod
    def _strip_entity_value(cls, v: str | None) -> str | None:
        """Strip leading/trailing whitespace from entity_value.

        Args:
            v: Raw entity_value string.

        Returns:
            Stripped string, or None if input is None or blank after stripping.
        """
        if v is None:
            return None
        stripped = v.strip()
        return stripped if stripped else None

    @model_validator(mode="after")
    def _entity_type_and_value_are_paired(self) -> "Alert":
        """Enforce that entity_type and entity_value are both set or both absent.

        An Alert with an entity_type but no entity_value (or vice versa) cannot
        be correlated correctly and indicates a normalisation defect upstream.

        Returns:
            Self if the constraint holds.

        Raises:
            ValueError: Exactly one of entity_type / entity_value is set.
        """
        has_type = self.entity_type is not None
        has_value = self.entity_value is not None
        if has_type != has_value:
            raise ValueError(
                "entity_type and entity_value must both be set or both be None. "
                f"Got entity_type={self.entity_type!r}, entity_value={self.entity_value!r}."
            )
        return self

    @model_validator(mode="after")
    def _updated_at_not_before_created_at(self) -> "Alert":
        """Ensure updated_at is not before created_at.

        Returns:
            Self if the constraint holds.

        Raises:
            ValueError: ``updated_at`` precedes ``created_at``.
        """
        if self.updated_at < self.created_at:
            raise ValueError(
                f"updated_at ({self.updated_at.isoformat()}) must not be "
                f"before created_at ({self.created_at.isoformat()})."
            )
        return self

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    def can_transition_to(self, target: AlertStatus) -> bool:
        """Return whether this Alert's current status may transition to ``target``.

        Args:
            target: The desired next status.

        Returns:
            ``True`` if the transition is permitted by ``ALERT_STATUS_TRANSITIONS``.
        """
        return target in ALERT_STATUS_TRANSITIONS[self.status]