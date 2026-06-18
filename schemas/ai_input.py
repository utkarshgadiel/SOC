"""
AI Input Schema for the Gadiel SOC Bhakti layer.

``AIInput`` is the fully-assembled context package that ``AIInputBuilder``
constructs from a fully-enriched ``Incident`` plus RAG-retrieved documents.
It is the single argument passed to ``InvestigationAgent.run`` and, by
extension, to each of the four sub-agents (``TimelineAgent``,
``RootCauseAgent``, ``RiskAgent``, ``ReportAgent``).

Design principles:
- Every field that an agent might need is present here; agents never query
  the database directly.  This keeps agents stateless and testable in
  isolation with a synthetic ``AIInput`` fixture.
- ``threat_intel`` is sourced from the enrichment results already stored on
  the ``Incident``; it is re-packaged here into a format that is prompt-friendly
  (flat strings, not nested pydantic objects).
- ``historical_incidents`` and ``playbook_context`` come from pgvector
  similarity search performed by ``Retriever``; their raw text is included
  so prompts can embed them directly.
- ``organization_context`` is static/config-driven in v1; the schema field
  exists so agents can reference it without hard-coding assumptions about the
  organisation.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from schemas.enums import DocumentType, RiskLevel, Severity


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------


class ThreatIntelSummary(BaseModel):
    """Prompt-friendly summary of a single IOC's reputation result.

    ``AIInputBuilder`` flattens ``IocReputationResult`` objects from the
    enriched Incident into this compact form so that agent prompts remain
    within a reasonable token budget.

    Attributes:
        ioc_value: The indicator string.
        ioc_type: Category string (``"ip"`` | ``"domain"`` | ``"hash"`` | ``"url"``).
        is_malicious: Authoritative malicious verdict.
        malicious_ratio: Fraction of engines that flagged this IOC; ``None``
            when no votes were recorded.
        threat_labels: Provider-supplied threat category labels.
        source: Intel provider that returned this result (``"virustotal"``).
    """

    model_config = ConfigDict(frozen=True)

    ioc_value: str = Field(max_length=2048)
    ioc_type: str = Field(max_length=32)
    is_malicious: bool
    malicious_ratio: float | None = Field(default=None, ge=0.0, le=1.0)
    threat_labels: list[str] = Field(default_factory=list)
    source: str = Field(max_length=32)


class MitreSummary(BaseModel):
    """Prompt-friendly summary of a single MITRE ATT&CK technique mapping.

    Attributes:
        technique_id: ATT&CK technique ID (e.g. ``"T1078"``).
        technique_name: Human-readable technique name.
        tactic_names: Names of the tactics this technique belongs to.
        confidence: Mapping confidence in [0.0, 1.0].
    """

    model_config = ConfigDict(frozen=True)

    technique_id: str = Field(max_length=16)
    technique_name: str = Field(max_length=256)
    tactic_names: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("technique_id", mode="before")
    @classmethod
    def _normalise_technique_id(cls, v: str) -> str:
        """Upper-case and strip the technique ID.

        Args:
            v: Raw technique ID string.

        Returns:
            Upper-cased, stripped string.
        """
        return v.strip().upper()


class KnowledgeDocument(BaseModel):
    """A single document retrieved from the pgvector knowledge base.

    Returned by ``Retriever.similarity_search`` and embedded directly into
    ``AIInput`` so agents have access to the raw text without an additional
    database call.

    Attributes:
        document_id: UUID of the ``kb_documents`` row.
        document_type: Category discriminator.
        title: Document title.
        content: Full document text as stored in ``kb_documents.content``.
        similarity_score: Cosine similarity score in [0.0, 1.0] from the
            pgvector search; higher is more relevant.
        source_metadata: Arbitrary metadata attached when the document was
            ingested (e.g. ATT&CK version, playbook author, original URL).
    """

    model_config = ConfigDict(frozen=True)

    document_id: UUID
    document_type: DocumentType
    title: str = Field(max_length=512)
    content: str = Field(
        description="Full document text; embedded directly into agent prompts.",
    )
    similarity_score: float = Field(
        ge=0.0,
        le=1.0,
        description="Cosine similarity score from pgvector search.",
    )
    source_metadata: dict = Field(default_factory=dict)


class IncidentSummary(BaseModel):
    """Prompt-friendly distillation of the enriched Incident.

    ``AIInputBuilder`` extracts the fields that are most relevant to agent
    prompts from the full ``Incident`` object and packages them here.  The
    full ``Incident`` is not embedded in ``AIInput`` to avoid accidentally
    bloating prompts with large raw_log strings or binary artefacts.

    Attributes:
        incident_id: UUID of the source Incident.
        title: Incident title.
        description: Incident description.
        incident_type: High-level threat category string.
        severity: Incident severity.
        entity_type: Correlation pivot category.
        entity_value: Correlation pivot value.
        alert_count: Number of correlated Alerts.
        event_count: Total Events across correlated Alerts.
        source_ips: All source IPs across correlated Alerts.
        file_hashes: All file hashes across correlated Alerts.
        domains: All domain names across correlated Alerts.
        risk_score: Numeric risk score [0–100]; ``None`` if not yet scored.
        risk_level: Categorical risk level; ``None`` if not yet scored.
        mitre_techniques: MITRE technique summaries.
        threat_intel: IOC reputation summaries.
        created_at: UTC timestamp of Incident creation.
        tags: Analyst / system labels.
    """

    model_config = ConfigDict(frozen=True)

    incident_id: UUID
    title: str = Field(max_length=512)
    description: str = Field(max_length=8192)
    incident_type: str = Field(max_length=64)
    severity: Severity
    entity_type: str = Field(max_length=64)
    entity_value: str = Field(max_length=512)
    alert_count: int = Field(ge=0)
    event_count: int = Field(ge=0)
    source_ips: list[str] = Field(default_factory=list)
    file_hashes: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_level: RiskLevel | None = None
    mitre_techniques: list[MitreSummary] = Field(default_factory=list)
    threat_intel: list[ThreatIntelSummary] = Field(default_factory=list)
    created_at: datetime = Field(
        description="UTC timestamp of Incident creation. Must be timezone-aware.",
    )
    tags: list[str] = Field(default_factory=list)

    @field_validator("created_at", mode="before")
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
            raise ValueError("created_at must be timezone-aware (UTC).")
        return v


class OrganizationContext(BaseModel):
    """Static organisational context injected into every agent prompt.

    In v1 this is config-driven (read from environment variables or a config
    file by ``AIInputBuilder``).  A future release may fetch it from a
    configuration service.

    Attributes:
        org_name: Organisation name included in report headers.
        industry: Industry vertical (e.g. ``"financial_services"``); used to
            weight risk narratives appropriately.
        critical_assets: List of hostnames / CIDRs / usernames designated as
            high-value targets; agents flag matches in their analysis.
        sla_response_minutes: Incident response SLA in minutes; included in
            recommendations so the report agent can reference it.
        contact_email: SOC contact email for report footers.
        custom_context: Freeform additional context the organisation wants
            injected into every investigation prompt.
    """

    model_config = ConfigDict(frozen=True)

    org_name: str = Field(max_length=256)
    industry: str = Field(
        default="unknown",
        max_length=128,
        description="Industry vertical for risk narrative weighting.",
    )
    critical_assets: list[str] = Field(
        default_factory=list,
        description="High-value hostnames, CIDRs, or usernames.",
    )
    sla_response_minutes: int | None = Field(
        default=None,
        ge=1,
        description="Incident response SLA in minutes.",
    )
    contact_email: str | None = Field(
        default=None,
        max_length=320,
        description="SOC contact email for report footers.",
    )
    custom_context: str | None = Field(
        default=None,
        max_length=4096,
        description="Freeform context injected into every investigation prompt.",
    )


# ---------------------------------------------------------------------------
# Root model
# ---------------------------------------------------------------------------


class AIInput(BaseModel):
    """Fully-assembled context package for the AI investigation pipeline.

    ``AIInputBuilder.build`` constructs this from:
    - The enriched ``Incident`` (distilled into ``IncidentSummary``).
    - IOC reputation and MITRE data already on the Incident.
    - Historical incidents retrieved via pgvector similarity search.
    - Playbook documents retrieved via pgvector similarity search.
    - Static organisational context from config.

    All four sub-agents receive the same ``AIInput`` instance; each agent
    selects the fields it needs for its prompt.

    Attributes:
        ai_input_id: UUID generated at build time; used to correlate log lines
            across the four agent runs in a single investigation.
        incident: Prompt-friendly distillation of the enriched Incident.
        historical_incidents: Documents of type ``historical_incident``
            retrieved by similarity search; give the model prior-case context.
        playbook_context: Documents of type ``playbook`` retrieved by
            similarity search; give the model response-procedure guidance.
        mitre_context: Documents of type ``mitre`` retrieved by similarity
            search; give the model technique-level ATT&CK detail beyond what
            is already in ``incident.mitre_techniques``.
        organization_context: Static org-level context from config.
        assembled_at: UTC timestamp when this ``AIInput`` was built.
        retrieval_top_k: The ``top_k`` value used for all similarity searches
            that produced the document lists above; recorded for
            reproducibility.
    """

    model_config = ConfigDict(frozen=True)

    ai_input_id: UUID = Field(
        description="UUID generated by AIInputBuilder; correlates log lines across agent runs.",
    )
    incident: IncidentSummary = Field(
        description="Prompt-friendly distillation of the enriched Incident.",
    )
    historical_incidents: list[KnowledgeDocument] = Field(
        default_factory=list,
        description="Similar past incidents retrieved from kb_documents.",
    )
    playbook_context: list[KnowledgeDocument] = Field(
        default_factory=list,
        description="Relevant playbook documents retrieved from kb_documents.",
    )
    mitre_context: list[KnowledgeDocument] = Field(
        default_factory=list,
        description="ATT&CK technique documents retrieved from kb_documents.",
    )
    organization_context: OrganizationContext = Field(
        description="Static organisational context from config.",
    )
    assembled_at: datetime = Field(
        description="UTC timestamp when this AIInput was built. Must be timezone-aware.",
    )
    retrieval_top_k: int = Field(
        default=5,
        ge=1,
        le=50,
        description="top_k used for all pgvector similarity searches.",
    )

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @field_validator("assembled_at", mode="before")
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
            raise ValueError("assembled_at must be timezone-aware (UTC).")
        return v

    @model_validator(mode="after")
    def _document_types_match_lists(self) -> "AIInput":
        """Validate that documents in each list carry the expected document_type.

        Catches ``AIInputBuilder`` bugs where a playbook document ends up in
        ``historical_incidents``, etc., before the error propagates into an
        agent prompt.

        Returns:
            Self if all documents carry the correct type.

        Raises:
            ValueError: A document in a typed list has a mismatched
                ``document_type``.
        """
        checks: list[tuple[str, list[KnowledgeDocument], DocumentType]] = [
            ("historical_incidents", self.historical_incidents, DocumentType.HISTORICAL_INCIDENT),
            ("playbook_context", self.playbook_context, DocumentType.PLAYBOOK),
            ("mitre_context", self.mitre_context, DocumentType.MITRE),
        ]
        for field_name, docs, expected_type in checks:
            for doc in docs:
                if doc.document_type != expected_type:
                    raise ValueError(
                        f"Document {doc.document_id} in '{field_name}' has "
                        f"document_type={doc.document_type!r} but expected "
                        f"{expected_type!r}."
                    )
        return self

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    @property
    def total_context_documents(self) -> int:
        """Return the total number of RAG documents across all three lists.

        Returns:
            Sum of lengths of ``historical_incidents``, ``playbook_context``,
            and ``mitre_context``.
        """
        return (
            len(self.historical_incidents)
            + len(self.playbook_context)
            + len(self.mitre_context)
        )

    @property
    def has_malicious_iocs(self) -> bool:
        """Return True if any IOC in the incident's threat intel is malicious.

        Returns:
            ``True`` when at least one ``ThreatIntelSummary`` has
            ``is_malicious=True``.
        """
        return any(ioc.is_malicious for ioc in self.incident.threat_intel)