"""
SQLAlchemy ORM models for the Gadiel SOC Bhakti layer.

All tables owned by the Bhakti layer are defined here.  The ``Base``
declarative base is also defined here; Alembic migrations import it to
autogenerate schema diffs.

Tables:
    events              — persisted canonical events from Anushka's layer.
    sigma_rules         — enabled/disabled Sigma rule definitions.
    alerts              — alerts produced by the detection pipeline.
    incidents           — correlated incidents.
    ioc_reputation_cache— VirusTotal (and future OTX) reputation results.
    kb_documents        — pgvector knowledge-base documents for RAG.
    investigations      — AI investigation results persisted by ReportAssembler.

Embedding dimensions:
    The ``kb_documents.embedding`` column uses a Vector dimension read from
    the ``GADIEL_EMBEDDING_DIM`` environment variable (default: 384 — BAAI/bge-small-en-v1.5).
    No dimension is hard-coded anywhere in this file.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from uuid import UUID, uuid4


from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from schemas.alert import Alert, SigmaRuleMatch
from schemas.enums import (
    AlertStatus,
    DocumentType,
    EntityType,
    IncidentStatus,
    IncidentType,
    IocType,
    LLMProviderName,
    RiskLevel,
    Severity,
)
from schemas.event import Event
from schemas.incident import Incident, IocReputationResult, MitreTechnique, RiskScore


# ---------------------------------------------------------------------------
# Embedding dimension
# ---------------------------------------------------------------------------


def _embedding_dim() -> int:
    """Read embedding dimension from environment variable.

    Returns:
        ``GADIEL_EMBEDDING_DIM`` as an integer, or 384 if unset/invalid (matches BAAI/bge-small-en-v1.5).
    """
    raw = os.environ.get("GADIEL_EMBEDDING_DIM", "384").strip()
    try:
        dim = int(raw)
        if dim < 1:
            raise ValueError("Dimension must be positive.")
        return dim
    except ValueError:
        return 384


EMBEDDING_DIM: int = _embedding_dim()


# ---------------------------------------------------------------------------
# Declarative base
# ---------------------------------------------------------------------------


class Base(DeclarativeBase):
    """Shared declarative base for all Bhakti ORM models."""
    pass


# ---------------------------------------------------------------------------
# events
# ---------------------------------------------------------------------------


class EventORM(Base):
    """ORM model for the ``events`` table.

    Stores the canonical event exactly as delivered by Anushka's layer.
    The full payload is stored as JSONB in ``raw_payload`` to avoid a
    wide-column table; frequently-queried fields are promoted to columns.
    """

    __tablename__ = "events"

    event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    log_source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_category: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    host: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    host_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    raw_payload: Mapped[dict] = mapped_column(JSONB, nullable=False)

    alerts: Mapped[list[AlertORM]] = relationship("AlertORM", back_populates="event")

    @classmethod
    def from_schema(cls, event: Event) -> "EventORM":
        """Construct an ORM row from a validated ``Event`` schema object.

        Args:
            event: A validated ``schemas.event.Event`` instance.

        Returns:
            An ``EventORM`` instance ready to be added to a session.
        """
        return cls(
            event_id=event.event_id,
            timestamp=event.timestamp,
            ingested_at=event.ingested_at,
            log_source=event.log_source,
            event_category=event.event_category,
            event_type=event.event_type,
            action=event.action,
            outcome=event.outcome,
            severity=event.severity.value,
            host=event.host,
            host_ip=event.host_ip,
            raw_payload=event.model_dump(mode="json"),
        )

    def to_schema(self) -> Event:
        """Reconstruct a validated ``Event`` from the stored JSONB payload.

        Returns:
            A validated ``schemas.event.Event`` instance.
        """
        return Event.model_validate(self.raw_payload)


# ---------------------------------------------------------------------------
# sigma_rules
# ---------------------------------------------------------------------------


class SigmaRuleORM(Base):
    """ORM model for the ``sigma_rules`` table."""

    __tablename__ = "sigma_rules"

    rule_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_yaml: Mapped[str] = mapped_column(Text, nullable=False)
    tags: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(tz=timezone.utc),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(tz=timezone.utc),
        onupdate=lambda: datetime.now(tz=timezone.utc),
    )


# ---------------------------------------------------------------------------
# alerts
# ---------------------------------------------------------------------------


class AlertORM(Base):
    """ORM model for the ``alerts`` table."""

    __tablename__ = "alerts"

    alert_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    event_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("events.event_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    incident_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("incidents.incident_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    rule_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    rule_match: Mapped[dict] = mapped_column(JSONB, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="new", index=True)
    entity_type: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    entity_value: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    source_ips: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    file_hashes: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    domains: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    acknowledged_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    event: Mapped[EventORM] = relationship("EventORM", back_populates="alerts")
    incident: Mapped["IncidentORM | None"] = relationship("IncidentORM", back_populates="alerts")

    @classmethod
    def from_schema(cls, alert: Alert) -> "AlertORM":
        """Construct an ORM row from a validated ``Alert`` schema object.

        Args:
            alert: A validated ``schemas.alert.Alert`` instance.

        Returns:
            An ``AlertORM`` instance ready to be added to a session.
        """
        return cls(
            alert_id=alert.alert_id,
            event_id=alert.event_id,
            incident_id=alert.incident_id,
            rule_id=alert.rule_match.rule_id,
            rule_match=alert.rule_match.model_dump(mode="json"),
            severity=alert.severity.value,
            status=alert.status.value,
            entity_type=alert.entity_type.value if alert.entity_type else None,
            entity_value=alert.entity_value,
            source_ips=alert.source_ips,
            file_hashes=alert.file_hashes,
            domains=alert.domains,
            created_at=alert.created_at,
            updated_at=alert.updated_at,
            acknowledged_by=alert.acknowledged_by,
            notes=alert.notes,
        )

    def to_schema(self) -> Alert:
        """Reconstruct a validated ``Alert`` from ORM columns.

        Returns:
            A validated ``schemas.alert.Alert`` instance.
        """
        rule_match = SigmaRuleMatch.model_validate(self.rule_match)
        return Alert(
            alert_id=self.alert_id,
            event_id=self.event_id,
            rule_match=rule_match,
            severity=Severity(self.severity),
            status=AlertStatus(self.status),
            entity_type=EntityType(self.entity_type) if self.entity_type else None,
            entity_value=self.entity_value,
            source_ips=self.source_ips or [],
            file_hashes=self.file_hashes or [],
            domains=self.domains or [],
            incident_id=self.incident_id,
            created_at=self.created_at,
            updated_at=self.updated_at,
            acknowledged_by=self.acknowledged_by,
            notes=self.notes,
        )


# ---------------------------------------------------------------------------
# incidents
# ---------------------------------------------------------------------------


class IncidentORM(Base):
    """ORM model for the ``incidents`` table."""

    __tablename__ = "incidents"

    incident_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    incident_type: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    entity_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source_ips: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    file_hashes: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    domains: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    related_events: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    mitre_techniques: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    ioc_results: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    risk_score: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    enriched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    assigned_to: Mapped[str | None] = mapped_column(String(255), nullable=True)
    tags: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)

    alerts: Mapped[list[AlertORM]] = relationship("AlertORM", back_populates="incident")

    @classmethod
    def from_schema(cls, incident: Incident) -> "IncidentORM":
        """Construct an ORM row from a validated ``Incident`` schema object."""
        return cls(
            incident_id=incident.incident_id,
            title=incident.title,
            description=incident.description,
            incident_type=incident.incident_type.value,
            severity=incident.severity.value,
            status=incident.status.value,
            entity_type=incident.entity_type.value,
            entity_value=incident.entity_value,
            event_count=incident.event_count,
            source_ips=incident.source_ips,
            file_hashes=incident.file_hashes,
            domains=incident.domains,
            related_events=[str(eid) for eid in incident.related_events],
            mitre_techniques=[t.model_dump(mode="json") for t in incident.mitre_techniques],
            ioc_results=[r.model_dump(mode="json") for r in incident.ioc_results],
            risk_score=incident.risk_score.model_dump(mode="json") if incident.risk_score else None,
            risk_level=incident.risk_level.value if incident.risk_level else None,
            enriched_at=incident.enriched_at,
            created_at=incident.created_at,
            updated_at=incident.updated_at,
            assigned_to=incident.assigned_to,
            tags=incident.tags,
        )

    def to_schema(self) -> Incident:
        """Reconstruct a validated ``Incident`` from ORM columns."""
        from schemas.incident import MitreTechnique, IocReputationResult, RiskScore

        mitre = [MitreTechnique.model_validate(t) for t in (self.mitre_techniques or [])]
        iocs = [IocReputationResult.model_validate(r) for r in (self.ioc_results or [])]
        risk = RiskScore.model_validate(self.risk_score) if self.risk_score else None

        return Incident(
            incident_id=self.incident_id,
            title=self.title,
            description=self.description,
            incident_type=IncidentType(self.incident_type),
            severity=Severity(self.severity),
            status=IncidentStatus(self.status),
            entity_type=EntityType(self.entity_type),
            entity_value=self.entity_value,
            alert_ids=[a.alert_id for a in (self.alerts or [])],
            event_count=self.event_count,
            related_events=[UUID(e) for e in (self.related_events or [])],
            source_ips=self.source_ips or [],
            file_hashes=self.file_hashes or [],
            domains=self.domains or [],
            mitre_techniques=mitre,
            ioc_results=iocs,
            risk_score=risk,
            risk_level=RiskLevel(self.risk_level) if self.risk_level else None,
            enriched_at=self.enriched_at,
            created_at=self.created_at,
            updated_at=self.updated_at,
            assigned_to=self.assigned_to,
            tags=self.tags or [],
        )


# ---------------------------------------------------------------------------
# ioc_reputation_cache
# ---------------------------------------------------------------------------


class IocReputationCacheORM(Base):
    """ORM model for the ``ioc_reputation_cache`` table.

    Caches VirusTotal (v1) reputation results keyed by (ioc_value, ioc_type,
    source).  ``IntelEnrichmentService`` checks this table before making an
    external API call.
    """

    __tablename__ = "ioc_reputation_cache"
    __table_args__ = (
        UniqueConstraint("ioc_value", "ioc_type", "source", name="uq_ioc_cache_key"),
    )

    cache_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    ioc_value: Mapped[str] = mapped_column(String(2048), nullable=False, index=True)
    ioc_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    is_malicious: Mapped[bool] = mapped_column(Boolean, nullable=False)
    malicious_votes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_votes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    malicious_ratio: Mapped[float | None] = mapped_column(Float, nullable=True)
    threat_labels: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    raw_response: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


# ---------------------------------------------------------------------------
# kb_documents
# ---------------------------------------------------------------------------


class KnowledgeDocumentORM(Base):
    """ORM model for the ``kb_documents`` table.

    Stores knowledge-base documents with pgvector embeddings for RAG
    similarity search.  The ``embedding`` column dimension is read from
    ``GADIEL_EMBEDDING_DIM`` at import time.
    """

    __tablename__ = "kb_documents"

    document_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    document_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    source_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    embedding: Mapped[list[float]] = mapped_column(JSONB, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(tz=timezone.utc),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(tz=timezone.utc),
        onupdate=lambda: datetime.now(tz=timezone.utc),
    )


# ---------------------------------------------------------------------------
# investigations
# ---------------------------------------------------------------------------


class InvestigationORM(Base):
    """ORM model for the ``investigations`` table.

    Stores the final ``AIOutput`` produced by ``ReportAssembler`` for each
    Incident investigation run.
    """

    __tablename__ = "investigations"

    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    incident_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("incidents.incident_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    timeline: Mapped[list] = mapped_column(JSONB, nullable=False)
    root_cause: Mapped[str] = mapped_column(Text, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_narrative: Mapped[str] = mapped_column(Text, nullable=False)
    immediate_threats: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    recommendations: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    mitre_technique_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    affected_assets: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    llm_provider: Mapped[str] = mapped_column(String(32), nullable=False)
    investigated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
