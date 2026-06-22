"""
Incident Repository for the Gadiel SOC Bhakti layer.

Provides async CRUD operations on the ``incidents`` table.
``CorrelationEngine`` and ``IntelEnrichmentService`` use this repository;
neither touches the ORM layer directly.
"""

from __future__ import annotations

import logging
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from detection.models.db import get_db_session
from detection.models.orm import AlertORM, IncidentORM
from schemas.enums import EntityType, IncidentStatus, IncidentType, RiskLevel, Severity
from schemas.incident import Incident, IocReputationResult, MitreTechnique, RiskScore


def _incident_from_orm(orm_row: IncidentORM, alert_ids: list[UUID]) -> Incident:
    return Incident(
        incident_id=orm_row.incident_id,
        title=orm_row.title,
        description=orm_row.description,
        incident_type=IncidentType(orm_row.incident_type),
        severity=Severity(orm_row.severity),
        status=IncidentStatus(orm_row.status),
        entity_type=EntityType(orm_row.entity_type),
        entity_value=orm_row.entity_value,
        alert_ids=alert_ids,
        event_count=orm_row.event_count,
        related_events=[UUID(value) for value in (orm_row.related_events or [])],
        source_ips=orm_row.source_ips or [],
        file_hashes=orm_row.file_hashes or [],
        domains=orm_row.domains or [],
        mitre_techniques=[MitreTechnique.model_validate(value) for value in (orm_row.mitre_techniques or [])],
        ioc_results=[IocReputationResult.model_validate(value) for value in (orm_row.ioc_results or [])],
        risk_score=RiskScore.model_validate(orm_row.risk_score) if orm_row.risk_score else None,
        risk_level=RiskLevel(orm_row.risk_level) if orm_row.risk_level else None,
        enriched_at=orm_row.enriched_at,
        created_at=orm_row.created_at,
        updated_at=orm_row.updated_at,
        assigned_to=orm_row.assigned_to,
        tags=orm_row.tags or [],
    )

logger = logging.getLogger(__name__)


class IncidentRepository:
    """Async CRUD repository for the ``incidents`` table."""

    async def create(self, incident: Incident) -> Incident:
        """Persist a new Incident and return it.

        Args:
            incident: A validated ``Incident`` schema object.

        Returns:
            The persisted ``Incident`` (identical to input in v1; future
            versions may populate DB-generated fields).

        Raises:
            SQLAlchemyError: Database write failed.
        """
        try:
            async with get_db_session() as session:
                orm_row = IncidentORM.from_schema(incident)
                session.add(orm_row)
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to create Incident.",
                extra={"incident_id": str(incident.incident_id), "error": str(exc)},
                exc_info=True,
            )
            raise

        logger.info(
            "Incident created.",
            extra={
                "incident_id": str(incident.incident_id),
                "severity": incident.severity.value,
                "entity_type": incident.entity_type.value,
                "entity_value": incident.entity_value,
            },
        )
        return incident

    async def get_by_id(self, incident_id: UUID) -> Incident | None:
        """Fetch an Incident by primary key.

        Args:
            incident_id: UUID of the Incident to fetch.

        Returns:
            The ``Incident`` schema object, or ``None`` if not found.
        """
        async with get_db_session() as session:
            result = await session.execute(
                select(IncidentORM).where(IncidentORM.incident_id == incident_id)
            )
            orm_row: IncidentORM | None = result.scalar_one_or_none()
            if orm_row is None:
                return None

            alert_rows = await session.execute(
                select(AlertORM.alert_id).where(AlertORM.incident_id == incident_id)
            )
            alert_ids = [row[0] for row in alert_rows.all()]

        return _incident_from_orm(orm_row, alert_ids)

    async def update(self, incident: Incident) -> Incident:
        """Persist changes to an existing Incident.

        Performs a full column update from the schema object.  Callers are
        responsible for calling ``model_copy(update=...)`` before passing the
        modified incident here.

        Args:
            incident: The updated ``Incident`` schema object.

        Returns:
            The updated ``Incident`` (same object; no DB-side transforms).

        Raises:
            ValueError: No row exists for ``incident.incident_id``.
            SQLAlchemyError: Database write failed.
        """
        async with get_db_session() as session:
            result = await session.execute(
                select(IncidentORM).where(IncidentORM.incident_id == incident.incident_id)
            )
            orm_row: IncidentORM | None = result.scalar_one_or_none()

            if orm_row is None:
                raise ValueError(
                    f"Incident {incident.incident_id} not found; cannot update."
                )

            # Update all mutable columns from the schema object.
            orm_row.title = incident.title
            orm_row.description = incident.description
            orm_row.incident_type = incident.incident_type.value
            orm_row.severity = incident.severity.value
            orm_row.status = incident.status.value
            orm_row.event_count = incident.event_count
            orm_row.source_ips = incident.source_ips
            orm_row.file_hashes = incident.file_hashes
            orm_row.domains = incident.domains
            orm_row.related_events = [str(eid) for eid in incident.related_events]
            orm_row.mitre_techniques = [t.model_dump(mode="json") for t in incident.mitre_techniques]
            orm_row.ioc_results = [r.model_dump(mode="json") for r in incident.ioc_results]
            orm_row.risk_score = incident.risk_score.model_dump(mode="json") if incident.risk_score else None
            orm_row.risk_level = incident.risk_level.value if incident.risk_level else None
            orm_row.enriched_at = incident.enriched_at
            orm_row.updated_at = incident.updated_at
            orm_row.assigned_to = incident.assigned_to
            orm_row.tags = incident.tags

            await session.flush()

        logger.info(
            "Incident updated.",
            extra={
                "incident_id": str(incident.incident_id),
                "status": incident.status.value,
                "severity": incident.severity.value,
            },
        )
        return incident
