"""
Alert Service for the Gadiel SOC Bhakti layer.

``AlertService`` is the single authority over the ``alerts`` table.  No other
service writes to that table directly.

Responsibilities:
1. ``create_alert``  — persist a new ``Alert`` (status=``new``) from a Sigma
   rule match and return the populated ``Alert`` schema object.
2. ``update_status`` — transition an Alert's lifecycle status, enforcing the
   legal state machine defined in ``schemas/alert.py:ALERT_STATUS_TRANSITIONS``.
3. ``get_open_alerts_for_entity`` — return open Alerts for a
   (entity_type, entity_value) pair within a rolling time window; used by
   ``CorrelationEngine`` to find siblings for a new Alert.

Error contract (matches ``API_SPEC.md``):
    ``AlertNotFoundError``          — no row with the given alert_id.
    ``InvalidStatusTransitionError``— the requested status change is illegal.

Both exceptions carry enough structured context for Anshika's API layer to
translate them into 404 / 409 HTTP responses without inspecting internals.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import and_, select
from sqlalchemy.exc import SQLAlchemyError

from detection.models.db import get_db_session
from detection.models.orm import AlertORM
from schemas.alert import ALERT_STATUS_TRANSITIONS, Alert, SigmaRuleMatch
from schemas.enums import AlertStatus, EntityType, Severity
from schemas.event import Event

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exceptions (API_SPEC.md contract)
# ---------------------------------------------------------------------------


class AlertNotFoundError(Exception):
    """Raised when no Alert row exists for the requested alert_id.

    Attributes:
        alert_id: The UUID that was not found.
    """

    def __init__(self, alert_id: UUID) -> None:
        super().__init__(f"Alert {alert_id} not found.")
        self.alert_id = alert_id


class InvalidStatusTransitionError(Exception):
    """Raised when the requested status transition is not permitted.

    Attributes:
        alert_id: UUID of the Alert.
        current_status: The Alert's current status.
        requested_status: The status that was requested.
        allowed: The set of statuses the Alert may legally transition to from
            ``current_status``.
    """

    def __init__(
        self,
        alert_id: UUID,
        current_status: AlertStatus,
        requested_status: AlertStatus,
        allowed: frozenset[AlertStatus],
    ) -> None:
        super().__init__(
            f"Alert {alert_id}: cannot transition from '{current_status}' to "
            f"'{requested_status}'. Allowed transitions: "
            f"{sorted(s.value for s in allowed) if allowed else '(none)'}."
        )
        self.alert_id = alert_id
        self.current_status = current_status
        self.requested_status = requested_status
        self.allowed = allowed


# ---------------------------------------------------------------------------
# Severity comparison helper
# ---------------------------------------------------------------------------

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _higher_severity(a: Severity, b: Severity) -> Severity:
    """Return the higher of two Severity values.

    Args:
        a: First severity.
        b: Second severity.

    Returns:
        Whichever of ``a`` or ``b`` has the higher rank.
    """
    return a if _SEVERITY_RANK[a] >= _SEVERITY_RANK[b] else b


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


class AlertService:
    """Creates, updates, and queries Alerts.

    Instantiated once per application lifetime (singleton in the DI
    container).  All database interactions use the shared session factory
    from ``detection.models.db``.
    """

    async def create_alert(
        self,
        match: SigmaRuleMatch,
        event: Event,
    ) -> Alert:
        """Create and persist a new Alert from a Sigma rule match.

        The effective severity is the higher of the Event's severity and the
        rule's declared severity.  Correlation pivot fields are populated from
        ``event.correlation_hints`` when present.

        Args:
            match: The ``SigmaRuleMatch`` produced by ``DetectionPipeline``.
            event: The ``Event`` that triggered the match.

        Returns:
            The persisted ``Alert`` schema object with ``status=new``.

        Raises:
            ``SQLAlchemyError`` (wrapped as ``DatabaseConnectionError`` by
            ``get_db_session``) if the database write fails.
        """
        now = datetime.now(tz=timezone.utc)
        alert_id = uuid4()
        effective_severity = _higher_severity(event.severity, match.rule_severity)

        # Extract correlation pivot from hints when available.
        entity_type: EntityType | None = None
        entity_value: str | None = None
        source_ips: list[str] = []
        file_hashes: list[str] = []
        domains: list[str] = []

        if event.correlation_hints is not None:
            hints = event.correlation_hints
            entity_type = hints.entity_type
            entity_value = hints.entity_value
            source_ips = list(hints.source_ips)
            file_hashes = list(hints.file_hashes)
            domains = list(hints.domains)

        alert = Alert(
            alert_id=alert_id,
            event_id=event.event_id,
            rule_match=match,
            severity=effective_severity,
            status=AlertStatus.NEW,
            entity_type=entity_type,
            entity_value=entity_value,
            source_ips=source_ips,
            file_hashes=file_hashes,
            domains=domains,
            incident_id=None,
            created_at=now,
            updated_at=now,
        )

        try:
            async with get_db_session() as session:
                orm_row = AlertORM.from_schema(alert)
                session.add(orm_row)

            logger.info(
                "Alert created.",
                extra={
                    "alert_id": str(alert_id),
                    "event_id": str(event.event_id),
                    "rule_id": str(match.rule_id),
                    "severity": effective_severity.value,
                    "entity_type": entity_type.value if entity_type else None,
                    "entity_value": entity_value,
                },
            )
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to persist Alert.",
                extra={
                    "alert_id": str(alert_id),
                    "event_id": str(event.event_id),
                    "error": str(exc),
                },
                exc_info=True,
            )
            raise

        return alert

    async def update_status(
        self,
        alert_id: UUID,
        status: AlertStatus,
        acknowledged_by: str | None = None,
        notes: str | None = None,
    ) -> Alert:
        """Transition an Alert's lifecycle status.

        Enforces the state machine defined in
        ``schemas.alert.ALERT_STATUS_TRANSITIONS``.

        Args:
            alert_id: UUID of the Alert to update.
            status: The desired target status.
            acknowledged_by: Username of the acknowledging analyst; required
                when transitioning to ``acknowledged``, ignored otherwise.
            notes: Optional analyst note to attach to the Alert.

        Returns:
            The updated ``Alert`` schema object.

        Raises:
            AlertNotFoundError: No row exists for ``alert_id``.
            InvalidStatusTransitionError: The transition is not permitted.
        """
        log_ctx: dict = {
            "alert_id": str(alert_id),
            "requested_status": status.value,
        }

        async with get_db_session() as session:
            result = await session.execute(
                select(AlertORM).where(AlertORM.alert_id == alert_id)
            )
            orm_row: AlertORM | None = result.scalar_one_or_none()

            if orm_row is None:
                logger.warning("Alert not found for status update.", extra=log_ctx)
                raise AlertNotFoundError(alert_id=alert_id)

            current_status = AlertStatus(orm_row.status)
            allowed = ALERT_STATUS_TRANSITIONS[current_status]

            if status not in allowed:
                logger.warning(
                    "Invalid status transition requested.",
                    extra={
                        **log_ctx,
                        "current_status": current_status.value,
                        "allowed": [s.value for s in sorted(allowed, key=lambda s: s.value)],
                    },
                )
                raise InvalidStatusTransitionError(
                    alert_id=alert_id,
                    current_status=current_status,
                    requested_status=status,
                    allowed=allowed,
                )

            now = datetime.now(tz=timezone.utc)
            orm_row.status = status.value
            orm_row.updated_at = now

            if acknowledged_by is not None:
                orm_row.acknowledged_by = acknowledged_by
            if notes is not None:
                orm_row.notes = notes

            # Flush within session so we can read back the updated row
            # before commit (get_db_session commits on context-manager exit).
            await session.flush()
            updated_alert = orm_row.to_schema()

        logger.info(
            "Alert status updated.",
            extra={
                **log_ctx,
                "previous_status": current_status.value,
                "new_status": status.value,
                "acknowledged_by": acknowledged_by,
            },
        )
        return updated_alert

    async def get_open_alerts_for_entity(
        self,
        entity_type: EntityType,
        entity_value: str,
        window_minutes: int,
    ) -> list[Alert]:
        """Return open Alerts for an entity within a rolling time window.

        Called by ``CorrelationEngine`` to find sibling Alerts that share the
        same (entity_type, entity_value) pair and therefore may be correlated
        into the same Incident.

        ``open`` is defined as status in (``new``, ``acknowledged``,
        ``escalated``) — i.e. not yet ``resolved``.

        Args:
            entity_type: The category of the observable to search for.
            entity_value: The canonical value for ``entity_type``.
            window_minutes: How many minutes back to search.

        Returns:
            List of ``Alert`` schema objects, ordered by ``created_at``
            ascending (oldest first).
        """
        if window_minutes < 1:
            raise ValueError(
                f"window_minutes must be >= 1; got {window_minutes}."
            )

        cutoff = datetime.now(tz=timezone.utc).replace(
            second=0, microsecond=0
        )
        from datetime import timedelta
        cutoff = cutoff - timedelta(minutes=window_minutes)

        open_statuses = [
            AlertStatus.NEW.value,
            AlertStatus.ACKNOWLEDGED.value,
            AlertStatus.ESCALATED.value,
        ]

        log_ctx: dict = {
            "entity_type": entity_type.value,
            "entity_value": entity_value,
            "window_minutes": window_minutes,
            "cutoff": cutoff.isoformat(),
        }

        try:
            async with get_db_session() as session:
                result = await session.execute(
                    select(AlertORM)
                    .where(
                        and_(
                            AlertORM.entity_type == entity_type.value,
                            AlertORM.entity_value == entity_value,
                            AlertORM.status.in_(open_statuses),
                            AlertORM.created_at >= cutoff,
                        )
                    )
                    .order_by(AlertORM.created_at.asc())
                )
                orm_rows = result.scalars().all()
        except SQLAlchemyError as exc:
            logger.error(
                "Database error fetching open alerts for entity.",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise

        alerts = [row.to_schema() for row in orm_rows]

        logger.debug(
            "Fetched open alerts for entity.",
            extra={**log_ctx, "alert_count": len(alerts)},
        )
        return alerts

    async def assign_to_incident(
        self,
        alert_id: UUID,
        incident_id: UUID,
    ) -> Alert:
        """Set the ``incident_id`` foreign key on an Alert.

        Called by ``CorrelationEngine`` after it creates or updates an
        Incident to record which Incident this Alert belongs to.

        Args:
            alert_id: UUID of the Alert to update.
            incident_id: UUID of the parent Incident.

        Returns:
            The updated ``Alert`` schema object.

        Raises:
            AlertNotFoundError: No row exists for ``alert_id``.
        """
        log_ctx: dict = {
            "alert_id": str(alert_id),
            "incident_id": str(incident_id),
        }

        async with get_db_session() as session:
            result = await session.execute(
                select(AlertORM).where(AlertORM.alert_id == alert_id)
            )
            orm_row: AlertORM | None = result.scalar_one_or_none()

            if orm_row is None:
                logger.warning("Alert not found for incident assignment.", extra=log_ctx)
                raise AlertNotFoundError(alert_id=alert_id)

            orm_row.incident_id = incident_id
            orm_row.updated_at = datetime.now(tz=timezone.utc)
            await session.flush()
            updated_alert = orm_row.to_schema()

        logger.info("Alert assigned to incident.", extra=log_ctx)
        return updated_alert
