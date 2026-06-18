"""
detection/services/alert_service.py

Alert lifecycle service: creation, status transitions, and queries.

Alerts are the internal output of Sigma rule evaluation against an Event.
They are created by DetectionPipeline (via this service) and consumed by
CorrelationEngine to assemble Incidents.  Anshika's API layer never reads
bare Alerts directly in Phase 1 — they are surfaced only as part of an
Incident.

Lifecycle state machine
-----------------------
    new → acknowledged → escalated → resolved
    new → acknowledged → resolved
    new → escalated    → resolved
    new → false_positive        (terminal)
    any open state → resolved   (terminal)

Transitions NOT allowed (raise InvalidStatusTransitionError):
    resolved     → any
    false_positive → any
    escalated    → acknowledged
    acknowledged → new

Design notes
------------
- All DB interaction uses the async SQLAlchemy session from detection/models/db.py.
- Every public method wraps its DB operations in a try/except and raises typed
  exceptions (AlertNotFoundError, InvalidStatusTransitionError, AlertPersistenceError)
  — never leaks raw SQLAlchemy errors to the caller.
- get_open_alerts_for_entity() is the query used by CorrelationEngine; it
  filters by entity type/value and a rolling time window to keep correlation
  scoped correctly.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Sequence
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from schemas.alert import Alert
from schemas.enums import AlertStatus, EntityType, Severity
from schemas.event import Event

# ORM model — defined in detection/models/orm.py (assumed complete).
from detection.models.orm import AlertORM

# SigmaRuleMatch is the output type of SigmaEngine.evaluate().  It is defined
# in detection/rules/sigma_engine.py; importing it here via TYPE_CHECKING avoids
# a potential circular dependency if sigma_engine ever imports alert_service.
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from detection.rules.sigma_engine import SigmaRuleMatch

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exceptions
# ---------------------------------------------------------------------------

class AlertNotFoundError(Exception):
    """Raised when an alert_id does not correspond to any persisted Alert.

    Attributes:
        alert_id: The UUID that was not found.
    """

    def __init__(self, alert_id: UUID) -> None:
        self.alert_id = alert_id
        super().__init__(f"Alert not found: {alert_id}")


class InvalidStatusTransitionError(Exception):
    """Raised when a requested status transition violates the lifecycle FSM.

    Attributes:
        alert_id: The alert on which the transition was attempted.
        current_status: The alert's current status.
        requested_status: The status that was rejected.
    """

    def __init__(
        self,
        alert_id: UUID,
        current_status: AlertStatus,
        requested_status: AlertStatus,
    ) -> None:
        self.alert_id = alert_id
        self.current_status = current_status
        self.requested_status = requested_status
        super().__init__(
            f"Invalid status transition for alert {alert_id}: "
            f"{current_status.value!r} → {requested_status.value!r}"
        )


class AlertPersistenceError(Exception):
    """Raised when a database write for an Alert fails.

    Attributes:
        alert_id: The alert being written, if known.
        cause: The underlying SQLAlchemy exception.
    """

    def __init__(self, cause: Exception, alert_id: UUID | None = None) -> None:
        self.alert_id = alert_id
        self.cause = cause
        suffix = f" (alert_id={alert_id})" if alert_id else ""
        super().__init__(f"Alert persistence failed{suffix}: {cause}")


# ---------------------------------------------------------------------------
# Lifecycle transition table
# ---------------------------------------------------------------------------

# Maps current status → set of statuses that are valid next states.
# If a status is absent from this dict, no transition out of it is allowed
# (i.e. it is a terminal state).
_VALID_TRANSITIONS: dict[AlertStatus, frozenset[AlertStatus]] = {
    AlertStatus.NEW: frozenset({
        AlertStatus.ACKNOWLEDGED,
        AlertStatus.ESCALATED,
        AlertStatus.RESOLVED,
        AlertStatus.FALSE_POSITIVE,
    }),
    AlertStatus.ACKNOWLEDGED: frozenset({
        AlertStatus.ESCALATED,
        AlertStatus.RESOLVED,
        AlertStatus.FALSE_POSITIVE,
    }),
    AlertStatus.ESCALATED: frozenset({
        AlertStatus.RESOLVED,
        AlertStatus.FALSE_POSITIVE,
    }),
    # RESOLVED and FALSE_POSITIVE are terminal — intentionally absent.
}


def _is_valid_transition(current: AlertStatus, requested: AlertStatus) -> bool:
    """Returns True if transitioning from current to requested is permitted."""
    return requested in _VALID_TRANSITIONS.get(current, frozenset())


# ---------------------------------------------------------------------------
# ORM ↔ schema conversions
# ---------------------------------------------------------------------------

def _orm_to_schema(row: AlertORM) -> Alert:
    """Maps an AlertORM row to a schemas.alert.Alert pydantic model.

    Args:
        row: An AlertORM instance loaded from the database.

    Returns:
        Alert: The corresponding pydantic schema object.
    """
    return Alert(
        alert_id=row.alert_id,
        rule_id=row.rule_id,
        event_id=row.event_id,
        title=row.title,
        severity=Severity(row.severity),
        status=AlertStatus(row.status),
        mitre_technique=row.mitre_technique,
        risk_score=row.risk_score,
        incident_id=row.incident_id,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------

class AlertService:
    """Manages Alert persistence and lifecycle transitions.

    All methods require an injected AsyncSession; this keeps the service
    testable (pass a mock or test session) without a real database.

    Args:
        session: An open SQLAlchemy AsyncSession bound to the Gadiel Postgres
            database (from detection/models/db.py).

    Example::

        async with get_session() as session:
            svc = AlertService(session=session)
            alert = await svc.create_alert(match=rule_match, event=event)
            alert = await svc.update_status(alert.alert_id, AlertStatus.ACKNOWLEDGED)
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    # ------------------------------------------------------------------
    # API_SPEC.md contract methods
    # ------------------------------------------------------------------

    async def create_alert(self, match: SigmaRuleMatch, event: Event) -> Alert:
        """Creates and persists a new Alert (status='new') from a Sigma rule match.

        Args:
            match: A SigmaRuleMatch produced by SigmaEngine.evaluate().  Must
                carry rule_id, rule_name, severity, and optionally mitre_technique
                and risk_score attributes.
            event: The Canonical Event that triggered the match.

        Returns:
            Alert: The newly created and persisted Alert pydantic object.

        Raises:
            AlertPersistenceError: The database write failed.
        """
        alert_id = uuid4()
        now = datetime.now(tz=timezone.utc)

        # Derive risk_score: prefer the rule's pre-computed score if present,
        # otherwise fall back to the event's own risk_score.  A score of 0 is
        # a valid value, not a sentinel.
        risk_score: int = getattr(match, "risk_score", None)
        if risk_score is None:
            risk_score = event.risk_score if event.risk_score is not None else 0

        row = AlertORM(
            alert_id=alert_id,
            rule_id=getattr(match, "rule_id", None),
            event_id=event.event_id,
            title=getattr(match, "rule_name", f"Alert from rule {getattr(match, 'rule_id', 'unknown')}"),
            severity=getattr(match, "severity", event.severity).value
            if hasattr(getattr(match, "severity", None), "value")
            else str(getattr(match, "severity", event.severity)),
            status=AlertStatus.NEW.value,
            mitre_technique=getattr(match, "mitre_technique", None),
            risk_score=risk_score,
            incident_id=None,  # unassigned until correlation
            created_at=now,
            updated_at=now,
        )

        log_ctx: dict[str, object] = {
            "alert_id": str(alert_id),
            "event_id": str(event.event_id),
            "rule_id": str(row.rule_id),
        }

        try:
            self._session.add(row)
            await self._session.flush()  # assigns DB-generated defaults; commit owned by caller
            logger.info("Alert created", extra={**log_ctx, "severity": row.severity})
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to persist alert",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise AlertPersistenceError(cause=exc, alert_id=alert_id) from exc

        return _orm_to_schema(row)

    async def update_status(self, alert_id: UUID, status: AlertStatus) -> Alert:
        """Transitions an Alert's lifecycle status.

        Args:
            alert_id: The UUID of the Alert to update.
            status: The requested new AlertStatus.

        Returns:
            Alert: The updated Alert pydantic object reflecting the new status.

        Raises:
            AlertNotFoundError: No Alert exists with the given alert_id.
            InvalidStatusTransitionError: The requested transition is not
                permitted by the lifecycle FSM (e.g. resolved → new).
            AlertPersistenceError: The database update failed.
        """
        log_ctx: dict[str, object] = {
            "alert_id": str(alert_id),
            "requested_status": status.value,
        }

        row = await self._get_row_or_raise(alert_id)

        current = AlertStatus(row.status)
        if not _is_valid_transition(current, status):
            logger.warning(
                "Invalid status transition attempted",
                extra={**log_ctx, "current_status": current.value},
            )
            raise InvalidStatusTransitionError(
                alert_id=alert_id,
                current_status=current,
                requested_status=status,
            )

        try:
            row.status = status.value
            row.updated_at = datetime.now(tz=timezone.utc)
            await self._session.flush()
            logger.info(
                "Alert status updated",
                extra={**log_ctx, "previous_status": current.value},
            )
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to update alert status",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise AlertPersistenceError(cause=exc, alert_id=alert_id) from exc

        return _orm_to_schema(row)

    async def get_open_alerts_for_entity(
        self,
        entity_type: EntityType,
        entity_value: str,
        window_minutes: int,
    ) -> list[Alert]:
        """Returns open Alerts for a given entity within a rolling time window.

        "Open" means status is NEW, ACKNOWLEDGED, or ESCALATED — not RESOLVED
        or FALSE_POSITIVE.  Used by CorrelationEngine to find peer alerts when
        deciding whether to create or extend an Incident.

        Args:
            entity_type: The type of entity to filter on (USER, HOST, SOURCE_IP).
            entity_value: The concrete entity value (username, hostname, IP string).
            window_minutes: How far back from now (in minutes) to look.  Alerts
                older than this window are not returned even if still open.

        Returns:
            list[Alert]: Matching open Alerts, ordered by created_at ascending.
                May be empty.

        Raises:
            AlertPersistenceError: The database query failed.
        """
        from datetime import timedelta

        open_statuses = {
            AlertStatus.NEW.value,
            AlertStatus.ACKNOWLEDGED.value,
            AlertStatus.ESCALATED.value,
        }
        cutoff = datetime.now(tz=timezone.utc) - timedelta(minutes=window_minutes)

        # Build entity-specific filter.  The events table stores user, hostname,
        # and source_ip; alerts reference events via event_id.  Rather than
        # joining across tables in this service, the alert ORM row stores
        # denormalised entity fields that the pipeline populates at creation time.
        # (AlertORM is assumed to carry entity_type + entity_value columns set
        # during create_alert based on the triggering event.)
        log_ctx: dict[str, object] = {
            "entity_type": entity_type.value,
            "entity_value": entity_value,
            "window_minutes": window_minutes,
        }

        try:
            stmt = (
                select(AlertORM)
                .where(
                    AlertORM.status.in_(open_statuses),
                    AlertORM.entity_type == entity_type.value,
                    AlertORM.entity_value == entity_value,
                    AlertORM.created_at >= cutoff,
                )
                .order_by(AlertORM.created_at.asc())
            )
            result = await self._session.execute(stmt)
            rows: Sequence[AlertORM] = result.scalars().all()
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to query open alerts for entity",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise AlertPersistenceError(cause=exc) from exc

        alerts = [_orm_to_schema(row) for row in rows]
        logger.debug(
            "Open alerts fetched for entity",
            extra={**log_ctx, "count": len(alerts)},
        )
        return alerts

    # ------------------------------------------------------------------
    # Additional helpers used internally by other services
    # ------------------------------------------------------------------

    async def assign_incident(self, alert_id: UUID, incident_id: UUID) -> Alert:
        """Associates an Alert with a correlated Incident.

        Called by CorrelationEngine / IncidentBuilder once an Incident has been
        created or updated to include this alert.

        Args:
            alert_id: The alert to update.
            incident_id: The Incident to associate.

        Returns:
            Alert: Updated Alert with incident_id set.

        Raises:
            AlertNotFoundError: No Alert with the given alert_id.
            AlertPersistenceError: Database update failed.
        """
        row = await self._get_row_or_raise(alert_id)

        log_ctx: dict[str, object] = {
            "alert_id": str(alert_id),
            "incident_id": str(incident_id),
        }

        try:
            row.incident_id = incident_id
            row.updated_at = datetime.now(tz=timezone.utc)
            await self._session.flush()
            logger.info("Alert assigned to incident", extra=log_ctx)
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to assign incident to alert",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise AlertPersistenceError(cause=exc, alert_id=alert_id) from exc

        return _orm_to_schema(row)

    async def get_by_id(self, alert_id: UUID) -> Alert:
        """Fetches a single Alert by its UUID.

        Args:
            alert_id: The UUID of the Alert.

        Returns:
            Alert: The matching Alert pydantic object.

        Raises:
            AlertNotFoundError: No Alert with the given alert_id.
            AlertPersistenceError: Database query failed.
        """
        row = await self._get_row_or_raise(alert_id)
        return _orm_to_schema(row)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _get_row_or_raise(self, alert_id: UUID) -> AlertORM:
        """Loads an AlertORM by primary key, raising AlertNotFoundError if absent.

        Args:
            alert_id: The primary key to look up.

        Returns:
            AlertORM: The loaded ORM row.

        Raises:
            AlertNotFoundError: Row does not exist.
            AlertPersistenceError: SQLAlchemy error during the query.
        """
        try:
            row: AlertORM | None = await self._session.get(AlertORM, alert_id)
        except SQLAlchemyError as exc:
            raise AlertPersistenceError(cause=exc, alert_id=alert_id) from exc

        if row is None:
            raise AlertNotFoundError(alert_id=alert_id)

        return row