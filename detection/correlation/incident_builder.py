"""
detection/correlation/incident_builder.py

Assembles Incident objects from a set of correlated Alerts and persists them
to the database.  Also handles extending an existing Incident when a new Alert
is added to an already-open correlation group.

Responsibilities
----------------
- ``build(alerts)``: Derive Incident fields from a list of correlated Alerts,
  persist an IncidentORM row, and return the pydantic Incident.
- ``extend(incident_id, new_alert)``: Load an existing IncidentORM, add the
  new Alert's contributing fields (entity lists, event count, severity
  high-water mark), persist, and return the updated Incident.

Field derivation rules (build)
-------------------------------
title           — "Correlated Alert: <highest-severity alert title>" or
                  "<N> correlated alerts" when N > 1.
incident_type   — IncidentType.UNKNOWN at creation; enrichment (MITRE mapper)
                  refines this post-correlation.
severity        — Highest Severity across all alerts (CRITICAL > HIGH > …).
status          — IncidentStatus.OPEN on creation.
start_time      — min(alert.created_at) across all alerts.
end_time        — None (open incident).
affected_users  — Deduplicated set of entity_value where entity_type == USER.
affected_hosts  — Deduplicated set of entity_value where entity_type == HOST.
source_ips      — Deduplicated set of entity_value where entity_type == SOURCE_IP.
event_count     — len(alerts).
mitre_techniques — Deduplicated list of alert.mitre_technique (non-None).
risk_score      — max(alert.risk_score) across all alerts (enrichment refines).
related_events  — [alert.event_id for alert in alerts].

Field derivation rules (extend)
---------------------------------
All list/set fields are unioned with the new alert's contributions.
event_count is incremented by 1.
severity is updated to the higher of current and new alert's severity.
updated_at is refreshed.

Design notes
------------
- IncidentBuilder owns only the Incident write path.  It does NOT call
  AlertService.assign_incident() — that is CorrelationEngine's responsibility
  after build()/extend() returns, keeping the two concerns separate.
- All DB interaction uses the injected AsyncSession; session.flush() is called
  (not commit) so the caller owns the transaction boundary.
- Typed exceptions (IncidentBuildError, IncidentNotFoundError) are raised on
  all failure paths — never raw SQLAlchemy errors.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from schemas.alert import Alert
from schemas.enums import (
    EntityType,
    IncidentStatus,
    IncidentType,
    Severity,
)
from schemas.incident import Incident
from detection.models.orm import IncidentORM

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Severity ordering (for high-water-mark comparison)
# ---------------------------------------------------------------------------

_SEVERITY_RANK: dict[str, int] = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _higher_severity(a: str, b: str) -> str:
    """Returns the higher-ranked of two severity string values."""
    return a if _SEVERITY_RANK.get(a, 0) >= _SEVERITY_RANK.get(b, 0) else b


def _max_severity(alerts: list[Alert]) -> str:
    """Returns the highest Severity string across a list of Alerts."""
    result = Severity.INFORMATIONAL.value
    for alert in alerts:
        sev = alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity)
        result = _higher_severity(result, sev)
    return result


# ---------------------------------------------------------------------------
# Typed exceptions
# ---------------------------------------------------------------------------


class IncidentBuildError(Exception):
    """Raised when creating a new Incident in the database fails.

    Attributes:
        cause: The underlying exception.
    """

    def __init__(self, cause: Exception) -> None:
        self.cause = cause
        super().__init__(f"Failed to build Incident: {cause}")


class IncidentNotFoundError(Exception):
    """Raised when extend() is called with an incident_id that does not exist.

    Attributes:
        incident_id: The UUID that was not found.
    """

    def __init__(self, incident_id: UUID) -> None:
        self.incident_id = incident_id
        super().__init__(f"Incident not found: {incident_id}")


class IncidentExtendError(Exception):
    """Raised when updating an existing Incident in the database fails.

    Attributes:
        incident_id: The incident being updated.
        cause: The underlying exception.
    """

    def __init__(self, incident_id: UUID, cause: Exception) -> None:
        self.incident_id = incident_id
        self.cause = cause
        super().__init__(f"Failed to extend Incident {incident_id}: {cause}")


# ---------------------------------------------------------------------------
# ORM ↔ schema conversion
# ---------------------------------------------------------------------------


def _orm_to_schema(row: IncidentORM) -> Incident:
    """Maps an IncidentORM row to a schemas.incident.Incident pydantic model.

    Args:
        row: A loaded IncidentORM instance.

    Returns:
        Incident: The corresponding pydantic object.
    """
    return Incident(
        incident_id=row.incident_id,
        title=row.title,
        incident_type=IncidentType(row.incident_type),
        severity=Severity(row.severity),
        status=IncidentStatus(row.status),
        start_time=row.start_time,
        end_time=row.end_time,
        affected_users=list(row.affected_users or []),
        affected_hosts=list(row.affected_hosts or []),
        source_ips=list(row.source_ips or []),
        event_count=row.event_count,
        mitre_techniques=list(row.mitre_techniques or []),
        risk_score=row.risk_score,
        related_events=list(row.related_events or []),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


# ---------------------------------------------------------------------------
# Entity extraction helpers
# ---------------------------------------------------------------------------


def _extract_entities(
    alerts: list[Alert],
) -> tuple[list[str], list[str], list[str]]:
    """Derives affected_users, affected_hosts, and source_ips from alerts.

    Each list is deduplicated and order-preserving (first-seen ordering).

    Args:
        alerts: The correlated Alert objects.

    Returns:
        Tuple of (affected_users, affected_hosts, source_ips).
    """
    users: list[str] = []
    hosts: list[str] = []
    ips: list[str] = []
    seen_users: set[str] = set()
    seen_hosts: set[str] = set()
    seen_ips: set[str] = set()

    for alert in alerts:
        if not alert.entity_type or not alert.entity_value:
            continue
        try:
            etype = EntityType(alert.entity_type)
        except ValueError:
            continue

        val = alert.entity_value
        if etype == EntityType.USER and val not in seen_users:
            users.append(val)
            seen_users.add(val)
        elif etype == EntityType.HOST and val not in seen_hosts:
            hosts.append(val)
            seen_hosts.add(val)
        elif etype == EntityType.SOURCE_IP and val not in seen_ips:
            ips.append(val)
            seen_ips.add(val)

    return users, hosts, ips


def _extract_mitre_techniques(alerts: list[Alert]) -> list[str]:
    """Returns a deduplicated, order-preserving list of MITRE technique IDs.

    Args:
        alerts: The correlated Alert objects.

    Returns:
        list[str]: Technique IDs (e.g. ``["T1078", "T1059"]``), empty if none.
    """
    seen: set[str] = set()
    techniques: list[str] = []
    for alert in alerts:
        if alert.mitre_technique and alert.mitre_technique not in seen:
            techniques.append(alert.mitre_technique)
            seen.add(alert.mitre_technique)
    return techniques


def _derive_title(alerts: list[Alert]) -> str:
    """Derives a human-readable Incident title from the alert set.

    Uses the title of the highest-severity alert when there is one dominant
    alert, or a count-based summary for larger groups.

    Args:
        alerts: The correlated Alerts (non-empty).

    Returns:
        str: The incident title.
    """
    if len(alerts) == 1:
        return alerts[0].title

    # Find highest-severity alert's title for the prefix.
    top_alert = max(
        alerts,
        key=lambda a: _SEVERITY_RANK.get(
            a.severity.value if hasattr(a.severity, "value") else str(a.severity), 0
        ),
    )
    return f"{len(alerts)} correlated alerts: {top_alert.title}"


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------


class IncidentBuilder:
    """Assembles and persists Incident objects from correlated Alerts.

    Two operations are provided:

    - ``build()``: Create a new Incident from a set of correlated Alerts.
    - ``extend()``: Add a new Alert's contributions to an existing Incident.

    CorrelationEngine calls these methods and is responsible for back-assigning
    the resulting incident_id onto each Alert via AlertService.assign_incident().

    Args:
        session: An open SQLAlchemy AsyncSession (from detection/models/db.py).

    Example::

        async with get_session() as session:
            builder = IncidentBuilder(session=session)
            incident = await builder.build(alerts=correlated_alerts)
            # caller then assigns incident.incident_id to each alert
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    # ------------------------------------------------------------------
    # Public interface (matches contract locked in correlation_engine.py)
    # ------------------------------------------------------------------

    async def build(self, alerts: list[Alert]) -> Incident:
        """Creates and persists a new Incident from a set of correlated Alerts.

        Args:
            alerts: One or more correlated Alerts.  Must be non-empty.

        Returns:
            Incident: The newly created pydantic Incident object.

        Raises:
            ValueError: ``alerts`` is empty.
            IncidentBuildError: Database write failed.
        """
        if not alerts:
            raise ValueError("IncidentBuilder.build() requires at least one Alert.")

        incident_id = uuid4()
        now = datetime.now(tz=timezone.utc)

        affected_users, affected_hosts, source_ips = _extract_entities(alerts)
        mitre_techniques = _extract_mitre_techniques(alerts)
        severity = _max_severity(alerts)
        title = _derive_title(alerts)
        start_time = min(a.created_at for a in alerts)
        related_events = [a.event_id for a in alerts if a.event_id is not None]
        risk_score = max((a.risk_score for a in alerts), default=0)

        row = IncidentORM(
            incident_id=incident_id,
            title=title,
            incident_type=IncidentType.UNKNOWN.value,
            severity=severity,
            status=IncidentStatus.OPEN.value,
            start_time=start_time,
            end_time=None,
            affected_users=affected_users,
            affected_hosts=affected_hosts,
            source_ips=source_ips,
            event_count=len(alerts),
            mitre_techniques=mitre_techniques,
            risk_score=risk_score,
            related_events=related_events,  # UUID[] column — store UUID objects directly
            created_at=now,
            updated_at=now,
        )

        log_ctx: dict[str, object] = {
            "incident_id": str(incident_id),
            "alert_count": len(alerts),
            "severity": severity,
        }

        try:
            self._session.add(row)
            await self._session.flush()
            logger.info(
                "Incident created",
                extra={**log_ctx, "title": title},
            )
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to persist new Incident",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise IncidentBuildError(cause=exc) from exc

        return _orm_to_schema(row)

    async def extend(self, incident_id: UUID, new_alert: Alert) -> Incident:
        """Extends an existing open Incident with a new correlated Alert.

        Updates entity lists, event count, MITRE techniques, severity
        high-water mark, risk score, and related_events in place.

        Args:
            incident_id: The UUID of the Incident to extend.
            new_alert: The newly created Alert being added to the group.

        Returns:
            Incident: The updated pydantic Incident object.

        Raises:
            IncidentNotFoundError: No Incident with the given incident_id.
            IncidentExtendError: Database update failed.
        """
        log_ctx: dict[str, object] = {
            "incident_id": str(incident_id),
            "alert_id": str(new_alert.alert_id),
        }

        row = await self._load_or_raise(incident_id)

        # --- Entity updates (dedup against existing sets) --------------------
        existing_users: set[str] = set(row.affected_users or [])
        existing_hosts: set[str] = set(row.affected_hosts or [])
        existing_ips: set[str] = set(row.source_ips or [])

        new_users, new_hosts, new_ips = _extract_entities([new_alert])

        updated_users = list(existing_users | set(new_users))
        updated_hosts = list(existing_hosts | set(new_hosts))
        updated_ips = list(existing_ips | set(new_ips))

        # --- MITRE techniques ------------------------------------------------
        existing_techniques: set[str] = set(row.mitre_techniques or [])
        if new_alert.mitre_technique:
            existing_techniques.add(new_alert.mitre_technique)
        updated_techniques = list(existing_techniques)

        # --- Severity high-water mark ----------------------------------------
        new_sev = (
            new_alert.severity.value
            if hasattr(new_alert.severity, "value")
            else str(new_alert.severity)
        )
        updated_severity = _higher_severity(row.severity, new_sev)

        # --- Risk score high-water mark --------------------------------------
        updated_risk_score = max(row.risk_score, new_alert.risk_score or 0)

        # --- Related events --------------------------------------------------
        existing_events: set[UUID] = set(row.related_events or [])
        if new_alert.event_id is not None:
            existing_events.add(new_alert.event_id)
        updated_related_events = list(existing_events)  # UUID[] column — store UUID objects directly

        # --- Apply and flush -------------------------------------------------
        try:
            row.affected_users = updated_users
            row.affected_hosts = updated_hosts
            row.source_ips = updated_ips
            row.mitre_techniques = updated_techniques
            row.severity = updated_severity
            row.risk_score = updated_risk_score
            row.related_events = updated_related_events
            row.event_count = (row.event_count or 0) + 1
            row.updated_at = datetime.now(tz=timezone.utc)
            await self._session.flush()
            logger.info(
                "Incident extended with new alert",
                extra={
                    **log_ctx,
                    "event_count": row.event_count,
                    "severity": row.severity,
                },
            )
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to extend Incident",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise IncidentExtendError(incident_id=incident_id, cause=exc) from exc

        return _orm_to_schema(row)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _load_or_raise(self, incident_id: UUID) -> IncidentORM:
        """Loads an IncidentORM by primary key or raises IncidentNotFoundError.

        Args:
            incident_id: The UUID primary key to look up.

        Returns:
            IncidentORM: The loaded row.

        Raises:
            IncidentNotFoundError: Row does not exist.
            IncidentExtendError: SQLAlchemy error during the query.
        """
        try:
            row: IncidentORM | None = await self._session.get(IncidentORM, incident_id)
        except SQLAlchemyError as exc:
            raise IncidentExtendError(incident_id=incident_id, cause=exc) from exc

        if row is None:
            raise IncidentNotFoundError(incident_id=incident_id)

        return row