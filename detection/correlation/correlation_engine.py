"""
Correlation Engine for the Gadiel SOC Bhakti layer.

``CorrelationEngine`` groups Alerts that share the same
(entity_type, entity_value) pair within a configurable rolling time window.
When the group reaches the configured threshold an ``Incident`` is created
(or the Alert is appended to an existing open Incident for that entity).

Environment variables:
    GADIEL_CORRELATION_WINDOW_MINUTES   Rolling window (default: 60).
    GADIEL_CORRELATION_THRESHOLD        Min Alerts to create an Incident
                                        (default: 2).

Error contract (matches API_SPEC.md):
    ``CorrelationStrategyError`` — unexpected failure during correlation logic.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from uuid import uuid4

from detection.services.alert_service import AlertService
from detection.repositories.incident_repository import IncidentRepository
from schemas.alert import Alert
from schemas.enums import EntityType, IncidentStatus, IncidentType, Severity
from schemas.incident import Incident

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exception
# ---------------------------------------------------------------------------


class CorrelationStrategyError(Exception):
    """Raised when correlation logic encounters an unexpected failure.

    Attributes:
        alert_id: UUID of the Alert being correlated when the error occurred.
        cause: The underlying exception.
    """

    def __init__(self, message: str, alert_id, cause: Exception) -> None:
        super().__init__(message)
        self.alert_id = alert_id
        self.cause = cause


# ---------------------------------------------------------------------------
# Configuration helpers
# ---------------------------------------------------------------------------


def _window_minutes() -> int:
    raw = os.environ.get("GADIEL_CORRELATION_WINDOW_MINUTES", "60").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        logger.warning(
            "GADIEL_CORRELATION_WINDOW_MINUTES invalid; defaulting to 60.",
            extra={"raw": raw},
        )
        return 60


def _threshold() -> int:
    raw = os.environ.get("GADIEL_CORRELATION_THRESHOLD", "2").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        logger.warning(
            "GADIEL_CORRELATION_THRESHOLD invalid; defaulting to 2.",
            extra={"raw": raw},
        )
        return 2


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _max_severity(severities: list[Severity]) -> Severity:
    return max(severities, key=lambda s: _SEVERITY_RANK[s])


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class CorrelationEngine:
    """Groups Alerts by entity pivot to create or update Incidents.

    Args:
        alert_service: For fetching sibling Alerts and updating their
            ``incident_id``.
        incident_repository: For creating and updating Incidents.
    """

    def __init__(
        self,
        alert_service: AlertService,
        incident_repository: IncidentRepository,
    ) -> None:
        self._alert_service = alert_service
        self._incident_repo = incident_repository
        self._window_minutes: int = _window_minutes()
        self._threshold: int = _threshold()

    async def correlate(self, alert: Alert) -> Incident | None:
        """Attempt to correlate a new Alert with existing open Alerts/Incidents.

        Args:
            alert: A newly created Alert.

        Returns:
            ``Incident`` if one was created or updated; ``None`` if the Alert
            remains standalone.

        Raises:
            CorrelationStrategyError: Unexpected failure in correlation logic.
        """
        log_ctx = {
            "alert_id": str(alert.alert_id),
            "entity_type": alert.entity_type.value if alert.entity_type else None,
            "entity_value": alert.entity_value,
        }

        if alert.entity_type is None or alert.entity_value is None:
            logger.debug(
                "Alert has no entity pivot; cannot correlate.",
                extra=log_ctx,
            )
            return None

        try:
            return await self._correlate_inner(alert, log_ctx)
        except (CorrelationStrategyError, Exception) as exc:
            if isinstance(exc, CorrelationStrategyError):
                raise
            logger.error(
                "Unexpected error during correlation.",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise CorrelationStrategyError(
                message=f"Correlation failed for alert {alert.alert_id}: {exc}",
                alert_id=alert.alert_id,
                cause=exc,
            ) from exc

    async def _correlate_inner(
        self, alert: Alert, log_ctx: dict
    ) -> Incident | None:
        """Inner correlation logic — called within error wrapper."""
        # Fetch sibling open Alerts for the same entity in the time window.
        siblings = await self._alert_service.get_open_alerts_for_entity(
            entity_type=alert.entity_type,
            entity_value=alert.entity_value,
            window_minutes=self._window_minutes,
        )

        # Include the current alert in the candidate group.
        all_alerts = [a for a in siblings if a.alert_id != alert.alert_id]
        all_alerts.append(alert)

        logger.debug(
            "Correlation candidate group assembled.",
            extra={**log_ctx, "group_size": len(all_alerts)},
        )

        if len(all_alerts) < self._threshold:
            logger.debug(
                "Below correlation threshold; Alert remains standalone.",
                extra={**log_ctx, "threshold": self._threshold},
            )
            return None

        # Check whether an existing open Incident already owns any sibling.
        existing_incident: Incident | None = None
        for sibling in siblings:
            if sibling.incident_id is not None:
                existing_incident = await self._incident_repo.get_by_id(
                    sibling.incident_id
                )
                if existing_incident is not None and existing_incident.status not in (
                    IncidentStatus.RESOLVED,
                    IncidentStatus.FALSE_POSITIVE,
                ):
                    break
                existing_incident = None

        if existing_incident is not None:
            incident = await self._append_to_incident(
                existing_incident, alert, log_ctx
            )
        else:
            incident = await self._create_incident(all_alerts, alert, log_ctx)

        # Assign the new alert to the incident.
        await self._alert_service.assign_to_incident(
            alert_id=alert.alert_id,
            incident_id=incident.incident_id,
        )

        return incident

    async def _create_incident(
        self,
        all_alerts: list[Alert],
        triggering_alert: Alert,
        log_ctx: dict,
    ) -> Incident:
        """Create a new Incident from the correlated Alert group."""
        now = datetime.now(tz=timezone.utc)
        entity_type = triggering_alert.entity_type
        entity_value = triggering_alert.entity_value

        # Aggregate IOC pivot fields across all alerts.
        source_ips: list[str] = list({ip for a in all_alerts for ip in a.source_ips})
        file_hashes: list[str] = list({h for a in all_alerts for h in a.file_hashes})
        domains: list[str] = list({d for a in all_alerts for d in a.domains})
        severity = _max_severity([a.severity for a in all_alerts])

        title = (
            f"Correlated {entity_type.value.replace('_', ' ').title()} Alert — "
            f"{entity_value}"
        )
        description = (
            f"Automatic correlation: {len(all_alerts)} alerts sharing "
            f"{entity_type.value}={entity_value} within {self._window_minutes} minutes."
        )

        incident = Incident(
            incident_id=uuid4(),
            title=title,
            description=description,
            incident_type=IncidentType.UNKNOWN,
            severity=severity,
            status=IncidentStatus.OPEN,
            entity_type=entity_type,
            entity_value=entity_value,
            alert_ids=[a.alert_id for a in all_alerts],
            event_count=len(all_alerts),
            related_events=[a.event_id for a in all_alerts],
            source_ips=source_ips,
            file_hashes=file_hashes,
            domains=domains,
            created_at=now,
            updated_at=now,
        )

        incident = await self._incident_repo.create(incident)

        # Back-fill incident_id on all sibling alerts (excluding the
        # triggering alert — that is handled by the caller).
        for sibling in all_alerts:
            if sibling.alert_id != triggering_alert.alert_id:
                await self._alert_service.assign_to_incident(
                    alert_id=sibling.alert_id,
                    incident_id=incident.incident_id,
                )

        logger.info(
            "New Incident created by correlation.",
            extra={
                **log_ctx,
                "incident_id": str(incident.incident_id),
                "alert_count": len(all_alerts),
                "severity": severity.value,
            },
        )
        return incident

    async def _append_to_incident(
        self,
        incident: Incident,
        alert: Alert,
        log_ctx: dict,
    ) -> Incident:
        """Append a new Alert to an existing open Incident."""
        updated_alert_ids = incident.alert_ids + [alert.alert_id]
        updated_event_ids = incident.related_events + [alert.event_id]

        # Merge IOC pivot fields.
        merged_ips = list(set(incident.source_ips) | set(alert.source_ips))
        merged_hashes = list(set(incident.file_hashes) | set(alert.file_hashes))
        merged_domains = list(set(incident.domains) | set(alert.domains))

        new_severity = _max_severity([incident.severity, alert.severity])
        now = datetime.now(tz=timezone.utc)

        updated = incident.model_copy(
            update={
                "alert_ids": updated_alert_ids,
                "event_count": incident.event_count + 1,
                "related_events": updated_event_ids,
                "source_ips": merged_ips,
                "file_hashes": merged_hashes,
                "domains": merged_domains,
                "severity": new_severity,
                "updated_at": now,
            }
        )
        updated = await self._incident_repo.update(updated)

        logger.info(
            "Alert appended to existing Incident.",
            extra={
                **log_ctx,
                "incident_id": str(updated.incident_id),
                "new_alert_count": len(updated_alert_ids),
            },
        )
        return updated
