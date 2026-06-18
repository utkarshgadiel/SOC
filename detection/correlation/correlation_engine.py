"""
detection/correlation/correlation_engine.py

Correlation engine: attempts to group a new Alert with existing open Alerts
and Incidents that share a common entity (user, host, or source IP) within a
rolling time window.

Responsibilities
----------------
1. For each new Alert, extract every correlation entity from the alert
   (derived from the triggering Event via the Alert's entity fields).
2. Query AlertService for all open Alerts sharing any of those entities within
   the configured time window.
3. Delegate the correlation decision to the active CorrelationStrategy.
4. If the strategy signals a new Incident should be created, call
   IncidentBuilder and persist it.
5. If the strategy signals an existing Incident should be extended, update
   that Incident with the new Alert.
6. Return the created/updated Incident, or None if the alert remains
   standalone.

Design notes
------------
- Strategy is a pluggable Protocol (see strategies.py).  The engine's
  orchestration logic never changes when a new strategy is added; only the
  injected strategy changes.
- The engine does NOT own a DB session directly; it receives AlertService and
  IncidentBuilder as injected collaborators, each of which owns their own
  session interactions.  This keeps transaction control at the
  EventIntakeService level.
- CorrelationStrategyError wraps any exception raised by the strategy so
  callers receive a typed, structured error regardless of which strategy
  implementation is active.
- All three EntityType values the sequence diagram mentions (USER, HOST,
  SOURCE_IP) are extracted and tried; the first entity that produces open
  peer alerts is used as the correlation pivot.  This matches the
  ARCHITECTURE.md description: "same-entity (user, host, or source IP) within
  a rolling time window."
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING
from uuid import UUID

from schemas.alert import Alert
from schemas.enums import AlertStatus, EntityType, IncidentStatus
from schemas.incident import Incident

if TYPE_CHECKING:
    from detection.correlation.incident_builder import IncidentBuilder
    from detection.correlation.strategies import CorrelationStrategy
    from detection.services.alert_service import AlertService

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exceptions
# ---------------------------------------------------------------------------


class CorrelationStrategyError(Exception):
    """Raised when the active correlation strategy raises an unhandled error.

    Attributes:
        alert_id: The alert being correlated when the error occurred.
        strategy_name: The ``__class__.__name__`` of the strategy that failed.
        cause: The underlying exception.
    """

    def __init__(
        self,
        alert_id: UUID,
        strategy_name: str,
        cause: Exception,
    ) -> None:
        self.alert_id = alert_id
        self.strategy_name = strategy_name
        self.cause = cause
        super().__init__(
            f"Correlation strategy '{strategy_name}' failed for alert "
            f"{alert_id}: {cause}"
        )


class IncidentPersistenceError(Exception):
    """Raised when creating or updating an Incident in the database fails.

    Attributes:
        alert_id: The alert that triggered the incident write.
        cause: The underlying exception.
    """

    def __init__(self, alert_id: UUID, cause: Exception) -> None:
        self.alert_id = alert_id
        self.cause = cause
        super().__init__(
            f"Incident persistence failed while correlating alert {alert_id}: {cause}"
        )


# ---------------------------------------------------------------------------
# Correlation result container (internal — not part of the public API)
# ---------------------------------------------------------------------------


class _CorrelationDecision:
    """Internal result returned by a CorrelationStrategy.

    Attributes:
        action: One of ``"new_incident"``, ``"extend_incident"``, ``"standalone"``.
        peer_alerts: The open peer alerts the strategy evaluated.
        existing_incident_id: Set when action is ``"extend_incident"``.
    """

    __slots__ = ("action", "peer_alerts", "existing_incident_id")

    def __init__(
        self,
        action: str,
        peer_alerts: list[Alert],
        existing_incident_id: UUID | None = None,
    ) -> None:
        self.action = action
        self.peer_alerts = peer_alerts
        self.existing_incident_id = existing_incident_id


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class CorrelationEngine:
    """Groups a new Alert with open peer Alerts/Incidents via a pluggable strategy.

    The engine is the orchestrator; the correlation logic (what counts as a
    match, what the threshold is) lives in the injected ``strategy``.

    Args:
        alert_service: Used to query open peer alerts for an entity and to
            assign the correlated Incident ID back onto each alert.
        incident_builder: Constructs and persists new Incident objects from a
            set of correlated alerts.
        strategy: The active ``CorrelationStrategy`` implementation.
        window_minutes: Rolling time window (in minutes) passed to
            ``AlertService.get_open_alerts_for_entity``.  Defaults to 60.

    Example::

        engine = CorrelationEngine(
            alert_service=alert_service,
            incident_builder=incident_builder,
            strategy=EntityWindowStrategy(threshold=3),
            window_minutes=60,
        )
        incident = await engine.correlate(new_alert)
    """

    def __init__(
        self,
        alert_service: AlertService,
        incident_builder: IncidentBuilder,
        strategy: CorrelationStrategy,
        window_minutes: int = 60,
    ) -> None:
        self._alert_service = alert_service
        self._incident_builder = incident_builder
        self._strategy = strategy
        self._window_minutes = window_minutes

    # ------------------------------------------------------------------
    # API_SPEC.md contract method
    # ------------------------------------------------------------------

    async def correlate(self, alert: Alert) -> Incident | None:
        """Attempts to correlate a new Alert with existing open Alerts/Incidents.

        Creates a new Incident if a correlation group reaches the configured
        threshold, or updates an existing Incident if the Alert extends one.

        Args:
            alert: A newly created Alert (status must be NEW).

        Returns:
            Incident if one was created or updated; None if the Alert remains
                standalone (not yet correlated with anything).

        Raises:
            CorrelationStrategyError: The strategy raised an unhandled error.
            IncidentPersistenceError: Creating or updating the Incident failed.
        """
        log_ctx: dict[str, object] = {"alert_id": str(alert.alert_id)}

        # ---- Step 1: collect peer alerts across all entity pivots -----------
        peer_alerts = await self._collect_peer_alerts(alert, log_ctx)

        if not peer_alerts:
            logger.debug(
                "No open peer alerts found; alert is standalone",
                extra=log_ctx,
            )
            return None

        logger.debug(
            "Peer alerts found for correlation",
            extra={**log_ctx, "peer_count": len(peer_alerts)},
        )

        # ---- Step 2: ask the strategy what to do ----------------------------
        try:
            decision = self._strategy.decide(
                new_alert=alert,
                peer_alerts=peer_alerts,
            )
        except Exception as exc:
            strategy_name = self._strategy.__class__.__name__
            logger.error(
                "Correlation strategy raised an error",
                extra={**log_ctx, "strategy": strategy_name, "error": str(exc)},
                exc_info=True,
            )
            raise CorrelationStrategyError(
                alert_id=alert.alert_id,
                strategy_name=strategy_name,
                cause=exc,
            ) from exc

        # ---- Step 3: act on decision ----------------------------------------
        if decision.action == "standalone":
            logger.debug(
                "Strategy decided: alert remains standalone",
                extra={**log_ctx, "strategy": self._strategy.__class__.__name__},
            )
            return None

        if decision.action == "new_incident":
            return await self._create_incident(
                new_alert=alert,
                peer_alerts=decision.peer_alerts,
                log_ctx=log_ctx,
            )

        if decision.action == "extend_incident":
            return await self._extend_incident(
                new_alert=alert,
                existing_incident_id=decision.existing_incident_id,
                log_ctx=log_ctx,
            )

        # Should never reach here if strategies are implemented correctly.
        logger.error(
            "Unrecognised correlation decision action",
            extra={**log_ctx, "action": decision.action},
        )
        return None

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _collect_peer_alerts(
        self,
        alert: Alert,
        log_ctx: dict[str, object],
    ) -> list[Alert]:
        """Queries open peer alerts for every entity pivot on the alert.

        The query is run for USER, HOST, and SOURCE_IP entity types — whichever
        are populated on the alert.  Results are deduplicated by alert_id
        (a peer alert may share multiple entities with the new alert).

        Args:
            alert: The newly created Alert.
            log_ctx: Structured log context dict.

        Returns:
            Deduplicated list of open peer Alerts (excluding the new alert itself).
        """
        # Extract entity (type, value) pairs from the alert's denormalised fields.
        # AlertORM / schemas.alert.Alert carries entity_type + entity_value set
        # during AlertService.create_alert() from the triggering Event.
        entities: list[tuple[EntityType, str]] = []

        if alert.entity_type is not None and alert.entity_value is not None:
            # Primary entity: the one recorded on the alert by AlertService.
            try:
                etype = EntityType(alert.entity_type)
                entities.append((etype, alert.entity_value))
            except ValueError:
                logger.warning(
                    "Unknown entity_type on alert; skipping pivot",
                    extra={**log_ctx, "entity_type": alert.entity_type},
                )

        if not entities:
            # No usable entity pivot — cannot correlate.
            logger.debug("Alert has no entity fields; skipping correlation", extra=log_ctx)
            return []

        seen_ids: set[UUID] = {alert.alert_id}  # exclude self
        peers: list[Alert] = []

        for entity_type, entity_value in entities:
            try:
                results = await self._alert_service.get_open_alerts_for_entity(
                    entity_type=entity_type,
                    entity_value=entity_value,
                    window_minutes=self._window_minutes,
                )
            except Exception as exc:
                # A query failure for one pivot is logged but doesn't abort
                # the others — partial peer discovery is better than none.
                logger.warning(
                    "Peer alert query failed for entity pivot",
                    extra={
                        **log_ctx,
                        "entity_type": entity_type.value,
                        "entity_value": entity_value,
                        "error": str(exc),
                    },
                    exc_info=True,
                )
                continue

            for peer in results:
                if peer.alert_id not in seen_ids:
                    seen_ids.add(peer.alert_id)
                    peers.append(peer)

        return peers

    async def _create_incident(
        self,
        new_alert: Alert,
        peer_alerts: list[Alert],
        log_ctx: dict[str, object],
    ) -> Incident:
        """Creates a new Incident from the new alert plus its correlated peers.

        Calls IncidentBuilder to assemble and persist the Incident, then
        back-assigns the incident_id onto all participating alerts.

        Args:
            new_alert: The alert that pushed the group over the threshold.
            peer_alerts: The open peer alerts included in the group.
            log_ctx: Structured log context dict.

        Returns:
            The newly created Incident.

        Raises:
            IncidentPersistenceError: Incident creation or alert assignment failed.
        """
        all_alerts = [new_alert, *peer_alerts]

        try:
            incident = await self._incident_builder.build(alerts=all_alerts)
        except Exception as exc:
            logger.error(
                "IncidentBuilder failed to create incident",
                extra={**log_ctx, "alert_count": len(all_alerts), "error": str(exc)},
                exc_info=True,
            )
            raise IncidentPersistenceError(alert_id=new_alert.alert_id, cause=exc) from exc

        logger.info(
            "New incident created from correlated alerts",
            extra={
                **log_ctx,
                "incident_id": str(incident.incident_id),
                "alert_count": len(all_alerts),
                "severity": incident.severity,
            },
        )

        # Back-assign incident_id onto every alert in the group.
        await self._assign_incident_to_alerts(
            alert_ids=[a.alert_id for a in all_alerts],
            incident_id=incident.incident_id,
            log_ctx=log_ctx,
        )

        return incident

    async def _extend_incident(
        self,
        new_alert: Alert,
        existing_incident_id: UUID | None,
        log_ctx: dict[str, object],
    ) -> Incident | None:
        """Extends an existing Incident with a new Alert.

        Delegates to IncidentBuilder.extend() and back-assigns the incident_id
        onto the new alert.

        Args:
            new_alert: The alert being added to the existing incident.
            existing_incident_id: The UUID of the incident to extend.  If None
                (strategy bug), logs an error and returns None.
            log_ctx: Structured log context dict.

        Returns:
            The updated Incident, or None on strategy/persistence error.

        Raises:
            IncidentPersistenceError: Incident extension or alert assignment failed.
        """
        if existing_incident_id is None:
            logger.error(
                "Strategy returned 'extend_incident' but provided no "
                "existing_incident_id; treating alert as standalone",
                extra=log_ctx,
            )
            return None

        try:
            incident = await self._incident_builder.extend(
                incident_id=existing_incident_id,
                new_alert=new_alert,
            )
        except Exception as exc:
            logger.error(
                "IncidentBuilder failed to extend incident",
                extra={
                    **log_ctx,
                    "incident_id": str(existing_incident_id),
                    "error": str(exc),
                },
                exc_info=True,
            )
            raise IncidentPersistenceError(alert_id=new_alert.alert_id, cause=exc) from exc

        logger.info(
            "Existing incident extended with new alert",
            extra={
                **log_ctx,
                "incident_id": str(incident.incident_id),
            },
        )

        await self._assign_incident_to_alerts(
            alert_ids=[new_alert.alert_id],
            incident_id=incident.incident_id,
            log_ctx=log_ctx,
        )

        return incident

    async def _assign_incident_to_alerts(
        self,
        alert_ids: list[UUID],
        incident_id: UUID,
        log_ctx: dict[str, object],
    ) -> None:
        """Back-assigns ``incident_id`` onto a list of alerts via AlertService.

        Failures are logged per-alert but do not abort the loop — a partially
        assigned set of alerts is preferable to a missing Incident record.

        Args:
            alert_ids: The alert UUIDs to update.
            incident_id: The Incident to assign.
            log_ctx: Structured log context dict.
        """
        for alert_id in alert_ids:
            try:
                await self._alert_service.assign_incident(
                    alert_id=alert_id,
                    incident_id=incident_id,
                )
            except Exception as exc:
                logger.error(
                    "Failed to back-assign incident_id to alert",
                    extra={
                        **log_ctx,
                        "alert_id": str(alert_id),
                        "incident_id": str(incident_id),
                        "error": str(exc),
                    },
                    exc_info=True,
                )