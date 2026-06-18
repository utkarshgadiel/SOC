"""
Event Intake Service for the Gadiel SOC Bhakti layer.

``EventIntakeService`` is the *single entry point* into the Bhakti layer for
events arriving from Anushka's normalisation layer.  Anushka's code never
calls ``SigmaEngine``, ``AlertService``, or ``CorrelationEngine`` directly —
all event processing is initiated here.

Responsibilities (in order):
1. Validate the inbound ``Event`` against the canonical ``schemas/event.py``
   contract (pydantic validation; raises ``EventValidationError`` on failure).
2. Persist the ``Event`` to the ``events`` Postgres table via the ORM.
3. Hand off to ``DetectionPipeline.process_event`` to run Sigma evaluation.
4. For each ``Alert`` produced, pass it to ``CorrelationEngine.correlate``.
5. Return an ``EventIngestResult`` summarising what was created.

Error contract (matches ``API_SPEC.md``):
    ``EventValidationError``   — pydantic validation failed; caller gets 422.
    ``EventPersistenceError``  — database write failed; caller gets 503.

All other exceptions propagate as-is; Anshika's API gateway handles them via
its global exception handler.
"""

from __future__ import annotations

import logging
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from detection.models.db import DatabaseConnectionError, get_db_session
from detection.models.orm import EventORM
from detection.services.detection_pipeline import DetectionPipeline
from schemas.event import Event, EventIngestResult

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exceptions (API_SPEC.md contract)
# ---------------------------------------------------------------------------


class EventValidationError(Exception):
    """Raised when an inbound Event fails schema validation.

    Attributes:
        event_id: The event_id from the raw payload if extractable; ``None``
            if the payload was so malformed that no ID could be read.
        validation_errors: List of human-readable pydantic error messages.
    """

    def __init__(
        self,
        message: str,
        validation_errors: list[str],
        event_id: UUID | None = None,
    ) -> None:
        super().__init__(message)
        self.event_id = event_id
        self.validation_errors = validation_errors


class EventPersistenceError(Exception):
    """Raised when the database write for a validated Event fails.

    Attributes:
        event_id: UUID of the Event that could not be persisted.
        cause: The underlying ``SQLAlchemyError``.
    """

    def __init__(
        self,
        message: str,
        event_id: UUID,
        cause: SQLAlchemyError,
    ) -> None:
        super().__init__(message)
        self.event_id = event_id
        self.cause = cause


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


class EventIntakeService:
    """Validates, persists, and triggers detection for incoming Events.

    Designed to be instantiated once per request (or per async task) by
    Anshika's dependency-injection layer.  ``DetectionPipeline`` is injected
    so the service is testable with a mock pipeline.

    Args:
        detection_pipeline: The ``DetectionPipeline`` instance to use for
            Sigma evaluation and correlation after an Event is persisted.
    """

    def __init__(self, detection_pipeline: DetectionPipeline) -> None:
        self._pipeline = detection_pipeline

    async def ingest_event(self, event: Event) -> EventIngestResult:
        """Validate, persist, and process an incoming canonical Event.

        Steps:
        1. Re-validate the Event with pydantic (defence-in-depth; Anushka's
           layer should have already produced a valid Event, but this layer
           never trusts upstream unconditionally).
        2. Check for duplicate ``event_id`` (idempotency guard).
        3. Persist the Event to the ``events`` table.
        4. Invoke ``DetectionPipeline.process_event`` → ``list[Alert]``.
        5. Return ``EventIngestResult``.

        Args:
            event: A ``schemas.event.Event`` instance.  Must already be a
                validated pydantic model — this method does NOT accept raw
                dicts or JSON strings.

        Returns:
            ``EventIngestResult``: contains ``event_id``, list of
            ``alerts_created`` UUIDs, and ``incident_id`` if correlation
            produced one synchronously.

        Raises:
            EventValidationError: The Event fails secondary pydantic
                validation (e.g. a constraint added since upstream validated).
            EventPersistenceError: The database write failed.
        """
        log_ctx: dict = {"event_id": str(event.event_id), "log_source": event.log_source}
        logger.info("Received event for ingestion.", extra=log_ctx)

        # ------------------------------------------------------------------
        # Step 1 — secondary validation
        # Re-validate by round-tripping through pydantic model_validate.
        # Catches schema drift between layers without an extra network call.
        # ------------------------------------------------------------------
        event = self._revalidate(event)

        # ------------------------------------------------------------------
        # Step 2 + 3 — idempotency check + persistence
        # ------------------------------------------------------------------
        await self._persist_event(event)

        # ------------------------------------------------------------------
        # Step 4 — detection pipeline (Sigma → Alert → Correlation)
        # ------------------------------------------------------------------
        alerts, incident_id = await self._run_pipeline(event)

        result = EventIngestResult(
            event_id=event.event_id,
            alerts_created=[a.alert_id for a in alerts],
            incident_id=incident_id,
        )

        logger.info(
            "Event ingestion complete.",
            extra={
                **log_ctx,
                "alerts_created": len(result.alerts_created),
                "incident_id": str(incident_id) if incident_id else None,
            },
        )
        return result

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _revalidate(self, event: Event) -> Event:
        """Re-validate the Event by round-tripping through pydantic.

        Args:
            event: The Event to validate.

        Returns:
            A freshly-validated ``Event`` instance (may be the same object if
            pydantic returns it unchanged).

        Raises:
            EventValidationError: Validation fails on the secondary check.
        """
        try:
            return Event.model_validate(event.model_dump())
        except Exception as exc:
            errors: list[str] = []
            if hasattr(exc, "errors"):
                errors = [str(e) for e in exc.errors()]
            else:
                errors = [str(exc)]

            logger.warning(
                "Secondary event validation failed.",
                extra={
                    "event_id": str(event.event_id),
                    "validation_errors": errors,
                },
            )
            raise EventValidationError(
                message=(
                    f"Event {event.event_id} failed secondary schema validation. "
                    f"Errors: {errors}"
                ),
                validation_errors=errors,
                event_id=event.event_id,
            ) from exc

    async def _persist_event(self, event: Event) -> None:
        """Write the Event to the ``events`` table.

        Includes an idempotency guard: if a row with the same ``event_id``
        already exists (``IntegrityError`` on the primary key), the duplicate
        is silently ignored and the method returns without re-raising.  This
        allows Anushka's layer to retry delivery without creating duplicates.

        Args:
            event: The validated Event to persist.

        Raises:
            EventPersistenceError: A non-duplicate database error occurred.
        """
        log_ctx = {"event_id": str(event.event_id)}
        try:
            async with get_db_session() as session:
                # Idempotency check — avoid a write if the row already exists.
                existing = await session.execute(
                    select(EventORM).where(EventORM.event_id == event.event_id)
                )
                if existing.scalar_one_or_none() is not None:
                    logger.info(
                        "Duplicate event_id received; skipping re-insert (idempotent).",
                        extra=log_ctx,
                    )
                    return

                orm_row = EventORM.from_schema(event)
                session.add(orm_row)
                # Commit is handled by get_db_session context manager.

            logger.debug("Event persisted to database.", extra=log_ctx)

        except IntegrityError as exc:
            # Race condition: another worker inserted the same event_id between
            # our SELECT and INSERT.  Treat as idempotent success.
            logger.info(
                "IntegrityError on event insert — concurrent duplicate; treating as idempotent.",
                extra={**log_ctx, "error": str(exc)},
            )

        except (SQLAlchemyError, DatabaseConnectionError) as exc:
            logger.error(
                "Failed to persist event to database.",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise EventPersistenceError(
                message=f"Database write failed for event {event.event_id}: {exc}",
                event_id=event.event_id,
                cause=exc if isinstance(exc, SQLAlchemyError) else SQLAlchemyError(str(exc)),
            ) from exc

    async def _run_pipeline(
        self, event: Event
    ) -> tuple[list, UUID | None]:
        """Invoke the detection pipeline and return alerts + incident_id.

        Wraps ``DetectionPipeline.process_event`` and extracts the
        ``incident_id`` from the first correlated alert (if any).

        The pipeline internally calls ``CorrelationEngine.correlate`` for
        each Alert; the ``incident_id`` on returned Alerts reflects any
        correlation assignment made synchronously.

        Args:
            event: The persisted, validated Event.

        Returns:
            A tuple of ``(alerts, incident_id)`` where ``incident_id`` is the
            UUID of the created/updated Incident if correlation fired, or
            ``None`` if no Alerts were produced or none were correlated yet.
        """
        log_ctx = {"event_id": str(event.event_id)}
        try:
            alerts = await self._pipeline.process_event(event)
        except Exception:
            # Detection pipeline exceptions propagate to the caller.
            # We log context here and re-raise unchanged so Anshika's layer
            # can translate them to appropriate HTTP responses.
            logger.error(
                "Detection pipeline raised an exception for event.",
                extra=log_ctx,
                exc_info=True,
            )
            raise

        if not alerts:
            logger.debug("No Sigma rules matched for event.", extra=log_ctx)
            return [], None

        logger.info(
            "Detection pipeline produced alerts.",
            extra={**log_ctx, "alert_count": len(alerts)},
        )

        # Extract incident_id from the first alert that has one assigned.
        # CorrelationEngine may assign the same incident_id to all sibling
        # alerts in the same batch; we only need one.
        incident_id: UUID | None = next(
            (a.incident_id for a in alerts if a.incident_id is not None),
            None,
        )

        return alerts, incident_id