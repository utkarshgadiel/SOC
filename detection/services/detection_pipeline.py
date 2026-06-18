"""
detection/services/detection_pipeline.py

Orchestrates the core Phase 1 detection pipeline:
    Event → SigmaEngine (rule evaluation) → AlertService (alert creation)
    → CorrelationEngine (incident grouping) → Incident | None

This is an internal service; it is called by EventIntakeService and should
never be invoked directly by Anshika's API layer.

Design notes
------------
- DetectionPipeline is responsible only for the Sigma-evaluate → create-alert
  → correlate sequence.  Enrichment (MITRE, intel, risk scoring) is NOT
  triggered here; that is the responsibility of EventIntakeService after
  pipeline.process_event() returns, because enrichment is a post-correlation
  concern (it operates on an Incident, not on individual Alerts).
- Correlation is attempted on EVERY newly created Alert, not only when the
  alert batch is fully assembled.  This mirrors the sequence diagram and
  ensures a standalone Alert becomes part of a future Incident the moment a
  correlated peer arrives, even if that peer is from a different event.
- A SigmaEvaluationError from the engine is re-raised immediately; an error
  during alert-creation or correlation for a single rule match is logged and
  collected but does NOT abort processing of the remaining matches, so a
  partial set of alerts is still better than no alerts.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING
from uuid import UUID

from schemas.alert import Alert
from schemas.event import Event
from schemas.incident import Incident

# Forward-declared type imports for injected dependencies — prevents circular
# imports while keeping the type checker happy.
if TYPE_CHECKING:
    from detection.correlation.correlation_engine import CorrelationEngine
    from detection.rules.sigma_engine import SigmaEngine
    from detection.services.alert_service import AlertService

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exceptions
# ---------------------------------------------------------------------------

class SigmaEvaluationError(Exception):
    """Raised when PySigma rule evaluation fails for an event.

    Attributes:
        event_id: The UUID of the event that triggered the failure.
        cause: The underlying exception from the Sigma engine.
    """

    def __init__(self, event_id: UUID, cause: Exception) -> None:
        self.event_id = event_id
        self.cause = cause
        super().__init__(
            f"Sigma evaluation failed for event {event_id}: {cause}"
        )


class AlertCreationError(Exception):
    """Raised when alert persistence fails for a specific rule match.

    Not propagated to callers of process_event(); instead it is collected
    and surfaced in the DetectionPipelineResult.alert_creation_errors list so
    callers can decide whether partial results are acceptable.

    Attributes:
        event_id: The event being processed.
        rule_id: The Sigma rule whose match triggered the alert.
        cause: The underlying exception.
    """

    def __init__(self, event_id: UUID, rule_id: str, cause: Exception) -> None:
        self.event_id = event_id
        self.rule_id = rule_id
        self.cause = cause
        super().__init__(
            f"Alert creation failed for event {event_id} / rule {rule_id}: {cause}"
        )


class CorrelationError(Exception):
    """Raised when correlation fails for a specific alert.

    Like AlertCreationError, this is not fatal to the pipeline run; the alert
    remains standalone and correlation will be retried when the next alert
    arrives for the same entity.

    Attributes:
        alert_id: The alert that could not be correlated.
        cause: The underlying exception.
    """

    def __init__(self, alert_id: UUID, cause: Exception) -> None:
        self.alert_id = alert_id
        self.cause = cause
        super().__init__(
            f"Correlation failed for alert {alert_id}: {cause}"
        )


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------

class DetectionPipelineResult:
    """Aggregated output of a single DetectionPipeline.process_event() call.

    Attributes:
        alerts: All alerts successfully created from Sigma rule matches.
        incident: The Incident created or updated by correlation, or None if
            the new alerts did not yet reach the correlation threshold.
        alert_creation_errors: Per-rule-match errors that did not abort the
            run (see AlertCreationError docstring).
        correlation_errors: Per-alert errors that did not abort the run (see
            CorrelationError docstring).
    """

    def __init__(
        self,
        alerts: list[Alert],
        incident: Incident | None,
        alert_creation_errors: list[AlertCreationError],
        correlation_errors: list[CorrelationError],
    ) -> None:
        self.alerts = alerts
        self.incident = incident
        self.alert_creation_errors = alert_creation_errors
        self.correlation_errors = correlation_errors

    def has_partial_failures(self) -> bool:
        """Returns True if any non-fatal errors occurred during this run."""
        return bool(self.alert_creation_errors or self.correlation_errors)

    def __repr__(self) -> str:
        return (
            f"DetectionPipelineResult("
            f"alerts={len(self.alerts)}, "
            f"incident={'yes' if self.incident else 'no'}, "
            f"alert_errors={len(self.alert_creation_errors)}, "
            f"correlation_errors={len(self.correlation_errors)})"
        )


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

class DetectionPipeline:
    """Orchestrates the Sigma evaluation → Alert creation → Correlation sequence.

    This class is the single owner of the detection pipeline logic.
    EventIntakeService injects it and calls process_event(); nothing else
    in the codebase calls this directly.

    Args:
        sigma_engine: Evaluates a persisted Event against all enabled Sigma
            rules and returns a list of SigmaRuleMatch objects.
        alert_service: Persists Alerts and manages their lifecycle.
        correlation_engine: Attempts to group a new Alert with open Alerts for
            the same entity, producing or updating an Incident.

    Example::

        pipeline = DetectionPipeline(
            sigma_engine=sigma_engine,
            alert_service=alert_service,
            correlation_engine=correlation_engine,
        )
        result = await pipeline.process_event(event)
        if result.incident:
            await enrichment_service.enrich(result.incident)
    """

    def __init__(
        self,
        sigma_engine: SigmaEngine,
        alert_service: AlertService,
        correlation_engine: CorrelationEngine,
    ) -> None:
        self._sigma_engine = sigma_engine
        self._alert_service = alert_service
        self._correlation_engine = correlation_engine

    # ------------------------------------------------------------------
    # Public API (matches API_SPEC.md contract exactly)
    # ------------------------------------------------------------------

    async def process_event(self, event: Event) -> list[Alert]:
        """Evaluates a persisted Event against all enabled Sigma rules and
        produces Alerts for each match.

        This is the API_SPEC.md contract method.  For callers that also need
        the correlation result or partial-failure details, use
        process_event_full() instead.

        Args:
            event: A persisted Canonical Event (schemas.event.Event).
                The event MUST already be persisted — this method does not
                write the event itself, only the Alerts it produces.

        Returns:
            list[Alert]: Zero or more Alerts created from Sigma matches.
                An empty list means no enabled rule matched.

        Raises:
            SigmaEvaluationError: The Sigma engine could not evaluate the
                event against the loaded rule set (e.g. malformed rule YAML,
                engine internal error).  Individual alert-creation or
                correlation failures are logged but do NOT raise; use
                process_event_full() if you need to inspect those.
        """
        result = await self._run_pipeline(event)
        return result.alerts

    async def process_event_full(self, event: Event) -> DetectionPipelineResult:
        """Extended variant of process_event() that returns the full pipeline
        result, including the correlated Incident (if any) and any non-fatal
        per-rule or per-alert errors.

        EventIntakeService uses this method so it can forward the Incident to
        the enrichment stage and surface partial failures to its caller.

        Args:
            event: A persisted Canonical Event.

        Returns:
            DetectionPipelineResult: Contains alerts, incident, and any
                non-fatal error lists.

        Raises:
            SigmaEvaluationError: Same semantics as process_event().
        """
        return await self._run_pipeline(event)

    # ------------------------------------------------------------------
    # Internal pipeline steps
    # ------------------------------------------------------------------

    async def _run_pipeline(self, event: Event) -> DetectionPipelineResult:
        """Core pipeline execution.  Called by both public methods.

        Steps:
        1. Evaluate the event against all enabled Sigma rules.
        2. For each rule match, create an Alert (errors collected, not raised).
        3. For each successfully created Alert, attempt correlation (errors
           collected, not raised).
        4. Return the aggregated DetectionPipelineResult.

        Args:
            event: A persisted Canonical Event.

        Returns:
            DetectionPipelineResult

        Raises:
            SigmaEvaluationError: Propagated immediately from step 1.
        """
        log_ctx: dict[str, object] = {"event_id": str(event.event_id)}

        # ---- Step 1: Sigma rule evaluation --------------------------------
        logger.debug(
            "Starting Sigma evaluation",
            extra={**log_ctx, "source": event.source, "event_type": event.event_type},
        )

        try:
            rule_matches = await self._sigma_engine.evaluate(event)
        except Exception as exc:
            logger.error(
                "Sigma evaluation failed",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )
            raise SigmaEvaluationError(event_id=event.event_id, cause=exc) from exc

        if not rule_matches:
            logger.debug("No Sigma rules matched", extra=log_ctx)
            return DetectionPipelineResult(
                alerts=[],
                incident=None,
                alert_creation_errors=[],
                correlation_errors=[],
            )

        logger.info(
            "Sigma rules matched",
            extra={**log_ctx, "match_count": len(rule_matches)},
        )

        # ---- Step 2: Alert creation (per-match, non-fatal on individual errors)
        alerts: list[Alert] = []
        alert_creation_errors: list[AlertCreationError] = []

        # Create alerts concurrently — each is an independent DB write.
        alert_tasks = [
            self._create_alert_safe(event=event, match=match, log_ctx=log_ctx)
            for match in rule_matches
        ]
        alert_outcomes = await asyncio.gather(*alert_tasks, return_exceptions=False)

        for outcome in alert_outcomes:
            if isinstance(outcome, AlertCreationError):
                alert_creation_errors.append(outcome)
                logger.warning(
                    "Alert creation failed for rule match",
                    extra={
                        **log_ctx,
                        "rule_id": outcome.rule_id,
                        "error": str(outcome.cause),
                    },
                )
            elif isinstance(outcome, Alert):
                alerts.append(outcome)

        if not alerts:
            logger.error(
                "All alert creations failed; no alerts produced for event",
                extra={
                    **log_ctx,
                    "failed_count": len(alert_creation_errors),
                },
            )
            return DetectionPipelineResult(
                alerts=[],
                incident=None,
                alert_creation_errors=alert_creation_errors,
                correlation_errors=[],
            )

        logger.info(
            "Alerts created",
            extra={
                **log_ctx,
                "alert_count": len(alerts),
                "failed_count": len(alert_creation_errors),
            },
        )

        # ---- Step 3: Correlation (per-alert, non-fatal on individual errors)
        # Correlation is attempted sequentially — the engine may update shared
        # Incident state between calls (e.g. incrementing event_count), so
        # concurrent attempts on alerts from the same event could produce
        # inconsistent state.  Sequential execution is safe and fast enough
        # given that the expected alert count per event is small (single digits
        # for virtually all real-world Sigma rule configurations).
        incident: Incident | None = None
        correlation_errors: list[CorrelationError] = []

        for alert in alerts:
            corr_result, corr_error = await self._correlate_safe(
                alert=alert, log_ctx=log_ctx
            )
            if corr_error:
                correlation_errors.append(corr_error)
                logger.warning(
                    "Correlation failed for alert",
                    extra={
                        **log_ctx,
                        "alert_id": str(alert.alert_id),
                        "error": str(corr_error.cause),
                    },
                )
            elif corr_result is not None:
                # Last non-None correlation result wins; in practice for a
                # single event's alerts they should all map to the same
                # Incident or None.
                incident = corr_result
                logger.info(
                    "Alert correlated to incident",
                    extra={
                        **log_ctx,
                        "alert_id": str(alert.alert_id),
                        "incident_id": str(incident.incident_id),
                    },
                )

        if incident is None and not correlation_errors:
            logger.debug(
                "No correlation match yet; alert(s) remain standalone",
                extra={**log_ctx, "alert_count": len(alerts)},
            )

        return DetectionPipelineResult(
            alerts=alerts,
            incident=incident,
            alert_creation_errors=alert_creation_errors,
            correlation_errors=correlation_errors,
        )

    # ------------------------------------------------------------------
    # Private helpers — isolate error handling per step
    # ------------------------------------------------------------------

    async def _create_alert_safe(
        self,
        event: Event,
        match: object,  # SigmaRuleMatch — avoid hard import; injected engine owns type
        log_ctx: dict[str, object],
    ) -> Alert | AlertCreationError:
        """Creates a single Alert from a SigmaRuleMatch.

        Never raises; returns either an Alert on success or an AlertCreationError
        on failure so the caller can collect partial results.

        Args:
            event: The event that triggered the match.
            match: A SigmaRuleMatch instance from the sigma_engine.
            log_ctx: Structured logging context dict.

        Returns:
            Alert on success, AlertCreationError on failure.
        """
        rule_id: str = getattr(match, "rule_id", "<unknown>")
        try:
            alert = await self._alert_service.create_alert(match=match, event=event)
            logger.debug(
                "Alert created",
                extra={
                    **log_ctx,
                    "alert_id": str(alert.alert_id),
                    "rule_id": rule_id,
                    "severity": alert.severity,
                },
            )
            return alert
        except Exception as exc:
            return AlertCreationError(
                event_id=event.event_id,
                rule_id=rule_id,
                cause=exc,
            )

    async def _correlate_safe(
        self,
        alert: Alert,
        log_ctx: dict[str, object],
    ) -> tuple[Incident | None, CorrelationError | None]:
        """Attempts to correlate an Alert with existing open Alerts/Incidents.

        Never raises; returns a (result, error) tuple.  Exactly one of the two
        will be non-None.  If correlation succeeds but produces no Incident
        (the alert is standalone), result is None and error is also None.

        Args:
            alert: A newly created Alert.
            log_ctx: Structured logging context dict.

        Returns:
            Tuple of (Incident | None, CorrelationError | None).
        """
        try:
            incident = await self._correlation_engine.correlate(alert)
            return incident, None
        except Exception as exc:
            return None, CorrelationError(alert_id=alert.alert_id, cause=exc)