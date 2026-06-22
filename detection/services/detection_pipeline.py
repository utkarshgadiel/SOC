"""
Detection Pipeline for the Gadiel SOC Bhakti layer.

``DetectionPipeline`` evaluates a persisted ``Event`` against all enabled
Sigma rules stored in the ``sigma_rules`` table and produces one ``Alert``
per matching rule.

Responsibilities:
1. Load all enabled Sigma rules from the ``sigma_rules`` table (cached in
   memory with a configurable TTL to avoid per-event database round-trips).
2. Evaluate each rule against the Event using ``SigmaEvaluator``.
3. For each match, call ``AlertService.create_alert`` to persist the Alert.
4. Return the full list of produced Alerts to ``EventIntakeService``, which
   then passes each Alert to ``CorrelationEngine.correlate``.

Error contract (matches ``API_SPEC.md``):
    ``SigmaEvaluationError`` — rule evaluation failed (malformed rule or
        engine error).  Propagates to ``EventIntakeService`` unchanged.

Rule cache:
    Rules are fetched from the database on first call and cached for
    ``GADIEL_SIGMA_RULE_CACHE_TTL_SECONDS`` (default: 300).  The cache is
    invalidated when the TTL expires or when ``invalidate_rule_cache`` is
    called explicitly (e.g. after a rule update via the management API).

Sigma evaluation:
    Rule evaluation is performed by ``SigmaEvaluator`` (``detection/sigma/``),
    which converts stored Sigma YAML into compiled match functions.  Each
    compiled rule is a pure function: ``match(event_dict: dict) -> bool``.
    The pipeline calls each compiled rule against ``event.model_dump()`` and
    collects matches.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass, field
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from detection.models.db import get_db_session
from detection.models.orm import SigmaRuleORM
from detection.services.alert_service import AlertService
from detection.sigma.evaluator import SigmaEvaluator, SigmaEvaluatorError
from schemas.alert import Alert
from schemas.enums import Severity
from schemas.event import Event
from schemas.alert import SigmaRuleMatch

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Typed exceptions (API_SPEC.md contract)
# ---------------------------------------------------------------------------


class SigmaEvaluationError(Exception):
    """Raised when Sigma rule evaluation fails for a specific rule or event.

    Attributes:
        event_id: UUID of the Event being evaluated.
        rule_id: UUID of the rule that caused the failure; ``None`` if the
            failure occurred before a specific rule was identified.
        cause: The underlying exception from the Sigma evaluator.
    """

    def __init__(
        self,
        message: str,
        event_id: UUID,
        cause: Exception,
        rule_id: UUID | None = None,
    ) -> None:
        super().__init__(message)
        self.event_id = event_id
        self.rule_id = rule_id
        self.cause = cause


# ---------------------------------------------------------------------------
# Rule cache entry
# ---------------------------------------------------------------------------


@dataclass
class _CachedRule:
    """A compiled Sigma rule held in the in-memory rule cache.

    Attributes:
        rule_id: UUID of the ``sigma_rules`` table row.
        rule_name: Human-readable rule name.
        rule_title: Sigma ``title`` field.
        rule_severity: Severity declared in the rule.
        tags: Sigma rule tags (e.g. ATT&CK technique IDs).
        rule_version: Semantic version string.
        mitre_technique_ids: ATT&CK technique IDs extracted from tags.
        compiled: A compiled match callable — ``match(event_dict) -> bool``.
        raw_yaml: The original Sigma YAML string (preserved for cache
            invalidation comparison).
    """

    rule_id: UUID
    rule_name: str
    rule_title: str
    rule_severity: Severity
    tags: list[str]
    rule_version: str
    mitre_technique_ids: list[str]
    compiled: object  # SigmaEvaluator.CompiledRule protocol
    raw_yaml: str


@dataclass
class _RuleCache:
    """Thread-safe (asyncio-safe) in-memory cache of compiled Sigma rules.

    Attributes:
        rules: List of compiled ``_CachedRule`` instances.
        loaded_at: Unix timestamp when the cache was last populated.
        ttl_seconds: Number of seconds before the cache is considered stale.
    """

    rules: list[_CachedRule] = field(default_factory=list)
    loaded_at: float = 0.0
    ttl_seconds: int = 300

    def is_stale(self) -> bool:
        """Return True if the cache has expired or was never loaded.

        Returns:
            ``True`` when ``time.monotonic() - loaded_at >= ttl_seconds``
            or when ``loaded_at`` is 0.0 (never loaded).
        """
        return (time.monotonic() - self.loaded_at) >= self.ttl_seconds

    def populate(self, rules: list[_CachedRule]) -> None:
        """Replace the cached rules and reset the TTL clock.

        Args:
            rules: The new list of compiled rules to cache.
        """
        self.rules = rules
        self.loaded_at = time.monotonic()

    def invalidate(self) -> None:
        """Force the cache to be considered stale on the next access."""
        self.loaded_at = 0.0


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------


def _default_cache_ttl() -> int:
    """Read the cache TTL from the environment.

    Returns:
        ``GADIEL_SIGMA_RULE_CACHE_TTL_SECONDS`` as an integer, or 300 if
        the variable is unset or invalid.
    """
    raw = os.environ.get("GADIEL_SIGMA_RULE_CACHE_TTL_SECONDS", "300").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        logger.warning(
            "GADIEL_SIGMA_RULE_CACHE_TTL_SECONDS is not a valid integer; "
            "defaulting to 300 seconds.",
            extra={"raw_value": raw},
        )
        return 300


class DetectionPipeline:
    """Evaluates a persisted Event against all enabled Sigma rules.

    One instance is created per application lifetime (singleton in the DI
    container).  The rule cache is instance-level so multiple test instances
    do not share state.

    Args:
        alert_service: The ``AlertService`` used to persist matched Alerts.
        evaluator: The ``SigmaEvaluator`` used to compile and run rules.
            Injected to keep the pipeline testable with a mock evaluator.
    """

    def __init__(
        self,
        alert_service: AlertService,
        evaluator: SigmaEvaluator,
    ) -> None:
        self._alert_service = alert_service
        self._evaluator = evaluator
        self._cache = _RuleCache(ttl_seconds=_default_cache_ttl())
        # Asyncio lock prevents concurrent cache refreshes under load.
        self._cache_lock: asyncio.Lock = asyncio.Lock()

    async def process_event(self, event: Event) -> list[Alert]:
        """Evaluate a persisted Event against all enabled Sigma rules.

        Args:
            event: A persisted ``schemas.event.Event``.

        Returns:
            ``list[Alert]``: zero or more ``Alert`` instances (one per
            matching rule).  Returns an empty list if no rule matched.

        Raises:
            SigmaEvaluationError: Rule compilation or evaluation failed
                (malformed rule YAML or evaluator engine error).
        """
        log_ctx: dict = {
            "event_id": str(event.event_id),
            "log_source": event.log_source,
            "event_type": event.event_type,
        }
        logger.debug("Processing event through detection pipeline.", extra=log_ctx)

        rules = await self._get_rules()
        if not rules:
            logger.debug("No enabled Sigma rules found; skipping evaluation.", extra=log_ctx)
            return []

        event_dict = event.model_dump(mode="json")
        matches: list[Alert] = []

        for cached_rule in rules:
            alert = await self._evaluate_rule(cached_rule, event, event_dict)
            if alert is not None:
                correlation_engine = getattr(self, "_correlation_engine", None)
                if correlation_engine is not None:
                    incident = await correlation_engine.correlate(alert)
                    if incident is not None:
                        alert = alert.model_copy(update={"incident_id": incident.incident_id})
                matches.append(alert)

        logger.info(
            "Detection pipeline evaluation complete.",
            extra={
                **log_ctx,
                "rules_evaluated": len(rules),
                "rules_matched": len(matches),
            },
        )
        return matches

    def invalidate_rule_cache(self) -> None:
        """Force the rule cache to reload on the next ``process_event`` call.

        Called by the rule-management API endpoint after a rule is created,
        updated, or disabled so that the pipeline picks up changes without
        waiting for the TTL to expire.
        """
        self._cache.invalidate()
        logger.info("Sigma rule cache invalidated by explicit request.")

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _get_rules(self) -> list[_CachedRule]:
        """Return compiled rules from cache, refreshing if stale.

        Uses an asyncio lock to prevent concurrent database fetches when
        multiple requests arrive simultaneously with a stale cache.

        Returns:
            The current list of compiled ``_CachedRule`` instances.

        Raises:
            SigmaEvaluationError: The database fetch or rule compilation
                failed.
        """
        if not self._cache.is_stale():
            return self._cache.rules

        async with self._cache_lock:
            # Double-check after acquiring lock — another coroutine may have
            # refreshed the cache while we were waiting.
            if not self._cache.is_stale():
                return self._cache.rules

            logger.info("Sigma rule cache is stale; reloading from database.")
            fresh_rules = await self._load_rules_from_db()
            self._cache.populate(fresh_rules)
            logger.info(
                "Sigma rule cache refreshed.",
                extra={"rule_count": len(fresh_rules)},
            )
            return self._cache.rules

    async def _load_rules_from_db(self) -> list[_CachedRule]:
        """Fetch all enabled Sigma rules from the database and compile them.

        Returns:
            A list of ``_CachedRule`` instances with compiled match functions.

        Raises:
            SigmaEvaluationError: Database fetch or rule compilation failed.
        """
        try:
            async with get_db_session() as session:
                result = await session.execute(
                    select(SigmaRuleORM).where(SigmaRuleORM.enabled.is_(True))
                )
                orm_rows = result.scalars().all()
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to load Sigma rules from database.",
                extra={"error": str(exc)},
                exc_info=True,
            )
            raise SigmaEvaluationError(
                message=f"Could not load Sigma rules from database: {exc}",
                event_id=UUID(int=0),  # No specific event at cache-load time.
                cause=exc,
            ) from exc

        compiled: list[_CachedRule] = []
        for row in orm_rows:
            try:
                compiled_rule = self._evaluator.compile(row.rule_yaml)
            except SigmaEvaluatorError as exc:
                # Log the malformed rule and skip it rather than halting the
                # entire pipeline.  A single bad rule must never block
                # evaluation of all other rules.
                logger.error(
                    "Failed to compile Sigma rule; skipping.",
                    extra={
                        "rule_id": str(row.rule_id),
                        "rule_name": row.name,
                        "error": str(exc),
                    },
                    exc_info=True,
                )
                continue

            mitre_ids = _extract_mitre_technique_ids(row.tags or [])
            compiled.append(
                _CachedRule(
                    rule_id=row.rule_id,
                    rule_name=row.name,
                    rule_title=row.title,
                    rule_severity=Severity(row.severity),
                    tags=row.tags or [],
                    rule_version=row.version or "1.0.0",
                    mitre_technique_ids=mitre_ids,
                    compiled=compiled_rule,
                    raw_yaml=row.rule_yaml,
                )
            )

        logger.debug(
            "Sigma rules compiled.",
            extra={
                "total_in_db": len(orm_rows),
                "successfully_compiled": len(compiled),
                "skipped_malformed": len(orm_rows) - len(compiled),
            },
        )
        return compiled

    async def _evaluate_rule(
        self,
        cached_rule: _CachedRule,
        event: Event,
        event_dict: dict,
    ) -> Alert | None:
        """Evaluate a single compiled rule against an Event.

        Args:
            cached_rule: The compiled rule to evaluate.
            event: The original ``Event`` instance (used by
                ``AlertService.create_alert``).
            event_dict: ``event.model_dump(mode="json")`` — passed to the
                compiled match function to avoid re-serialising for every rule.

        Returns:
            An ``Alert`` if the rule matched, ``None`` otherwise.

        Raises:
            SigmaEvaluationError: The evaluator raised an unexpected error
                for this rule.  Propagates to ``process_event``.
        """
        try:
            matched = self._evaluator.match(cached_rule.compiled, event_dict)
        except SigmaEvaluatorError as exc:
            logger.error(
                "Sigma evaluator error on rule.",
                extra={
                    "rule_id": str(cached_rule.rule_id),
                    "rule_name": cached_rule.rule_name,
                    "event_id": str(event.event_id),
                    "error": str(exc),
                },
                exc_info=True,
            )
            raise SigmaEvaluationError(
                message=(
                    f"Rule '{cached_rule.rule_name}' ({cached_rule.rule_id}) "
                    f"failed evaluation for event {event.event_id}: {exc}"
                ),
                event_id=event.event_id,
                rule_id=cached_rule.rule_id,
                cause=exc,
            ) from exc

        if not matched:
            return None

        logger.debug(
            "Sigma rule matched event.",
            extra={
                "rule_id": str(cached_rule.rule_id),
                "rule_name": cached_rule.rule_name,
                "event_id": str(event.event_id),
            },
        )

        rule_match = SigmaRuleMatch(
            rule_id=cached_rule.rule_id,
            rule_name=cached_rule.rule_name,
            rule_title=cached_rule.rule_title,
            rule_severity=cached_rule.rule_severity,
            tags=cached_rule.tags,
            matched_fields=_extract_matched_fields(cached_rule.compiled, event_dict),
            rule_version=cached_rule.rule_version,
            mitre_technique_ids=cached_rule.mitre_technique_ids,
        )

        return await self._alert_service.create_alert(
            match=rule_match,
            event=event,
        )


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------


def _extract_mitre_technique_ids(tags: list[str]) -> list[str]:
    """Extract ATT&CK technique IDs from Sigma rule tags.

    Sigma tags referencing ATT&CK techniques follow the convention
    ``attack.tNNNN`` or ``attack.tNNNN.NNN`` (case-insensitive).
    This function normalises them to the canonical ``T1234`` or
    ``T1234.001`` form.

    Args:
        tags: Raw Sigma rule tags list.

    Returns:
        Deduplicated list of upper-cased ATT&CK technique IDs.
    """
    seen: set[str] = set()
    result: list[str] = []
    for tag in tags:
        lower = tag.lower().strip()
        if lower.startswith("attack.t"):
            # Strip the "attack." prefix and upper-case the remainder.
            technique = tag[len("attack."):].upper()
            if technique not in seen:
                seen.add(technique)
                result.append(technique)
    return result


def _extract_matched_fields(
    compiled_rule: object,
    event_dict: dict,
) -> dict[str, str | int | float | bool | None]:
    """Extract the specific field values from the event that matched the rule.

    Delegates to the compiled rule's ``matched_fields`` attribute if
    ``SigmaEvaluator`` populates it after a match; falls back to an empty
    dict if the evaluator does not provide field-level match detail.

    Args:
        compiled_rule: The compiled rule object returned by
            ``SigmaEvaluator.compile``.
        event_dict: The serialised event dictionary.

    Returns:
        A mapping of Sigma field names to the matched event values.
    """
    if hasattr(compiled_rule, "last_matched_fields"):
        raw: dict = compiled_rule.last_matched_fields or {}
        return {
            k: v
            for k, v in raw.items()
            if isinstance(v, (str, int, float, bool, type(None)))
        }
    return {}
