"""
detection/rules/sigma_engine.py

PySigma-backed Sigma rule evaluation engine. Evaluates Canonical Events against
loaded SigmaRuleDefinition objects and returns structured SigmaRuleMatch results.

Responsibilities:
- Convert Canonical Events to a flat field map suitable for PySigma evaluation.
- Evaluate one event against one rule, or one event against all active rules.
- Extract matched rule_id, rule_name, severity, mitre_techniques, and matched fields.
- Raise SigmaEvaluationError on hard engine failures.
- Continue processing remaining rules when a single rule fails (resilient fan-out).

PySigma API notes (core pySigma package, no backend packages required):
- SigmaRule.from_yaml(yaml_str) parses a single rule from its stored YAML text.
- SigmaRule.detection is a SigmaDetection whose .parsed_condition list contains
  SigmaCondition objects after parsing.
- SigmaCondition nodes (ConditionAND, ConditionOR, ConditionNOT,
  ConditionFieldEqualsValueExpression, ConditionValueExpression) live in
  sigma.conditions and are traversed via _walk_expression.
- SigmaRule.level is a SigmaLevel enum (or None); .name gives the string label.
- SigmaRule.tags is a list of SigmaRuleTag; str(tag) gives "attack.t1059.001".
- No backend package is imported — evaluation is pure expression-tree walking
  against the flat event field map.
"""

from __future__ import annotations

import logging
import re
import yaml
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
    SigmaCondition,
)
from sigma.exceptions import SigmaError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.types import SigmaRegex, SigmaString

from schemas.enums import Severity
from schemas.event import Event
from detection.rules.sigma_loader import SigmaRuleDefinition

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SigmaRuleMatch:
    """Structured result produced when a Sigma rule matches a Canonical Event.

    Attributes:
        rule_id: Stable UUID identifying the matched rule (from SigmaRuleDefinition).
        rule_name: Human-readable rule title (from SigmaRuleDefinition.rule_name).
        severity: Normalised severity level derived from the rule's Sigma level field.
        mitre_techniques: Deduplicated list of MITRE ATT&CK technique IDs (e.g.
            "T1059.001") extracted from rule tags in the ``attack.t<id>`` namespace.
        matched_fields: Mapping of event field name → matched value for every field
            referenced by the rule's detection conditions. Supports analyst triage
            and alert enrichment downstream.
        event_id: UUID of the Canonical Event that triggered this match.
        matched_at: UTC timestamp when the match was produced.
    """

    rule_id: UUID
    rule_name: str
    severity: Severity
    mitre_techniques: list[str]
    matched_fields: dict[str, Any]
    event_id: UUID
    matched_at: datetime


# ---------------------------------------------------------------------------
# Typed exception
# ---------------------------------------------------------------------------


class SigmaEvaluationError(Exception):
    """Raised when the Sigma evaluation engine encounters a non-recoverable error.

    Per the error hierarchy in ARCHITECTURE.md this is a direct child of
    GadielError. It carries enough structured context for DetectionPipeline
    (and ultimately Anshika's API layer) to produce an appropriate response
    without inspecting this layer's internals.

    Attributes:
        reason: Human-readable description of the failure.
        event_id: UUID of the event being evaluated when the failure occurred.
        rule_id: UUID of the rule that caused the failure, or None when the
            failure is not attributable to a specific rule (e.g. all rules
            failed in evaluate_all).
    """

    def __init__(
        self,
        reason: str,
        *,
        event_id: UUID,
        rule_id: UUID | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.event_id = event_id
        self.rule_id = rule_id

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"SigmaEvaluationError(reason={self.reason!r}, "
            f"event_id={self.event_id}, rule_id={self.rule_id})"
        )


# ---------------------------------------------------------------------------
# Severity mapping
# ---------------------------------------------------------------------------

# Sigma level field values (lowercase strings) → internal Severity enum.
# Severity enum in schemas/enums.py uses INFORMATIONAL (not INFO) to match
# the Sigma specification's "informational" level keyword and avoid collision
# with the logging.INFO constant name.
_SIGMA_LEVEL_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFORMATIONAL,
}

_DEFAULT_SEVERITY = Severity.MEDIUM


def _map_severity(sigma_level: str | None) -> Severity:
    """Translate a Sigma rule level string to the internal Severity enum.

    Args:
        sigma_level: The ``level`` field from a Sigma rule (may be None if the
            rule omits the field, which is legal in the Sigma spec).

    Returns:
        Mapped Severity value; falls back to MEDIUM for unknown or absent levels.
    """
    if sigma_level is None:
        return _DEFAULT_SEVERITY
    return _SIGMA_LEVEL_MAP.get(sigma_level.lower(), _DEFAULT_SEVERITY)


# ---------------------------------------------------------------------------
# MITRE technique extraction
# ---------------------------------------------------------------------------

# Sigma tags MITRE references as "attack.t1059.001" (lowercase, dot-separated).
# We accept both sub-technique (T1059.001) and base technique (T1059) forms and
# normalise to the canonical uppercase representation.
_ATTACK_TECHNIQUE_RE = re.compile(
    r"^attack\.(t\d{4}(?:\.\d{3})?)$",
    re.IGNORECASE,
)


def _extract_mitre_techniques(tags: list[str]) -> list[str]:
    """Extract and normalise MITRE ATT&CK technique IDs from Sigma rule tags.

    Tactic-level tags (e.g. "attack.discovery", "attack.execution") contain no
    technique number and are silently skipped — they carry no actionable
    technique ID for enrichment or MITRE mapping purposes.

    Args:
        tags: Raw tag strings from the Sigma rule (e.g.
            ``["attack.t1059.001", "attack.execution", "attack.t1078"]``).

    Returns:
        Deduplicated list of normalised technique IDs in declaration order
        (e.g. ``["T1059.001", "T1078"]``).
    """
    techniques: list[str] = []
    seen: set[str] = set()
    for tag in tags:
        match = _ATTACK_TECHNIQUE_RE.match(tag)
        if match:
            technique = match.group(1).upper()
            if technique not in seen:
                seen.add(technique)
                techniques.append(technique)
    return techniques


# ---------------------------------------------------------------------------
# Event → flat field map
# ---------------------------------------------------------------------------


def _flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    """Recursively flatten a nested dict into dot-separated key paths.

    Args:
        obj: A dict, list, or scalar value to flatten.
        prefix: Accumulator for the current dot-path prefix.

    Returns:
        Flat dict mapping dot-separated key paths to scalar leaf values.
        List indices are embedded as numeric path components.
    """
    result: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            child_key = f"{prefix}.{k}" if prefix else k
            result.update(_flatten(v, child_key))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            child_key = f"{prefix}.{i}" if prefix else str(i)
            result.update(_flatten(v, child_key))
    else:
        if prefix:
            result[prefix] = obj
    return result


def _event_to_field_map(event: Event) -> dict[str, Any]:
    """Convert a Canonical Event into a flat field map for Sigma condition evaluation.

    The Canonical Event is a nested Pydantic model; Sigma rule conditions
    reference flat field names (e.g. ``CommandLine``, ``Image``, ``src_ip``).

    Strategy:
    - Serialise the Event via ``model_dump`` and recursively flatten all nested
      structures into dot-separated keys (e.g. ``process.name``).
    - Hoist scalar fields from the ``raw_log`` dict directly to the top level
      so that vendor-specific field names referenced in bundled rules (e.g.
      Windows Sysmon's ``EventID``, ``Image``, ``CommandLine``) resolve without
      a dot prefix.  Top-level keys win over hoisted ones (``setdefault``).

    Args:
        event: A validated Canonical Event.

    Returns:
        Flat ``str → Any`` dict used by the condition evaluation tree walker.
    """
    data = event.model_dump(mode="python")
    field_map = _flatten(data)

    # Hoist raw_log scalar fields to the top level for vendor field name resolution.
    raw_log = data.get("raw_log") or {}
    if isinstance(raw_log, dict):
        for k, v in raw_log.items():
            if not isinstance(v, (dict, list)):
                field_map.setdefault(k, v)

    return field_map


# ---------------------------------------------------------------------------
# Matched-field extraction
# ---------------------------------------------------------------------------


def _extract_matched_fields(
    detection_dict: dict[str, Any],
    field_map: dict[str, Any],
) -> dict[str, Any]:
    """Collect the event field values referenced by a rule's detection conditions.

    Parses the raw detection dict (from YAML) to discover every field name used
    in detection items, then retrieves their values from the event field map.

    Args:
        detection_dict: The parsed YAML ``detection`` block as a plain dict
            (excluding the ``condition`` key).  This is obtained by parsing
            ``rule_def.rule_yaml`` via PyYAML before PySigma processing.
        field_map: Flat event field map produced by ``_event_to_field_map``.

    Returns:
        Dict of field_name → event value for every condition field that had a
        value present in the event.  Fields in the rule but absent from the
        event are omitted.
    """
    referenced: set[str] = set()

    for key, value in detection_dict.items():
        if key == "condition":
            continue
        if isinstance(value, dict):
            for field_name in value:
                # Strip pipe-modifiers: "CommandLine|contains|all" → "CommandLine"
                clean = field_name.split("|")[0].strip()
                if clean:
                    referenced.add(clean)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    for field_name in item:
                        clean = field_name.split("|")[0].strip()
                        if clean:
                            referenced.add(clean)

    matched: dict[str, Any] = {}
    for fname in referenced:
        if fname in field_map:
            matched[fname] = field_map[fname]
        else:
            # Fall back to raw_log-prefixed variant.
            prefixed = f"raw_log.{fname}"
            if prefixed in field_map:
                matched[fname] = field_map[prefixed]

    return matched


# ---------------------------------------------------------------------------
# Core engine
# ---------------------------------------------------------------------------


class SigmaEngine:
    """PySigma-backed Sigma rule evaluation engine.

    Evaluates Canonical Events against ``SigmaRuleDefinition`` objects loaded by
    ``SigmaLoader``.  Two evaluation modes are supported:

    - ``evaluate_one``: evaluate a single event against a single rule.
    - ``evaluate_all``: evaluate a single event against every supplied rule,
      continuing past per-rule failures rather than aborting the whole batch.

    The engine never imports or instantiates a pySigma backend.  Rule YAML is
    parsed via ``SigmaRule.from_yaml`` and conditions are evaluated by walking
    the ``ConditionAND``/``ConditionOR``/``ConditionNOT`` expression tree
    produced by pySigma's condition parser directly against the event field map.

    Args:
        pipeline: Optional ``ProcessingPipeline`` applied to each ``SigmaRule``
            after parsing (e.g. a Sysmon field-mapping pipeline).  When omitted
            an empty (identity) pipeline is used and no field remapping occurs.

    Example::

        loader = SigmaLoader()
        rules = loader.load_all()          # list[SigmaRuleDefinition]
        engine = SigmaEngine()

        # Single-rule check (used in unit tests and targeted evaluation):
        match = await engine.evaluate_one(event, rules[0])

        # Full fan-out (used by DetectionPipeline.process_event):
        matches = await engine.evaluate_all(event, rules)
    """

    def __init__(self, pipeline: ProcessingPipeline | None = None) -> None:
        self._pipeline: ProcessingPipeline = pipeline or ProcessingPipeline()

    # ------------------------------------------------------------------
    # Public interface (consumed by DetectionPipeline)
    # ------------------------------------------------------------------

    async def evaluate_one(
        self,
        event: Event,
        rule_def: SigmaRuleDefinition,
    ) -> SigmaRuleMatch | None:
        """Evaluate one Canonical Event against one Sigma rule.

        Args:
            event: A validated Canonical Event.
            rule_def: The ``SigmaRuleDefinition`` to evaluate against.

        Returns:
            ``SigmaRuleMatch`` if the event satisfies the rule condition,
            ``None`` if it does not match.

        Raises:
            SigmaEvaluationError: The rule YAML could not be parsed by pySigma,
                or the condition expression tree evaluation raised an unexpected
                error.
        """
        return self._evaluate_rule(event, rule_def)

    async def evaluate_all(
        self,
        event: Event,
        rules: list[SigmaRuleDefinition],
    ) -> list[SigmaRuleMatch]:
        """Evaluate one Canonical Event against all provided Sigma rules.

        Each rule is evaluated independently.  A per-rule failure is logged at
        ERROR level and the engine continues to the next rule — only an
        engine-wide failure (every rule errored) raises ``SigmaEvaluationError``.

        Args:
            event: A validated Canonical Event.
            rules: ``SigmaRuleDefinition`` objects to evaluate against; typically
                the full set of enabled rules from ``SigmaLoader``.

        Returns:
            List of ``SigmaRuleMatch`` for every rule that matched.  An empty
            list is a normal, non-error result (no rules fired).

        Raises:
            SigmaEvaluationError: Every rule in ``rules`` failed to evaluate
                (engine-wide failure, no partial results available).
        """
        if not rules:
            logger.debug(
                "evaluate_all called with empty rule set",
                extra={"event_id": str(event.event_id)},
            )
            return []

        matches: list[SigmaRuleMatch] = []
        error_count = 0

        for rule_def in rules:
            try:
                result = self._evaluate_rule(event, rule_def)
                if result is not None:
                    matches.append(result)
                    logger.info(
                        "Sigma rule matched",
                        extra={
                            "event_id": str(event.event_id),
                            "rule_id": str(rule_def.rule_id),
                            "rule_name": rule_def.rule_name,
                            "severity": result.severity.value,
                            "mitre_techniques": result.mitre_techniques,
                        },
                    )
            except SigmaEvaluationError as exc:
                error_count += 1
                logger.error(
                    "Sigma rule evaluation failed — skipping rule",
                    extra={
                        "event_id": str(event.event_id),
                        "rule_id": str(rule_def.rule_id),
                        "rule_name": rule_def.rule_name,
                        "reason": exc.reason,
                    },
                )

        successfully_evaluated = len(rules) - error_count
        logger.debug(
            "evaluate_all complete",
            extra={
                "event_id": str(event.event_id),
                "rules_total": len(rules),
                "rules_evaluated": successfully_evaluated,
                "rules_errored": error_count,
                "matches": len(matches),
            },
        )

        if error_count > 0 and successfully_evaluated == 0:
            raise SigmaEvaluationError(
                f"All {len(rules)} rule(s) failed evaluation — engine-wide failure.",
                event_id=event.event_id,
            )

        return matches

    # ------------------------------------------------------------------
    # Internal evaluation
    # ------------------------------------------------------------------

    def _evaluate_rule(
        self,
        event: Event,
        rule_def: SigmaRuleDefinition,
    ) -> SigmaRuleMatch | None:
        """Parse and evaluate one SigmaRuleDefinition against one event.

        Args:
            event: Validated Canonical Event.
            rule_def: Rule definition whose ``rule_yaml`` field holds the raw YAML.

        Returns:
            ``SigmaRuleMatch`` on match, ``None`` on no match.

        Raises:
            SigmaEvaluationError: Parse error or condition evaluation failure.
        """
        sigma_rule = self._parse_sigma_rule(rule_def, event.event_id)
        field_map = _event_to_field_map(event)

        try:
            matched = self._match_conditions(sigma_rule, field_map)
        except Exception as exc:
            raise SigmaEvaluationError(
                f"Condition evaluation failed: {exc}",
                event_id=event.event_id,
                rule_id=rule_def.rule_id,
            ) from exc

        if not matched:
            return None

        # Extract severity from pySigma's SigmaLevel enum (.name gives the
        # capitalised string: "Critical", "High", etc.).
        level_str: str | None = (
            sigma_rule.level.name.lower() if sigma_rule.level is not None else None
        )
        severity = _map_severity(level_str)

        # Tags are SigmaRuleTag objects; str() gives "attack.t1059.001".
        tags = [str(t) for t in (sigma_rule.tags or [])]
        mitre_techniques = _extract_mitre_techniques(tags)

        # Parse detection dict from raw YAML for matched-field extraction.
        # We re-parse here (cheap, already validated) rather than storing an
        # intermediate dict, keeping _parse_sigma_rule's responsibility narrow.
        try:
            raw = yaml.safe_load(rule_def.rule_yaml) or {}
            detection_dict: dict[str, Any] = raw.get("detection", {})
        except yaml.YAMLError:
            detection_dict = {}

        matched_fields = _extract_matched_fields(detection_dict, field_map)

        return SigmaRuleMatch(
            rule_id=rule_def.rule_id,
            rule_name=rule_def.rule_name,
            severity=severity,
            mitre_techniques=mitre_techniques,
            matched_fields=matched_fields,
            event_id=event.event_id,
            matched_at=datetime.utcnow(),
        )

    # ------------------------------------------------------------------
    # PySigma rule parsing
    # ------------------------------------------------------------------

    def _parse_sigma_rule(
        self,
        rule_def: SigmaRuleDefinition,
        event_id: UUID,
    ) -> SigmaRule:
        """Parse a SigmaRuleDefinition's YAML into a pySigma SigmaRule object.

        Uses ``SigmaRule.from_yaml`` which is the correct core-pySigma API for
        single-rule parsing from a stored YAML string.  After parsing the
        optional ``ProcessingPipeline`` is applied (field remapping, value
        transformations, etc.).

        The ``event_id`` parameter is threaded in so that any parse-time
        ``SigmaEvaluationError`` is correctly attributed to the triggering event
        without relying on a placeholder UUID.

        Args:
            rule_def: Rule definition; ``rule_def.rule_yaml`` is the raw YAML text
                stored when the rule was loaded by ``SigmaLoader``.
            event_id: UUID of the event being evaluated — included in any
                exception raised during parsing.

        Returns:
            Parsed and pipeline-processed ``SigmaRule``.

        Raises:
            SigmaEvaluationError: pySigma rejected the YAML or the pipeline
                transformation failed.
        """
        try:
            sigma_rule: SigmaRule = SigmaRule.from_yaml(rule_def.rule_yaml)
        except (SigmaError, Exception) as exc:
            raise SigmaEvaluationError(
                f"Failed to parse Sigma rule YAML: {exc}",
                event_id=event_id,
                rule_id=rule_def.rule_id,
            ) from exc

        if self._pipeline.items:
            try:
                self._pipeline.apply(sigma_rule)
            except (SigmaError, Exception) as exc:
                raise SigmaEvaluationError(
                    f"Processing pipeline failed on rule: {exc}",
                    event_id=event_id,
                    rule_id=rule_def.rule_id,
                ) from exc

        return sigma_rule

    # ------------------------------------------------------------------
    # Condition matching
    # ------------------------------------------------------------------

    def _match_conditions(
        self,
        sigma_rule: SigmaRule,
        field_map: dict[str, Any],
    ) -> bool:
        """Evaluate all top-level conditions in a SigmaRule against the field map.

        A Sigma rule's ``detection.condition`` field may contain multiple
        condition expressions.  Each is parsed by pySigma into a ``SigmaCondition``
        object in ``detection.parsed_condition``.  Per the Sigma spec, multiple
        top-level condition expressions are OR-joined — the rule fires if any
        one of them evaluates to True.

        Args:
            sigma_rule: Parsed pySigma ``SigmaRule`` with populated detection.
            field_map: Flat event field dict from ``_event_to_field_map``.

        Returns:
            ``True`` if the event satisfies at least one condition; ``False``
            otherwise.
        """
        parsed_conditions: list[SigmaCondition] = (
            sigma_rule.detection.parsed_condition
        )

        if not parsed_conditions:
            logger.warning(
                "Sigma rule has no parsed conditions — treating as non-match",
                extra={"rule_title": sigma_rule.title},
            )
            return False

        # Each SigmaCondition.expression is the resolved AST root.
        for condition in parsed_conditions:
            try:
                expr = condition.expression
            except AttributeError:
                # Older pySigma versions may not expose .expression; fall back to
                # evaluating the condition object directly.
                expr = condition

            if self._walk_expression(expr, field_map):
                return True

        return False

    def _walk_expression(
        self,
        node: Any,
        field_map: dict[str, Any],
    ) -> bool:
        """Recursively evaluate a pySigma condition expression tree node.

        pySigma condition nodes (``sigma.conditions``) form a tree of:
        - ``ConditionAND``: iterable; all children must be True.
        - ``ConditionOR``:  iterable; any child must be True.
        - ``ConditionNOT``: iterable with one child; result is negated.
        - ``ConditionFieldEqualsValueExpression``: leaf; field/value pair.
        - ``ConditionValueExpression``: keyword leaf; value matched against all
          event fields.

        Args:
            node: A pySigma condition expression node.
            field_map: Flat event field dict.

        Returns:
            Boolean evaluation result for this subtree.
        """
        if isinstance(node, ConditionAND):
            return all(self._walk_expression(child, field_map) for child in node)

        if isinstance(node, ConditionOR):
            return any(self._walk_expression(child, field_map) for child in node)

        if isinstance(node, ConditionNOT):
            children = list(node)
            if not children:
                return True
            return not self._walk_expression(children[0], field_map)

        if isinstance(node, ConditionFieldEqualsValueExpression):
            return self._match_field_value(node.field, node.value, field_map)

        if isinstance(node, ConditionValueExpression):
            # Keyword detection: value must match any event field.
            return self._match_keyword_value(node.value, field_map)

        # SigmaCondition itself (when .expression is unavailable) — iterate its
        # internal expression if accessible.
        if isinstance(node, SigmaCondition):
            if hasattr(node, "expression"):
                return self._walk_expression(node.expression, field_map)
            # Last resort: treat as AND over any iterable children.
            try:
                children = list(node)
                return all(self._walk_expression(c, field_map) for c in children)
            except TypeError:
                pass

        # Generic fallback for any future pySigma node types: if it is iterable,
        # treat as AND; if it has an ``expression`` attribute, recurse into it.
        if hasattr(node, "expression"):
            return self._walk_expression(node.expression, field_map)

        try:
            children = list(node)
            if children:
                return all(self._walk_expression(c, field_map) for c in children)
        except TypeError:
            pass

        logger.debug(
            "Unhandled Sigma condition node type — treating as non-match",
            extra={"node_type": type(node).__name__},
        )
        return False

    # ------------------------------------------------------------------
    # Value matching helpers
    # ------------------------------------------------------------------

    def _match_field_value(
        self,
        field_name: str,
        sigma_value: Any,
        field_map: dict[str, Any],
    ) -> bool:
        """Match a single ConditionFieldEqualsValueExpression against the event.

        Resolves the event field value (trying direct key then raw_log-prefixed
        variant), then delegates to ``_compare_sigma_value``.

        Args:
            field_name: The Sigma field name (post-pipeline, may have been remapped).
            sigma_value: A pySigma typed value (``SigmaString``, ``SigmaRegex``, etc.).
            field_map: Flat event field dict.

        Returns:
            ``True`` if the event field value satisfies the Sigma value expression.
        """
        event_value = field_map.get(field_name)
        if event_value is None:
            event_value = field_map.get(f"raw_log.{field_name}")
        if event_value is None:
            return False

        return self._compare_sigma_value(str(event_value), sigma_value)

    def _match_keyword_value(
        self,
        sigma_value: Any,
        field_map: dict[str, Any],
    ) -> bool:
        """Match a keyword (field-less) value against all event field values.

        Keyword detection items in Sigma have no associated field name; the value
        is tested against every field in the event.

        Args:
            sigma_value: pySigma typed value to match.
            field_map: Flat event field dict.

        Returns:
            ``True`` if any event field value satisfies the Sigma value expression.
        """
        for ev in field_map.values():
            if ev is not None and self._compare_sigma_value(str(ev), sigma_value):
                return True
        return False

    @staticmethod
    def _compare_sigma_value(event_value: str, sigma_value: Any) -> bool:
        """Compare an event field string value against a pySigma typed value.

        Handles the three pySigma value types relevant to condition evaluation:
        - ``SigmaRegex``: full regex search (case-insensitive).
        - ``SigmaString`` with wildcards: converted to a ``re.fullmatch`` pattern.
        - ``SigmaString`` (plain): case-insensitive equality.

        ``SigmaString.__eq__`` supports wildcard matching internally but the
        conversion to a regex pattern is explicit here so behaviour is
        transparent and testable without a live pySigma runtime.

        Args:
            event_value: String representation of the event field value.
            sigma_value: pySigma typed value from a condition expression node.

        Returns:
            ``True`` if the values match.
        """
        if isinstance(sigma_value, SigmaRegex):
            try:
                return bool(re.search(str(sigma_value), event_value, re.IGNORECASE))
            except re.error:
                return False

        if isinstance(sigma_value, SigmaString):
            value_str = str(sigma_value)
            if "*" in value_str or "?" in value_str:
                # Wildcard: * → .*, ? → .
                pattern = re.escape(value_str).replace(r"\*", ".*").replace(r"\?", ".")
                try:
                    return bool(re.fullmatch(pattern, event_value, re.IGNORECASE))
                except re.error:
                    return False
            # Plain equality (case-insensitive, consistent with Sigma spec).
            return event_value.lower() == value_str.lower()

        # Fallback for any other pySigma value type: string equality.
        return event_value.lower() == str(sigma_value).lower()