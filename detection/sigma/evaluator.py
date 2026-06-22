"""
detection/sigma/evaluator.py

``SigmaEvaluator`` compiles Sigma rule YAML into an executable match
function and evaluates it against a serialised event dict.

This module wraps pySigma internals behind a stable interface so that
``DetectionPipeline`` never imports pySigma directly.  If the underlying
Sigma library changes API, only this file needs updating.

Design note — why not SQLiteBackend
--------------------------------------
``pySigma-backend-sqlite`` (``sqliteBackend``) converts Sigma rules to SQL
``LIKE``-based ``SELECT`` strings for use against a SQLite database.  It does
not produce an in-memory predicate and cannot evaluate a single event dict.
It is therefore unused in this module.  The ``pySigma-backend-sqlite`` package
is still listed in ``requirements.txt`` for future SQLite-based rule testing
utilities; it plays no part in runtime event evaluation.

In-memory evaluation strategy
-------------------------------
pySigma is fundamentally a frontend/conversion library: it parses Sigma YAML
into a typed condition AST and converts that AST into backend query languages.
For in-memory evaluation of a single event at a time, this module walks the
parsed condition AST (``rule.detection.parsed_condition[i].parsed``) directly,
applying boolean semantics for composite nodes (``ConditionAND``,
``ConditionOR``, ``ConditionNOT``) and field/value comparison for leaf nodes
(``ConditionFieldEqualsValueExpression``, ``ConditionValueExpression``).

Value matching uses ``SigmaString.to_regex().regexp`` exclusively.  pySigma
normalises all value modifiers (``contains``, ``startswith``, ``endswith``,
bare wildcards) into the same ``SigmaString`` wildcard representation
regardless of which YAML modifier produced them, so this single code path
handles all modifier variants correctly.

String matching is case-insensitive per the Sigma specification.

Field resolution
-----------------
Detection fields are resolved against the Canonical Event Schema field names
from ``event_schema.json`` (top-level attributes of the ``Event`` pydantic
model).  Fields not found at the top level are looked up in ``event.metadata``
before being treated as absent.  Field-less (keyword) detection items match
against ``raw_message``.

Verified against:
    pySigma 1.3.3 (current installed version per requirements.txt).

Error contract:
    ``SigmaEvaluatorError`` — rule compilation or evaluation failure.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionIdentifier,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.types import SigmaBool, SigmaNumber, SigmaString

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Top-level Canonical Event Schema fields (event_schema.json).
# Any Sigma detection field not in this set is looked up in event["metadata"].
_EVENT_TOP_LEVEL_FIELDS: frozenset[str] = frozenset(
    {
        "event_id",
        "timestamp",
        "source",
        "event_type",
        "action",
        "severity",
        "user",
        "source_ip",
        "destination_ip",
        "hostname",
        "device",
        "process_name",
        "file_name",
        "url",
        "domain",
        "status",
        "raw_message",
        "mitre_technique",
        "risk_score",
    }
)

# Field used for field-less (keyword) detection items.
_KEYWORD_FIELD = "raw_message"


# ---------------------------------------------------------------------------
# Typed exception
# ---------------------------------------------------------------------------


class SigmaEvaluatorError(Exception):
    """Raised when Sigma rule compilation or evaluation fails.

    Attributes:
        rule_yaml: The raw YAML string that caused the failure; ``None``
            for evaluation-time errors after successful compilation.
        cause: The underlying exception.
    """

    def __init__(
        self,
        message: str,
        cause: Exception,
        rule_yaml: str | None = None,
    ) -> None:
        super().__init__(message)
        self.rule_yaml = rule_yaml
        self.cause = cause


# ---------------------------------------------------------------------------
# Compiled rule container
# ---------------------------------------------------------------------------


@dataclass
class CompiledRule:
    """A compiled, executable Sigma rule.

    Attributes:
        sigma_rule: The parsed ``SigmaRule`` object from pySigma.
        conditions: Pre-extracted list of ``_ParsedCondition`` objects, one
            per ``detection.parsed_condition`` entry.  A rule matches an event
            if ANY of its conditions evaluates to True (Sigma spec).
        last_matched_fields: Populated after each positive ``match()`` call
            with the event field name → value pairs that satisfied the rule.
            Used by ``DetectionPipeline`` to record matched fields on the Alert.
    """

    sigma_rule: SigmaRule
    conditions: list[Any]
    last_matched_fields: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Internal value matching
# ---------------------------------------------------------------------------


_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "source": ("log_source",),
    "status": ("outcome",),
    "hostname": ("host",),
    "source_ip": ("network.source_ip", "host_ip"),
    "destination_ip": ("network.destination_ip",),
    "domain": ("network.domain",),
    "url": ("network.url",),
    "process_name": ("process.name",),
    "file_name": ("file.name",),
    "user": ("user.username",),
    "risk_score": ("extra.risk_score",),
    "mitre_technique": ("extra.mitre_technique",),
}


def _lookup_path(payload: dict[str, Any], path: str) -> Any:
    current: Any = payload
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
        if current is None:
            return None
    return current


def _get_field(event_dict: dict[str, Any], field_name: str) -> Any:
    """Resolve a Sigma detection field name against a flat event dict.

    Checks top-level Canonical Event Schema keys first, then falls back to
    ``event_dict["metadata"]`` for non-standard fields preserved by the
    normalization layer.

    Args:
        event_dict: ``event.model_dump(mode="json")`` — the serialised event.
        field_name: The Sigma detection field name (modifiers already stripped
            by pySigma before the field name reaches us).

    Returns:
        The field value, or ``None`` if absent at both levels.
    """
    alias_paths = _FIELD_ALIASES.get(field_name, ())
    for alias_path in alias_paths:
        value = _lookup_path(event_dict, alias_path)
        if value is not None:
            return value

    if field_name in _EVENT_TOP_LEVEL_FIELDS:
        return event_dict.get(field_name)

    extra = event_dict.get("extra")
    if isinstance(extra, dict) and field_name in extra:
        return extra.get(field_name)

    metadata = event_dict.get("metadata")
    if isinstance(metadata, dict) and field_name in metadata:
        return metadata.get(field_name)
    return None


def _match_value(sigma_value: Any, actual: Any) -> bool:
    """Test whether a single pySigma-normalised value matches an event value.

    Handles the three leaf value types pySigma produces after parsing and
    modifier application: ``SigmaString`` (including all wildcard/contains/
    startswith/endswith variants), ``SigmaNumber``, and ``SigmaBool``.

    ``SigmaString`` comparison is case-insensitive and uses full-string regex
    matching via ``to_regex().regexp``.  All modifier variants normalise into
    the same ``SigmaString`` wildcard representation, so a single code path
    handles them all.

    Args:
        sigma_value: A pySigma value object.
        actual: The raw event field value (or ``None`` if field was absent).

    Returns:
        ``True`` if ``actual`` satisfies ``sigma_value``.
    """
    if actual is None:
        return False

    if isinstance(sigma_value, SigmaString):
        pattern = str(sigma_value.to_regex().regexp)
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            logger.warning(
                "Could not compile SigmaString pattern; treating as no-match.",
                extra={"pattern": pattern, "error": str(exc)},
            )
            return False
        return bool(compiled.fullmatch(str(actual)))

    if isinstance(sigma_value, SigmaNumber):
        try:
            return float(actual) == float(sigma_value.to_plain())
        except (TypeError, ValueError):
            return False

    if isinstance(sigma_value, SigmaBool):
        plain = sigma_value.to_plain()
        if isinstance(actual, bool):
            return actual == bool(plain)
        if isinstance(actual, str):
            return actual.strip().lower() == str(plain).lower()
        return False

    logger.warning(
        "Unsupported pySigma value type; treating as no-match.",
        extra={"value_type": type(sigma_value).__name__},
    )
    return False


def _keyword_matches(sigma_value: Any, event_dict: dict[str, Any]) -> bool:
    """Evaluate a field-less (keyword) detection item.

    Keyword items search the closest analog to a "whole record" in the
    Canonical Event Schema: ``raw_message``.  The Sigma spec treats keyword
    items as unanchored substring searches — ``re.search`` rather than
    ``re.fullmatch`` is therefore used here.

    Args:
        sigma_value: A pySigma value object.
        event_dict: The serialised event.

    Returns:
        ``True`` if the keyword matches ``raw_message``.
    """
    raw = event_dict.get(_KEYWORD_FIELD)
    if raw is None:
        return False
    if isinstance(sigma_value, SigmaString):
        pattern = str(sigma_value.to_regex().regexp)
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error:
            return False
        return bool(compiled.search(str(raw)))
    return _match_value(sigma_value, raw)


# ---------------------------------------------------------------------------
# AST evaluator
# ---------------------------------------------------------------------------


def _eval_node(
    node: Any,
    event_dict: dict[str, Any],
    matched_fields: dict[str, Any],
) -> bool:
    """Recursively evaluate a pySigma condition AST node against an event.

    Walks the tree produced by ``rule.detection.parsed_condition[i].parsed``.

    Args:
        node: The current AST node.
        event_dict: The serialised event.
        matched_fields: Mutable dict; successful leaf-node matches write their
            field name and matched value into this dict so callers can report
            which fields contributed to the match.  Short-circuited branches
            (e.g. the unvisited right side of a satisfied OR) do not write.

    Returns:
        ``True`` if this subtree evaluates to True for the given event.

    Raises:
        SigmaEvaluatorError: The AST contains an unsupported node type.
    """
    if isinstance(node, ConditionAND):
        return all(_eval_node(child, event_dict, matched_fields) for child in node.args)

    if isinstance(node, ConditionOR):
        return any(_eval_node(child, event_dict, matched_fields) for child in node.args)

    if isinstance(node, ConditionNOT):
        (child,) = node.args
        return not _eval_node(child, event_dict, matched_fields)

    if isinstance(node, ConditionFieldEqualsValueExpression):
        actual = _get_field(event_dict, node.field)
        matched = _match_value(node.value, actual)
        if matched:
            matched_fields[node.field] = actual
        return matched

    if isinstance(node, ConditionValueExpression):
        matched = _keyword_matches(node.value, event_dict)
        if matched:
            matched_fields[_KEYWORD_FIELD] = event_dict.get(_KEYWORD_FIELD)
        return matched

    if isinstance(node, ConditionIdentifier):
        raise SigmaEvaluatorError(
            message=(
                f"Unresolved ConditionIdentifier "
                f"'{getattr(node, 'identifier', node)}' reached evaluation. "
                "This rule uses a condition construct not supported by this evaluator."
            ),
            cause=NotImplementedError(str(node)),
        )

    raise SigmaEvaluatorError(
        message=f"Unsupported condition AST node type: {type(node).__name__}",
        cause=NotImplementedError(type(node).__name__),
    )


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------


class SigmaEvaluator:
    """Compiles Sigma YAML rules and evaluates them against event dicts.

    Instantiated once per application lifetime (singleton in DI container).
    ``compile`` produces a new ``CompiledRule`` per call with no shared
    mutable state, making it safe for concurrent read access after
    compilation.

    Example::

        evaluator = SigmaEvaluator()
        compiled = evaluator.compile(rule_yaml)
        event_dict = event.model_dump(mode="json")
        if evaluator.match(compiled, event_dict):
            fields = compiled.last_matched_fields
    """

    def compile(self, rule_yaml: str) -> CompiledRule:
        """Parse and compile a Sigma rule YAML string.

        Re-parses the YAML with pySigma's ``SigmaCollection`` (which fully
        resolves all detection group references and condition identifiers
        before the AST is returned) and pre-extracts the parsed condition
        list so evaluation does not re-parse on every event.

        Args:
            rule_yaml: A valid Sigma rule in YAML format.

        Returns:
            A ``CompiledRule`` ready to be passed to ``match()``.

        Raises:
            SigmaEvaluatorError: The YAML is syntactically invalid, pySigma
                rejects it, or it yields zero parsed conditions.
        """
        try:
            collection = SigmaCollection.from_yaml(rule_yaml)
        except SigmaError as exc:
            raise SigmaEvaluatorError(
                message=f"pySigma failed to parse rule YAML: {exc}",
                cause=exc,
                rule_yaml=rule_yaml,
            ) from exc
        except Exception as exc:
            raise SigmaEvaluatorError(
                message=f"Unexpected error parsing rule YAML: {exc}",
                cause=exc,
                rule_yaml=rule_yaml,
            ) from exc

        rules = list(collection.rules)
        if not rules:
            raise SigmaEvaluatorError(
                message="pySigma parsed zero rules from the provided YAML.",
                cause=ValueError("empty rule collection"),
                rule_yaml=rule_yaml,
            )

        sigma_rule = rules[0]

        try:
            parsed_conditions = sigma_rule.detection.parsed_condition
        except SigmaError as exc:
            raise SigmaEvaluatorError(
                message=f"pySigma failed to resolve detection conditions: {exc}",
                cause=exc,
                rule_yaml=rule_yaml,
            ) from exc

        if not parsed_conditions:
            raise SigmaEvaluatorError(
                message="Rule detection block produced no parsed conditions.",
                cause=ValueError("empty parsed_condition"),
                rule_yaml=rule_yaml,
            )

        logger.debug(
            "Sigma rule compiled.",
            extra={
                "rule_title": str(sigma_rule.title),
                "rule_id": str(sigma_rule.id),
                "condition_count": len(parsed_conditions),
            },
        )

        return CompiledRule(
            sigma_rule=sigma_rule,
            conditions=[pc.parsed for pc in parsed_conditions],
        )

    def match(self, compiled_rule: CompiledRule, event_dict: dict[str, Any]) -> bool:
        """Evaluate a compiled rule against a serialised event.

        A rule matches when ANY of its compiled conditions evaluates to True
        (Sigma specification: multiple conditions are OR-combined).

        Populates ``compiled_rule.last_matched_fields`` on a positive match
        with the field name → value pairs that directly satisfied the rule,
        so ``DetectionPipeline`` can record matched evidence on the Alert.

        Args:
            compiled_rule: A ``CompiledRule`` from ``compile()``.
            event_dict: ``event.model_dump(mode="json")`` — the event to
                evaluate.  Must conform to the Canonical Event Schema;
                validation is the caller's responsibility (done upstream by
                ``EventIntakeService``).

        Returns:
            ``True`` if the rule matches; ``False`` otherwise.

        Raises:
            SigmaEvaluatorError: Evaluation raised an unexpected exception
                (e.g. an unsupported AST node type in the compiled rule).
        """
        compiled_rule.last_matched_fields = {}

        for condition_ast in compiled_rule.conditions:
            matched_fields: dict[str, Any] = {}
            try:
                result = _eval_node(condition_ast, event_dict, matched_fields)
            except SigmaEvaluatorError:
                raise
            except Exception as exc:
                raise SigmaEvaluatorError(
                    message=f"Unexpected error during rule evaluation: {exc}",
                    cause=exc,
                ) from exc

            if result:
                compiled_rule.last_matched_fields = matched_fields
                return True

        return False
