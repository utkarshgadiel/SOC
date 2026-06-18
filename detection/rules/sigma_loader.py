"""
detection/rules/sigma_loader.py

Loads and validates Sigma YAML rule files from disk or raw YAML strings,
producing structured ``SigmaRuleDefinition`` objects ready for ingestion
into the database (via ``RuleRepository``) or direct evaluation (via
``SigmaEngine``).

Responsibilities
----------------
- Parse and structurally validate Sigma YAML (required fields, type checks).
- Extract the fields needed by the rest of the system: rule_id (from the
  Sigma ``id`` field), title, description, severity, MITRE technique tags,
  and the raw YAML string for storage and PySigma re-parsing at eval time.
- Load all ``.yml`` / ``.yaml`` files from a directory (the bundled rule
  library under ``detection/rules/library/``).
- Raise typed, descriptive exceptions on any parse or validation failure so
  ``RuleRepository`` and callers can log and skip bad rules without aborting.

What this module does NOT do
-----------------------------
- Evaluate rules against events — that is ``sigma_engine.py``.
- Persist rules to the database — that is ``rule_repository.py``.
- Transform vendor log formats — that is Anushka's layer.

Sigma YAML structure assumed
-----------------------------
Required fields (per Sigma specification):
    title   : str
    id      : str  (UUID string — Sigma spec requires this)
    status  : str  (stable | test | experimental | deprecated | unsupported)
    logsource:
        category | product | service  (at least one)
    detection:
        <condition block>  (must be present; content validated by PySigma at eval time)

Optional fields extracted here:
    description : str
    level       : str  (informational | low | medium | high | critical)
                  Maps to our Severity enum; defaults to MEDIUM if absent/unknown.
    tags        : list[str]  — we extract "attack.tXXXX" entries as MITRE technique IDs.

Design notes
------------
- ``SigmaRuleDefinition`` is a plain dataclass (not a pydantic model) because
  it is an internal loader artifact, not a schema contract that crosses a
  module boundary as JSON.
- The loader does NOT invoke PySigma at load time for full parse validation —
  that would couple the loader to PySigma's internal rule model.  Structural
  validation (required YAML keys present, correct types) is performed here;
  PySigma parses the YAML again at eval time inside ``SigmaEngine``.  This
  separation means the loader can run without a full PySigma environment if
  needed (e.g. a standalone rule-import CLI).
- Severity mapping is lenient: unknown ``level`` values default to MEDIUM with
  a warning rather than raising, so a single misconfigured rule does not block
  loading of an entire directory.
"""

from __future__ import annotations

import logging
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from schemas.enums import Severity

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Sigma ``level`` values → our Severity enum.  Any value not in this map
# defaults to MEDIUM with a warning.
_SIGMA_LEVEL_MAP: dict[str, Severity] = {
    "informational": Severity.INFORMATIONAL,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

# Regex matching Sigma ATT&CK technique tags: "attack.t1234" or "attack.t1234.001"
_MITRE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)

# Sigma rule statuses that are considered active (non-deprecated).
_ACTIVE_STATUSES: frozenset[str] = frozenset({"stable", "test", "experimental"})


# ---------------------------------------------------------------------------
# Typed exceptions
# ---------------------------------------------------------------------------


class SigmaLoadError(Exception):
    """Raised when a Sigma YAML file cannot be parsed or is structurally invalid.

    Attributes:
        source: File path or description of the YAML source.
        cause: The underlying exception, if any.
    """

    def __init__(self, source: str, message: str, cause: Exception | None = None) -> None:
        self.source = source
        self.cause = cause
        super().__init__(f"SigmaLoadError [{source}]: {message}")


class SigmaValidationError(SigmaLoadError):
    """Raised when a parsed Sigma rule fails field-level validation.

    Subclasses ``SigmaLoadError`` so callers can catch either.

    Attributes:
        field_name: The Sigma field that failed validation.
    """

    def __init__(self, source: str, field_name: str, message: str) -> None:
        self.field_name = field_name
        super().__init__(source=source, message=f"Field '{field_name}': {message}")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SigmaRuleDefinition:
    """Structured representation of a loaded and validated Sigma rule.

    Attributes:
        rule_id: The UUID from the Sigma ``id`` field.
        rule_name: The Sigma ``title`` field.
        description: The Sigma ``description`` field (empty string if absent).
        severity: Mapped from the Sigma ``level`` field.
        mitre_techniques: ATT&CK technique IDs extracted from ``tags``
            (e.g. ``["T1078", "T1059.001"]``).  Empty list if none.
        is_active: True when ``status`` is stable/test/experimental.
        raw_yaml: The original YAML string, stored verbatim for DB persistence
            and PySigma re-parsing at evaluation time.
        source_path: The file path this rule was loaded from, or ``None`` if
            loaded from a raw string.
    """

    rule_id: uuid.UUID
    rule_name: str
    description: str
    severity: Severity
    mitre_techniques: list[str]
    is_active: bool
    raw_yaml: str
    source_path: Path | None = field(default=None)


# ---------------------------------------------------------------------------
# Internal parse helpers
# ---------------------------------------------------------------------------


def _extract_mitre_techniques(tags: Any) -> list[str]:
    """Extracts MITRE ATT&CK technique IDs from a Sigma ``tags`` list.

    Args:
        tags: The raw value of the ``tags`` YAML key (may be None, non-list,
            or a list of non-strings).

    Returns:
        list[str]: Uppercase technique IDs (e.g. ``["T1078", "T1059.001"]``).
            Empty list if no matching tags are found or ``tags`` is absent.
    """
    if not isinstance(tags, list):
        return []
    techniques: list[str] = []
    for tag in tags:
        if not isinstance(tag, str):
            continue
        m = _MITRE_TAG_RE.match(tag.strip())
        if m:
            techniques.append(m.group(1).upper())
    return techniques


def _map_severity(level: Any, source: str) -> Severity:
    """Maps a Sigma ``level`` string to a ``Severity`` enum value.

    Unknown or absent levels default to ``Severity.MEDIUM`` with a warning.

    Args:
        level: The raw value of the ``level`` YAML key.
        source: Description of the source file (for log context).

    Returns:
        Severity: The mapped severity.
    """
    if not isinstance(level, str):
        logger.warning(
            "Sigma rule has no 'level' field or non-string value; defaulting to MEDIUM",
            extra={"source": source, "level": repr(level)},
        )
        return Severity.MEDIUM

    mapped = _SIGMA_LEVEL_MAP.get(level.lower())
    if mapped is None:
        logger.warning(
            "Unknown Sigma level value; defaulting to MEDIUM",
            extra={"source": source, "level": level},
        )
        return Severity.MEDIUM
    return mapped


def _require_str(data: dict[str, Any], key: str, source: str) -> str:
    """Extracts a required string field from a parsed YAML dict.

    Args:
        data: The parsed YAML document (top-level mapping).
        key: The key to extract.
        source: Description of the source file (for error context).

    Returns:
        str: The non-empty string value.

    Raises:
        SigmaValidationError: Key is absent, not a string, or empty.
    """
    val = data.get(key)
    if val is None:
        raise SigmaValidationError(source=source, field_name=key, message="required field is absent")
    if not isinstance(val, str):
        raise SigmaValidationError(
            source=source, field_name=key,
            message=f"expected str, got {type(val).__name__}"
        )
    stripped = val.strip()
    if not stripped:
        raise SigmaValidationError(source=source, field_name=key, message="field is empty")
    return stripped


def _parse_rule_id(raw_id: Any, source: str) -> uuid.UUID:
    """Parses and validates the Sigma ``id`` field as a UUID.

    Args:
        raw_id: The raw value of the ``id`` YAML key.
        source: Description of the source file (for error context).

    Returns:
        uuid.UUID: The parsed UUID.

    Raises:
        SigmaValidationError: Value is absent, not a string, or not a valid UUID.
    """
    if raw_id is None:
        raise SigmaValidationError(source=source, field_name="id", message="required field is absent")
    if not isinstance(raw_id, str):
        raise SigmaValidationError(
            source=source, field_name="id",
            message=f"expected str UUID, got {type(raw_id).__name__}"
        )
    try:
        return uuid.UUID(raw_id.strip())
    except ValueError as exc:
        raise SigmaValidationError(
            source=source, field_name="id",
            message=f"not a valid UUID: {raw_id!r}"
        ) from exc


def _validate_logsource(data: dict[str, Any], source: str) -> None:
    """Validates that the ``logsource`` block is present and non-empty.

    Args:
        data: The parsed YAML document.
        source: Description of the source file (for error context).

    Raises:
        SigmaValidationError: ``logsource`` is absent or empty.
    """
    logsource = data.get("logsource")
    if not isinstance(logsource, dict) or not logsource:
        raise SigmaValidationError(
            source=source,
            field_name="logsource",
            message="required block is absent or empty",
        )


def _validate_detection(data: dict[str, Any], source: str) -> None:
    """Validates that the ``detection`` block is present and non-empty.

    Args:
        data: The parsed YAML document.
        source: Description of the source file (for error context).

    Raises:
        SigmaValidationError: ``detection`` is absent or empty.
    """
    detection = data.get("detection")
    if not isinstance(detection, dict) or not detection:
        raise SigmaValidationError(
            source=source,
            field_name="detection",
            message="required block is absent or empty",
        )


# ---------------------------------------------------------------------------
# Core parse function
# ---------------------------------------------------------------------------


def parse_sigma_yaml(raw_yaml: str, source: str = "<string>") -> SigmaRuleDefinition:
    """Parses and validates a Sigma rule from a raw YAML string.

    Performs structural validation (required fields present, correct types).
    Does NOT invoke PySigma — that happens in ``SigmaEngine`` at eval time.

    Args:
        raw_yaml: The full YAML text of a single Sigma rule.
        source: A human-readable label for the source (file path, DB row ID,
            etc.) used in log messages and exception text.

    Returns:
        SigmaRuleDefinition: The structured, validated rule definition.

    Raises:
        SigmaLoadError: YAML parse error (invalid YAML syntax).
        SigmaValidationError: A required field is missing, has the wrong type,
            or fails value-level validation.
    """
    try:
        data: Any = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise SigmaLoadError(source=source, message=f"YAML parse error: {exc}", cause=exc) from exc

    if not isinstance(data, dict):
        raise SigmaLoadError(
            source=source,
            message=f"Expected a YAML mapping at the top level, got {type(data).__name__}",
        )

    # --- Required fields -----------------------------------------------------
    rule_id = _parse_rule_id(data.get("id"), source)
    rule_name = _require_str(data, "title", source)

    _validate_logsource(data, source)
    _validate_detection(data, source)

    # --- Optional fields -----------------------------------------------------
    description: str = ""
    raw_desc = data.get("description")
    if isinstance(raw_desc, str):
        description = raw_desc.strip()

    severity = _map_severity(data.get("level"), source)
    mitre_techniques = _extract_mitre_techniques(data.get("tags"))

    raw_status = data.get("status", "")
    is_active = isinstance(raw_status, str) and raw_status.lower() in _ACTIVE_STATUSES
    if not is_active:
        logger.debug(
            "Sigma rule has non-active status",
            extra={"source": source, "status": raw_status, "rule_id": str(rule_id)},
        )

    return SigmaRuleDefinition(
        rule_id=rule_id,
        rule_name=rule_name,
        description=description,
        severity=severity,
        mitre_techniques=mitre_techniques,
        is_active=is_active,
        raw_yaml=raw_yaml,
        source_path=None,
    )


# ---------------------------------------------------------------------------
# Public loader interface
# ---------------------------------------------------------------------------


class SigmaLoader:
    """Loads Sigma rule definitions from YAML strings, files, or directories.

    All methods return ``SigmaRuleDefinition`` objects.  Errors in individual
    rules are collected and returned alongside successes rather than aborting
    the entire load — a caller loading a directory of 200 rules should not
    fail entirely because one rule has a missing ``id`` field.

    Example::

        loader = SigmaLoader()

        # From a single YAML string:
        rule = loader.load_from_string(yaml_text)

        # From a single file:
        rule = loader.load_from_file(Path("rules/brute_force.yml"))

        # From a directory (returns successes + per-file errors):
        rules, errors = loader.load_from_directory(Path("detection/rules/library"))
        for path, exc in errors:
            logger.warning("Skipping bad rule %s: %s", path, exc)
    """

    # ------------------------------------------------------------------
    # Single-rule loaders
    # ------------------------------------------------------------------

    def load_from_string(
        self,
        raw_yaml: str,
        source: str = "<string>",
    ) -> SigmaRuleDefinition:
        """Parses and validates a Sigma rule from a YAML string.

        Args:
            raw_yaml: The full YAML text of a single Sigma rule.
            source: Optional label for error messages.

        Returns:
            SigmaRuleDefinition: The validated rule definition.

        Raises:
            SigmaLoadError: YAML is invalid or structurally incomplete.
            SigmaValidationError: A required field is missing or malformed.
        """
        return parse_sigma_yaml(raw_yaml, source=source)

    def load_from_file(self, path: Path) -> SigmaRuleDefinition:
        """Reads and parses a single Sigma YAML rule file from disk.

        Args:
            path: Path to a ``.yml`` or ``.yaml`` file.

        Returns:
            SigmaRuleDefinition: The validated rule definition (with
                ``source_path`` set to ``path``).

        Raises:
            SigmaLoadError: File cannot be read, or YAML is invalid.
            SigmaValidationError: A required field is missing or malformed.
        """
        source = str(path)
        try:
            raw_yaml = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise SigmaLoadError(
                source=source,
                message=f"Cannot read file: {exc}",
                cause=exc,
            ) from exc

        definition = parse_sigma_yaml(raw_yaml, source=source)
        # Return a new frozen dataclass with source_path set.
        return SigmaRuleDefinition(
            rule_id=definition.rule_id,
            rule_name=definition.rule_name,
            description=definition.description,
            severity=definition.severity,
            mitre_techniques=definition.mitre_techniques,
            is_active=definition.is_active,
            raw_yaml=definition.raw_yaml,
            source_path=path,
        )

    # ------------------------------------------------------------------
    # Batch loader
    # ------------------------------------------------------------------

    def load_from_directory(
        self,
        directory: Path,
        *,
        recursive: bool = True,
        skip_inactive: bool = False,
    ) -> tuple[list[SigmaRuleDefinition], list[tuple[Path, SigmaLoadError]]]:
        """Loads all Sigma YAML rule files from a directory.

        Iterates every ``.yml`` and ``.yaml`` file (optionally recursively).
        Parse/validation errors for individual files are collected and returned
        alongside the successfully loaded rules — a bad file does not abort the
        rest of the load.

        Duplicate ``rule_id`` values (same UUID in two different files) are
        logged as warnings; the first-seen definition wins.

        Args:
            directory: Path to the directory containing ``.yml``/``.yaml`` files.
            recursive: If True (default), descend into subdirectories.
            skip_inactive: If True, rules whose ``status`` is deprecated or
                unsupported are silently omitted from the success list.

        Returns:
            Tuple of:
                - list[SigmaRuleDefinition]: Successfully loaded rules.
                - list[tuple[Path, SigmaLoadError]]: (path, error) pairs for
                  files that failed to load.

        Raises:
            SigmaLoadError: The ``directory`` path does not exist or is not a
                directory.  (Individual file errors are returned, not raised.)
        """
        if not directory.exists():
            raise SigmaLoadError(
                source=str(directory),
                message="Directory does not exist",
            )
        if not directory.is_dir():
            raise SigmaLoadError(
                source=str(directory),
                message="Path is not a directory",
            )

        glob_pattern = "**/*.y*ml" if recursive else "*.y*ml"
        yaml_files = sorted(
            p for p in directory.glob(glob_pattern)
            if p.suffix.lower() in {".yml", ".yaml"}
        )

        logger.info(
            "Loading Sigma rules from directory",
            extra={
                "directory": str(directory),
                "file_count": len(yaml_files),
                "recursive": recursive,
            },
        )

        successes: list[SigmaRuleDefinition] = []
        errors: list[tuple[Path, SigmaLoadError]] = []
        seen_ids: dict[uuid.UUID, Path] = {}

        for path in yaml_files:
            try:
                rule = self.load_from_file(path)
            except SigmaLoadError as exc:
                logger.warning(
                    "Failed to load Sigma rule file",
                    extra={"path": str(path), "error": str(exc)},
                )
                errors.append((path, exc))
                continue

            if skip_inactive and not rule.is_active:
                logger.debug(
                    "Skipping inactive Sigma rule",
                    extra={"path": str(path), "rule_id": str(rule.rule_id)},
                )
                continue

            if rule.rule_id in seen_ids:
                logger.warning(
                    "Duplicate Sigma rule_id; keeping first-seen definition",
                    extra={
                        "rule_id": str(rule.rule_id),
                        "first_seen": str(seen_ids[rule.rule_id]),
                        "duplicate": str(path),
                    },
                )
                continue

            seen_ids[rule.rule_id] = path
            successes.append(rule)

        logger.info(
            "Sigma rule directory load complete",
            extra={
                "directory": str(directory),
                "loaded": len(successes),
                "errors": len(errors),
            },
        )

        return successes, errors