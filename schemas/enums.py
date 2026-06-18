"""
schemas/enums.py

Shared enumerations for the Gadiel SOC Bhakti layer.

All enum types used across schemas/, detection/, and ai/ are defined here to
avoid circular imports and to provide a single source of truth for every
categorical value in the system.

Changelog
---------
v1.1 — Added ``AlertStatus.FALSE_POSITIVE`` to match the ``alerts.status``
        column definition in the DB schema (``new|acknowledged|escalated|
        resolved|false_positive``) and to be consistent with
        ``IncidentStatus.FALSE_POSITIVE``.  The corresponding docstring on
        ``AlertStatus`` has been updated to reflect the full FSM.
"""

from enum import StrEnum


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------


class Severity(StrEnum):
    """Unified severity scale used on Events, Alerts, and Incidents.

    Values are ordered from informational to critical and are intentionally
    kept as strings so they serialise cleanly in JSON and Postgres TEXT columns
    without a separate mapping layer.
    """

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Alert lifecycle
# ---------------------------------------------------------------------------


class AlertStatus(StrEnum):
    """Lifecycle status for an Alert.

    State machine (enforced by ``AlertService.update_status``):

        new → acknowledged → escalated → resolved
        new → acknowledged → resolved
        new → escalated    → resolved
        new → false_positive            (terminal)
        acknowledged → false_positive   (terminal)
        escalated    → false_positive   (terminal)

    Terminal states (``resolved``, ``false_positive``): no further transitions
    are permitted.  Backward transitions (e.g. ``resolved → new``) and
    nonsensical transitions (e.g. ``escalated → acknowledged``) are rejected
    by ``AlertService.update_status`` via ``InvalidStatusTransitionError``.

    DB column: ``alerts.status TEXT NOT NULL DEFAULT 'new'``
    Valid column values: new|acknowledged|escalated|resolved|false_positive
    """

    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    ESCALATED = "escalated"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


# ---------------------------------------------------------------------------
# Incident lifecycle
# ---------------------------------------------------------------------------


class IncidentStatus(StrEnum):
    """Lifecycle status for a correlated Incident.

    open           — correlation threshold reached; awaiting analyst triage.
    in_review      — analyst has taken ownership.
    contained      — threat is contained; investigation/remediation ongoing.
    resolved       — fully remediated and closed.
    false_positive — confirmed non-malicious; no further action required.

    DB column: ``incidents.status TEXT NOT NULL DEFAULT 'open'``
    Valid column values: open|investigating|contained|resolved|closed
    Note: the DB uses ``investigating`` and ``closed`` while this enum uses
    ``in_review`` and ``resolved`` — the ORM layer maps between them.
    """

    OPEN = "open"
    IN_REVIEW = "in_review"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


# ---------------------------------------------------------------------------
# Incident type / threat category
# ---------------------------------------------------------------------------


class IncidentType(StrEnum):
    """High-level threat categorisation for an Incident.

    Maps loosely to MITRE ATT&CK tactic groups; specific technique IDs are
    stored separately in ``Incident.mitre_techniques``.
    """

    INTRUSION = "intrusion"
    MALWARE = "malware"
    RANSOMWARE = "ransomware"
    DATA_EXFILTRATION = "data_exfiltration"
    LATERAL_MOVEMENT = "lateral_movement"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CREDENTIAL_ACCESS = "credential_access"
    COMMAND_AND_CONTROL = "command_and_control"
    DENIAL_OF_SERVICE = "denial_of_service"
    INSIDER_THREAT = "insider_threat"
    POLICY_VIOLATION = "policy_violation"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Entity type (for correlation)
# ---------------------------------------------------------------------------


class EntityType(StrEnum):
    """The kind of observable used as the correlation pivot.

    Correlation groups Alerts that share the same (entity_type, entity_value)
    pair within a rolling time window.
    """

    USER = "user"
    HOST = "host"
    SOURCE_IP = "source_ip"
    DOMAIN = "domain"
    FILE_HASH = "file_hash"
    PROCESS = "process"


# ---------------------------------------------------------------------------
# IOC type (for enrichment)
# ---------------------------------------------------------------------------


class IocType(StrEnum):
    """Type discriminator for Indicators of Compromise submitted to intel clients.

    Used by ``VirusTotalClient`` (and ``OtxClient``) to select the correct API
    endpoint and interpret the returned reputation data.
    """

    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"
    URL = "url"


# ---------------------------------------------------------------------------
# Intel source
# ---------------------------------------------------------------------------


class IntelSource(StrEnum):
    """External threat-intelligence provider.

    v1 ships with VirusTotal and OTX; enumerated here so the cache schema and
    enrichment service can reference both without a breaking change.
    """

    VIRUSTOTAL = "virustotal"
    OTX = "otx"


# ---------------------------------------------------------------------------
# Risk level (derived from numeric risk score)
# ---------------------------------------------------------------------------


class RiskLevel(StrEnum):
    """Categorical risk label derived from a numeric ``RiskScore.score`` (0–100).

    Mapping:
        0–19   → low
        20–49  → medium
        50–74  → high
        75–100 → critical
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# RAG document type
# ---------------------------------------------------------------------------


class DocumentType(StrEnum):
    """Discriminator for knowledge-base documents stored in ``kb_documents``.

    Used by ``Retriever.similarity_search`` to optionally filter results by
    document category when an agent only needs, e.g., playbook context.
    """

    MITRE = "mitre"
    PLAYBOOK = "playbook"
    INTEL_NOTE = "intel_note"
    HISTORICAL_INCIDENT = "historical_incident"


# ---------------------------------------------------------------------------
# LLM provider
# ---------------------------------------------------------------------------


class LLMProviderName(StrEnum):
    """Identifier recorded in the ``investigations`` table's ``llm_provider`` column.

    Allows post-hoc audit of which model produced a given investigation report.
    ``ClaudeProvider`` writes ``claude``; future providers write their own value.
    """

    CLAUDE = "claude"
    GROQ = "groq"
    OPENAI = "openai"