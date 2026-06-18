"""
Canonical Event Schema for the Gadiel SOC Bhakti layer.

This module defines the ``Event`` pydantic model that represents a fully
normalised security event delivered by Anushka's ingestion/normalisation layer.
``EventIntakeService`` validates every inbound payload against this model before
persisting it or passing it to the detection pipeline.

No vendor-specific fields appear here — Anushka's layer is responsible for
translating vendor formats into this canonical shape. This contract must remain
stable across both layers; any breaking change requires coordination with the
upstream owner.
"""

from __future__ import annotations

import re
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Any
from uuid import UUID

from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from schemas.enums import EntityType, Severity


# ---------------------------------------------------------------------------
# Supporting value types
# ---------------------------------------------------------------------------

# A free-form key→value bag used for vendor-specific or enrichment fields that
# don't fit the canonical schema.  Values are intentionally Any because the
# normalisation layer may attach numbers, strings, lists, or nested dicts.
ExtraFields = dict[str, Any]

# IP address that may be v4 or v6.  Stored as a string in the model to keep
# JSON serialisation trivial; validated structurally below.
IpAddressStr = Annotated[
    str,
    Field(
        description="IPv4 or IPv6 address in standard notation.",
        examples=["192.168.1.10", "2001:db8::1"],
    ),
]

# SHA-256 hex digest (64 lower-case hex chars).
Sha256Str = Annotated[
    str,
    Field(
        pattern=r"^[0-9a-f]{64}$",
        description="SHA-256 hex digest of a file or payload.",
    ),
]

# MD5 hex digest (32 lower-case hex chars).
Md5Str = Annotated[
    str,
    Field(
        pattern=r"^[0-9a-f]{32}$",
        description="MD5 hex digest.",
    ),
]


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------


class NetworkContext(BaseModel):
    """Network layer context for an Event.

    All fields are optional because many event sources (e.g. endpoint EDR)
    only supply a subset of network metadata, and absent fields should not
    cause validation failures for otherwise valid events.

    Attributes:
        source_ip: IP address that initiated the connection or action.
        destination_ip: IP address that received the connection.
        source_port: Ephemeral source port (0–65535).
        destination_port: Well-known or ephemeral destination port (0–65535).
        protocol: Transport protocol in lower case (e.g. ``"tcp"``, ``"udp"``).
        bytes_sent: Bytes transferred from source to destination.
        bytes_received: Bytes transferred from destination to source.
        domain: Fully-qualified domain name involved in the connection.
        url: Full URL if available (HTTP/S events).
    """

    model_config = ConfigDict(frozen=True)

    source_ip: IpAddressStr | None = None
    destination_ip: IpAddressStr | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    bytes_sent: int | None = Field(default=None, ge=0)
    bytes_received: int | None = Field(default=None, ge=0)
    domain: str | None = Field(default=None, max_length=253)
    url: AnyHttpUrl | None = None

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def _validate_ip(cls, v: str | None) -> str | None:
        """Reject strings that are neither valid IPv4 nor IPv6 addresses."""
        if v is None:
            return None
        try:
            IPv4Address(v)
            return v
        except ValueError:
            pass
        try:
            IPv6Address(v)
            return v
        except ValueError:
            pass
        raise ValueError(f"'{v}' is not a valid IPv4 or IPv6 address.")

    @field_validator("protocol", mode="before")
    @classmethod
    def _normalise_protocol(cls, v: str | None) -> str | None:
        """Normalise protocol to lower case; reject obviously invalid values."""
        if v is None:
            return None
        normalised = v.strip().lower()
        if len(normalised) == 0:
            raise ValueError("protocol must not be an empty string.")
        return normalised


class ProcessContext(BaseModel):
    """Process execution context attached to an endpoint or EDR event.

    Attributes:
        pid: Operating-system process identifier.
        ppid: Parent process identifier.
        name: Short process name (e.g. ``"powershell.exe"``).
        executable_path: Absolute path to the process image on disk.
        command_line: Full command line including arguments.
        user: OS user account under which the process runs.
        sha256: SHA-256 of the process image file.
        md5: MD5 of the process image file (legacy; prefer sha256).
        start_time: UTC timestamp when the process was created.
    """

    model_config = ConfigDict(frozen=True)

    pid: int | None = Field(default=None, ge=0)
    ppid: int | None = Field(default=None, ge=0)
    name: str | None = Field(default=None, max_length=255)
    executable_path: str | None = Field(default=None, max_length=4096)
    command_line: str | None = Field(default=None, max_length=8192)
    user: str | None = Field(default=None, max_length=255)
    sha256: Sha256Str | None = None
    md5: Md5Str | None = None
    start_time: datetime | None = None

    @field_validator("sha256", "md5", mode="before")
    @classmethod
    def _normalise_hash(cls, v: str | None) -> str | None:
        """Normalise hashes to lower case before pattern validation fires."""
        return v.lower() if isinstance(v, str) else v


class UserContext(BaseModel):
    """Identity context for the actor who performed the event action.

    Attributes:
        username: Login name of the acting user.
        domain: Windows domain or realm (e.g. ``"CORP"``).
        upn: User Principal Name (Azure AD / Entra ID).
        uid: Numeric UID (POSIX systems).
        groups: Group memberships at the time of the event.
        is_admin: Whether the account had administrative privileges.
        authentication_method: e.g. ``"kerberos"``, ``"ntlm"``, ``"saml"``.
    """

    model_config = ConfigDict(frozen=True)

    username: str | None = Field(default=None, max_length=255)
    domain: str | None = Field(default=None, max_length=253)
    upn: str | None = Field(default=None, max_length=512)
    uid: int | None = None
    groups: list[str] = Field(default_factory=list)
    is_admin: bool | None = None
    authentication_method: str | None = Field(default=None, max_length=64)


class FileContext(BaseModel):
    """File-level context for file-system, email-attachment, or download events.

    Attributes:
        path: Absolute or relative file path.
        name: File name component only.
        size_bytes: File size in bytes.
        sha256: SHA-256 digest.
        md5: MD5 digest (legacy).
        mime_type: IANA media type (e.g. ``"application/pdf"``).
        created_at: File creation timestamp.
        modified_at: Last-modified timestamp.
    """

    model_config = ConfigDict(frozen=True)

    path: str | None = Field(default=None, max_length=4096)
    name: str | None = Field(default=None, max_length=255)
    size_bytes: int | None = Field(default=None, ge=0)
    sha256: Sha256Str | None = None
    md5: Md5Str | None = None
    mime_type: str | None = Field(default=None, max_length=128)
    created_at: datetime | None = None
    modified_at: datetime | None = None

    @field_validator("sha256", "md5", mode="before")
    @classmethod
    def _normalise_hash(cls, v: str | None) -> str | None:
        return v.lower() if isinstance(v, str) else v


class CorrelationHints(BaseModel):
    """Pre-computed pivot fields extracted by Anushka's normalisation layer.

    The correlation engine can derive these from the raw event payload, but
    having them pre-populated avoids duplicating extraction logic in the
    detection layer.  If the upstream layer cannot determine a value it omits
    the field rather than setting it to an empty string.

    Attributes:
        entity_type: The category of the primary observable (user / host / ip).
        entity_value: The canonical string value for that observable.
        source_ips: All source IP addresses visible in the event.
        file_hashes: All file hashes (SHA-256 preferred) visible in the event.
        domains: All domain names visible in the event.
    """

    model_config = ConfigDict(frozen=True)

    entity_type: EntityType | None = None
    entity_value: str | None = Field(default=None, max_length=512)
    source_ips: list[str] = Field(default_factory=list)
    file_hashes: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Root model
# ---------------------------------------------------------------------------

_VALID_LOG_SOURCE_RE = re.compile(r"^[a-z0-9_\-]{1,64}$", re.IGNORECASE)


class Event(BaseModel):
    """Canonical security event delivered by Anushka's normalisation layer.

    This is the primary input contract for the Bhakti layer.
    ``EventIntakeService.ingest_event`` validates every inbound payload against
    this model before any downstream processing occurs.

    Field design principles:
    - ``event_id`` is assigned by the upstream layer (Anushka) so that IDs are
      globally unique across the full pipeline; this layer never generates them.
    - ``timestamp`` must be UTC and timezone-aware; naive datetimes are rejected.
    - All sub-context objects (network, process, user, file) are optional because
      a given source may provide only a subset.  Sigma rules that reference absent
      fields simply do not match.
    - ``raw_log`` preserves the original vendor payload for audit purposes.
    - ``extra`` is an escape hatch for vendor-specific fields that do not fit the
      canonical schema; the detection engine never reads it, but it is persisted
      so analysts can access it via the API.

    Attributes:
        event_id: UUID assigned by the ingestion layer; globally unique.
        timestamp: UTC event timestamp (timezone-aware).
        log_source: Identifier of the vendor/product that produced the event
            (e.g. ``"windows_security"``, ``"crowdstrike_edr"``).
        event_category: High-level category string aligned with ECS/OCSF
            (e.g. ``"authentication"``, ``"network"``, ``"process"``).
        event_type: Specific event type within the category
            (e.g. ``"logon_failure"``, ``"dns_query"``).
        action: The action the actor performed (e.g. ``"logon"``, ``"read"``).
        outcome: Result of the action (``"success"`` | ``"failure"`` | ``"unknown"``).
        severity: Pre-classified severity from the upstream normalisation layer.
        host: Hostname or FQDN of the asset where the event was recorded.
        host_ip: Primary IP address of the host asset.
        network: Network-layer metadata (optional).
        process: Process-execution metadata (optional).
        user: Acting-user identity metadata (optional).
        file: File-level metadata (optional).
        correlation_hints: Pre-computed pivot fields for correlation (optional).
        tags: Arbitrary labels attached by the normalisation layer.
        raw_log: Original vendor log payload preserved verbatim for audit.
        extra: Vendor-specific fields that have no canonical mapping.
        ingested_at: UTC timestamp when Anushka's layer accepted the event.
    """

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    # Core identity fields
    event_id: UUID = Field(
        description="UUID assigned by the ingestion layer. Must be supplied by upstream; never generated here.",
    )
    timestamp: datetime = Field(
        description="UTC event timestamp; must be timezone-aware.",
    )
    ingested_at: datetime = Field(
        description="UTC timestamp when the ingestion layer accepted this event.",
    )

    # Source identification
    log_source: str = Field(
        max_length=64,
        description="Vendor/product identifier (e.g. 'windows_security').",
        examples=["windows_security", "crowdstrike_edr", "palo_alto_ngfw"],
    )
    event_category: str = Field(
        max_length=64,
        description="High-level ECS/OCSF-aligned category.",
        examples=["authentication", "network", "process", "file"],
    )
    event_type: str = Field(
        max_length=128,
        description="Specific event type within the category.",
        examples=["logon_failure", "dns_query", "file_create"],
    )

    # Action and outcome
    action: str = Field(
        max_length=128,
        description="Action performed by the actor.",
        examples=["logon", "read", "connect", "execute"],
    )
    outcome: str = Field(
        max_length=32,
        description="Result of the action.",
        examples=["success", "failure", "unknown"],
    )

    # Severity
    severity: Severity = Field(
        description="Severity pre-classified by the normalisation layer.",
    )

    # Host asset
    host: str = Field(
        max_length=253,
        description="Hostname or FQDN of the asset where the event was recorded.",
    )
    host_ip: IpAddressStr | None = Field(
        default=None,
        description="Primary IP of the host asset.",
    )

    # Optional rich context sub-objects
    network: NetworkContext | None = None
    process: ProcessContext | None = None
    user: UserContext | None = None
    file: FileContext | None = None
    correlation_hints: CorrelationHints | None = None

    # Metadata
    tags: list[str] = Field(
        default_factory=list,
        description="Arbitrary labels from the normalisation layer.",
    )
    raw_log: str | None = Field(
        default=None,
        description="Original vendor payload preserved verbatim for audit.",
    )
    extra: ExtraFields = Field(
        default_factory=dict,
        description="Vendor-specific fields with no canonical mapping.",
    )

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @field_validator("timestamp", "ingested_at", mode="before")
    @classmethod
    def _require_timezone_aware(cls, v: datetime) -> datetime:
        """Reject naive datetimes — all timestamps in this system are UTC.

        Args:
            v: The datetime value supplied by the caller.

        Returns:
            The datetime unchanged if it carries timezone information.

        Raises:
            ValueError: The supplied datetime has no timezone (tzinfo is None).
        """
        if isinstance(v, datetime) and v.tzinfo is None:
            raise ValueError(
                "Datetime must be timezone-aware (UTC). "
                "Received a naive datetime with no tzinfo."
            )
        return v

    @field_validator("log_source", mode="before")
    @classmethod
    def _validate_log_source(cls, v: str) -> str:
        """Enforce alphanumeric-plus-underscore-hyphen naming for log_source.

        Args:
            v: Raw log_source string from the payload.

        Returns:
            The string unchanged if it matches the allowed pattern.

        Raises:
            ValueError: The string contains disallowed characters or is empty.
        """
        if not _VALID_LOG_SOURCE_RE.match(v):
            raise ValueError(
                f"log_source '{v}' must match ^[a-z0-9_-]{{1,64}}$ (case-insensitive)."
            )
        return v.lower()

    @field_validator("outcome", mode="before")
    @classmethod
    def _normalise_outcome(cls, v: str) -> str:
        """Normalise outcome to lower case and reject unknown values.

        Args:
            v: Raw outcome string.

        Returns:
            Lower-cased outcome if it is one of the three allowed values.

        Raises:
            ValueError: The value is not ``success``, ``failure``, or ``unknown``.
        """
        normalised = v.strip().lower()
        allowed = {"success", "failure", "unknown"}
        if normalised not in allowed:
            raise ValueError(
                f"outcome must be one of {sorted(allowed)!r}; got '{v}'."
            )
        return normalised

    @field_validator("host_ip", mode="before")
    @classmethod
    def _validate_host_ip(cls, v: str | None) -> str | None:
        """Validate host_ip as IPv4 or IPv6 if supplied."""
        if v is None:
            return None
        try:
            IPv4Address(v)
            return v
        except ValueError:
            pass
        try:
            IPv6Address(v)
            return v
        except ValueError:
            pass
        raise ValueError(f"host_ip '{v}' is not a valid IPv4 or IPv6 address.")

    @field_validator("tags", mode="before")
    @classmethod
    def _deduplicate_tags(cls, v: list[str]) -> list[str]:
        """Remove duplicate tags while preserving insertion order."""
        seen: set[str] = set()
        result: list[str] = []
        for tag in v:
            if tag not in seen:
                seen.add(tag)
                result.append(tag)
        return result

    @model_validator(mode="after")
    def _ingested_at_not_before_timestamp(self) -> "Event":
        """Ensure the ingestion timestamp is not earlier than the event timestamp.

        A small skew in the opposite direction (ingested_at slightly before
        timestamp due to clock drift on the source) is permitted, but a large
        discrepancy in either direction is logged as a data-quality warning at
        the service layer; this validator only blocks clearly impossible values.

        Returns:
            Self if the constraint holds.

        Raises:
            ValueError: ``ingested_at`` precedes ``timestamp`` by more than
                60 seconds, indicating a likely pipeline misconfiguration.
        """
        delta = (self.ingested_at - self.timestamp).total_seconds()
        if delta < -60:
            raise ValueError(
                f"ingested_at ({self.ingested_at.isoformat()}) is more than "
                f"60 seconds before timestamp ({self.timestamp.isoformat()}). "
                "Check source clock synchronisation."
            )
        return self


# ---------------------------------------------------------------------------
# Result type returned by EventIntakeService
# ---------------------------------------------------------------------------


class EventIngestResult(BaseModel):
    """Result returned by ``EventIntakeService.ingest_event``.

    Attributes:
        event_id: The UUID of the persisted Event.
        alerts_created: UUIDs of any Alerts produced by the detection pipeline
            synchronously (may be empty if no Sigma rule matched).
        incident_id: UUID of the Incident if correlation fired synchronously;
            ``None`` if the Alert(s) remain uncorrelated.
    """

    model_config = ConfigDict(frozen=True)

    event_id: UUID
    alerts_created: list[UUID] = Field(default_factory=list)
    incident_id: UUID | None = None