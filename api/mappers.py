"""
Mapping functions from internal ORM rows to frontend response models.

All conversion from the Bhakti internal data model to Anshika's API
contract lives here.  Nothing outside this module should know about the
field differences, status renames, or missing-field defaults.

Rules:
- Map directly from ORM row attributes — never call ``to_schema()`` in a
  read path (``to_schema()`` uses SQLAlchemy relationships which are lazy
  by default and silently return empty lists in async sessions).
- Status values are translated by lookup tables; unknown values fall back
  to a safe default so an unexpected DB value never crashes the API.
- Fields with no DB backing return a defined empty default (empty string,
  empty list, 0) — no ``None`` where the frontend TypeScript type is
  non-nullable.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from detection.models.orm import AlertORM, IncidentORM, InvestigationORM
from api.response_models import (
    AlertItemResponse,
    AiEvidenceItem,
    AiMessageResponse,
    IncidentResponse,
    IocResponse,
    TimelineEventResponse,
)

# ---------------------------------------------------------------------------
# Status translation tables
# ---------------------------------------------------------------------------

# Backend AlertStatus → frontend AlertStatus
_ALERT_STATUS: dict[str, str] = {
    "new": "new",
    "acknowledged": "triaging",
    "escalated": "escalated",
    "resolved": "closed",
    "false_positive": "false_positive",
}

# Backend IncidentStatus → frontend IncidentStatus
_INCIDENT_STATUS: dict[str, str] = {
    "open": "open",
    "in_review": "investigating",
    "contained": "contained",
    "resolved": "resolved",
    "false_positive": "closed",
}

# Severity keys → display labels for the severity breakdown endpoint
SEVERITY_LABELS: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Info",
}


# ---------------------------------------------------------------------------
# Alert mapping
# ---------------------------------------------------------------------------


def map_alert_orm(alert: AlertORM) -> AlertItemResponse:
    """Convert an ``AlertORM`` row to the frontend ``AlertItem`` shape.

    Args:
        alert: An ``AlertORM`` instance loaded from the database.

    Returns:
        ``AlertItemResponse`` matching the frontend ``AlertItem`` interface.
    """
    rule_match: dict[str, Any] = alert.rule_match or {}
    mitre_ids: list[str] = rule_match.get("mitre_technique_ids") or []
    tags: list[str] = rule_match.get("tags") or []

    # Best-effort source IP: explicit list first, then entity pivot if it is an IP.
    source_ips: list[str] = alert.source_ips or []
    if source_ips:
        source_ip = source_ips[0]
    elif alert.entity_type == "source_ip" and alert.entity_value:
        source_ip = alert.entity_value
    else:
        source_ip = ""

    # Tactic: first tag (Sigma tags include tactic slugs like "attack.discovery")
    mitre_tactic = tags[0] if tags else ""
    # Technique: first explicit MITRE ID
    mitre_technique = mitre_ids[0] if mitre_ids else ""

    # Title from rule_title, fall back to rule_name, then generic label.
    title = (
        rule_match.get("rule_title")
        or rule_match.get("rule_name")
        or "Security Alert"
    )

    return AlertItemResponse(
        id=str(alert.alert_id),
        title=title,
        severity=alert.severity,
        status=_ALERT_STATUS.get(alert.status, "new"),
        ruleName=rule_match.get("rule_name") or "",
        sourceIp=source_ip,
        destIp="",  # Not captured in the Bhakti schema; placeholder for now.
        asset=alert.entity_value or "",
        mitreTactic=mitre_tactic,
        mitreTechnique=mitre_technique,
        timestamp=_iso(alert.created_at),
        analystId=alert.acknowledged_by,
    )


# ---------------------------------------------------------------------------
# Incident mapping
# ---------------------------------------------------------------------------


def map_incident_orm(
    incident: IncidentORM,
    investigation: InvestigationORM | None,
    alert_ids: list[Any],
) -> IncidentResponse:
    """Convert an ``IncidentORM`` row to the frontend ``Incident`` shape.

    The ``investigation`` and ``alert_ids`` are fetched separately by the
    caller because SQLAlchemy async sessions do not support lazy relationship
    loading; they must be provided explicitly.

    Args:
        incident: An ``IncidentORM`` instance from the database.
        investigation: The most recent ``InvestigationORM`` for this Incident,
            or ``None`` if no investigation has run yet.
        alert_ids: List of ``alert_id`` UUIDs from the ``alerts`` table where
            ``incident_id`` equals this incident.

    Returns:
        ``IncidentResponse`` matching the frontend ``Incident`` interface.
    """
    # SLA: assume a 72-hour response window, counting from creation.
    now = datetime.now(tz=timezone.utc)
    created = incident.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    hours_elapsed = (now - created).total_seconds() / 3600
    sla_remaining = round(max(0.0, 72.0 - hours_elapsed), 1)

    # Summary: prefer AI investigation summary over raw description.
    summary = incident.description or ""
    if investigation and investigation.summary:
        summary = investigation.summary

    # Timeline: map from investigation JSONB list to frontend TimelineEvent shape.
    timeline: list[TimelineEventResponse] = []
    if investigation:
        for step in investigation.timeline or []:
            timeline.append(
                TimelineEventResponse(
                    time=step.get("timestamp") or "",
                    actor=step.get("entity") or "",
                    action=step.get("event_type") or "",
                    detail=step.get("description") or "",
                )
            )

    # IOCs: map from incident.ioc_results JSONB list.
    iocs: list[IocResponse] = []
    for ioc in incident.ioc_results or []:
        ratio: float | None = ioc.get("malicious_ratio")
        is_malicious: bool = bool(ioc.get("is_malicious", False))
        if is_malicious:
            verdict = "malicious"
        elif ratio is not None and ratio > 0.1:
            verdict = "suspicious"
        else:
            verdict = "benign"
        iocs.append(
            IocResponse(
                type=ioc.get("ioc_type") or "",
                value=ioc.get("ioc_value") or "",
                verdict=verdict,
            )
        )

    # MITRE tactics: flatten tactic_names from all mapped techniques.
    mitre_tactics: list[str] = []
    seen_tactics: set[str] = set()
    for tech in incident.mitre_techniques or []:
        for tactic in tech.get("tactic_names") or []:
            if tactic not in seen_tactics:
                seen_tactics.add(tactic)
                mitre_tactics.append(tactic)

    # Affected assets: entity_value is the primary asset; investigation may
    # add more via affected_assets.
    affected_assets: list[str] = []
    if incident.entity_value:
        affected_assets.append(incident.entity_value)
    if investigation:
        for asset in investigation.affected_assets or []:
            if asset not in affected_assets:
                affected_assets.append(asset)

    return IncidentResponse(
        id=str(incident.incident_id),
        title=incident.title,
        severity=incident.severity,
        status=_INCIDENT_STATUS.get(incident.status, "open"),
        category=incident.incident_type,
        assigneeId=incident.assigned_to or "",
        createdAt=_iso(incident.created_at),
        updatedAt=_iso(incident.updated_at),
        slaHoursRemaining=sla_remaining,
        affectedAssets=affected_assets,
        relatedAlertIds=[str(aid) for aid in alert_ids],
        summary=summary,
        mitreTactics=mitre_tactics,
        tags=incident.tags or [],
        timeline=timeline,
        iocs=iocs,
    )


# ---------------------------------------------------------------------------
# Investigation → AiMessage mapping
# ---------------------------------------------------------------------------


def map_investigation_to_messages(
    investigation: InvestigationORM,
) -> list[AiMessageResponse]:
    """Convert an ``InvestigationORM`` row to a two-turn AI conversation.

    Returns a synthetic conversation: a user prompt followed by the AI's
    investigation summary, reflecting the phase 2 pipeline output in a
    format the frontend's conversation UI expects.

    Args:
        investigation: An ``InvestigationORM`` instance.

    Returns:
        List of two ``AiMessageResponse`` objects (analyst prompt + AI reply).
    """
    from uuid import uuid4

    ts = _iso(investigation.investigated_at)

    analyst_msg = AiMessageResponse(
        id=str(uuid4()),
        role="analyst",
        content="Analyze the latest security incident and provide a full investigation report.",
        timestamp=ts,
    )

    evidence: list[AiEvidenceItem] = [
        AiEvidenceItem(label=f"Risk Level: {investigation.risk_level.upper()}"),
        AiEvidenceItem(label=f"Confidence: {int(investigation.confidence_score * 100)}%"),
    ]
    for tid in (investigation.mitre_technique_ids or [])[:3]:
        evidence.append(
            AiEvidenceItem(
                label=f"MITRE {tid}",
                href=f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
            )
        )

    ai_msg = AiMessageResponse(
        id=str(uuid4()),
        role="ai",
        content=investigation.summary,
        timestamp=ts,
        evidence=evidence,
    )

    return [analyst_msg, ai_msg]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _iso(dt: datetime | None) -> str:
    """Serialise a datetime to an ISO 8601 string with UTC suffix.

    Args:
        dt: A datetime object, potentially naive.

    Returns:
        ISO 8601 string ending in ``Z``, or empty string if ``dt`` is None.
    """
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")