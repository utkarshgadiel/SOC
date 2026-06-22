"""
Frontend response models for the Gadiel SOC public API.

These Pydantic models mirror the TypeScript interfaces in Anshika's
``lib/mock-data.ts`` exactly — same field names (camelCase), same
nullability, same value ranges.  They are *response-only* shapes: they
are never used to validate inbound data, only to serialise DB rows into
the JSON the frontend expects.

Any change here must be coordinated with Anshika's frontend team.
"""

from __future__ import annotations

from pydantic import BaseModel


# ---------------------------------------------------------------------------
# Shared
# ---------------------------------------------------------------------------


class AnalystResponse(BaseModel):
    """Matches the frontend ``Analyst`` interface."""

    id: str
    name: str
    initials: str
    role: str
    online: bool


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


class AlertItemResponse(BaseModel):
    """Matches the frontend ``AlertItem`` interface."""

    id: str
    title: str
    severity: str          # "critical" | "high" | "medium" | "low" | "info"
    status: str            # "new" | "triaging" | "escalated" | "closed" | "false_positive"
    ruleName: str
    sourceIp: str
    destIp: str            # not stored in DB; returned as "" when unavailable
    asset: str
    mitreTactic: str
    mitreTechnique: str
    timestamp: str         # ISO 8601
    analystId: str | None


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------


class TimelineEventResponse(BaseModel):
    """Matches the frontend ``TimelineEvent`` interface inside ``Incident``."""

    time: str    # ISO 8601
    actor: str
    action: str
    detail: str


class IocResponse(BaseModel):
    """Matches the inline IOC shape inside the frontend ``Incident``."""

    type: str
    value: str
    verdict: str   # "malicious" | "suspicious" | "benign"


class IncidentResponse(BaseModel):
    """Matches the frontend ``Incident`` interface."""

    id: str
    title: str
    severity: str           # "critical" | "high" | "medium" | "low" | "info"
    status: str             # "open" | "investigating" | "contained" | "resolved" | "closed"
    category: str
    assigneeId: str
    createdAt: str          # ISO 8601
    updatedAt: str          # ISO 8601
    slaHoursRemaining: float
    affectedAssets: list[str]
    relatedAlertIds: list[str]
    summary: str
    mitreTactics: list[str]
    tags: list[str]
    timeline: list[TimelineEventResponse]
    iocs: list[IocResponse]


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------


class DashboardKpisResponse(BaseModel):
    """Matches the frontend ``DashboardKpis`` interface."""

    openIncidents: int
    criticalAlerts24h: int
    meanTimeToRespondMin: float
    alertsTriagedToday: int
    alertsTriagedDelta: float    # percent; can be negative
    mttrDeltaMin: float          # minutes delta; can be negative


class EventsTimelinePointResponse(BaseModel):
    """Matches the frontend ``EventsTimelinePoint`` interface."""

    hour: str       # e.g. "00:00", "02:00" — 2-hour bucket labels
    critical: int
    high: int
    medium: int
    low: int


class SeverityBreakdownResponse(BaseModel):
    """Matches the frontend ``SeverityBreakdownItem`` interface."""

    name: str    # display label, e.g. "Critical"
    value: int   # count
    key: str     # "critical" | "high" | "medium" | "low"


class AttackTechniqueResponse(BaseModel):
    """Matches the frontend ``AttackTechnique`` interface."""

    name: str    # e.g. "T1110 Brute Force"
    count: int


# ---------------------------------------------------------------------------
# AI Investigation
# ---------------------------------------------------------------------------


class AiEvidenceItem(BaseModel):
    """Single evidence link attached to an AI message."""

    label: str
    href: str | None = None


class AiMessageResponse(BaseModel):
    """Matches the frontend ``AiMessage`` interface."""

    id: str
    role: str               # "analyst" | "ai"
    content: str
    timestamp: str          # ISO 8601
    evidence: list[AiEvidenceItem] | None = None


class AiMessageRequest(BaseModel):
    """Body for ``POST /ai-investigation/messages``."""

    content: str