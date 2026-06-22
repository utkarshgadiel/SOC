"""
api/routes.py — all frontend-facing read endpoints.

One ``APIRouter`` serves all 10 endpoints that Anshika's Next.js pages
actually call. Organised by tag (analysts, alerts, incidents, dashboard,
ai-investigation).

Design notes
------------
- Queries the ORM directly via ``async_session_factory``.  The service
  layer (AlertService, IncidentRepository, …) owns writes; these routes
  are read-only and have no business logic to coordinate.
- Incidents list uses batch sub-queries (one for alert IDs, one for
  investigations) to avoid N+1 round-trips.
- ``POST /ai-investigation/messages`` is intentionally absent: the
  frontend handles new-message replies client-side.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy import func, select, text

from api.dependencies import verify_firebase_token
from api.mappers import map_alert_orm, map_incident_orm, map_investigation_to_messages
from api.response_models import (
    AiMessageResponse,
    AlertItemResponse,
    AnalystResponse,
    AttackTechniqueResponse,
    DashboardKpisResponse,
    EventsTimelinePointResponse,
    IncidentResponse,
    SeverityBreakdownResponse,
)
from detection.models.db import async_session_factory
from detection.models.orm import AlertORM, IncidentORM, InvestigationORM

logger = logging.getLogger(__name__)

router = APIRouter()

# Shorthand so route signatures stay on one line.
_Auth = Annotated[dict[str, Any], Depends(verify_firebase_token)]

# Backend status values the frontend calls "active".
_ACTIVE_STATUSES = ["open", "in_review", "contained"]

# ---------------------------------------------------------------------------
# Static data — no DB table backing these yet
# ---------------------------------------------------------------------------

# Analyst IDs match mock-data.ts so the frontend avatar lookup resolves.
_ANALYSTS: list[AnalystResponse] = [
    AnalystResponse(id="a1", name="Priya Nair",      initials="PN", role="Tier 2 Analyst",  online=True),
    AnalystResponse(id="a2", name="Marcus Webb",     initials="MW", role="Tier 3 Analyst",  online=True),
    AnalystResponse(id="a3", name="Sofia Lindqvist", initials="SL", role="Incident Lead",   online=False),
    AnalystResponse(id="a4", name="Jonah Okafor",    initials="JO", role="Tier 1 Analyst",  online=True),
    AnalystResponse(id="a5", name="Rae Chen",        initials="RC", role="Threat Hunter",   online=False),
]

_SUGGESTED_PROMPTS: list[str] = [
    "What's the blast radius if we isolate dc-primary right now?",
    "Draft an executive summary for the CISO update.",
    "Which alerts in the last 24 h share the same source IP?",
    "Has this MITRE technique combination been seen before in our environment?",
]


# ---------------------------------------------------------------------------
# Analysts
# ---------------------------------------------------------------------------


@router.get("/analysts", response_model=list[AnalystResponse], tags=["analysts"])
async def get_analysts(_user: _Auth) -> list[AnalystResponse]:
    """SOC analyst roster (static until a users table is added)."""
    return _ANALYSTS


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


@router.get("/alerts", response_model=list[AlertItemResponse], tags=["alerts"])
async def get_alerts(
    _user: _Auth,
    ids: str | None = Query(None, description="Comma-separated alert UUIDs."),
    limit: int | None = Query(None, ge=1, description="Cap on returned rows."),
) -> list[AlertItemResponse]:
    """
    Serves three frontend call patterns via query params:

    ``GET /alerts``            → full alert queue (alerts page)
    ``GET /alerts?ids=u,v``    → specific alerts by UUID (incident detail)
    ``GET /alerts?limit=6``    → most recent N alerts (dashboard widget)
    """
    async with async_session_factory() as session:
        stmt = select(AlertORM).order_by(AlertORM.created_at.desc())

        if ids:
            uuid_list: list[UUID] = []
            for raw in ids.split(","):
                try:
                    uuid_list.append(UUID(raw.strip()))
                except ValueError:
                    pass  # silently skip non-UUID values (e.g. legacy "ALT-1" mock IDs)
            if uuid_list:
                stmt = stmt.where(AlertORM.alert_id.in_(uuid_list))

        if limit is not None:
            stmt = stmt.limit(limit)

        rows = (await session.execute(stmt)).scalars().all()

    return [map_alert_orm(r) for r in rows]


# ---------------------------------------------------------------------------
# Incidents — shared helper avoids duplicate query logic
# ---------------------------------------------------------------------------


async def _query_incidents(
    status_filter: list[str] | None,
    limit: int | None,
) -> list[IncidentResponse]:
    """Fetch incidents with batch-loaded alert IDs and latest investigation."""
    async with async_session_factory() as session:
        stmt = select(IncidentORM).order_by(IncidentORM.created_at.desc())
        if status_filter:
            stmt = stmt.where(IncidentORM.status.in_(status_filter))
        if limit:
            stmt = stmt.limit(limit)

        incidents = (await session.execute(stmt)).scalars().all()
        if not incidents:
            return []

        inc_ids = [i.incident_id for i in incidents]

        # One query for all related alert IDs — avoids N+1.
        alert_rows = (await session.execute(
            select(AlertORM.incident_id, AlertORM.alert_id)
            .where(AlertORM.incident_id.in_(inc_ids))
        )).all()
        alert_map: dict[UUID, list[UUID]] = defaultdict(list)
        for inc_id, alert_id in alert_rows:
            alert_map[inc_id].append(alert_id)

        # One query for all investigations; keep only the latest per incident.
        inv_rows = (await session.execute(
            select(InvestigationORM)
            .where(InvestigationORM.incident_id.in_(inc_ids))
            .order_by(InvestigationORM.investigated_at.desc())
        )).scalars().all()
        inv_map: dict[UUID, InvestigationORM] = {}
        for inv in inv_rows:
            if inv.incident_id not in inv_map:   # desc order → first seen = latest
                inv_map[inv.incident_id] = inv

    return [
        map_incident_orm(
            inc,
            inv_map.get(inc.incident_id),
            alert_map.get(inc.incident_id, []),
        )
        for inc in incidents
    ]


@router.get("/incidents", response_model=list[IncidentResponse], tags=["incidents"])
async def get_incidents(
    _user: _Auth,
    status: str | None = Query(None, description="'active' filters to open/in_review/contained."),
    limit: int | None = Query(None, ge=1),
) -> list[IncidentResponse]:
    """
    ``GET /incidents``                       → full list (incidents page)
    ``GET /incidents?status=active&limit=4`` → dashboard active incidents widget
    """
    status_filter = _ACTIVE_STATUSES if status == "active" else None
    return await _query_incidents(status_filter, limit)


@router.get("/incidents/{incident_id}", response_model=IncidentResponse, tags=["incidents"])
async def get_incident(
    _user: _Auth,
    incident_id: str = Path(...),
) -> IncidentResponse:
    """Single incident by UUID. Returns 404 if not found."""
    try:
        inc_uuid = UUID(incident_id)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    async with async_session_factory() as session:
        inc = (await session.execute(
            select(IncidentORM).where(IncidentORM.incident_id == inc_uuid)
        )).scalar_one_or_none()

        if not inc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

        alert_ids = [
            row[0] for row in (await session.execute(
                select(AlertORM.alert_id)
                .where(AlertORM.incident_id == inc_uuid)
            )).all()
        ]

        inv = (await session.execute(
            select(InvestigationORM)
            .where(InvestigationORM.incident_id == inc_uuid)
            .order_by(InvestigationORM.investigated_at.desc())
            .limit(1)
        )).scalar_one_or_none()

    return map_incident_orm(inc, inv, alert_ids)


# ---------------------------------------------------------------------------
# Dashboard KPIs
# ---------------------------------------------------------------------------


@router.get("/dashboard/kpis", response_model=DashboardKpisResponse, tags=["dashboard"])
async def get_kpis(_user: _Auth) -> DashboardKpisResponse:
    """Aggregate metrics for the dashboard KPI tile row."""
    now = datetime.now(tz=timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    yesterday_start = today_start - timedelta(days=1)
    cutoff_24h = now - timedelta(hours=24)

    async with async_session_factory() as session:
        open_incidents = (await session.execute(
            select(func.count()).select_from(IncidentORM)
            .where(IncidentORM.status.in_(_ACTIVE_STATUSES))
        )).scalar() or 0

        critical_24h = (await session.execute(
            select(func.count()).select_from(AlertORM)
            .where(AlertORM.severity == "critical", AlertORM.created_at >= cutoff_24h)
        )).scalar() or 0

        mttr_raw = (await session.execute(
            select(func.avg(
                func.extract("epoch", AlertORM.updated_at - AlertORM.created_at) / 60
            )).where(AlertORM.status == "resolved")
        )).scalar()
        mttr = round(float(mttr_raw or 0), 1)

        triaged_today = (await session.execute(
            select(func.count()).select_from(AlertORM)
            .where(AlertORM.status != "new", AlertORM.updated_at >= today_start)
        )).scalar() or 0

        triaged_yesterday = (await session.execute(
            select(func.count()).select_from(AlertORM)
            .where(
                AlertORM.status != "new",
                AlertORM.updated_at >= yesterday_start,
                AlertORM.updated_at < today_start,
            )
        )).scalar() or 0

    delta = (
        round((triaged_today - triaged_yesterday) / triaged_yesterday * 100, 1)
        if triaged_yesterday > 0 else 0.0
    )

    return DashboardKpisResponse(
        openIncidents=open_incidents,
        criticalAlerts24h=critical_24h,
        meanTimeToRespondMin=mttr,
        alertsTriagedToday=triaged_today,
        alertsTriagedDelta=delta,
        mttrDeltaMin=0.0,  # requires historical MTTR tracking; placeholder
    )


# ---------------------------------------------------------------------------
# AI Investigation
# ---------------------------------------------------------------------------


@router.get(
    "/ai-investigation/conversation",
    response_model=list[AiMessageResponse],
    tags=["ai-investigation"],
)
async def get_conversation(_user: _Auth) -> list[AiMessageResponse]:
    """
    Seed transcript for the AI investigation panel.
    Built from the most recent InvestigationORM row.
    Returns [] if no investigations exist yet.
    """
    async with async_session_factory() as session:
        inv = (await session.execute(
            select(InvestigationORM)
            .order_by(InvestigationORM.investigated_at.desc())
            .limit(1)
        )).scalar_one_or_none()

    return [] if inv is None else map_investigation_to_messages(inv)


@router.get(
    "/ai-investigation/suggested-prompts",
    response_model=list[str],
    tags=["ai-investigation"],
)
async def get_suggested_prompts(_user: _Auth) -> list[str]:
    """Quick-prompt suggestions shown under the AI investigation message composer."""
    return _SUGGESTED_PROMPTS

# ---------------------------------------------------------------------------
# Dashboard — chart data
# ---------------------------------------------------------------------------


@router.get(
    "/dashboard/events-timeline",
    response_model=list[EventsTimelinePointResponse],
    tags=["dashboard"],
)
async def get_events_timeline(_user: _Auth) -> list[EventsTimelinePointResponse]:
    """Alert counts bucketed into 2-hour slots for the last 24 hours."""
    cutoff = datetime.now(tz=timezone.utc) - timedelta(hours=24)

    async with async_session_factory() as session:
        rows = (await session.execute(
            select(AlertORM).where(AlertORM.created_at >= cutoff)
        )).scalars().all()

    buckets: dict[str, dict[str, int]] = {
        f"{h:02d}:00": {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for h in range(0, 24, 2)
    }
    for alert in rows:
        dt = alert.created_at.replace(tzinfo=timezone.utc) if alert.created_at.tzinfo is None else alert.created_at
        label = f"{(dt.hour // 2) * 2:02d}:00"
        sev = alert.severity.lower()
        if sev in buckets[label]:
            buckets[label][sev] += 1

    return [
        EventsTimelinePointResponse(hour=label, **counts)
        for label, counts in sorted(buckets.items())
    ]


@router.get(
    "/dashboard/severity-breakdown",
    response_model=list[SeverityBreakdownResponse],
    tags=["dashboard"],
)
async def get_severity_breakdown(_user: _Auth) -> list[SeverityBreakdownResponse]:
    """Total alert count grouped by severity level."""
    _LABELS = {
        "critical": "Critical", "high": "High",
        "medium": "Medium", "low": "Low", "informational": "Info",
    }
    async with async_session_factory() as session:
        rows = (await session.execute(
            select(AlertORM.severity, func.count().label("cnt"))
            .group_by(AlertORM.severity)
            .order_by(func.count().desc())
        )).all()

    return [
        SeverityBreakdownResponse(
            name=_LABELS.get(r.severity, r.severity.title()),
            value=r.cnt,
            key=r.severity,
        )
        for r in rows
    ]


@router.get(
    "/dashboard/top-attack-techniques",
    response_model=list[AttackTechniqueResponse],
    tags=["dashboard"],
)
async def get_top_attack_techniques(_user: _Auth) -> list[AttackTechniqueResponse]:
    """Top 10 MITRE ATT&CK technique IDs by alert frequency."""
    async with async_session_factory() as session:
        rows = (await session.execute(text("""
            SELECT elem AS technique, COUNT(*) AS cnt
            FROM   alerts,
                   jsonb_array_elements_text(rule_match -> 'mitre_technique_ids') AS elem
            GROUP  BY elem
            ORDER  BY cnt DESC
            LIMIT  10
        """))).all()

    return [AttackTechniqueResponse(name=r.technique, count=r.cnt) for r in rows]