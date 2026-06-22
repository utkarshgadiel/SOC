"""
Gadiel SOC - Bhakti Layer
FastAPI application entry point.

Wires all Bhakti services together and exposes them to Anshika's API layer
via FastAPI dependency injection. Also handles startup/shutdown lifecycle:
database connectivity check, optional AI/enrichment pre-load, engine disposal.

Run locally:
    uvicorn main:app --host 0.0.0.0 --port 8000 --reload

Run in production:
    uvicorn main:app --host 0.0.0.0 --port 8000 --workers 4
"""

from __future__ import annotations

import logging
import logging.config
import os
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware

load_dotenv()

from detection.models.db import check_connection, dispose_engine
import detection.models.orm  # noqa: F401

from ai.rag.embedder import build_embed_fn
from ai.rag.retriever import Retriever
from ai.agents.investigation_agent import InvestigationAgent, InvestigationIncompleteError
from ai.agents.report_agent import ReportAgent
from ai.agents.risk_agent import RiskAgent
from ai.agents.root_cause_agent import RootCauseAgent
from ai.agents.timeline_agent import TimelineAgent
from ai.reports.report_assembler import ReportAssembler
from ai.services.ai_input_builder import AIInputAssemblyError, AIInputBuilder
from ai.services.investigation_service import InvestigationService
from ai.services.llm_provider import GroqProvider
from api.routes import router as frontend_router
from detection.correlation.correlation_engine import CorrelationEngine
from detection.enrichment.intel_enrichment_service import (
    EnrichmentPartialFailureError,
    IntelEnrichmentService,
)
from detection.enrichment.mitre_mapper import MitreMapper
from detection.enrichment.risk_scoring_engine import RiskScoringEngine
from detection.enrichment.virustotal_client import VirusTotalClient
from detection.repositories.incident_repository import IncidentRepository
from detection.services.alert_service import AlertService
from detection.services.detection_pipeline import DetectionPipeline
from detection.services.event_intake_service import (
    EventIntakeService,
    EventPersistenceError,
    EventValidationError,
)
from detection.sigma.evaluator import SigmaEvaluator
from schemas.ai_output import AIOutput
from schemas.event import Event, EventIngestResult
from schemas.incident import Incident

logger = logging.getLogger(__name__)


logging.config.dictConfig(
    {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "json": {
                "()": "pythonjsonlogger.jsonlogger.JsonFormatter",
                "format": "%(asctime)s %(name)s %(levelname)s %(message)s",
            },
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "formatter": "json",
            },
        },
        "root": {
            "level": "INFO",
            "handlers": ["console"],
        },
    }
)


_services: dict[str, object] = {}


def _has_env(name: str) -> bool:
    return bool(os.getenv(name, "").strip())


def _build_services() -> None:
    """Instantiate and wire all services, allowing local demo mode."""
    alert_service = AlertService()
    sigma_evaluator = SigmaEvaluator()
    incident_repo = IncidentRepository()
    correlation_engine = CorrelationEngine(
        alert_service=alert_service,
        incident_repository=incident_repo,
    )

    detection_pipeline = DetectionPipeline(
        alert_service=alert_service,
        evaluator=sigma_evaluator,
    )
    detection_pipeline._correlation_engine = correlation_engine

    event_intake_service = EventIntakeService(
        detection_pipeline=detection_pipeline,
    )
    _services["event_intake"] = event_intake_service

    has_vt_key = _has_env("GADIEL_VT_API_KEY")
    has_groq_key = _has_env("GADIEL_GROQ_API_KEY")
    embed_fn = build_embed_fn() if (has_vt_key or has_groq_key) else None

    if has_vt_key and embed_fn is not None:
        vt_client = VirusTotalClient()
        mitre_mapper = MitreMapper(embed_fn=embed_fn)
        risk_engine = RiskScoringEngine()
        enrichment_service = IntelEnrichmentService(
            mitre_mapper=mitre_mapper,
            virustotal_client=vt_client,
            risk_scoring_engine=risk_engine,
            incident_repository=incident_repo,
        )
        _services["enrichment"] = enrichment_service
        _services["vt_client"] = vt_client
    else:
        logger.warning(
            "GADIEL_VT_API_KEY not set. Enrichment service disabled in local demo mode."
        )

    if has_groq_key and embed_fn is not None:
        groq_provider = GroqProvider()
        retriever = Retriever(embed_fn=embed_fn)
        ai_input_builder = AIInputBuilder(retriever=retriever)
        timeline_agent = TimelineAgent(llm=groq_provider)
        root_cause_agent = RootCauseAgent(llm=groq_provider)
        risk_agent = RiskAgent(llm=groq_provider)
        report_agent = ReportAgent(llm=groq_provider)
        investigation_agent = InvestigationAgent(
            timeline_agent=timeline_agent,
            root_cause_agent=root_cause_agent,
            risk_agent=risk_agent,
            report_agent=report_agent,
        )
        report_assembler = ReportAssembler()
        investigation_service = InvestigationService(
            ai_input_builder=ai_input_builder,
            investigation_agent=investigation_agent,
            report_assembler=report_assembler,
        )
        _services["investigation"] = investigation_service
    else:
        logger.warning(
            "GADIEL_GROQ_API_KEY not set. Investigation service disabled in local demo mode."
        )

    logger.info("Bhakti services initialised.", extra={"services": list(_services.keys())})


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Startup and shutdown lifecycle handler."""
    logger.info("Gadiel SOC Bhakti layer starting up.")
    await check_connection()
    _build_services()
    logger.info("Bhakti layer ready.")
    yield
    logger.info("Gadiel SOC Bhakti layer shutting down.")
    vt_client = _services.get("vt_client")
    if vt_client is not None:
        await vt_client.aclose()
    await dispose_engine()
    logger.info("Bhakti layer shutdown complete.")


app = FastAPI(
    title="Gadiel SOC - Bhakti Layer",
    description=(
        "Internal async service interfaces for detection, enrichment, "
        "and AI investigation. Consumed by Anshika's api/ gateway layer."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

_CORS_ORIGINS = os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000").split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(frontend_router)


def get_event_intake() -> EventIntakeService:
    return _services["event_intake"]  # type: ignore[return-value]


def get_enrichment() -> IntelEnrichmentService:
    svc = _services.get("enrichment")
    if svc is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Enrichment service is disabled. Set GADIEL_VT_API_KEY to enable it.",
        )
    return svc  # type: ignore[return-value]


def get_investigation() -> InvestigationService:
    svc = _services.get("investigation")
    if svc is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Investigation service is disabled. Set GADIEL_GROQ_API_KEY to enable it.",
        )
    return svc  # type: ignore[return-value]


@app.get("/health", tags=["ops"])
async def health() -> dict:
    return {"status": "ok", "layer": "bhakti"}


@app.get("/ready", tags=["ops"])
async def readiness() -> dict:
    if not _services:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Services not yet initialised.",
        )
    return {"status": "ready", "services": list(_services.keys())}


@app.post(
    "/internal/events/ingest",
    response_model=EventIngestResult,
    status_code=status.HTTP_201_CREATED,
    tags=["detection"],
    summary="Ingest a canonical event into the detection pipeline.",
)
async def ingest_event(
    event: Event,
    svc: EventIntakeService = Depends(get_event_intake),
) -> EventIngestResult:
    try:
        return await svc.ingest_event(event)
    except EventValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"message": str(exc), "errors": exc.validation_errors},
        ) from exc
    except EventPersistenceError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"message": str(exc)},
        ) from exc


@app.post(
    "/internal/incidents/{incident_id}/enrich",
    response_model=Incident,
    tags=["enrichment"],
    summary="Run Phase 1 enrichment on a correlated Incident.",
)
async def enrich_incident(
    incident_id: str,
    incident: Incident,
    svc: IntelEnrichmentService = Depends(get_enrichment),
) -> Incident:
    try:
        return await svc.enrich(incident)
    except EnrichmentPartialFailureError as exc:
        raise HTTPException(
            status_code=status.HTTP_206_PARTIAL_CONTENT,
            detail={
                "message": str(exc),
                "succeeded": exc.succeeded_branches,
                "failed": list(exc.failed_branches.keys()),
            },
        ) from exc


@app.post(
    "/internal/incidents/{incident_id}/investigate",
    response_model=AIOutput,
    tags=["investigation"],
    summary="Run Phase 2 AI investigation on a fully enriched Incident.",
)
async def investigate_incident(
    incident_id: str,
    incident: Incident,
    svc: InvestigationService = Depends(get_investigation),
) -> AIOutput:
    try:
        return await svc.investigate(incident)
    except AIInputAssemblyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"message": str(exc)},
        ) from exc
    except InvestigationIncompleteError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "message": str(exc),
                "failed_agents": exc.failed_agents,
            },
        ) from exc
