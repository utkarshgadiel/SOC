"""
AI Input Builder for the Gadiel SOC Bhakti layer.

``AIInputBuilder`` assembles the ``AIInput`` context package that
``InvestigationAgent`` passes to all four sub-agents.  It is called by
``InvestigationService`` after verifying that the Incident is fully enriched.

Assembly steps (run concurrently where possible):
1. Distil the enriched ``Incident`` into ``IncidentSummary``.
2. Retrieve historical incidents via pgvector similarity search.
3. Retrieve playbook documents via pgvector similarity search.
4. Retrieve MITRE documents via pgvector similarity search.
5. Load static ``OrganizationContext`` from environment/config.
6. Assemble and return the ``AIInput``.

Error contract:
    ``AIInputAssemblyError`` — RAG retrieval or context assembly failed.
"""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import datetime, timezone
from uuid import uuid4

from ai.rag.retriever import Retriever
from schemas.ai_input import (
    AIInput,
    IncidentSummary,
    KnowledgeDocument,
    MitreSummary,
    OrganizationContext,
    ThreatIntelSummary,
)
from schemas.enums import DocumentType
from schemas.incident import Incident

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exception
# ---------------------------------------------------------------------------


class AIInputAssemblyError(Exception):
    """Raised when AIInput assembly fails.

    Attributes:
        incident_id: UUID of the Incident being assembled.
        cause: The underlying exception.
    """

    def __init__(self, message: str, incident_id, cause: Exception) -> None:
        super().__init__(message)
        self.incident_id = incident_id
        self.cause = cause


# ---------------------------------------------------------------------------
# Config helpers
# ---------------------------------------------------------------------------


def _load_org_context() -> OrganizationContext:
    """Load OrganizationContext from environment variables.

    Returns:
        A populated ``OrganizationContext`` instance.
    """
    org_name = os.environ.get("GADIEL_ORG_NAME", "Unknown Organisation").strip()
    industry = os.environ.get("GADIEL_ORG_INDUSTRY", "unknown").strip()
    sla_raw = os.environ.get("GADIEL_ORG_SLA_MINUTES", "").strip()
    sla: int | None = None
    if sla_raw:
        try:
            sla = max(1, int(sla_raw))
        except ValueError:
            pass

    critical_assets_raw = os.environ.get("GADIEL_ORG_CRITICAL_ASSETS", "").strip()
    critical_assets: list[str] = (
        [a.strip() for a in critical_assets_raw.split(",") if a.strip()]
        if critical_assets_raw
        else []
    )

    return OrganizationContext(
        org_name=org_name,
        industry=industry,
        critical_assets=critical_assets,
        sla_response_minutes=sla,
        contact_email=os.environ.get("GADIEL_SOC_EMAIL") or None,
        custom_context=os.environ.get("GADIEL_ORG_CUSTOM_CONTEXT") or None,
    )


def _retrieval_top_k() -> int:
    raw = os.environ.get("GADIEL_RAG_TOP_K", "5").strip()
    try:
        return max(1, min(50, int(raw)))
    except ValueError:
        return 5


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------


class AIInputBuilder:
    """Assembles the ``AIInput`` context package for investigation.

    Args:
        retriever: The ``Retriever`` instance to use for RAG lookups.
    """

    def __init__(self, retriever: Retriever) -> None:
        self._retriever = retriever
        self._top_k: int = _retrieval_top_k()

    async def build(self, incident: Incident) -> AIInput:
        """Assemble an ``AIInput`` from an enriched Incident.

        Args:
            incident: A fully enriched ``Incident`` (``is_enriched == True``).

        Returns:
            A populated ``AIInput`` ready to pass to ``InvestigationAgent``.

        Raises:
            AIInputAssemblyError: One or more assembly steps failed.
        """
        log_ctx = {"incident_id": str(incident.incident_id)}
        logger.info("Assembling AIInput.", extra=log_ctx)

        incident_summary = self._build_incident_summary(incident)
        query = f"{incident.title}\n{incident.description}"

        # Retrieve all three document lists concurrently.
        historical_task = asyncio.create_task(
            self._retriever.similarity_search(
                query=query,
                document_type=DocumentType.HISTORICAL_INCIDENT,
                top_k=self._top_k,
            )
        )
        playbook_task = asyncio.create_task(
            self._retriever.similarity_search(
                query=query,
                document_type=DocumentType.PLAYBOOK,
                top_k=self._top_k,
            )
        )
        mitre_task = asyncio.create_task(
            self._retriever.similarity_search(
                query=query,
                document_type=DocumentType.MITRE,
                top_k=self._top_k,
            )
        )

        results = await asyncio.gather(
            historical_task, playbook_task, mitre_task, return_exceptions=True
        )

        historical: list[KnowledgeDocument] = []
        playbooks: list[KnowledgeDocument] = []
        mitre_docs: list[KnowledgeDocument] = []
        failed_branches: list[str] = []

        for label, result, target in zip(
            ["historical_incidents", "playbook_context", "mitre_context"],
            results,
            [historical, playbooks, mitre_docs],
        ):
            if isinstance(result, Exception):
                logger.error(
                    "RAG retrieval branch failed.",
                    extra={**log_ctx, "branch": label, "error": str(result)},
                    exc_info=result,
                )
                failed_branches.append(label)
            else:
                target.extend(result)

        if failed_branches:
            raise AIInputAssemblyError(
                message=(
                    f"AIInput assembly failed for incident {incident.incident_id}. "
                    f"Failed RAG branches: {failed_branches}."
                ),
                incident_id=incident.incident_id,
                cause=Exception(f"Failed branches: {failed_branches}"),
            )

        org_context = _load_org_context()

        ai_input = AIInput(
            ai_input_id=uuid4(),
            incident=incident_summary,
            historical_incidents=historical,
            playbook_context=playbooks,
            mitre_context=mitre_docs,
            organization_context=org_context,
            assembled_at=datetime.now(tz=timezone.utc),
            retrieval_top_k=self._top_k,
        )

        logger.info(
            "AIInput assembled.",
            extra={
                **log_ctx,
                "historical_count": len(historical),
                "playbook_count": len(playbooks),
                "mitre_count": len(mitre_docs),
                "total_docs": ai_input.total_context_documents,
            },
        )
        return ai_input

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _build_incident_summary(self, incident: Incident) -> IncidentSummary:
        """Distil an enriched Incident into a prompt-friendly IncidentSummary.

        Args:
            incident: The enriched Incident.

        Returns:
            A populated ``IncidentSummary``.
        """
        mitre_summaries = [
            MitreSummary(
                technique_id=t.technique_id,
                technique_name=t.technique_name,
                tactic_names=t.tactic_names,
                confidence=t.confidence,
            )
            for t in incident.mitre_techniques
        ]

        intel_summaries = [
            ThreatIntelSummary(
                ioc_value=r.ioc_value,
                ioc_type=r.ioc_type.value,
                is_malicious=r.is_malicious,
                malicious_ratio=r.malicious_ratio,
                threat_labels=r.threat_labels,
                source=r.source,
            )
            for r in incident.ioc_results
        ]

        return IncidentSummary(
            incident_id=incident.incident_id,
            title=incident.title,
            description=incident.description,
            incident_type=incident.incident_type.value,
            severity=incident.severity,
            entity_type=incident.entity_type.value,
            entity_value=incident.entity_value,
            alert_count=incident.alert_count,
            event_count=incident.event_count,
            source_ips=incident.source_ips,
            file_hashes=incident.file_hashes,
            domains=incident.domains,
            risk_score=incident.risk_score.score if incident.risk_score else None,
            risk_level=incident.risk_level,
            mitre_techniques=mitre_summaries,
            threat_intel=intel_summaries,
            created_at=incident.created_at,
            tags=incident.tags,
        )
