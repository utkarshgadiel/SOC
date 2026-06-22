"""
Investigation Service for the Gadiel SOC Bhakti layer.

``InvestigationService`` is the top-level Phase 2 orchestrator.  Anshika's
API gateway calls ``investigate`` with a fully-enriched Incident and receives
an ``AIOutput`` in return.

Steps:
1. Verify the Incident is fully enriched (raises ``AIInputAssemblyError``
   if not).
2. Build ``AIInput`` via ``AIInputBuilder`` (RAG retrieval).
3. Run ``InvestigationAgent`` (4 sub-agents in sequence).
4. Assemble ``AIOutput`` via ``ReportAssembler``.
5. Persist the ``AIOutput`` to the ``investigations`` table.
6. Return the ``AIOutput``.

Error contract (API_SPEC.md):
    ``AIInputAssemblyError``        — RAG or context assembly failed.
    ``LLMProviderError``            — Groq API call failed.
    ``InvestigationIncompleteError``— one or more agents failed.
"""

from __future__ import annotations

import logging

from sqlalchemy.exc import SQLAlchemyError

from ai.agents.investigation_agent import InvestigationAgent, InvestigationIncompleteError
from ai.reports.report_assembler import ReportAssembler
from ai.services.ai_input_builder import AIInputBuilder, AIInputAssemblyError
from ai.services.llm_provider import LLMProviderError
from detection.models.db import get_db_session
from detection.models.orm import InvestigationORM
from schemas.ai_output import AIOutput
from schemas.incident import Incident

logger = logging.getLogger(__name__)


class InvestigationService:
    """Orchestrates the full Phase 2 AI investigation pipeline.

    Args:
        ai_input_builder: Assembles ``AIInput`` from an enriched Incident.
        investigation_agent: Runs the four sub-agents in sequence.
        report_assembler: Maps ``InvestigationResult`` to ``AIOutput``.
    """

    def __init__(
        self,
        ai_input_builder: AIInputBuilder,
        investigation_agent: InvestigationAgent,
        report_assembler: ReportAssembler,
    ) -> None:
        self._builder = ai_input_builder
        self._agent = investigation_agent
        self._assembler = report_assembler

    async def investigate(self, incident: Incident) -> AIOutput:
        """Run the full Phase 2 investigation on an enriched Incident.

        Args:
            incident: A fully enriched ``Incident`` (``is_enriched == True``).

        Returns:
            ``AIOutput`` matching ``ai_output_schema.json``, persisted to
            the ``investigations`` table.

        Raises:
            AIInputAssemblyError: RAG retrieval or context assembly failed.
            LLMProviderError: The Groq API call failed.
            InvestigationIncompleteError: One or more required agents failed.
        """
        log_ctx = {"incident_id": str(incident.incident_id)}
        logger.info("InvestigationService.investigate called.", extra=log_ctx)

        # ------------------------------------------------------------------
        # Guard: verify enrichment is complete before calling agents.
        # ------------------------------------------------------------------
        if not incident.is_enriched:
            raise AIInputAssemblyError(
                message=(
                    f"Incident {incident.incident_id} is not fully enriched. "
                    "IntelEnrichmentService must complete before investigation."
                ),
                incident_id=incident.incident_id,
                cause=ValueError("Incident.is_enriched returned False."),
            )

        # ------------------------------------------------------------------
        # Step 1 — Build AIInput (RAG retrieval)
        # ------------------------------------------------------------------
        ai_input = await self._builder.build(incident)

        # ------------------------------------------------------------------
        # Step 2 — Run InvestigationAgent (4 sub-agents)
        # ------------------------------------------------------------------
        result = await self._agent.run(ai_input)

        # ------------------------------------------------------------------
        # Step 3 — Assemble AIOutput
        # ------------------------------------------------------------------
        output = self._assembler.assemble(
            result=result,
            incident_severity=incident.severity,
        )

        # ------------------------------------------------------------------
        # Step 4 — Persist to investigations table
        # ------------------------------------------------------------------
        await self._persist_output(output)

        logger.info(
            "Investigation complete.",
            extra={
                **log_ctx,
                "investigation_id": str(output.investigation_id),
                "risk_level": output.risk_level.value,
                "confidence_score": output.confidence_score,
            },
        )
        return output

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _persist_output(self, output: AIOutput) -> None:
        """Persist the ``AIOutput`` to the ``investigations`` table.

        Args:
            output: The assembled ``AIOutput`` to persist.

        Raises:
            SQLAlchemyError: Database write failed (propagates to caller).
        """
        try:
            async with get_db_session() as session:
                orm_row = InvestigationORM(
                    investigation_id=output.investigation_id,
                    incident_id=output.incident_id,
                    severity=output.severity.value,
                    summary=output.summary,
                    executive_summary=output.executive_summary,
                    timeline=[e.model_dump(mode="json") for e in output.timeline],
                    root_cause=output.root_cause,
                    risk_level=output.risk_level.value,
                    risk_narrative=output.risk_narrative,
                    immediate_threats=output.immediate_threats,
                    recommendations=[
                        r.model_dump(mode="json") for r in output.recommendations
                    ],
                    confidence_score=output.confidence_score,
                    mitre_technique_ids=output.mitre_technique_ids,
                    affected_assets=output.affected_assets,
                    llm_provider=output.llm_provider.value,
                    investigated_at=output.investigated_at,
                )
                session.add(orm_row)
            logger.debug(
                "Investigation persisted.",
                extra={"investigation_id": str(output.investigation_id)},
            )
        except SQLAlchemyError as exc:
            logger.error(
                "Failed to persist AIOutput to investigations table.",
                extra={
                    "investigation_id": str(output.investigation_id),
                    "error": str(exc),
                },
                exc_info=True,
            )
            raise
