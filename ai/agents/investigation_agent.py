"""
Investigation Agent for the Gadiel SOC Bhakti layer.

``InvestigationAgent`` orchestrates the four sub-agents in sequence:

    1. ``TimelineAgent``   → ``list[TimelineEvent]``
    2. ``RootCauseAgent``  → ``str``
    3. ``RiskAgent``       → ``RiskAssessment``
    4. ``ReportAgent``     → ``ReportSections``

Each agent receives the outputs of all prior agents as additional context.
The aggregated result is returned as an ``InvestigationResult`` for
``ReportAssembler`` to convert into the final ``AIOutput``.

Error contract (API_SPEC.md):
    ``InvestigationIncompleteError`` — one or more required sub-agents failed.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import UUID

from ai.agents.report_agent import ReportAgent
from ai.agents.risk_agent import RiskAgent
from ai.agents.root_cause_agent import RootCauseAgent
from ai.agents.timeline_agent import TimelineAgent
from ai.services.llm_provider import LLMProviderError
from schemas.ai_input import AIInput
from schemas.ai_output import InvestigationResult
from schemas.enums import LLMProviderName

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exception
# ---------------------------------------------------------------------------


class InvestigationIncompleteError(Exception):
    """Raised when one or more required sub-agents fail.

    Attributes:
        incident_id: UUID of the Incident being investigated.
        failed_agents: List of agent names that raised exceptions.
        causes: Mapping of agent name → exception.
    """

    def __init__(
        self,
        message: str,
        incident_id: UUID,
        failed_agents: list[str],
        causes: dict[str, Exception],
    ) -> None:
        super().__init__(message)
        self.incident_id = incident_id
        self.failed_agents = failed_agents
        self.causes = causes


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------


class InvestigationAgent:
    """Orchestrates the four sub-agents in sequence.

    Args:
        timeline_agent: Reconstructs the attack timeline.
        root_cause_agent: Produces root-cause analysis.
        risk_agent: Produces risk assessment.
        report_agent: Produces report sections.
    """

    def __init__(
        self,
        timeline_agent: TimelineAgent,
        root_cause_agent: RootCauseAgent,
        risk_agent: RiskAgent,
        report_agent: ReportAgent,
    ) -> None:
        self._timeline = timeline_agent
        self._root_cause = root_cause_agent
        self._risk = risk_agent
        self._report = report_agent

    async def run(self, ai_input: AIInput) -> InvestigationResult:
        """Run all four sub-agents in sequence.

        Args:
            ai_input: The fully assembled investigation context.

        Returns:
            An ``InvestigationResult`` aggregating all four sub-agent outputs.

        Raises:
            InvestigationIncompleteError: One or more agents failed.
        """
        incident_id = ai_input.incident.incident_id
        log_ctx = {"incident_id": str(incident_id), "ai_input_id": str(ai_input.ai_input_id)}
        logger.info("InvestigationAgent starting.", extra=log_ctx)

        failed_agents: dict[str, Exception] = {}

        # ------------------------------------------------------------------
        # Step 1 — Timeline
        # ------------------------------------------------------------------
        timeline = []
        try:
            timeline = await self._timeline.run(ai_input)
            logger.info(
                "TimelineAgent succeeded.",
                extra={**log_ctx, "event_count": len(timeline)},
            )
        except Exception as exc:
            failed_agents["TimelineAgent"] = exc
            logger.error(
                "TimelineAgent failed.",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )

        # Timeline is required — abort early if it failed.
        if "TimelineAgent" in failed_agents:
            raise InvestigationIncompleteError(
                message=(
                    f"Investigation aborted for incident {incident_id}: "
                    "TimelineAgent is required and failed."
                ),
                incident_id=incident_id,
                failed_agents=list(failed_agents.keys()),
                causes=failed_agents,
            )

        # ------------------------------------------------------------------
        # Step 2 — Root Cause
        # ------------------------------------------------------------------
        root_cause = ""
        try:
            root_cause = await self._root_cause.run(ai_input, timeline)
            logger.info("RootCauseAgent succeeded.", extra=log_ctx)
        except Exception as exc:
            failed_agents["RootCauseAgent"] = exc
            logger.error(
                "RootCauseAgent failed.",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )

        if "RootCauseAgent" in failed_agents:
            raise InvestigationIncompleteError(
                message=(
                    f"Investigation aborted for incident {incident_id}: "
                    "RootCauseAgent is required and failed."
                ),
                incident_id=incident_id,
                failed_agents=list(failed_agents.keys()),
                causes=failed_agents,
            )

        # ------------------------------------------------------------------
        # Step 3 — Risk
        # ------------------------------------------------------------------
        risk = None
        try:
            risk = await self._risk.run(ai_input, timeline, root_cause)
            logger.info(
                "RiskAgent succeeded.",
                extra={**log_ctx, "risk_level": risk.risk_level.value},
            )
        except Exception as exc:
            failed_agents["RiskAgent"] = exc
            logger.error(
                "RiskAgent failed.",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )

        if "RiskAgent" in failed_agents:
            raise InvestigationIncompleteError(
                message=(
                    f"Investigation aborted for incident {incident_id}: "
                    "RiskAgent is required and failed."
                ),
                incident_id=incident_id,
                failed_agents=list(failed_agents.keys()),
                causes=failed_agents,
            )

        # ------------------------------------------------------------------
        # Step 4 — Report
        # ------------------------------------------------------------------
        report = None
        try:
            report = await self._report.run(ai_input, timeline, root_cause, risk)
            logger.info(
                "ReportAgent succeeded.",
                extra={
                    **log_ctx,
                    "confidence": report.confidence_score,
                    "recommendation_count": len(report.recommendations),
                },
            )
        except Exception as exc:
            failed_agents["ReportAgent"] = exc
            logger.error(
                "ReportAgent failed.",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )

        if "ReportAgent" in failed_agents:
            raise InvestigationIncompleteError(
                message=(
                    f"Investigation aborted for incident {incident_id}: "
                    "ReportAgent is required and failed."
                ),
                incident_id=incident_id,
                failed_agents=list(failed_agents.keys()),
                causes=failed_agents,
            )

        result = InvestigationResult(
            incident_id=incident_id,
            ai_input_id=ai_input.ai_input_id,
            timeline=timeline,
            root_cause=root_cause,
            risk=risk,
            report=report,
            investigated_at=datetime.now(tz=timezone.utc),
            llm_provider=LLMProviderName.GROQ,
        )

        logger.info(
            "InvestigationAgent complete.",
            extra={
                **log_ctx,
                "timeline_events": len(timeline),
                "recommendations": len(report.recommendations),
                "confidence": report.confidence_score,
            },
        )
        return result
