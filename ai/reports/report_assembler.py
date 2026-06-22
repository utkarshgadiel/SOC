"""
Report Assembler for the Gadiel SOC Bhakti layer.

``ReportAssembler`` is a pure function (no I/O) that maps an
``InvestigationResult`` onto the exact ``AIOutput`` / ``ai_output_schema``
contract shape.  It is the only place in the codebase that constructs an
``AIOutput`` object.

After assembly, ``InvestigationService`` persists the ``AIOutput`` to the
``investigations`` table via ``InvestigationORM``.
"""

from __future__ import annotations

import logging
from uuid import uuid4

from schemas.ai_output import AIOutput, InvestigationResult
from schemas.enums import Severity

logger = logging.getLogger(__name__)


class ReportAssembler:
    """Maps an ``InvestigationResult`` to the final ``AIOutput`` contract.

    No constructor arguments — this class is stateless and has no
    dependencies.  Instantiate once and call ``assemble`` as needed.
    """

    def assemble(
        self,
        result: InvestigationResult,
        incident_severity: Severity,
    ) -> AIOutput:
        """Map an ``InvestigationResult`` to ``AIOutput``.

        Args:
            result: The aggregated output from ``InvestigationAgent.run``.
            incident_severity: Severity of the source Incident, carried
                through to ``AIOutput.severity`` for API convenience.

        Returns:
            A fully populated ``AIOutput`` instance matching
            ``ai_output_schema.json``.
        """
        log_ctx = {
            "incident_id": str(result.incident_id),
            "ai_input_id": str(result.ai_input_id),
        }
        logger.info("Assembling AIOutput.", extra=log_ctx)

        # Collect all MITRE technique IDs referenced anywhere in the result.
        mitre_ids: list[str] = []
        seen_mitre: set[str] = set()

        for event in result.timeline:
            if event.mitre_technique_id and event.mitre_technique_id not in seen_mitre:
                seen_mitre.add(event.mitre_technique_id)
                mitre_ids.append(event.mitre_technique_id)

        if result.risk.risk_score_override is not None:
            # Risk agent recommended a different score — log for audit.
            logger.info(
                "RiskAgent recommended score override.",
                extra={
                    **log_ctx,
                    "override_score": result.risk.risk_score_override,
                },
            )

        output = AIOutput(
            investigation_id=uuid4(),
            incident_id=result.incident_id,
            severity=incident_severity,
            summary=result.report.summary,
            executive_summary=result.report.executive_summary,
            timeline=result.timeline,
            root_cause=result.root_cause,
            risk_level=result.risk.risk_level,
            risk_narrative=result.risk.narrative,
            immediate_threats=result.risk.immediate_threats,
            recommendations=result.report.recommendations,
            confidence_score=result.report.confidence_score,
            mitre_technique_ids=mitre_ids,
            affected_assets=result.risk.affected_assets,
            llm_provider=result.llm_provider,
            investigated_at=result.investigated_at,
        )

        logger.info(
            "AIOutput assembled.",
            extra={
                **log_ctx,
                "investigation_id": str(output.investigation_id),
                "confidence_score": output.confidence_score,
                "risk_level": output.risk_level.value,
                "timeline_events": len(output.timeline),
                "recommendations": len(output.recommendations),
                "mitre_technique_count": len(output.mitre_technique_ids),
            },
        )
        return output
