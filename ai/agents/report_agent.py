"""
Report Agent for the Gadiel SOC Bhakti layer.

``ReportAgent`` is the fourth and final sub-agent invoked by
``InvestigationAgent``.  It synthesises all prior agent outputs into
a structured investigation report.

Output contract: ``ReportSections`` — technical summary, executive summary,
ordered recommendations, and a confidence score.
"""

from __future__ import annotations

import logging

from ai.services.llm_provider import LLMProvider, LLMProviderError
from schemas.ai_input import AIInput
from schemas.ai_output import RiskAssessment, ReportSections, TimelineEvent

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """You are a senior cybersecurity analyst producing an \
incident investigation report. You write two audiences simultaneously: \
a technical summary for SOC analysts (detailed, evidence-based) and an \
executive summary for non-technical stakeholders (concise, business-impact \
focused). You also produce a prioritised, actionable remediation plan. \
Be specific, evidence-based, and avoid jargon in the executive summary. \
Respond only with valid JSON."""


class ReportAgent:
    """Produces the final investigation report sections.

    Args:
        llm: An ``LLMProvider`` implementation.
    """

    def __init__(self, llm: LLMProvider) -> None:
        self._llm = llm

    async def run(
        self,
        ai_input: AIInput,
        timeline: list[TimelineEvent],
        root_cause: str,
        risk: RiskAssessment,
    ) -> ReportSections:
        """Produce the investigation report sections.

        Args:
            ai_input: The fully assembled investigation context.
            timeline: Ordered attack timeline from ``TimelineAgent``.
            root_cause: Root-cause narrative from ``RootCauseAgent``.
            risk: Risk assessment from ``RiskAgent``.

        Returns:
            A populated ``ReportSections`` schema object.

        Raises:
            LLMProviderError: The LLM call failed.
        """
        log_ctx = {"incident_id": str(ai_input.incident.incident_id)}
        logger.info("ReportAgent starting.", extra=log_ctx)

        prompt = self._build_prompt(ai_input, timeline, root_cause, risk)

        report: ReportSections = await self._llm.generate_structured(
            prompt=prompt,
            response_model=ReportSections,
            system=_SYSTEM_PROMPT,
        )

        logger.info(
            "ReportAgent complete.",
            extra={
                **log_ctx,
                "confidence_score": report.confidence_score,
                "recommendation_count": len(report.recommendations),
            },
        )
        return report

    def _build_prompt(
        self,
        ai_input: AIInput,
        timeline: list[TimelineEvent],
        root_cause: str,
        risk: RiskAssessment,
    ) -> str:
        """Construct the report generation prompt."""
        inc = ai_input.incident
        org = ai_input.organization_context

        lines: list[str] = [
            "## Incident Summary",
            f"Title: {inc.title}",
            f"Severity: {inc.severity.value.upper()}",
            f"Risk Level: {risk.risk_level.value.upper()}",
            f"Entity: {inc.entity_type} = {inc.entity_value}",
            f"Alert Count: {inc.alert_count} | Event Count: {inc.event_count}",
            "",
            "## Organisation",
            f"Name: {org.org_name} | Industry: {org.industry}",
        ]
        if org.sla_response_minutes:
            lines.append(f"Response SLA: {org.sla_response_minutes} minutes")

        if inc.mitre_techniques:
            lines.append("")
            lines.append("## ATT&CK Techniques Mapped")
            for t in inc.mitre_techniques[:8]:
                lines.append(f"- {t.technique_id}: {t.technique_name}")

        if timeline:
            lines.append("")
            lines.append("## Attack Timeline")
            for event in timeline:
                ts = event.timestamp.isoformat() if event.timestamp else "unknown"
                lines.append(
                    f"{event.sequence}. [{ts}] {event.event_type}: "
                    f"{event.description[:200]}"
                )

        lines.append("")
        lines.append("## Root Cause Analysis")
        lines.append(root_cause[:3000])

        lines.append("")
        lines.append("## Risk Assessment")
        lines.append(f"Level: {risk.risk_level.value.upper()}")
        lines.append(f"Confidence: {risk.confidence:.0%}")
        lines.append(risk.narrative[:2000])

        if risk.immediate_threats:
            lines.append("")
            lines.append("Immediate Threats:")
            for threat in risk.immediate_threats:
                lines.append(f"- {threat}")

        if risk.affected_assets:
            lines.append(f"Affected Assets: {', '.join(risk.affected_assets[:10])}")

        if ai_input.playbook_context:
            lines.append("")
            lines.append("## Relevant Playbooks")
            for doc in ai_input.playbook_context[:2]:
                lines.append(f"### {doc.title}")
                lines.append(doc.content[:800])

        lines.append("")
        lines.append(
            "## Task\n"
            "Produce a structured incident report with:\n"
            "- summary: Technical summary (2-4 paragraphs) for SOC analysts. "
            "Include evidence, attacker TTPs, and technical details.\n"
            "- executive_summary: Non-technical summary (1-2 paragraphs) for "
            "business stakeholders. Focus on impact and business risk. "
            "Avoid technical jargon.\n"
            "- recommendations: Ordered list of Recommendation objects. "
            "Each must have: priority (1=highest), action, rationale, "
            "effort ('low'/'medium'/'high'), owner (team/role), "
            "and mitre_technique_id if technique-specific (else null). "
            "Priorities must be unique integers starting at 1.\n"
            "- confidence_score: float 0.0-1.0 overall confidence in this report.\n"
            "Return a JSON object matching the ReportSections schema."
        )

        return "\n".join(lines)
