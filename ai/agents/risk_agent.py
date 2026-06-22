"""
Risk Agent for the Gadiel SOC Bhakti layer.

``RiskAgent`` produces a narrative risk assessment from the incident context,
attack timeline, and root-cause analysis.  It is the third sub-agent invoked
by ``InvestigationAgent``.

Output contract: ``RiskAssessment`` — structured risk narrative with level,
immediate threats, potential impact, and affected assets.
"""

from __future__ import annotations

import logging

from ai.services.llm_provider import LLMProvider, LLMProviderError
from schemas.ai_input import AIInput
from schemas.ai_output import RiskAssessment, TimelineEvent

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """You are a cybersecurity risk analyst specialising in \
security incident impact assessment. Given incident data, an attack timeline, \
and a root-cause analysis, you assess the risk level, identify immediate \
threats, describe potential business impact, list affected assets, and provide \
a confidence score for your assessment. Be specific and actionable. \
Respond only with valid JSON."""


class RiskAgent:
    """Produces a structured risk assessment.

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
    ) -> RiskAssessment:
        """Produce a risk assessment for the incident.

        Args:
            ai_input: The fully assembled investigation context.
            timeline: Ordered attack timeline from ``TimelineAgent``.
            root_cause: Root-cause narrative from ``RootCauseAgent``.

        Returns:
            A populated ``RiskAssessment`` schema object.

        Raises:
            LLMProviderError: The LLM call failed.
        """
        log_ctx = {"incident_id": str(ai_input.incident.incident_id)}
        logger.info("RiskAgent starting.", extra=log_ctx)

        prompt = self._build_prompt(ai_input, timeline, root_cause)

        risk: RiskAssessment = await self._llm.generate_structured(
            prompt=prompt,
            response_model=RiskAssessment,
            system=_SYSTEM_PROMPT,
        )

        logger.info(
            "RiskAgent complete.",
            extra={
                **log_ctx,
                "risk_level": risk.risk_level.value,
                "confidence": risk.confidence,
                "immediate_threat_count": len(risk.immediate_threats),
            },
        )
        return risk

    def _build_prompt(
        self,
        ai_input: AIInput,
        timeline: list[TimelineEvent],
        root_cause: str,
    ) -> str:
        """Construct the risk assessment prompt."""
        inc = ai_input.incident
        org = ai_input.organization_context

        lines: list[str] = [
            "## Security Incident",
            f"Title: {inc.title}",
            f"Severity: {inc.severity.value.upper()}",
            f"Type: {inc.incident_type}",
            f"Entity: {inc.entity_type} = {inc.entity_value}",
            f"Numeric Risk Score: {inc.risk_score}/100",
            "",
            "## Organisation Context",
            f"Organisation: {org.org_name}",
            f"Industry: {org.industry}",
        ]
        if org.sla_response_minutes:
            lines.append(f"Incident Response SLA: {org.sla_response_minutes} minutes")
        if org.critical_assets:
            lines.append(f"Critical Assets: {', '.join(org.critical_assets[:10])}")
        if org.custom_context:
            lines.append(f"Additional Context: {org.custom_context}")

        if inc.mitre_techniques:
            lines.append("")
            lines.append("## ATT&CK Techniques")
            for t in inc.mitre_techniques[:8]:
                lines.append(f"- {t.technique_id}: {t.technique_name}")

        malicious_iocs = [i for i in inc.threat_intel if i.is_malicious]
        if malicious_iocs:
            lines.append("")
            lines.append("## Confirmed Malicious Indicators")
            for ioc in malicious_iocs[:8]:
                labels = ", ".join(ioc.threat_labels[:3])
                lines.append(f"- {ioc.ioc_type.upper()} {ioc.ioc_value}: {labels}")

        if timeline:
            lines.append("")
            lines.append("## Attack Timeline Summary")
            for event in timeline[:10]:
                lines.append(
                    f"{event.sequence}. {event.event_type}: {event.description[:150]}"
                )

        lines.append("")
        lines.append("## Root Cause Analysis")
        lines.append(root_cause[:2000])

        lines.append("")
        lines.append(
            "## Task\n"
            "Produce a structured risk assessment. Include:\n"
            "- risk_level: one of 'low', 'medium', 'high', 'critical'\n"
            "- risk_score_override: integer 0-100 if you disagree with the "
            "numeric score above (or null)\n"
            "- narrative: 2-5 paragraph risk narrative\n"
            "- immediate_threats: ordered list of specific immediate threats\n"
            "- potential_impact: description of business/operational impact\n"
            "- affected_assets: list of assets at risk\n"
            "- confidence: float 0.0-1.0 confidence in this assessment\n"
            "Return a JSON object matching the RiskAssessment schema."
        )

        return "\n".join(lines)
