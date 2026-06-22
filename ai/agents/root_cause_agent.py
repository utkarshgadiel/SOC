"""
Root Cause Agent for the Gadiel SOC Bhakti layer.

``RootCauseAgent`` analyses the attack timeline and incident context to
produce a detailed root-cause analysis narrative.  It is the second
sub-agent invoked by ``InvestigationAgent``.

Output contract: ``str`` — a multi-paragraph root-cause analysis narrative.
"""

from __future__ import annotations

import logging

from pydantic import BaseModel, Field

from ai.services.llm_provider import LLMProvider, LLMProviderError
from schemas.ai_input import AIInput
from schemas.ai_output import TimelineEvent

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """You are a senior cybersecurity analyst specialising in \
incident root-cause analysis. Given an attack timeline and incident context, \
you produce a precise, evidence-based root-cause analysis. Your analysis \
identifies the initial access vector, key vulnerability or misconfiguration \
exploited, and the chain of attacker actions that led to the observed impact. \
Be specific — avoid vague statements. Respond only with valid JSON."""


class _RootCauseResponse(BaseModel):
    """Intermediate pydantic model for structured LLM output."""

    root_cause: str = Field(
        description=(
            "Multi-paragraph root-cause analysis narrative. Must identify: "
            "1) initial access vector, 2) exploited vulnerability or "
            "misconfiguration, 3) attacker action chain, 4) contributing factors."
        ),
        min_length=100,
    )


class RootCauseAgent:
    """Produces a root-cause analysis narrative.

    Args:
        llm: An ``LLMProvider`` implementation.
    """

    def __init__(self, llm: LLMProvider) -> None:
        self._llm = llm

    async def run(
        self,
        ai_input: AIInput,
        timeline: list[TimelineEvent],
    ) -> str:
        """Produce a root-cause analysis for the incident.

        Args:
            ai_input: The fully assembled investigation context.
            timeline: Ordered attack timeline from ``TimelineAgent``.

        Returns:
            Multi-paragraph root-cause analysis narrative string.

        Raises:
            LLMProviderError: The LLM call failed.
        """
        log_ctx = {"incident_id": str(ai_input.incident.incident_id)}
        logger.info("RootCauseAgent starting.", extra=log_ctx)

        prompt = self._build_prompt(ai_input, timeline)

        response: _RootCauseResponse = await self._llm.generate_structured(
            prompt=prompt,
            response_model=_RootCauseResponse,
            system=_SYSTEM_PROMPT,
        )

        logger.info(
            "RootCauseAgent complete.",
            extra={**log_ctx, "narrative_length": len(response.root_cause)},
        )
        return response.root_cause

    def _build_prompt(
        self, ai_input: AIInput, timeline: list[TimelineEvent]
    ) -> str:
        """Construct the root-cause analysis prompt.

        Args:
            ai_input: The assembled AIInput.
            timeline: Ordered attack timeline.

        Returns:
            Formatted prompt string.
        """
        inc = ai_input.incident
        lines: list[str] = [
            "## Security Incident",
            f"Title: {inc.title}",
            f"Severity: {inc.severity.value.upper()}",
            f"Type: {inc.incident_type}",
            f"Entity: {inc.entity_type} = {inc.entity_value}",
            f"Risk Score: {inc.risk_score}/100 ({inc.risk_level.value if inc.risk_level else 'unknown'})",
            "",
            f"Description: {inc.description}",
        ]

        if inc.mitre_techniques:
            lines.append("")
            lines.append("## ATT&CK Techniques")
            for t in inc.mitre_techniques:
                lines.append(
                    f"- {t.technique_id}: {t.technique_name} "
                    f"[{', '.join(t.tactic_names)}]"
                )

        if timeline:
            lines.append("")
            lines.append("## Attack Timeline")
            for event in timeline:
                ts = event.timestamp.isoformat() if event.timestamp else "unknown time"
                mitre_ref = (
                    f" [{event.mitre_technique_id}]"
                    if event.mitre_technique_id
                    else ""
                )
                lines.append(
                    f"{event.sequence}. [{ts}] {event.event_type}{mitre_ref}: "
                    f"{event.description} (entity: {event.entity}, "
                    f"confidence: {event.confidence:.0%})"
                )

        if inc.threat_intel:
            malicious = [i for i in inc.threat_intel if i.is_malicious]
            if malicious:
                lines.append("")
                lines.append("## Confirmed Malicious Indicators")
                for ioc in malicious[:8]:
                    lines.append(
                        f"- {ioc.ioc_type.upper()} {ioc.ioc_value}: "
                        f"labels={', '.join(ioc.threat_labels[:3])}"
                    )

        if ai_input.playbook_context:
            lines.append("")
            lines.append("## Relevant Playbooks")
            for doc in ai_input.playbook_context[:2]:
                lines.append(f"### {doc.title}")
                lines.append(doc.content[:600])

        if ai_input.historical_incidents:
            lines.append("")
            lines.append("## Similar Past Incidents")
            for doc in ai_input.historical_incidents[:2]:
                lines.append(f"### {doc.title} (similarity: {doc.similarity_score:.2f})")
                lines.append(doc.content[:500])

        lines.append("")
        lines.append(
            "## Task\n"
            "Produce a detailed root-cause analysis for this incident. "
            "Identify: (1) the initial access vector — how did the attacker "
            "first gain entry? (2) the exploited vulnerability or "
            "misconfiguration, (3) the complete attacker action chain leading "
            "to the observed impact, and (4) any contributing environmental "
            "or procedural factors. "
            "Return a JSON object with a single 'root_cause' string field "
            "containing the full multi-paragraph analysis."
        )

        return "\n".join(lines)
