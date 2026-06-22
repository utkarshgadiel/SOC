"""
Timeline Agent for the Gadiel SOC Bhakti layer.

``TimelineAgent`` reconstructs an ordered sequence of attacker actions from
the ``AIInput`` context package.  It is the first sub-agent invoked by
``InvestigationAgent`` and its output is passed to all subsequent agents.

Output contract: ``list[TimelineEvent]`` — ordered by ``sequence`` ascending.
"""

from __future__ import annotations

import logging

from pydantic import BaseModel, Field

from ai.services.llm_provider import LLMProvider, LLMProviderError
from schemas.ai_input import AIInput
from schemas.ai_output import TimelineEvent

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """You are an expert cybersecurity incident responder and \
threat analyst. Your task is to reconstruct a precise, ordered attack timeline \
from the provided security incident data. Focus on accuracy, chronological \
order, and mapping each step to MITRE ATT&CK techniques where possible. \
Respond only with valid JSON."""


class _TimelineResponse(BaseModel):
    """Intermediate pydantic model for structured LLM output."""

    events: list[TimelineEvent] = Field(
        description="Ordered list of attack timeline events, sequence starting at 1.",
    )


class TimelineAgent:
    """Reconstructs the ordered attack timeline from AIInput.

    Args:
        llm: An ``LLMProvider`` implementation (injected; never imported
            directly as ``ClaudeProvider``).
    """

    def __init__(self, llm: LLMProvider) -> None:
        self._llm = llm

    async def run(self, ai_input: AIInput) -> list[TimelineEvent]:
        """Reconstruct the attack timeline.

        Args:
            ai_input: The fully assembled investigation context.

        Returns:
            Ordered ``list[TimelineEvent]`` with contiguous sequence numbers
            starting at 1.

        Raises:
            LLMProviderError: The LLM call failed.
        """
        log_ctx = {"incident_id": str(ai_input.incident.incident_id)}
        logger.info("TimelineAgent starting.", extra=log_ctx)

        prompt = self._build_prompt(ai_input)

        response: _TimelineResponse = await self._llm.generate_structured(
            prompt=prompt,
            response_model=_TimelineResponse,
            system=_SYSTEM_PROMPT,
        )

        events = sorted(response.events, key=lambda e: e.sequence)

        # Re-sequence to guarantee contiguous numbering regardless of model output.
        resequenced: list[TimelineEvent] = []
        for idx, event in enumerate(events, start=1):
            if event.sequence != idx:
                event = event.model_copy(update={"sequence": idx})
            resequenced.append(event)

        logger.info(
            "TimelineAgent complete.",
            extra={**log_ctx, "event_count": len(resequenced)},
        )
        return resequenced

    def _build_prompt(self, ai_input: AIInput) -> str:
        """Construct the timeline reconstruction prompt.

        Args:
            ai_input: The assembled AIInput.

        Returns:
            A formatted prompt string.
        """
        inc = ai_input.incident
        lines: list[str] = [
            "## Security Incident",
            f"Title: {inc.title}",
            f"Severity: {inc.severity.value.upper()}",
            f"Entity: {inc.entity_type} = {inc.entity_value}",
            f"Description: {inc.description}",
            "",
            f"Alert Count: {inc.alert_count}",
            f"Event Count: {inc.event_count}",
        ]

        if inc.source_ips:
            lines.append(f"Source IPs: {', '.join(inc.source_ips[:10])}")
        if inc.domains:
            lines.append(f"Domains: {', '.join(inc.domains[:10])}")
        if inc.file_hashes:
            lines.append(f"File Hashes: {', '.join(inc.file_hashes[:5])}")

        if inc.mitre_techniques:
            lines.append("")
            lines.append("## MITRE ATT&CK Techniques Detected")
            for t in inc.mitre_techniques[:10]:
                lines.append(
                    f"- {t.technique_id}: {t.technique_name} "
                    f"(tactics: {', '.join(t.tactic_names)}, "
                    f"confidence: {t.confidence:.0%})"
                )

        if inc.threat_intel:
            lines.append("")
            lines.append("## Threat Intelligence")
            malicious = [i for i in inc.threat_intel if i.is_malicious]
            for ioc in malicious[:10]:
                lines.append(
                    f"- {ioc.ioc_type.upper()} {ioc.ioc_value}: MALICIOUS "
                    f"(ratio: {ioc.malicious_ratio or 'N/A'}, "
                    f"labels: {', '.join(ioc.threat_labels[:3])})"
                )

        if ai_input.historical_incidents:
            lines.append("")
            lines.append("## Similar Historical Incidents")
            for doc in ai_input.historical_incidents[:3]:
                lines.append(f"### {doc.title} (similarity: {doc.similarity_score:.2f})")
                lines.append(doc.content[:800])

        if ai_input.mitre_context:
            lines.append("")
            lines.append("## ATT&CK Technique Reference")
            for doc in ai_input.mitre_context[:3]:
                lines.append(f"### {doc.title}")
                lines.append(doc.content[:600])

        lines.append("")
        lines.append(
            "## Task\n"
            "Reconstruct the complete, chronological attack timeline for this incident. "
            "Each step must include: sequence number (1-based), event_type, description, "
            "entity involved, confidence score (0.0-1.0), and MITRE technique ID/name "
            "where applicable. "
            "Return a JSON object with an 'events' array of TimelineEvent objects."
        )

        return "\n".join(lines)
