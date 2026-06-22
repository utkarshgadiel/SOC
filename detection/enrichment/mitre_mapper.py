"""
MITRE ATT&CK Mapper for the Gadiel SOC Bhakti layer.

``MitreMapper`` derives ATT&CK technique mappings for an Incident from:
1. Technique IDs already present in the correlated Alert rule matches.
2. A cosine-similarity search over ``kb_documents`` of type ``mitre``
   using the Incident's title and description as the query.  Embeddings are
   stored as JSONB, so ranking is computed in Python after fetching
   candidate rows.

Results are deduplicated and sorted by confidence descending.
"""

from __future__ import annotations

import logging
import math
from uuid import UUID

from sqlalchemy import and_, select

from detection.models.db import get_db_session
from detection.models.orm import KnowledgeDocumentORM
from schemas.enums import DocumentType
from schemas.incident import Incident, MitreTechnique

logger = logging.getLogger(__name__)

# Confidence assigned to techniques sourced directly from Sigma rule tags.
_RULE_TAG_CONFIDENCE: float = 1.0
# Confidence assigned to techniques inferred via RAG similarity search.
_RAG_CONFIDENCE: float = 0.65
# Maximum number of RAG results to retrieve.
_RAG_TOP_K: int = 5


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    """Compute cosine similarity between two equal-length vectors.

    Args:
        a: First vector.
        b: Second vector.

    Returns:
        Cosine similarity in [-1.0, 1.0]. Returns 0.0 if either vector has
        zero magnitude or the vectors differ in length.
    """
    if len(a) != len(b) or not a or not b:
        return 0.0

    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))

    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0

    return dot / (norm_a * norm_b)


class MitreMapper:
    """Maps an enriched Incident to MITRE ATT&CK techniques.

    Uses rule-tag extraction (high confidence) supplemented by
    cosine-similarity search over the MITRE knowledge base (medium
    confidence), computed in Python since embeddings are stored as JSONB.
    Injecting the embedding function as a dependency keeps this class
    testable without a live embedding model.

    Args:
        embed_fn: Async callable that returns a float vector for a text
            string.  Expected signature:
            ``async def embed(text: str) -> list[float]``.
    """

    def __init__(self, embed_fn) -> None:
        self._embed = embed_fn

    async def map_techniques(self, incident: Incident) -> list[MitreTechnique]:
        """Derive ATT&CK technique mappings for an Incident.

        Args:
            incident: A correlated Incident (pre-enrichment).

        Returns:
            Deduplicated list of ``MitreTechnique`` objects, sorted by
            confidence descending.
        """
        log_ctx = {"incident_id": str(incident.incident_id)}

        # Step 1 — collect technique IDs already in the correlated alerts
        # (extracted from Sigma rule tags by DetectionPipeline).
        rule_tag_ids: set[str] = set()
        for alert_id in incident.alert_ids:
            ids = await self._get_technique_ids_for_alert(alert_id)
            rule_tag_ids.update(ids)

        logger.debug(
            "Technique IDs from rule tags.",
            extra={**log_ctx, "count": len(rule_tag_ids)},
        )

        # Step 2 — RAG similarity search over MITRE kb_documents.
        query_text = f"{incident.title}\n{incident.description}"
        rag_techniques: list[MitreTechnique] = []
        try:
            rag_techniques = await self._rag_lookup(query_text, top_k=_RAG_TOP_K)
        except Exception as exc:
            logger.warning(
                "MITRE RAG lookup failed; falling back to rule-tag techniques only.",
                extra={**log_ctx, "error": str(exc)},
            )

        # Step 3 — merge, preferring higher confidence for duplicate IDs.
        seen: dict[str, MitreTechnique] = {}

        for tech in rag_techniques:
            seen[tech.technique_id] = tech

        # Rule-tag techniques overwrite RAG results (higher confidence).
        for tid in rule_tag_ids:
            if tid not in seen:
                detail = await self._get_technique_detail(tid)
                if detail is not None:
                    seen[tid] = detail.model_copy(
                        update={"confidence": _RULE_TAG_CONFIDENCE}
                    )
                else:
                    seen[tid] = MitreTechnique(
                        technique_id=tid,
                        technique_name=tid,
                        confidence=_RULE_TAG_CONFIDENCE,
                    )
            else:
                seen[tid] = seen[tid].model_copy(
                    update={"confidence": _RULE_TAG_CONFIDENCE}
                )

        techniques = sorted(
            seen.values(), key=lambda t: t.confidence, reverse=True
        )

        logger.info(
            "MITRE mapping complete.",
            extra={**log_ctx, "technique_count": len(techniques)},
        )
        return techniques

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _get_technique_ids_for_alert(self, alert_id: UUID) -> list[str]:
        """Retrieve MITRE technique IDs from an Alert's rule_match JSON."""
        from detection.models.orm import AlertORM

        async with get_db_session() as session:
            result = await session.execute(
                select(AlertORM.rule_match).where(AlertORM.alert_id == alert_id)
            )
            rule_match_json = result.scalar_one_or_none()

        if rule_match_json is None:
            return []

        return rule_match_json.get("mitre_technique_ids", [])

    async def _rag_lookup(
        self, query_text: str, top_k: int
    ) -> list[MitreTechnique]:
        """Perform a cosine similarity search over MITRE documents.

        Fetches all MITRE-type kb_documents and ranks them in Python via
        cosine similarity, since embeddings are stored as JSONB (no SQL-side
        vector distance operator).

        Args:
            query_text: Text to embed and search with.
            top_k: Maximum number of documents to return.

        Returns:
            List of ``MitreTechnique`` objects extracted from matching docs.
        """
        query_embedding: list[float] = await self._embed(query_text)

        async with get_db_session() as session:
            result = await session.execute(
                select(KnowledgeDocumentORM).where(
                    KnowledgeDocumentORM.document_type == DocumentType.MITRE.value
                )
            )
            rows = result.scalars().all()

        scored: list[tuple[float, KnowledgeDocumentORM]] = []
        for row in rows:
            row_embedding = row.embedding or []
            similarity = _cosine_similarity(query_embedding, row_embedding)
            scored.append((similarity, row))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        top_rows = [row for _, row in scored[:top_k]]

        techniques: list[MitreTechnique] = []
        for row in top_rows:
            meta: dict = row.source_metadata or {}
            tid = meta.get("technique_id", "")
            if not tid:
                continue
            techniques.append(
                MitreTechnique(
                    technique_id=tid.strip().upper(),
                    technique_name=meta.get("technique_name", row.title),
                    tactic_ids=meta.get("tactic_ids", []),
                    tactic_names=meta.get("tactic_names", []),
                    url=meta.get("url"),
                    confidence=_RAG_CONFIDENCE,
                )
            )
        return techniques

    async def _get_technique_detail(
        self, technique_id: str
    ) -> MitreTechnique | None:
        """Look up full technique detail from a kb_document by technique_id."""
        async with get_db_session() as session:
            result = await session.execute(
                select(KnowledgeDocumentORM).where(
                    and_(
                        KnowledgeDocumentORM.document_type == DocumentType.MITRE.value,
                        KnowledgeDocumentORM.source_metadata["technique_id"].astext
                        == technique_id,
                    )
                ).limit(1)
            )
            row = result.scalar_one_or_none()

        if row is None:
            return None

        meta: dict = row.source_metadata or {}
        return MitreTechnique(
            technique_id=technique_id,
            technique_name=meta.get("technique_name", row.title),
            tactic_ids=meta.get("tactic_ids", []),
            tactic_names=meta.get("tactic_names", []),
            url=meta.get("url"),
            confidence=_RULE_TAG_CONFIDENCE,
        )