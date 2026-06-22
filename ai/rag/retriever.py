"""
RAG Retriever for the Gadiel SOC Bhakti layer.

``Retriever`` performs cosine-similarity search over the ``kb_documents``
table.  Embeddings are stored as JSONB (list[float]) rather than pgvector,
so similarity ranking is computed in Python after fetching candidate rows —
there is no SQL-side vector index in this configuration.

Used by ``AIInputBuilder`` to populate ``historical_incidents``,
``playbook_context``, and ``mitre_context`` in the ``AIInput`` assembled for
each investigation.

The embedding function is injected so the retriever is testable without a
live embedding model.  ``ai/rag/embedder.py`` supplies the embedding function
in production (sentence-transformers, BAAI/bge-small-en-v1.5).

Embedding dimensions are read from ``GADIEL_EMBEDDING_DIM`` (default: 384)
and must match the dimension of vectors stored in ``kb_documents.embedding``.
"""

from __future__ import annotations

import logging
import math

from sqlalchemy import select

from detection.models.db import get_db_session
from detection.models.orm import KnowledgeDocumentORM
from schemas.ai_input import KnowledgeDocument
from schemas.enums import DocumentType

logger = logging.getLogger(__name__)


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


class Retriever:
    """Async cosine-similarity retriever over ``kb_documents`` (JSONB embeddings).

    Args:
        embed_fn: Async callable with signature
            ``async (text: str) -> list[float]``.
            Returns the embedding vector for the query string.
    """

    def __init__(self, embed_fn) -> None:
        self._embed = embed_fn

    async def similarity_search(
        self,
        query: str,
        document_type: DocumentType | None = None,
        top_k: int = 5,
    ) -> list[KnowledgeDocument]:
        """Retrieve the top-k most similar documents from ``kb_documents``.

        Fetches all candidate rows (optionally filtered by ``document_type``)
        and ranks them in Python via cosine similarity, since JSONB columns
        have no SQL-side vector distance operator.

        Args:
            query: Free-text query string; will be embedded before search.
            document_type: Optional filter — if supplied, only documents of
                this type are returned.  If ``None``, all types are searched.
            top_k: Maximum number of documents to return.

        Returns:
            Ordered list of ``KnowledgeDocument`` objects, most similar first.
            Cosine similarity score is attached to each document.

        Raises:
            Exception: Propagates embedding or database errors to the caller
                (``AIInputBuilder`` handles them).
        """
        if top_k < 1:
            raise ValueError(f"top_k must be >= 1; got {top_k}.")

        log_ctx = {
            "document_type": document_type.value if document_type else "all",
            "top_k": top_k,
        }
        logger.debug("Starting similarity search.", extra=log_ctx)

        query_embedding: list[float] = await self._embed(query)

        async with get_db_session() as session:
            stmt = select(KnowledgeDocumentORM)
            if document_type is not None:
                stmt = stmt.where(
                    KnowledgeDocumentORM.document_type == document_type.value
                )
            result = await session.execute(stmt)
            rows = result.scalars().all()

        scored: list[tuple[float, KnowledgeDocumentORM]] = []
        for row in rows:
            row_embedding = row.embedding or []
            similarity = _cosine_similarity(query_embedding, row_embedding)
            scored.append((similarity, row))

        # Highest similarity first.
        scored.sort(key=lambda pair: pair[0], reverse=True)
        top_rows = scored[:top_k]

        documents: list[KnowledgeDocument] = []
        for similarity, row in top_rows:
            clamped_similarity = max(0.0, min(1.0, round(similarity, 6)))
            documents.append(
                KnowledgeDocument(
                    document_id=row.document_id,
                    document_type=DocumentType(row.document_type),
                    title=row.title,
                    content=row.content,
                    similarity_score=clamped_similarity,
                    source_metadata=row.source_metadata or {},
                )
            )

        logger.debug(
            "Similarity search complete.",
            extra={
                **log_ctx,
                "candidates_scored": len(scored),
                "results_returned": len(documents),
            },
        )
        return documents