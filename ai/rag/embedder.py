"""
Sentence-Transformers Embedder for the Gadiel SOC Bhakti layer.

Uses ``BAAI/bge-small-en-v1.5`` via the ``sentence-transformers`` library to
produce 384-dimensional dense embeddings for RAG retrieval and MITRE mapping.

This replaces any OpenAI embedding dependency.  The model runs locally —
no external API call is made.  The model is downloaded from HuggingFace Hub
on first use and cached in the directory specified by
``GADIEL_EMBEDDING_CACHE_DIR`` (default: ``~/.cache/gadiel/embeddings``).

The embedding function produced by ``build_embed_fn()`` satisfies the
``async (text: str) -> list[float]`` contract expected by:
    - ``ai/rag/retriever.py``     (``Retriever.__init__(embed_fn=...)``)
    - ``detection/enrichment/mitre_mapper.py`` (``MitreMapper.__init__(embed_fn=...)``)

Embedding dimension: 384 (fixed for BAAI/bge-small-en-v1.5).
Set ``GADIEL_EMBEDDING_DIM=384`` in your environment to match
``detection/models/orm.py:EMBEDDING_DIM``.

Environment variables:
    GADIEL_EMBEDDING_MODEL      HuggingFace model ID
                                (default: BAAI/bge-small-en-v1.5).
    GADIEL_EMBEDDING_CACHE_DIR  Local model cache directory.
    GADIEL_EMBEDDING_DEVICE     Torch device: ``cpu`` | ``cuda`` | ``mps``
                                (default: ``cpu``).
    GADIEL_EMBEDDING_BATCH_SIZE Batch size for encoding (default: 32).
"""

from __future__ import annotations

import asyncio
import logging
import os
from functools import lru_cache
from typing import Callable, Awaitable

from sentence_transformers import SentenceTransformer

logger = logging.getLogger(__name__)

# Canonical model and output dimension for this deployment.
_DEFAULT_MODEL = "BAAI/bge-small-en-v1.5"
_EMBEDDING_DIM = 384


# ---------------------------------------------------------------------------
# Configuration helpers
# ---------------------------------------------------------------------------


def _model_id() -> str:
    return os.environ.get("GADIEL_EMBEDDING_MODEL", _DEFAULT_MODEL).strip()


def _cache_dir() -> str | None:
    raw = os.environ.get("GADIEL_EMBEDDING_CACHE_DIR", "").strip()
    return raw if raw else None


def _device() -> str:
    return os.environ.get("GADIEL_EMBEDDING_DEVICE", "cpu").strip().lower()


def _batch_size() -> int:
    raw = os.environ.get("GADIEL_EMBEDDING_BATCH_SIZE", "32").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 32


# ---------------------------------------------------------------------------
# Model loader (cached — loaded once per process)
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _load_model() -> SentenceTransformer:
    """Load and cache the SentenceTransformer model.

    The ``@lru_cache`` decorator ensures the model is only loaded once per
    Python process, regardless of how many times ``_load_model()`` is called.

    Returns:
        A loaded ``SentenceTransformer`` instance.
    """
    model_id = _model_id()
    cache_dir = _cache_dir()
    device = _device()

    logger.info(
        "Loading sentence-transformers model.",
        extra={
            "model_id": model_id,
            "device": device,
            "cache_dir": cache_dir or "default",
        },
    )

    model = SentenceTransformer(
        model_name_or_path=model_id,
        cache_folder=cache_dir,
        device=device,
    )

    # Validate output dimension at load time to catch mismatches early.
    test_embedding = model.encode("test", convert_to_numpy=True)
    actual_dim = len(test_embedding)
    if actual_dim != _EMBEDDING_DIM:
        logger.warning(
            "Embedding dimension mismatch.",
            extra={
                "expected": _EMBEDDING_DIM,
                "actual": actual_dim,
                "model_id": model_id,
            },
        )

    logger.info(
        "Sentence-transformers model loaded.",
        extra={"model_id": model_id, "embedding_dim": actual_dim},
    )
    return model


# ---------------------------------------------------------------------------
# Synchronous encode helper (runs in thread pool)
# ---------------------------------------------------------------------------


def _encode_sync(text: str) -> list[float]:
    """Encode a single text string synchronously.

    Runs in a thread-pool executor so the event loop is not blocked.

    Args:
        text: The text string to encode.

    Returns:
        A list of floats representing the embedding vector.
    """
    model = _load_model()
    # BGE models benefit from a query prefix during retrieval.
    prefixed = f"Represent this sentence for searching relevant passages: {text}"
    embedding = model.encode(
        prefixed,
        batch_size=_batch_size(),
        convert_to_numpy=True,
        normalize_embeddings=True,
    )
    return embedding.tolist()


# ---------------------------------------------------------------------------
# Async embedding function factory
# ---------------------------------------------------------------------------


def build_embed_fn() -> Callable[[str], Awaitable[list[float]]]:
    """Build and return an async embedding function.

    The returned function offloads the CPU-bound encoding work to the
    default thread-pool executor so it does not block the asyncio event loop.

    Returns:
        An async callable with signature ``async (text: str) -> list[float]``
        suitable for injection into ``Retriever`` and ``MitreMapper``.

    Example::

        embed = build_embed_fn()
        vector = await embed("lateral movement via pass-the-hash")
    """
    # Eagerly load the model at factory time so the first embed call
    # is not delayed by model loading.
    _load_model()

    async def embed(text: str) -> list[float]:
        """Embed a single text string asynchronously.

        Args:
            text: The text to embed.

        Returns:
            384-dimensional embedding vector as a list of floats.
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, _encode_sync, text)

    return embed


# ---------------------------------------------------------------------------
# Batch embedding (used by kb_documents ingestion pipeline)
# ---------------------------------------------------------------------------


async def embed_batch(texts: list[str]) -> list[list[float]]:
    """Embed a batch of texts concurrently using the thread-pool executor.

    Used by the knowledge-base ingestion pipeline to bulk-embed documents.
    Not used during inference — ``build_embed_fn()`` is the inference path.

    Args:
        texts: List of text strings to embed.

    Returns:
        List of embedding vectors (one per input text), each a list of floats.
    """
    if not texts:
        return []

    loop = asyncio.get_running_loop()

    def _encode_batch(batch: list[str]) -> list[list[float]]:
        model = _load_model()
        prefixed = [
            f"Represent this sentence for searching relevant passages: {t}"
            for t in batch
        ]
        embeddings = model.encode(
            prefixed,
            batch_size=_batch_size(),
            convert_to_numpy=True,
            normalize_embeddings=True,
        )
        return [e.tolist() for e in embeddings]

    return await loop.run_in_executor(None, _encode_batch, texts)
