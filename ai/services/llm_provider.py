"""
LLM Provider for the Gadiel SOC Bhakti layer.

Defines the ``LLMProvider`` Protocol that all agents program against, and
provides ``GroqProvider`` as the sole concrete implementation for v1.

Model: llama-3.3-70b-versatile (Groq)

Agents import ``LLMProvider`` (the Protocol) only — never ``GroqProvider``
directly.  This keeps agent code decoupled from the Groq SDK.

Environment variables:
    GADIEL_GROQ_API_KEY         Groq API key (required).
    GADIEL_GROQ_MODEL           Model ID (default: llama-3.3-70b-versatile).
    GADIEL_GROQ_MAX_TOKENS      Max tokens per request (default: 4096).
    GADIEL_GROQ_TIMEOUT_SECS    HTTP timeout (default: 120).
    GADIEL_GROQ_TEMPERATURE     Sampling temperature (default: 0.1).

Error contract:
    ``LLMProviderError`` — the underlying LLM call failed.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Protocol, runtime_checkable

from groq import AsyncGroq, RateLimitError, APITimeoutError, APIError
from pydantic import BaseModel

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exception
# ---------------------------------------------------------------------------


class LLMProviderError(Exception):
    """Raised when the LLM API call fails.

    Attributes:
        provider: Name of the provider (e.g. ``"groq"``).
        cause: The underlying exception.
        retryable: Whether the caller may retry the request.
    """

    def __init__(
        self,
        message: str,
        provider: str,
        cause: Exception,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.cause = cause
        self.retryable = retryable


# ---------------------------------------------------------------------------
# Protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class LLMProvider(Protocol):
    """Protocol satisfied by all LLM provider implementations.

    Agents use only these two methods.  No agent imports a concrete
    provider class.
    """

    async def generate(
        self,
        prompt: str,
        system: str | None = None,
    ) -> str:
        """Generate free-text from the model.

        Args:
            prompt: The user-turn prompt.
            system: Optional system-turn instruction.

        Returns:
            The model's text response.

        Raises:
            LLMProviderError: The API call failed.
        """
        ...

    async def generate_structured(
        self,
        prompt: str,
        response_model: type[BaseModel],
        system: str | None = None,
    ) -> BaseModel:
        """Generate output constrained to a pydantic schema.

        Every agent uses this method exclusively (never ``generate``) to
        ensure all outputs are machine-parseable.

        Args:
            prompt: The user-turn prompt.
            response_model: The pydantic model class to parse the response into.
            system: Optional system-turn instruction.

        Returns:
            A validated instance of ``response_model``.

        Raises:
            LLMProviderError: The API call failed or the response could not
                be parsed into ``response_model``.
        """
        ...


# ---------------------------------------------------------------------------
# GroqProvider
# ---------------------------------------------------------------------------


def _require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise EnvironmentError(
            f"Required environment variable '{name}' is not set or is empty."
        )
    return value


def _optional_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        logger.warning(
            "Invalid int env var; using default.",
            extra={"env_var": name, "raw": raw, "default": default},
        )
        return default


def _optional_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


class GroqProvider:
    """Groq implementation of ``LLMProvider`` using llama-3.3-70b-versatile.

    Satisfies the ``LLMProvider`` Protocol — type checkers verify this at
    the injection site.  No agent imports this class directly.

    Args:
        api_key: Groq API key.  If omitted, reads from ``GADIEL_GROQ_API_KEY``.
    """

    def __init__(self, api_key: str | None = None) -> None:
        key = api_key or _require_env("GADIEL_GROQ_API_KEY")
        self._model: str = os.environ.get(
            "GADIEL_GROQ_MODEL", "llama-3.3-70b-versatile"
        ).strip()
        self._max_tokens: int = _optional_int("GADIEL_GROQ_MAX_TOKENS", 4096)
        self._timeout: int = _optional_int("GADIEL_GROQ_TIMEOUT_SECS", 120)
        self._temperature: float = _optional_float("GADIEL_GROQ_TEMPERATURE", 0.1)
        self._client = AsyncGroq(
            api_key=key,
            timeout=float(self._timeout),
        )
        logger.info(
            "GroqProvider initialised.",
            extra={
                "model": self._model,
                "max_tokens": self._max_tokens,
                "temperature": self._temperature,
            },
        )

    async def generate(
        self,
        prompt: str,
        system: str | None = None,
    ) -> str:
        """Call the Groq chat completions API and return the text response.

        Args:
            prompt: The user-turn prompt.
            system: Optional system-turn instruction.

        Returns:
            The model's text content.

        Raises:
            LLMProviderError: The API returned an error or timed out.
        """
        messages: list[dict] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        try:
            response = await self._client.chat.completions.create(
                model=self._model,
                messages=messages,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
            )
        except RateLimitError as exc:
            raise LLMProviderError(
                message=f"Groq rate limit exceeded: {exc}",
                provider="groq",
                cause=exc,
                retryable=True,
            ) from exc
        except APITimeoutError as exc:
            raise LLMProviderError(
                message=f"Groq API timed out after {self._timeout}s: {exc}",
                provider="groq",
                cause=exc,
                retryable=True,
            ) from exc
        except APIError as exc:
            raise LLMProviderError(
                message=f"Groq API error: {exc}",
                provider="groq",
                cause=exc,
                retryable=False,
            ) from exc

        content = response.choices[0].message.content or ""
        return content

    async def generate_structured(
        self,
        prompt: str,
        response_model: type[BaseModel],
        system: str | None = None,
    ) -> BaseModel:
        """Call Groq and parse the response into a pydantic model.

        Uses Groq's JSON mode (response_format={"type": "json_object"}) to
        constrain output, then validates against ``response_model``.

        Args:
            prompt: The user-turn prompt.
            response_model: Target pydantic model class.
            system: Optional system-turn instruction.

        Returns:
            A validated ``response_model`` instance.

        Raises:
            LLMProviderError: API error or JSON parse/validation failure.
        """
        schema_json = response_model.model_json_schema()
        structured_system = (
            (system + "\n\n" if system else "")
            + "You must respond ONLY with a valid JSON object that conforms to "
            "the following JSON schema. Do not include any explanation, "
            "markdown, or code fences — raw JSON only.\n\n"
            f"Schema:\n{json.dumps(schema_json, indent=2)}"
        )

        messages: list[dict] = [
            {"role": "system", "content": structured_system},
            {"role": "user", "content": prompt},
        ]

        try:
            response = await self._client.chat.completions.create(
                model=self._model,
                messages=messages,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                response_format={"type": "json_object"},
            )
        except RateLimitError as exc:
            raise LLMProviderError(
                message=f"Groq rate limit exceeded: {exc}",
                provider="groq",
                cause=exc,
                retryable=True,
            ) from exc
        except APITimeoutError as exc:
            raise LLMProviderError(
                message=f"Groq API timed out: {exc}",
                provider="groq",
                cause=exc,
                retryable=True,
            ) from exc
        except APIError as exc:
            raise LLMProviderError(
                message=f"Groq API error: {exc}",
                provider="groq",
                cause=exc,
                retryable=False,
            ) from exc

        raw_text = response.choices[0].message.content or ""

        # Strip optional markdown code fences defensively.
        clean = raw_text.strip()
        if clean.startswith("```"):
            lines = clean.split("\n")
            clean = "\n".join(lines[1:-1]).strip()

        try:
            parsed_dict = json.loads(clean)
            return response_model.model_validate(parsed_dict)
        except (json.JSONDecodeError, Exception) as exc:
            logger.error(
                "Failed to parse Groq structured response.",
                extra={
                    "response_model": response_model.__name__,
                    "raw_response": raw_text[:500],
                    "error": str(exc),
                },
            )
            raise LLMProviderError(
                message=(
                    f"Groq response could not be parsed into "
                    f"{response_model.__name__}: {exc}"
                ),
                provider="groq",
                cause=exc,
                retryable=False,
            ) from exc
